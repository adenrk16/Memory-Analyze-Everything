use anyhow::Result;
use memchr::memmem;
use serde::Serialize;
use std::path::Path;

use crate::image::MemoryImage;
use crate::windows_kdbgscan::scan_windows_kdbgscan;
use crate::windows_processes::scan_windows_processes;
use crate::windows_symbols::{
    read_windows_pdb_symbol_rva, read_windows_pdb_type_layouts, resolve_windows_kernel_pdb,
};
use crate::x86_paging::{map_kernel_physical_pages_x86_64, read_virtual_range_windows_x86_64};

const WIN7_X64: &str = "Windows 6.1.7601 x64";
const MAX_RESULTS: usize = 100_000;
const OBJ_TYPE_TAG: &[u8; 4] = b"Obj\xd4";

#[derive(Clone, Debug, Serialize)]
pub struct WindowsObjectTypeCandidate {
    pub pool_header_file_offset: u64,
    pub pool_header_physical_address: Option<u64>,
    pub object_type_physical_address: Option<u64>,
    pub object_type_virtual_address: Option<u64>,
    pub allocation_size: u32,
    pub pool_type: u8,
    pub total_number_of_objects: Option<u32>,
    pub total_number_of_handles: Option<u32>,
    pub key: Option<u32>,
    pub name: Option<String>,
    pub type_info_pool_type: Option<u8>,
    pub matches_canonical_type: Option<bool>,
    pub validation_status: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsObjectTypeScanResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub symbol_source: Option<String>,
    pub canonical_type_object: Option<u64>,
    pub candidates_scanned: usize,
    pub candidates_validated: usize,
    pub candidates_rejected: usize,
    pub candidates: Vec<WindowsObjectTypeCandidate>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

pub fn scan_windows_objtypescan(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsObjectTypeScanResult> {
    let max_results = max_results.clamp(1, MAX_RESULTS);
    let processes = scan_windows_processes(image, 100_000)?;
    if processes.selected_layout != Some(WIN7_X64) {
        return Ok(blocked(
            processes.selected_layout,
            max_results,
            "ObjTypeScan currently supports Windows 7 SP1 x64 only.",
        ));
    }
    let Some(system) = processes.processes.iter().find(|process| process.pid == 4) else {
        return Ok(blocked(
            Some(WIN7_X64),
            max_results,
            "PID 4 System was not recovered.",
        ));
    };
    let kernel_base = if let Some(dump) = image.windows_crash_dump_info() {
        if dump.architecture != "x64" {
            return Ok(blocked(
                Some(WIN7_X64),
                max_results,
                "The crash dump is not AMD64.",
            ));
        }
        let Ok(kdbg) = read_virtual_range_windows_x86_64(
            image,
            system.directory_table_base,
            dump.debugger_data_block,
            0x20,
        ) else {
            return Ok(blocked(
                Some(WIN7_X64),
                max_results,
                "The crash dump KDBG is unreadable.",
            ));
        };
        read_u64(&kdbg, 0x18).unwrap_or(0)
    } else {
        let scan = scan_windows_kdbgscan(image, 10_000)?;
        let valid = scan
            .candidates
            .iter()
            .filter(|candidate| candidate.system_page_table_validated)
            .collect::<Vec<_>>();
        if valid.len() != 1 {
            return Ok(blocked(
                Some(WIN7_X64),
                max_results,
                "Raw-image KDBG discovery did not produce exactly one PID 4 validated candidate.",
            ));
        }
        let Some(_va) = valid[0].virtual_addresses.first().copied() else {
            return Ok(blocked(
                Some(WIN7_X64),
                max_results,
                "The validated KDBG has no kernel virtual address.",
            ));
        };
        valid[0].kernel_base
    };
    let Some(pdb_path) = resolve_windows_kernel_pdb(image)? else {
        return Ok(blocked(
            Some(WIN7_X64),
            max_results,
            "No identity-matched kernel PDB is available.",
        ));
    };
    let types = read_windows_pdb_type_layouts(
        &pdb_path,
        &[
            "_OBJECT_TYPE",
            "_OBJECT_TYPE_INITIALIZER",
            "_OBJECT_HEADER",
            "_KDDEBUGGER_DATA64",
        ],
    )?;
    let Some(object_type) = types.get("_OBJECT_TYPE") else {
        return Ok(blocked(
            Some(WIN7_X64),
            max_results,
            "The matching PDB lacks _OBJECT_TYPE.",
        ));
    };
    let Some(initializer) = types.get("_OBJECT_TYPE_INITIALIZER") else {
        return Ok(blocked(
            Some(WIN7_X64),
            max_results,
            "The matching PDB lacks _OBJECT_TYPE_INITIALIZER.",
        ));
    };
    let Some(header_layout) = types.get("_OBJECT_HEADER") else {
        return Ok(blocked(
            Some(WIN7_X64),
            max_results,
            "The matching PDB lacks _OBJECT_HEADER.",
        ));
    };
    let Some(type_info_offset) = object_type.members.get("TypeInfo").copied() else {
        return Ok(blocked(
            Some(WIN7_X64),
            max_results,
            "_OBJECT_TYPE.TypeInfo is absent from the PDB.",
        ));
    };
    let Some(pool_type_offset) = initializer.members.get("PoolType").copied() else {
        return Ok(blocked(
            Some(WIN7_X64),
            max_results,
            "_OBJECT_TYPE_INITIALIZER.PoolType is absent from the PDB.",
        ));
    };
    let Some(type_member) = header_layout.members.get("Type").copied() else {
        return Ok(blocked(
            Some(WIN7_X64),
            max_results,
            "_OBJECT_HEADER.Type is absent from the PDB.",
        ));
    };
    let Some(body_member) = header_layout.members.get("Body").copied() else {
        return Ok(blocked(
            Some(WIN7_X64),
            max_results,
            "_OBJECT_HEADER.Body is absent from the PDB.",
        ));
    };
    let Ok(Some(type_rva)) = read_windows_pdb_symbol_rva(&pdb_path, "ObpTypeObjectType") else {
        return Ok(blocked(
            Some(WIN7_X64),
            max_results,
            "The matching PDB does not resolve ObpTypeObjectType.",
        ));
    };
    let Some(type_slot) = kernel_base.checked_add(u64::from(type_rva)) else {
        return Ok(blocked(
            Some(WIN7_X64),
            max_results,
            "ObpTypeObjectType address overflows.",
        ));
    };
    let canonical =
        read_virtual_range_windows_x86_64(image, system.directory_table_base, type_slot, 8)
            .ok()
            .and_then(|bytes| read_u64(&bytes, 0))
            .filter(|value| is_kernel_pointer(*value));
    if canonical.is_none() {
        return Ok(blocked(
            Some(WIN7_X64),
            max_results,
            "ObpTypeObjectType global pointer is unreadable or implausible.",
        ));
    }

    let mut scanned = 0usize;
    let mut rejected = 0usize;
    let mut truncated = false;
    let object_size = object_type.size as usize;
    let object_alloc_size = object_size.saturating_add(15) & !15;
    let mut pool_hits = Vec::<(u64, Option<u64>, u32, u8)>::new();
    image.scan_image_chunks_while(0x2000, |physical_start, file_start, owned_len, bytes| {
        for tag_at in memmem::find_iter(bytes, OBJ_TYPE_TAG) {
            if tag_at >= owned_len || tag_at < 4 {
                continue;
            }
            scanned = scanned.saturating_add(1);
            let header_at = tag_at - 4;
            let Some(header) = bytes.get(header_at..header_at + 0x10) else {
                rejected += 1;
                continue;
            };
            let units = header[2];
            let allocation = u32::from(units) * 16;
            if units == 0
                || allocation < object_alloc_size as u32
                || allocation > 0x1000
                || header[1] > 15
                || (header[3] != 0 && header[3] % 2 == 0)
            {
                rejected += 1;
                continue;
            }
            if pool_hits.len() >= max_results {
                truncated = true;
                return Ok(false);
            }
            pool_hits.push((
                file_start + header_at as u64,
                physical_start.map(|p| p + header_at as u64),
                allocation,
                header[3],
            ));
        }
        Ok(true)
    })?;
    let pages = pool_hits
        .iter()
        .filter_map(|row| row.1)
        .map(|physical| physical & !0xfff)
        .collect::<Vec<_>>();
    let mappings = map_kernel_physical_pages_x86_64(image, system.directory_table_base, &pages)
        .unwrap_or_default();
    let mut candidates = Vec::new();
    let canonical = canonical.unwrap();
    for (file_offset, header_physical, allocation, pool_type) in pool_hits {
        let body_physical = header_physical
            .map(|p| p + u64::from(allocation).saturating_sub(object_alloc_size as u64));
        let object_va = body_physical.and_then(|physical| {
            mappings
                .get(&(physical & !0xfff))
                .and_then(|aliases| aliases.first().map(|alias| alias + (physical & 0xfff)))
        });
        let parsed = object_va.and_then(|va| {
            let type_va = va.checked_sub(body_member)?.checked_add(type_member)?;
            let actual_type =
                read_virtual_range_windows_x86_64(image, system.directory_table_base, type_va, 8)
                    .ok()
                    .and_then(|v| read_u64(&v, 0))?;
            let bytes = read_virtual_range_windows_x86_64(
                image,
                system.directory_table_base,
                va,
                object_size,
            )
            .ok()?;
            let objects = read_u32(
                &bytes,
                object_type.members.get("TotalNumberOfObjects")?.to_owned() as usize,
            )?;
            let handles = read_u32(
                &bytes,
                object_type.members.get("TotalNumberOfHandles")?.to_owned() as usize,
            )?;
            let key = read_u32(&bytes, object_type.members.get("Key")?.to_owned() as usize)?;
            let pool_offset = (type_info_offset + pool_type_offset) as usize;
            let initializer_pool_type = *bytes.get(pool_offset)?;
            let name = read_unicode_name(
                image,
                system.directory_table_base,
                &bytes,
                object_type.members.get("Name").copied(),
            )?;
            Some((
                actual_type == canonical,
                objects,
                handles,
                key,
                initializer_pool_type,
                name,
            ))
        });
        let validated = parsed
            .as_ref()
            .is_some_and(|row| row.0 && !row.5.is_empty());
        let parsed_candidate = parsed.is_some();
        let (matches, objects, handles, key, initializer_pool, name) =
            parsed.map_or((None, None, None, None, None, None), |row| {
                (
                    Some(row.0),
                    Some(row.1),
                    Some(row.2),
                    Some(row.3),
                    Some(row.4),
                    Some(row.5),
                )
            });
        candidates.push(WindowsObjectTypeCandidate {
            pool_header_file_offset: file_offset,
            pool_header_physical_address: header_physical,
            object_type_physical_address: body_physical,
            object_type_virtual_address: object_va,
            allocation_size: allocation,
            pool_type,
            total_number_of_objects: objects,
            total_number_of_handles: handles,
            key,
            name,
            type_info_pool_type: initializer_pool,
            matches_canonical_type: matches,
            validation_status: if validated {
                "validated_object_type"
            } else if parsed_candidate {
                "rejected_type_pointer"
            } else {
                "unreadable_candidate"
            },
        });
    }
    let candidate_validation_rejections = candidates
        .iter()
        .filter(|candidate| candidate.validation_status != "validated_object_type")
        .count();
    candidates.retain(|candidate| candidate.validation_status == "validated_object_type");
    let candidates_validated = candidates.len();
    let candidates_rejected = rejected.saturating_add(candidate_validation_rejections);
    Ok(WindowsObjectTypeScanResult {
        extractor: "windows_objtypescan",
        status: if candidates_validated > 0 {
            "found"
        } else if candidates_rejected > 0 {
            "incomplete"
        } else {
            "not_found"
        },
        selected_layout: Some(WIN7_X64),
        symbol_source: Some(pdb_path.display().to_string()),
        canonical_type_object: Some(canonical),
        candidates_scanned: scanned,
        candidates_validated,
        candidates_rejected,
        candidates,
        result_limit: max_results,
        truncated,
        diagnostics: vec![format!(
            "Physical-memory scan matched Obj\\xd4 pool tags; PID 4 page tables were used to map candidates. PDB identity was verified by the symbol resolver. {}",
            Path::new(&pdb_path)
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
        )],
        limitations: vec![
            "Currently supports Windows 7 SP1 x64 only and accepts the legacy nonpaged/free pool-type parity. Active versus free allocation state, XP/modern layouts, and comparison against Volatility remain pending.",
            "Only candidates whose _OBJECT_HEADER.Type points to the canonical ObpTypeObjectType object and whose name/counters are readable are returned.",
        ],
    })
}

fn read_unicode_name(
    image: &MemoryImage,
    dtb: u64,
    object: &[u8],
    offset: Option<u64>,
) -> Option<String> {
    let offset = usize::try_from(offset?).ok()?;
    let length = usize::from(read_u16(object, offset)?);
    let maximum = usize::from(read_u16(object, offset + 2)?);
    let buffer = read_u64(object, offset + 8)?;
    if length == 0
        || length > 512
        || length > maximum
        || length % 2 != 0
        || !is_kernel_pointer(buffer)
    {
        return None;
    }
    let bytes = read_virtual_range_windows_x86_64(image, dtb, buffer, length).ok()?;
    let words = bytes
        .chunks_exact(2)
        .map(|bytes| u16::from_le_bytes([bytes[0], bytes[1]]))
        .collect::<Vec<_>>();
    Some(String::from_utf16_lossy(&words))
}

fn is_kernel_pointer(value: u64) -> bool {
    value >= 0xffff_8000_0000_0000 && value & 7 == 0
}
fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(offset..offset + 2)?.try_into().ok()?,
    ))
}
fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}
fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset + 8)?.try_into().ok()?,
    ))
}

fn blocked(
    layout: Option<&'static str>,
    max_results: usize,
    diagnostic: &str,
) -> WindowsObjectTypeScanResult {
    WindowsObjectTypeScanResult {
        extractor: "windows_objtypescan",
        status: "blocked",
        selected_layout: layout,
        symbol_source: None,
        canonical_type_object: None,
        candidates_scanned: 0,
        candidates_validated: 0,
        candidates_rejected: 0,
        candidates: Vec::new(),
        result_limit: max_results,
        truncated: false,
        diagnostics: vec![diagnostic.into()],
        limitations: vec!["Windows 7 SP1 x64 only; image comparison pending."],
    }
}
