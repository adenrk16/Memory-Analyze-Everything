use anyhow::Result;
use memchr::memmem;
use serde::Serialize;
use std::collections::HashSet;

use crate::image::MemoryImage;
use crate::windows_files::{
    read_pdb_bitfield, read_unicode_descriptor, read_unicode_descriptor_with_mode, read_virtual,
    read_xp_type_name,
};
use crate::windows_processes::{WindowsProcessResult, scan_windows_processes};
use crate::windows_symbols::{WindowsPdbNamedTypeLayout, read_windows_pdb_type_layouts};
use crate::windows_x86_paging::{WindowsX86PagingMode, detect_xp_paging_mode};
use crate::x86_paging::{map_kernel_physical_pages_x86_64, read_virtual_range_windows_x86_64};

const WINDOWS_7_X64: &str = "Windows 6.1.7601 x64";
const WINDOWS_XP_SP3_X86: &str = "Windows XP SP3 x86";
const PDB_AMD64: &str = "PDB-derived AMD64 EPROCESS";
const MUTANT_POOL_TAG: &[u8; 4] = b"Mut\xe1";
const MAX_MUTANTS: usize = 100_000;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct WindowsMutantCandidate {
    /// Source-file offset of the KMUTANT body, matching Volatility's Offset(P).
    pub file_offset: u64,
    pub kernel_virtual_address: Option<u64>,
    pub physical_address: Option<u64>,
    pub pool_header_file_offset: u64,
    pub pool_index: u8,
    pub pool_type: u8,
    pub pool_block_size: u16,
    pub pointer_count: i64,
    pub handle_count: i64,
    pub signal_state: i32,
    pub owner_thread: u64,
    pub owner_process_id: Option<u64>,
    pub owner_thread_id: Option<u64>,
    pub cid: Option<String>,
    pub name: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsMutantResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub page_frame_source: &'static str,
    pub mutants: Vec<WindowsMutantCandidate>,
    pub scanned_pool_tags: usize,
    pub pool_candidates: usize,
    pub rejected_candidates: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Copy)]
struct MutantLayout {
    pointer_width: usize,
    pool_header_size: usize,
    pool_alignment: usize,
    mutant_size: usize,
    object_body_offset: usize,
    owner_thread_offset: usize,
    cid_offset: usize,
    minimum_pool_size: usize,
}

struct Win11ObjectNameLayout<'a> {
    info_mask: u8,
    name_info_index: usize,
    name_info_size: usize,
    name_field_offset: usize,
    optional_layouts: &'a [(&'a str, usize)],
    optional_sizes: &'a [usize],
}

const WIN7_LAYOUT: MutantLayout = MutantLayout {
    pointer_width: 8,
    pool_header_size: 0x10,
    pool_alignment: 0x10,
    mutant_size: 0x38,
    object_body_offset: 0x30,
    owner_thread_offset: 0x28,
    cid_offset: 0x3b0,
    minimum_pool_size: 0x40,
};

const XP_LAYOUT: MutantLayout = MutantLayout {
    pointer_width: 4,
    pool_header_size: 8,
    pool_alignment: 8,
    mutant_size: 0x20,
    object_body_offset: 0x18,
    owner_thread_offset: 0x18,
    cid_offset: 0x1ec,
    minimum_pool_size: 0x40,
};

pub fn scan_windows_mutants(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsMutantResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    extract_windows_mutants(image, &processes, max_results)
}

pub fn extract_windows_mutants(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    max_results: usize,
) -> Result<WindowsMutantResult> {
    let max_results = max_results.clamp(1, MAX_MUTANTS);
    let (layout_name, layout) = match processes.selected_layout {
        Some(WINDOWS_7_X64) => (WINDOWS_7_X64, WIN7_LAYOUT),
        Some(WINDOWS_XP_SP3_X86) => (WINDOWS_XP_SP3_X86, XP_LAYOUT),
        Some(PDB_AMD64) => {
            return scan_windows_mutants_pdb(image, processes, max_results);
        }
        selected_layout => {
            return Ok(incomplete_result(
                image,
                selected_layout,
                max_results,
                "Windows mutant pool scanning supports Windows 7 SP1 x64, XP SP3 x86, and AMD64 images with matching PDB-described pool, object-header, and mutant layouts.",
            ));
        }
    };
    let Some(system_dtb) = processes
        .processes
        .iter()
        .find(|process| process.pid == 4)
        .map(|process| process.directory_table_base)
        .filter(|dtb| *dtb != 0)
    else {
        return Ok(incomplete_result(
            image,
            Some(layout_name),
            max_results,
            "System process directory-table base is unavailable for mutant metadata reads.",
        ));
    };
    let paging_mode = if layout_name == WINDOWS_XP_SP3_X86 {
        match detect_xp_paging_mode(image, system_dtb) {
            Ok(mode) => Some(mode),
            Err(_) => {
                return Ok(incomplete_result(
                    image,
                    Some(layout_name),
                    max_results,
                    "XP KPCR did not validate uniquely under PAE or non-PAE page tables.",
                ));
            }
        }
    } else {
        None
    };

    let mut scanned_pool_tags = 0usize;
    let mut pool_candidates = 0usize;
    let mut rejected_candidates = 0usize;
    let mut truncated = false;
    let mut mutants = Vec::new();
    let mut visited = HashSet::new();
    image.scan_image_chunks_while(0x2000, |physical_start, file_start, owned_len, bytes| {
        for tag_offset in memmem::find_iter(bytes, MUTANT_POOL_TAG) {
            if tag_offset >= owned_len || tag_offset < 4 {
                continue;
            }
            scanned_pool_tags = scanned_pool_tags.saturating_add(1);
            let pool_header_offset = tag_offset - 4;
            let Some(header_end) = pool_header_offset.checked_add(layout.pool_header_size) else {
                rejected_candidates = rejected_candidates.saturating_add(1);
                continue;
            };
            let Some(header) = bytes.get(pool_header_offset..header_end) else {
                rejected_candidates = rejected_candidates.saturating_add(1);
                continue;
            };
            let (pool_index, block_size, pool_type) = parse_pool_header(header, layout_name);
            let allocation_size = usize::from(block_size).saturating_mul(layout.pool_alignment);
            if pool_index >= 5
                || block_size == 0
                || allocation_size < layout.minimum_pool_size
                || !pool_type_allowed(pool_type, layout_name)
            {
                rejected_candidates = rejected_candidates.saturating_add(1);
                continue;
            }
            pool_candidates = pool_candidates.saturating_add(1);
            let object_size = align_up(layout.mutant_size, layout.pool_alignment);
            let Some(object_offset) = pool_header_offset
                .checked_add(allocation_size)
                .and_then(|end| end.checked_sub(object_size))
            else {
                rejected_candidates = rejected_candidates.saturating_add(1);
                continue;
            };
            let Some(object) = bytes.get(object_offset..object_offset + layout.mutant_size) else {
                rejected_candidates = rejected_candidates.saturating_add(1);
                continue;
            };
            let object_file_offset = file_start + object_offset as u64;
            if !visited.insert(object_file_offset) {
                continue;
            }
            if mutants.len() >= max_results {
                truncated = true;
                return Ok(false);
            }
            let object_header_file_offset = object_file_offset - layout.object_body_offset as u64;
            match parse_mutant(
                image,
                system_dtb,
                object,
                object_file_offset,
                file_start + pool_header_offset as u64,
                physical_start.map(|start| start + object_offset as u64),
                pool_index,
                pool_type,
                block_size,
                object_header_file_offset,
                layout_name,
                layout,
                paging_mode,
            ) {
                Some(mutant) => mutants.push(mutant),
                None => rejected_candidates = rejected_candidates.saturating_add(1),
            }
        }
        Ok(true)
    })?;
    mutants.sort_unstable_by_key(|mutant| mutant.file_offset);
    let status = if truncated {
        "incomplete"
    } else if mutants.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    let recovered = mutants.len();
    Ok(WindowsMutantResult {
        extractor: "windows_mutants",
        status,
        selected_layout: Some(layout_name),
        page_frame_source: image.page_frame_source(),
        mutants,
        scanned_pool_tags,
        pool_candidates,
        rejected_candidates,
        result_limit: max_results,
        truncated,
        completed_checks: vec![
            format!("scanned mapped memory for the protected {MUTANT_POOL_TAG:?} KMUTANT pool tag"),
            format!("validated pool bounds and object-header type using {layout_name}"),
            format!(
                "pool tags scanned={scanned_pool_tags}; eligible allocations={pool_candidates}; mutants recovered={recovered}"
            ),
        ].into_iter().chain(paging_mode.map(|mode| format!("validated XP paging mode: {}", match mode { WindowsX86PagingMode::Pae => "PAE", WindowsX86PagingMode::NonPae => "non-PAE" }))).collect(),
        limitations: vec![
            "Mutant pool scanning supports Windows 7 SP1 x64, XP SP3 x86, and AMD64 matching-PDB paths with usable pool, object-header, and mutant layouts; pool objects may be stale or freed and image comparison across PDB-backed builds remains pending.",
            "Owner-thread/CID details are optional when the thread pages are unavailable; a mutant candidate does not establish current ownership or execution.",
            "XP flat VMware page-frame reads are a disclosed hypothesis when no snapshot map exists; physical addresses remain unknown in that case.",
        ],
    })
}

fn scan_windows_mutants_pdb(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    max_results: usize,
) -> Result<WindowsMutantResult> {
    let Some(system_dtb) = processes
        .processes
        .iter()
        .find(|process| process.pid == 4)
        .map(|process| process.directory_table_base)
        .filter(|dtb| *dtb != 0)
    else {
        return Ok(incomplete_result(
            image,
            Some(PDB_AMD64),
            max_results,
            "System process page-table root is unavailable for PDB-derived mutant metadata reads.",
        ));
    };
    let Some(pdb_path) = processes.symbol_source.as_deref() else {
        return Ok(incomplete_result(
            image,
            Some(PDB_AMD64),
            max_results,
            "The matching kernel PDB is unavailable for PDB-derived mutant layouts.",
        ));
    };
    let optional_names = [
        "_OBJECT_HEADER_CREATOR_INFO",
        "_OBJECT_HEADER_NAME_INFO",
        "_OBJECT_HEADER_HANDLE_INFO",
        "_OBJECT_HEADER_QUOTA_INFO",
        "_OBJECT_HEADER_PROCESS_INFO",
        "_OBJECT_HEADER_AUDIT_INFO",
        "_OBJECT_HEADER_EXTENDED_INFO",
        "_OBJECT_HEADER_HANDLE_REVOCATION_INFO",
        "_OBJECT_HEADER_PADDING_INFO",
    ];
    let mut requested = vec![
        "_POOL_HEADER",
        "_OBJECT_HEADER",
        "_KMUTANT",
        "_DISPATCHER_HEADER",
        "_OBJECT_TYPE",
        "_ETHREAD",
        "_CLIENT_ID",
    ];
    requested.extend(optional_names);
    let types = read_windows_pdb_type_layouts(std::path::Path::new(pdb_path), &requested)?;
    let member = |layout: &WindowsPdbNamedTypeLayout, name: &str| {
        layout
            .members
            .get(name)
            .copied()
            .and_then(|value| usize::try_from(value).ok())
    };
    let Some(pool) = types.get("_POOL_HEADER") else {
        return Ok(incomplete_result(
            image,
            Some(PDB_AMD64),
            max_results,
            "The kernel PDB has no _POOL_HEADER layout.",
        ));
    };
    let Some(object_header) = types.get("_OBJECT_HEADER") else {
        return Ok(incomplete_result(
            image,
            Some(PDB_AMD64),
            max_results,
            "The kernel PDB has no _OBJECT_HEADER layout.",
        ));
    };
    let Some(mutant_type) = types.get("_KMUTANT") else {
        return Ok(incomplete_result(
            image,
            Some(PDB_AMD64),
            max_results,
            "The kernel PDB has no _KMUTANT layout.",
        ));
    };
    let Some(dispatcher) = types.get("_DISPATCHER_HEADER") else {
        return Ok(incomplete_result(
            image,
            Some(PDB_AMD64),
            max_results,
            "The kernel PDB has no _DISPATCHER_HEADER layout.",
        ));
    };
    let (
        Some(pool_header_size),
        Some(pool_tag_offset),
        Some(pool_index_bits),
        Some(block_size_bits),
        Some(pool_type_bits),
        Some(object_body_offset),
        Some(pointer_count_offset),
        Some(handle_count_offset),
        Some(info_mask_offset),
        Some(type_index_offset),
        Some(mutant_size),
        Some(header_offset),
        Some(owner_thread_offset),
        Some(dispatcher_type_offset),
        Some(signal_state_offset),
    ) = (
        usize::try_from(pool.size).ok(),
        member(pool, "PoolTag"),
        pool.bitfields.get("PoolIndex").copied(),
        pool.bitfields.get("BlockSize").copied(),
        pool.bitfields.get("PoolType").copied(),
        member(object_header, "Body"),
        member(object_header, "PointerCount"),
        member(object_header, "HandleCount"),
        member(object_header, "InfoMask"),
        member(object_header, "TypeIndex"),
        usize::try_from(mutant_type.size).ok(),
        member(mutant_type, "Header"),
        member(mutant_type, "OwnerThread"),
        member(dispatcher, "Type"),
        member(dispatcher, "SignalState"),
    )
    else {
        return Ok(incomplete_result(
            image,
            Some(PDB_AMD64),
            max_results,
            "Required PDB pool, object-header, and mutant fields are incomplete.",
        ));
    };
    let signal_state_offset = header_offset.saturating_add(signal_state_offset);
    let object_header_size = usize::try_from(object_header.size).unwrap_or(0);
    if pool_header_size != 0x10
        || pool_tag_offset != 4
        || object_header_size > 0x100
        || mutant_size == 0
        || mutant_size > 0x1000
        || owner_thread_offset.saturating_add(8) > mutant_size
        || signal_state_offset.saturating_add(4) > mutant_size
    {
        return Ok(incomplete_result(
            image,
            Some(PDB_AMD64),
            max_results,
            &format!(
                "PDB structure sizes do not match the bounded AMD64 mutant scanner: pool_header={pool_header_size:#x}, tag={pool_tag_offset:#x}, object_header={object_header_size:#x}, body={object_body_offset:#x}, mutant={mutant_size:#x}, owner_thread={owner_thread_offset:#x}, signal_state={signal_state_offset:#x}."
            ),
        ));
    }
    let optional_layouts = optional_names
        .iter()
        .filter_map(|name| types.get(*name).map(|layout| (*name, layout.size as usize)))
        .collect::<Vec<_>>();
    let optional_sizes = optional_layouts
        .iter()
        .map(|(_, size)| *size)
        .collect::<Vec<_>>();
    let optional_header_limit = optional_sizes.iter().sum::<usize>();
    let Some(name_info_index) = optional_layouts
        .iter()
        .position(|(name, _)| *name == "_OBJECT_HEADER_NAME_INFO")
    else {
        return Ok(incomplete_result(
            image,
            Some(PDB_AMD64),
            max_results,
            "The PDB _OBJECT_HEADER_NAME_INFO layout is unavailable.",
        ));
    };
    let name_info_size = optional_sizes[name_info_index];
    let Some(name_field_offset) = types
        .get("_OBJECT_HEADER_NAME_INFO")
        .and_then(|layout| member(layout, "Name"))
    else {
        return Ok(incomplete_result(
            image,
            Some(PDB_AMD64),
            max_results,
            "The PDB _OBJECT_HEADER_NAME_INFO.Name field is unavailable.",
        ));
    };
    if optional_header_limit > 0x400
        || name_field_offset
            .checked_add(16)
            .is_none_or(|end| end > name_info_size)
    {
        return Ok(incomplete_result(
            image,
            Some(PDB_AMD64),
            max_results,
            "PDB object-header optional sizes or name descriptor exceed bounded layout checks.",
        ));
    }
    let client_id = types.get("_CLIENT_ID");
    let object_type_name_offset = types
        .get("_OBJECT_TYPE")
        .and_then(|layout| member(layout, "Name"));
    let thread_cid_offset = types
        .get("_ETHREAD")
        .and_then(|layout| member(layout, "Cid"));
    let cid_pid_offset = client_id.and_then(|layout| member(layout, "UniqueProcess"));
    let cid_tid_offset = client_id.and_then(|layout| member(layout, "UniqueThread"));

    let mut scanned_pool_tags = 0usize;
    let mut pool_candidates = 0usize;
    let mut rejected_candidates = 0usize;
    let mut mutants = Vec::new();
    let mut seen = HashSet::new();
    let mut truncated = false;
    image.scan_image_chunks_while(0x2000, |physical_start, file_start, owned_len, bytes| {
        for tag in [b"Mut\xe1".as_slice(), b"Muta".as_slice()] {
            for tag_offset in memmem::find_iter(bytes, tag) {
                if tag_offset >= owned_len || tag_offset < pool_tag_offset {
                    continue;
                }
                scanned_pool_tags = scanned_pool_tags.saturating_add(1);
                let pool_offset = tag_offset - pool_tag_offset;
                let Some(pool_header) = bytes.get(pool_offset..pool_offset + pool_header_size)
                else {
                    rejected_candidates = rejected_candidates.saturating_add(1);
                    continue;
                };
                let pool_index =
                    read_pdb_bitfield(pool_header, pool_index_bits).unwrap_or(u64::MAX) as u8;
                let block_size =
                    read_pdb_bitfield(pool_header, block_size_bits).unwrap_or(0) as usize;
                let pool_type =
                    read_pdb_bitfield(pool_header, pool_type_bits).unwrap_or(u64::MAX) as u8;
                let allocation_size = block_size.saturating_mul(16);
                if block_size == 0
                    || allocation_size < 64
                    || (pool_type != 0 && !pool_type.is_multiple_of(2))
                    || allocation_size < pool_header_size + object_body_offset + mutant_size
                {
                    rejected_candidates = rejected_candidates.saturating_add(1);
                    continue;
                }
                pool_candidates = pool_candidates.saturating_add(1);
                let allocation_end = pool_offset.saturating_add(allocation_size);
                let search_end =
                    (pool_offset + pool_header_size + optional_header_limit.min(allocation_size))
                        .min(allocation_end.saturating_sub(object_body_offset + mutant_size));
                let mut accepted = None;
                for object_header_offset in
                    (pool_offset + pool_header_size..=search_end).step_by(16)
                {
                    let Some(header) =
                        bytes.get(object_header_offset..object_header_offset + object_header_size)
                    else {
                        continue;
                    };
                    let pointer_count =
                        read_u64(header, pointer_count_offset).unwrap_or(u64::MAX) as i64;
                    if !(0..0x0100_0000).contains(&pointer_count) {
                        continue;
                    }
                    let Some(info_mask) = header.get(info_mask_offset).copied() else {
                        continue;
                    };
                    let delta = object_header_offset - (pool_offset + pool_header_size);
                    let optional_length = optional_sizes
                        .iter()
                        .enumerate()
                        .filter(|(bit, _)| info_mask & (1 << bit) != 0)
                        .map(|(_, size)| *size)
                        .sum::<usize>();
                    if optional_length > delta {
                        continue;
                    }
                    let object_offset = object_header_offset + object_body_offset;
                    let Some(object) = bytes.get(object_offset..object_offset + mutant_size) else {
                        continue;
                    };
                    let Some(dispatcher_type) = object.get(dispatcher_type_offset).copied() else {
                        continue;
                    };
                    if dispatcher_type != 2 {
                        continue;
                    }
                    let Some(signal_state) = read_i32(object, signal_state_offset) else {
                        continue;
                    };
                    if !(-1..=1).contains(&signal_state) {
                        continue;
                    }
                    let Some(owner_thread) = read_u64(object, owner_thread_offset) else {
                        continue;
                    };
                    if owner_thread != 0
                        && !(0xffff_8000_0000_0000..=u64::MAX).contains(&owner_thread)
                    {
                        continue;
                    }
                    let object_file_offset = file_start + object_offset as u64;
                    if !seen.insert(object_file_offset) {
                        continue;
                    }
                    if mutants.len() >= max_results {
                        truncated = true;
                        return Ok(false);
                    }
                    let name = read_win11_mutant_name(
                        image,
                        system_dtb,
                        bytes,
                        object_header_offset,
                        &Win11ObjectNameLayout {
                            info_mask,
                            name_info_index,
                            name_info_size,
                            name_field_offset,
                            optional_layouts: &optional_layouts,
                            optional_sizes: &optional_sizes,
                        },
                    );
                    let (owner_process_id, owner_thread_id, cid) = read_win11_mutant_owner_cid(
                        image,
                        system_dtb,
                        owner_thread,
                        thread_cid_offset,
                        cid_pid_offset,
                        cid_tid_offset,
                    );
                    let body_physical_address =
                        physical_start.map(|start| start + object_offset as u64);
                    accepted = Some(WindowsMutantCandidate {
                        file_offset: object_file_offset,
                        kernel_virtual_address: None,
                        physical_address: body_physical_address
                            .filter(|address| image.physical_to_file_offset(*address).is_some()),
                        pool_header_file_offset: file_start + pool_offset as u64,
                        pool_index,
                        pool_type,
                        pool_block_size: block_size as u16,
                        pointer_count,
                        handle_count: read_u64(header, handle_count_offset).unwrap_or(0) as i64,
                        signal_state,
                        owner_thread,
                        owner_process_id,
                        owner_thread_id,
                        cid,
                        name,
                    });
                    break;
                }
                if let Some(mutant) = accepted {
                    mutants.push(mutant);
                } else {
                    rejected_candidates = rejected_candidates.saturating_add(1);
                }
            }
        }
        Ok(true)
    })?;

    let physical_pages = mutants
        .iter()
        .filter_map(|mutant| mutant.physical_address)
        .map(|address| address & !0xfff)
        .collect::<Vec<_>>();
    if let Ok(mappings) = map_kernel_physical_pages_x86_64(image, system_dtb, &physical_pages) {
        for mutant in &mut mutants {
            let Some(physical) = mutant.physical_address else {
                continue;
            };
            let Some(aliases) = mappings.get(&(physical & !0xfff)) else {
                continue;
            };
            let mut candidates = aliases
                .iter()
                .map(|alias| alias + (physical & 0xfff))
                .collect::<Vec<_>>();
            candidates.sort_unstable_by_key(|address| {
                (
                    (*address & 0xffff_f000_0000_0000) != 0xffff_e000_0000_0000,
                    *address,
                )
            });
            mutant.kernel_virtual_address = candidates.first().copied();
        }
    }
    let mut type_names_verified = 0usize;
    let mut type_mismatches = 0usize;
    let mut type_index_validation_available = false;
    if let (Some(type_index_offset), Some(type_name_offset), Some(handle_layout), Some(dump)) = (
        Some(type_index_offset),
        object_type_name_offset,
        processes.handle_layout.as_ref(),
        image.windows_crash_dump_info(),
    ) && let (Some(cookie_rva), Some(type_table_rva)) = (
        handle_layout.ob_header_cookie_rva,
        handle_layout.ob_type_index_table_rva,
    ) && let Ok(kdbg) = read_virtual_range_windows_x86_64(
        image,
        dump.directory_table_base,
        dump.debugger_data_block,
        0x340,
    ) && let Some(kernel_base) = read_u64(&kdbg, 0x18)
    {
        let cookie = read_virtual_range_windows_x86_64(
            image,
            dump.directory_table_base,
            kernel_base.saturating_add(u64::from(cookie_rva)),
            1,
        )
        .ok()
        .and_then(|bytes| bytes.first().copied());
        let type_table = kernel_base.saturating_add(u64::from(type_table_rva));
        if let Some(cookie) = cookie {
            type_index_validation_available = true;
            mutants.retain(|mutant| {
                let Some(body_va) = mutant.kernel_virtual_address else {
                    type_mismatches += 1;
                    return false;
                };
                let Some(header_offset) = mutant
                    .file_offset
                    .checked_sub(object_body_offset as u64)
                    .and_then(|offset| usize::try_from(offset).ok())
                else {
                    type_mismatches += 1;
                    return false;
                };
                let Some(raw_index) = image
                    .bytes()
                    .get(header_offset + type_index_offset)
                    .copied()
                else {
                    type_mismatches += 1;
                    return false;
                };
                let header_va = body_va.saturating_sub(object_body_offset as u64);
                let decoded_index = raw_index ^ cookie ^ ((header_va >> 8) as u8);
                let type_entry_address = type_table.saturating_add(u64::from(decoded_index) * 8);
                let object_type =
                    read_virtual_range_windows_x86_64(image, system_dtb, type_entry_address, 8)
                        .ok()
                        .and_then(|bytes| read_u64(&bytes, 0))
                        .filter(|pointer| (0xffff_8000_0000_0000..=u64::MAX).contains(pointer));
                let type_name = object_type
                    .and_then(|object_type| {
                        read_virtual_range_windows_x86_64(
                            image,
                            system_dtb,
                            object_type.saturating_add(type_name_offset as u64),
                            16,
                        )
                        .ok()
                    })
                    .and_then(|descriptor| {
                        read_unicode_descriptor(image, system_dtb, &descriptor, 8, PDB_AMD64)
                    });
                if type_name.as_deref() == Some("Mutant") {
                    type_names_verified += 1;
                    true
                } else {
                    type_mismatches += 1;
                    false
                }
            });
        }
    }
    mutants.sort_unstable_by_key(|mutant| mutant.file_offset);
    let status = if truncated {
        "incomplete"
    } else if mutants.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    let count = mutants.len();
    Ok(WindowsMutantResult {
        extractor: "windows_mutants",
        status,
        selected_layout: Some(PDB_AMD64),
        page_frame_source: image.page_frame_source(),
        mutants,
        scanned_pool_tags,
        pool_candidates,
        rejected_candidates,
        result_limit: max_results,
        truncated,
        completed_checks: vec![
            "selected the matching image kernel PDB and System page-table root".to_string(),
            "scanned legacy Mutant and modern Muta pool tags and validated PDB-described object layouts".to_string(),
            format!("PDB-backed object type validation available={type_index_validation_available}; verified={type_names_verified}; rejected={type_mismatches}"),
            format!("pool tags scanned={scanned_pool_tags}; eligible allocations={pool_candidates}; mutants recovered={count}"),
        ],
        limitations: vec![
            "The PDB-derived mutant scanner uses matching pool/object layouts; image comparison across Windows builds remains pending.",
            "Pool candidates may be stale or freed and do not establish current owner-thread activity.",
            "Owner-thread and CID details remain unavailable when the referenced thread pages are unreadable.",
        ],
    })
}

fn read_win11_mutant_name(
    image: &MemoryImage,
    dtb: u64,
    bytes: &[u8],
    header_offset: usize,
    layout: &Win11ObjectNameLayout<'_>,
) -> Option<String> {
    let name_mask = 1u8.checked_shl(u32::try_from(layout.name_info_index).ok()?)?;
    if layout.info_mask & name_mask == 0 {
        return None;
    }
    let creator_size = layout
        .optional_layouts
        .iter()
        .position(|(name, _)| *name == "_OBJECT_HEADER_CREATOR_INFO")
        .filter(|bit| layout.info_mask & (1u8 << bit) != 0)
        .map(|bit| layout.optional_sizes[bit])
        .unwrap_or(0);
    let name_info_offset = header_offset.checked_sub(layout.name_info_size + creator_size)?;
    let descriptor_offset = name_info_offset.checked_add(layout.name_field_offset)?;
    let descriptor = bytes.get(descriptor_offset..descriptor_offset + 16)?;
    read_unicode_descriptor(image, dtb, descriptor, 8, PDB_AMD64)
}

fn read_win11_mutant_owner_cid(
    image: &MemoryImage,
    dtb: u64,
    owner_thread: u64,
    thread_cid_offset: Option<usize>,
    cid_pid_offset: Option<usize>,
    cid_tid_offset: Option<usize>,
) -> (Option<u64>, Option<u64>, Option<String>) {
    let (Some(thread_cid_offset), Some(cid_pid_offset), Some(cid_tid_offset)) =
        (thread_cid_offset, cid_pid_offset, cid_tid_offset)
    else {
        return (None, None, None);
    };
    if owner_thread == 0 {
        return (None, None, None);
    }
    let cid_address = owner_thread + thread_cid_offset as u64;
    let Ok(cid) = read_virtual_range_windows_x86_64(image, dtb, cid_address, 16) else {
        return (None, None, None);
    };
    let (Some(pid), Some(tid)) = (
        read_u64(&cid, cid_pid_offset),
        read_u64(&cid, cid_tid_offset),
    ) else {
        return (None, None, None);
    };
    (Some(pid), Some(tid), Some(format!("{pid}:{tid}")))
}

#[allow(clippy::too_many_arguments)]
fn parse_mutant(
    image: &MemoryImage,
    dtb: u64,
    object: &[u8],
    file_offset: u64,
    pool_header_file_offset: u64,
    physical_address: Option<u64>,
    pool_index: u8,
    pool_type: u8,
    pool_block_size: u16,
    object_header_file_offset: u64,
    layout_name: &str,
    layout: MutantLayout,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Option<WindowsMutantCandidate> {
    let header_offset = usize::try_from(object_header_file_offset).ok()?;
    let pointer_count = if layout.pointer_width == 8 {
        read_u64(image.bytes(), header_offset)? as i64
    } else {
        read_u32(image.bytes(), header_offset)? as i32 as i64
    };
    if !(0..=0x0100_0000).contains(&pointer_count) {
        return None;
    }
    let handle_count = if layout.pointer_width == 8 {
        read_u64(image.bytes(), header_offset.checked_add(8)?)? as i64
    } else {
        read_u32(image.bytes(), header_offset.checked_add(4)?)? as i32 as i64
    };
    let object_header = image.bytes().get(header_offset..)?;
    let type_valid = if layout_name == WINDOWS_7_X64 {
        object_header.get(0x18) == Some(&14)
    } else {
        let type_object = u64::from(read_u32(image.bytes(), header_offset.checked_add(8)?)?);
        paging_mode
            .and_then(|mode| read_xp_type_name(image, dtb, type_object, mode))
            .as_deref()
            == Some("Mutant")
    };
    if !type_valid {
        return None;
    }
    let signal_state = read_i32(object, 4)?;
    let owner_thread = if layout.pointer_width == 8 {
        read_u64(object, layout.owner_thread_offset)?
    } else {
        u64::from(read_u32(object, layout.owner_thread_offset)?)
    };
    let (owner_process_id, owner_thread_id, cid) =
        read_owner_cid(image, dtb, owner_thread, layout_name, layout, paging_mode);
    let name = read_pool_object_name(
        image,
        dtb,
        object_header,
        object_header_file_offset,
        layout_name,
        paging_mode,
    );
    Some(WindowsMutantCandidate {
        file_offset,
        kernel_virtual_address: None,
        physical_address: physical_address
            .filter(|address| image.physical_to_file_offset(*address).is_some()),
        pool_header_file_offset,
        pool_index,
        pool_type,
        pool_block_size,
        pointer_count,
        handle_count,
        signal_state,
        owner_thread,
        owner_process_id,
        owner_thread_id,
        cid,
        name,
    })
}

fn read_pool_object_name(
    image: &MemoryImage,
    dtb: u64,
    header: &[u8],
    header_file_offset: u64,
    layout_name: &str,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Option<String> {
    let (descriptor_file_offset, pointer_width) = if layout_name == WINDOWS_7_X64 {
        let info_mask = *header.get(0x1a)?;
        if info_mask & 2 == 0 {
            return None;
        }
        let optional_size = 0x20 + if info_mask & 1 != 0 { 0x20 } else { 0 };
        (
            header_file_offset
                .checked_sub(optional_size)?
                .checked_add(8)?,
            8,
        )
    } else {
        let name_info_offset = u64::from(*header.get(0x0c)?);
        if name_info_offset < 0x10 {
            return None;
        }
        (
            header_file_offset
                .checked_sub(name_info_offset)?
                .checked_add(4)?,
            4,
        )
    };
    let descriptor_size = if pointer_width == 8 { 16 } else { 8 };
    let start = usize::try_from(descriptor_file_offset).ok()?;
    let descriptor = image
        .bytes()
        .get(start..start.checked_add(descriptor_size)?)?;
    read_unicode_descriptor_with_mode(
        image,
        dtb,
        descriptor,
        pointer_width,
        layout_name,
        paging_mode,
    )
}

fn read_owner_cid(
    image: &MemoryImage,
    dtb: u64,
    owner_thread: u64,
    layout_name: &str,
    layout: MutantLayout,
    paging_mode: Option<WindowsX86PagingMode>,
) -> (Option<u64>, Option<u64>, Option<String>) {
    if !is_kernel_pointer(owner_thread, layout_name) {
        return (None, None, None);
    }
    let length = layout.cid_offset + layout.pointer_width * 2;
    let Ok(thread) = read_virtual(image, dtb, owner_thread, length, layout_name, paging_mode)
    else {
        return (None, None, None);
    };
    let (Some(pid), Some(tid)) = (
        read_pointer(&thread, layout.cid_offset, layout.pointer_width),
        read_pointer(
            &thread,
            layout.cid_offset + layout.pointer_width,
            layout.pointer_width,
        ),
    ) else {
        return (None, None, None);
    };
    (Some(pid), Some(tid), Some(format!("{pid}:{tid}")))
}

fn parse_pool_header(bytes: &[u8], layout_name: &str) -> (u8, u16, u8) {
    if layout_name == WINDOWS_7_X64 {
        let word = read_u32(bytes, 0).unwrap_or(0);
        (
            ((word >> 8) & 0xff) as u8,
            ((word >> 16) & 0xff) as u16,
            (word >> 24) as u8,
        )
    } else {
        let first = read_u16(bytes, 0).unwrap_or(0);
        let second = read_u16(bytes, 2).unwrap_or(0);
        ((first >> 9) as u8, second & 0x1ff, (second >> 9) as u8)
    }
}

fn pool_type_allowed(pool_type: u8, layout_name: &str) -> bool {
    if layout_name == WINDOWS_7_X64 {
        pool_type == 0 || (pool_type > 0 && pool_type.is_multiple_of(2))
    } else {
        pool_type == 0 || pool_type % 2 == 1
    }
}

fn align_up(value: usize, alignment: usize) -> usize {
    value.saturating_add(alignment - 1) / alignment * alignment
}

fn is_kernel_pointer(pointer: u64, layout_name: &str) -> bool {
    if layout_name == WINDOWS_7_X64 {
        (0xffff_8000_0000_0000..=u64::MAX).contains(&pointer)
    } else {
        (0x8000_0000..=u32::MAX as u64).contains(&pointer)
    }
}

fn read_pointer(bytes: &[u8], offset: usize, width: usize) -> Option<u64> {
    if width == 8 {
        read_u64(bytes, offset)
    } else {
        read_u32(bytes, offset).map(u64::from)
    }
}

fn incomplete_result(
    image: &MemoryImage,
    selected_layout: Option<&'static str>,
    result_limit: usize,
    diagnostic: &str,
) -> WindowsMutantResult {
    WindowsMutantResult {
        extractor: "windows_mutants",
        status: "incomplete",
        selected_layout,
        page_frame_source: image.page_frame_source(),
        mutants: Vec::new(),
        scanned_pool_tags: 0,
        pool_candidates: 0,
        rejected_candidates: 0,
        result_limit,
        truncated: false,
        completed_checks: vec![diagnostic.to_string()],
        limitations: vec![
            "Mutant pool scanning supports Windows 7 SP1 x64, XP SP3 x86, and AMD64 matching-PDB paths with usable pool, object-header, and mutant layouts.",
            "Pool candidates may be stale or freed and do not establish current owner-thread activity.",
            "XP flat VMware page-frame reads are a disclosed hypothesis without snapshot metadata.",
        ],
    }
}

fn read_i32(bytes: &[u8], offset: usize) -> Option<i32> {
    Some(i32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?,
    ))
}
