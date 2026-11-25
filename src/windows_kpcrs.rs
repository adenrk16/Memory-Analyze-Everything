use anyhow::Result;
use serde::Serialize;
use std::path::Path;

use crate::image::MemoryImage;
use crate::windows_processes::{WindowsProcessResult, scan_windows_processes};
use crate::windows_symbols::{read_windows_pdb_symbol_rva, read_windows_pdb_type_layouts};
use crate::x86_paging::read_virtual_range_windows_x86_64;

const MAX_PROCESSORS: usize = 256;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsKpcr {
    pub processor_index: usize,
    pub kpcr_address: u64,
    pub prcb_address: u64,
    pub current_prcb_address: Option<u64>,
    pub kd_version_block: Option<u64>,
    pub idt_base: Option<u64>,
    pub gdt_base: Option<u64>,
    pub processor_number: Option<u32>,
    pub current_thread: Option<u64>,
    pub idle_thread: Option<u64>,
    pub next_thread: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsKpcrsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub symbol_source: Option<String>,
    pub kernel_base: Option<u64>,
    pub reported_processor_count: Option<usize>,
    pub processors: Vec<WindowsKpcr>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

/// Locate the AMD64 KPCR associated with each entry in KiProcessorBlock.
pub fn scan_windows_kpcrs(image: &MemoryImage, max_results: usize) -> Result<WindowsKpcrsResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    extract_windows_kpcrs(image, &processes, max_results)
}

pub fn extract_windows_kpcrs(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    max_results: usize,
) -> Result<WindowsKpcrsResult> {
    let max_results = max_results.clamp(1, MAX_PROCESSORS);
    let Some(pdb_path) = processes.symbol_source.as_deref() else {
        return Ok(blocked(
            max_results,
            None,
            "KPCR enumeration requires an identity-matched AMD64 kernel PDB",
        ));
    };
    if !Path::new(pdb_path).is_file() {
        return Ok(blocked(
            max_results,
            Some(pdb_path.to_string()),
            "the matched kernel PDB is no longer available in the symbol cache",
        ));
    }
    let Some(system) = processes.processes.iter().find(|process| process.pid == 4) else {
        return Ok(blocked(
            max_results,
            Some(pdb_path.to_string()),
            "PID 4 System is unavailable for validated kernel page-table reads",
        ));
    };
    if system.directory_table_base == 0 {
        return Ok(blocked(
            max_results,
            Some(pdb_path.to_string()),
            "PID 4 System has no usable directory-table base",
        ));
    }
    let layouts = read_windows_pdb_type_layouts(Path::new(pdb_path), &["_KPCR", "_KPRCB"])?;
    let Some(kpcr_layout) = layouts.get("_KPCR") else {
        return Ok(blocked(
            max_results,
            Some(pdb_path.to_string()),
            "the matched kernel PDB does not describe _KPCR",
        ));
    };
    let Some(kprcb_layout) = layouts.get("_KPRCB") else {
        return Ok(blocked(
            max_results,
            Some(pdb_path.to_string()),
            "the matched kernel PDB does not describe _KPRCB",
        ));
    };
    let Some(prcb_offset) = kpcr_layout.members.get("Prcb").copied() else {
        return Ok(blocked(
            max_results,
            Some(pdb_path.to_string()),
            "_KPCR has no embedded Prcb member",
        ));
    };
    if kpcr_layout.size == 0
        || kpcr_layout.size > 1024 * 1024
        || kprcb_layout.size == 0
        || kprcb_layout.size > 1024 * 1024
        || prcb_offset
            .checked_add(kprcb_layout.size)
            .is_none_or(|end| end > kpcr_layout.size)
    {
        return Ok(blocked(
            max_results,
            Some(pdb_path.to_string()),
            "the PDB _KPCR.Prcb and _KPRCB type bounds are inconsistent",
        ));
    }
    let metadata_offsets = KpcrMetadataOffsets {
        kd_version_block: kpcr_layout.members.get("KdVersionBlock").copied(),
        idt_base: kpcr_layout.members.get("IdtBase").copied(),
        gdt_base: kpcr_layout.members.get("GdtBase").copied(),
        processor_number: kprcb_layout.members.get("Number").copied(),
        current_thread: kprcb_layout.members.get("CurrentThread").copied(),
        idle_thread: kprcb_layout.members.get("IdleThread").copied(),
        next_thread: kprcb_layout.members.get("NextThread").copied(),
    };
    let (Some(processor_block_rva), Some(processor_count_rva)) = (
        read_windows_pdb_symbol_rva(Path::new(pdb_path), "KiProcessorBlock")?,
        read_windows_pdb_symbol_rva(Path::new(pdb_path), "KeNumberProcessors")?,
    ) else {
        return Ok(blocked(
            max_results,
            Some(pdb_path.to_string()),
            "the matched PDB does not uniquely describe KiProcessorBlock and KeNumberProcessors",
        ));
    };
    let kernel_base = match crate::windows_kernel_modules::discover_pdb_kernel_base_for_symbol(
        image,
        pdb_path,
        system.directory_table_base,
    )? {
        Some(base) => base,
        None => {
            return Ok(blocked(
                max_results,
                Some(pdb_path.to_string()),
                "the kernel base could not be validated against the matching PDB and page tables",
            ));
        }
    };
    let Some(processor_block_symbol) = kernel_base.checked_add(u64::from(processor_block_rva))
    else {
        return Ok(blocked(
            max_results,
            Some(pdb_path.to_string()),
            "KiProcessorBlock address overflowed the kernel base",
        ));
    };
    let Some(processor_count_address) = kernel_base.checked_add(u64::from(processor_count_rva))
    else {
        return Ok(blocked(
            max_results,
            Some(pdb_path.to_string()),
            "KeNumberProcessors address overflowed the kernel base",
        ));
    };
    let processor_block_bytes = read_virtual_range_windows_x86_64(
        image,
        system.directory_table_base,
        processor_block_symbol,
        8,
    );
    let processor_block = match processor_block_bytes {
        Ok(bytes) => u64::from_le_bytes(bytes[..8].try_into()?),
        Err(error) => {
            return Ok(blocked(
                max_results,
                Some(pdb_path.to_string()),
                &format!("KiProcessorBlock is unreadable through PID 4 page tables: {error:#}"),
            ));
        }
    };
    if !is_kernel_pointer(processor_block) {
        return Ok(blocked(
            max_results,
            Some(pdb_path.to_string()),
            "KiProcessorBlock does not point to a canonical kernel array",
        ));
    }
    let count_bytes = read_virtual_range_windows_x86_64(
        image,
        system.directory_table_base,
        processor_count_address,
        4,
    );
    let reported_count = match count_bytes {
        Ok(bytes) => u32::from_le_bytes(bytes[..4].try_into()?) as usize,
        Err(error) => {
            return Ok(blocked(
                max_results,
                Some(pdb_path.to_string()),
                &format!("KeNumberProcessors is unreadable through PID 4 page tables: {error:#}"),
            ));
        }
    };
    if reported_count == 0 || reported_count > MAX_PROCESSORS {
        return Ok(blocked(
            max_results,
            Some(pdb_path.to_string()),
            &format!("KeNumberProcessors reports implausible count {reported_count}"),
        ));
    }
    let count = reported_count.min(max_results);
    let truncated = reported_count > max_results;
    let Some(current_prcb_offset) = kpcr_layout.members.get("CurrentPrcb").copied() else {
        // Older PDBs describe KPCR.Prcb as an embedded KPRCB, so the array
        // pointer itself is the useful PRCB address.
        return collect_kpcrs(
            image,
            processes,
            pdb_path,
            kernel_base,
            processor_block,
            reported_count,
            count,
            truncated,
            kpcr_layout.size,
            kprcb_layout.size,
            prcb_offset,
            None,
            metadata_offsets,
            max_results,
        );
    };
    if current_prcb_offset
        .checked_add(8)
        .is_none_or(|end| end > kpcr_layout.size)
    {
        return Ok(blocked(
            max_results,
            Some(pdb_path.to_string()),
            "_KPCR.CurrentPrcb falls outside the PDB-described KPCR size",
        ));
    }
    collect_kpcrs(
        image,
        processes,
        pdb_path,
        kernel_base,
        processor_block,
        reported_count,
        count,
        truncated,
        kpcr_layout.size,
        kprcb_layout.size,
        prcb_offset,
        Some(current_prcb_offset),
        metadata_offsets,
        max_results,
    )
}

#[allow(clippy::too_many_arguments)]
fn collect_kpcrs(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    pdb_path: &str,
    kernel_base: u64,
    processor_block: u64,
    reported_count: usize,
    count: usize,
    truncated: bool,
    kpcr_size: u64,
    kprcb_size: u64,
    prcb_offset: u64,
    current_prcb_offset: Option<u64>,
    metadata_offsets: KpcrMetadataOffsets,
    result_limit: usize,
) -> Result<WindowsKpcrsResult> {
    let system = processes
        .processes
        .iter()
        .find(|process| process.pid == 4)
        .expect("PID 4 validated before KPCR collection");
    let mut processors = Vec::new();
    let mut diagnostics = Vec::new();
    for processor_index in 0..count {
        let Some(pointer_address) = processor_block.checked_add((processor_index as u64) * 8)
        else {
            diagnostics.push(format!(
                "processor {processor_index} pointer address overflowed"
            ));
            break;
        };
        let pointer_bytes = read_virtual_range_windows_x86_64(
            image,
            system.directory_table_base,
            pointer_address,
            8,
        );
        let Ok(pointer_bytes) = pointer_bytes else {
            diagnostics.push(format!(
                "processor {processor_index} KPRCB pointer is unreadable"
            ));
            continue;
        };
        let prcb_address = u64::from_le_bytes(pointer_bytes[..8].try_into()?);
        if !is_kernel_pointer(prcb_address) {
            diagnostics.push(format!(
                "processor {processor_index} has an invalid KPRCB pointer"
            ));
            continue;
        }
        let Some(kpcr_address) = prcb_address.checked_sub(prcb_offset) else {
            diagnostics.push(format!(
                "processor {processor_index} KPCR address underflowed"
            ));
            continue;
        };
        if !is_kernel_pointer(kpcr_address) {
            diagnostics.push(format!(
                "processor {processor_index} has an invalid KPCR address"
            ));
            continue;
        }
        let kpcr = read_virtual_range_windows_x86_64(
            image,
            system.directory_table_base,
            kpcr_address,
            kpcr_size as usize,
        );
        let Ok(kpcr) = kpcr else {
            diagnostics.push(format!(
                "processor {processor_index} KPCR at 0x{kpcr_address:x} is unreadable"
            ));
            continue;
        };
        let current_prcb_address = current_prcb_offset
            .and_then(|offset| read_u64(&kpcr, offset as usize))
            .filter(|address| *address == 0 || is_kernel_pointer(*address));
        if current_prcb_offset.is_some() && current_prcb_address.is_none() {
            diagnostics.push(format!(
                "processor {processor_index} CurrentPrcb field is unreadable"
            ));
        }
        let prcb = read_virtual_range_windows_x86_64(
            image,
            system.directory_table_base,
            prcb_address,
            kprcb_size as usize,
        );
        let prcb = match prcb {
            Ok(bytes) => Some(bytes),
            Err(_) => {
                diagnostics.push(format!(
                    "processor {processor_index} KPRCB at 0x{prcb_address:x} is unreadable; PRCB metadata is unavailable"
                ));
                None
            }
        };
        processors.push(WindowsKpcr {
            processor_index,
            kpcr_address,
            prcb_address,
            current_prcb_address,
            kd_version_block: read_member_u64(&kpcr, metadata_offsets.kd_version_block),
            idt_base: read_member_u64(&kpcr, metadata_offsets.idt_base),
            gdt_base: read_member_u64(&kpcr, metadata_offsets.gdt_base),
            processor_number: prcb.as_deref().and_then(|bytes| {
                metadata_offsets
                    .processor_number
                    .and_then(|offset| read_u32(bytes, offset as usize))
            }),
            current_thread: prcb
                .as_deref()
                .and_then(|bytes| read_member_u64(bytes, metadata_offsets.current_thread)),
            idle_thread: prcb
                .as_deref()
                .and_then(|bytes| read_member_u64(bytes, metadata_offsets.idle_thread)),
            next_thread: prcb
                .as_deref()
                .and_then(|bytes| read_member_u64(bytes, metadata_offsets.next_thread)),
        });
    }
    Ok(WindowsKpcrsResult {
        extractor: "windows_kpcrs",
        status: if truncated || !diagnostics.is_empty() {
            "incomplete"
        } else {
            "complete"
        },
        symbol_source: Some(pdb_path.to_string()),
        kernel_base: Some(kernel_base),
        reported_processor_count: Some(reported_count),
        processors,
        result_limit,
        truncated,
        diagnostics,
        completed_checks: vec![
            "used an image-matched AMD64 kernel PDB and validated PID 4 page tables".into(),
            "read KeNumberProcessors and the KiProcessorBlock array".into(),
            "derived and validated each KPCR from its embedded KPRCB offset".into(),
            "read PDB-described KPCR version/descriptor metadata and PRCB processor/thread pointers when available".into(),
        ],
        limitations: vec![
            "Enumerates active processors through KiProcessorBlock and does not find orphaned KPCRs via physical scanning.".into(),
            "Currently supports AMD64 images with PDB-described _KPCR and _KPRCB layouts; x86 and image comparison are pending.".into(),
            "The processor count is capped at 256 and per-processor addresses must be present in the capture.".into(),
        ],
    })
}

fn is_kernel_pointer(pointer: u64) -> bool {
    pointer >= 0xffff_8000_0000_0000
}

#[derive(Clone, Copy)]
struct KpcrMetadataOffsets {
    kd_version_block: Option<u64>,
    idt_base: Option<u64>,
    gdt_base: Option<u64>,
    processor_number: Option<u64>,
    current_thread: Option<u64>,
    idle_thread: Option<u64>,
    next_thread: Option<u64>,
}

fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?,
    ))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn read_member_u64(bytes: &[u8], offset: Option<u64>) -> Option<u64> {
    let offset = usize::try_from(offset?).ok()?;
    let value = read_u64(bytes, offset)?;
    (value == 0 || is_kernel_pointer(value)).then_some(value)
}

fn blocked(
    result_limit: usize,
    symbol_source: Option<String>,
    diagnostic: &str,
) -> WindowsKpcrsResult {
    WindowsKpcrsResult {
        extractor: "windows_kpcrs",
        status: "blocked",
        symbol_source,
        kernel_base: None,
        reported_processor_count: None,
        processors: Vec::new(),
        result_limit,
        truncated: false,
        diagnostics: vec![diagnostic.into()],
        completed_checks: Vec::new(),
        limitations: vec![
            "No KPCR result is produced without an identity-matched AMD64 PDB and validated PID 4 page tables.".into(),
        ],
    }
}
