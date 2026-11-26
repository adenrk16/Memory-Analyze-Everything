use anyhow::Result;
use iced_x86::{Decoder, DecoderOptions, Formatter, IntelFormatter};
use serde::Serialize;
use std::collections::HashMap;
use std::path::Path;

use crate::image::MemoryImage;
use crate::windows_memory_regions::{
    WindowsMemoryRegion, WindowsMemoryRegionResult, extract_windows_memory_regions,
};
use crate::windows_processes::{WindowsProcessResult, scan_windows_processes};
use crate::windows_vad_dump::{WindowsVadDump, dump_windows_vad_region};
use crate::windows_x86_paging::{
    WindowsX86PagingMode, detect_xp_paging_mode, read_xp_range, translate_xp_address, xp_page_dirty,
};
use crate::x86_paging::{translate_windows_x86_64, windows_x86_64_page_dirty};

const WIN7: &str = "Windows 6.1.7601 x64";
const XP: &str = "Windows XP SP3 x86";
const MAX_CANDIDATES: usize = 100_000;
const MAX_EMPTY_CHECK_PAGES: u64 = 65_536;
const MAX_DIRTY_SCAN_PAGES: u64 = 65_536;
const MAX_DUMP_SIZE: u64 = 1024 * 1024 * 1024;
const PAGE_SIZE: u64 = 0x1000;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct WindowsMalfindCandidate {
    pub pid: u64,
    pub process_image_name: String,
    pub process_object_file_offset: u64,
    pub vad_node_virtual_address: u64,
    pub vad_tag: String,
    pub start_address: u64,
    pub end_address: u64,
    pub protection: String,
    pub private_memory: bool,
    pub committed: bool,
    pub data_start_address: u64,
    pub data_file_offset: Option<u64>,
    pub data_physical_address: Option<u64>,
    pub data_hex: String,
    pub evidence_type: &'static str,
    pub dirty_page_address: Option<u64>,
    pub notes: Option<&'static str>,
    pub disassembly: Vec<String>,
    pub content_status: &'static str,
    pub possible_wiped_pe_header: bool,
    pub dump: Option<WindowsVadDump>,
    pub dump_error: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsMalfindResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub page_frame_source: &'static str,
    pub candidates: Vec<WindowsMalfindCandidate>,
    pub executable_write_vads: usize,
    pub dirty_executable_vads: usize,
    pub dirty_page_scans_incomplete: usize,
    pub dump_requested: bool,
    pub dump_errors: usize,
    pub partial_dumps: usize,
    pub empty_vads: usize,
    pub unreadable_or_bounded_vads: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

pub fn scan_windows_malfind(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsMalfindResult> {
    scan_windows_malfind_with_dump(image, max_results, None)
}

pub fn scan_windows_malfind_with_dump(
    image: &MemoryImage,
    max_results: usize,
    dump_directory: Option<&Path>,
) -> Result<WindowsMalfindResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    let regions = extract_windows_memory_regions(image, &processes, None, 100_000)?;
    extract_windows_malfind_from_regions_with_dump(
        image,
        &processes,
        &regions,
        max_results,
        dump_directory,
    )
}

pub fn extract_windows_malfind(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    max_results: usize,
) -> Result<WindowsMalfindResult> {
    let regions = extract_windows_memory_regions(image, processes, None, 100_000)?;
    extract_windows_malfind_from_regions(image, processes, &regions, max_results)
}

pub fn extract_windows_malfind_from_regions(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    regions: &WindowsMemoryRegionResult,
    max_results: usize,
) -> Result<WindowsMalfindResult> {
    extract_windows_malfind_from_regions_with_dump(image, processes, regions, max_results, None)
}

pub fn extract_windows_malfind_from_regions_with_dump(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    regions: &WindowsMemoryRegionResult,
    max_results: usize,
    dump_directory: Option<&Path>,
) -> Result<WindowsMalfindResult> {
    let max_results = max_results.clamp(1, MAX_CANDIDATES);
    let Some(layout) = processes.selected_layout else {
        return Ok(blocked_result(
            image,
            None,
            max_results,
            dump_directory.is_some(),
            "Windows build context did not select a supported process layout.",
        ));
    };
    let pdb_supported = layout == "PDB-derived AMD64 EPROCESS"
        && processes
            .vad_layout
            .as_ref()
            .is_some_and(crate::windows_memory_regions::pdb_vad_supported);
    if layout != WIN7 && layout != XP && !pdb_supported {
        return Ok(blocked_result(
            image,
            Some(layout),
            max_results,
            dump_directory.is_some(),
            "Malfind scanning requires Windows 7/XP fixed layouts or a bounded AMD64 PDB-derived VAD layout.",
        ));
    }
    let paging_mode = if layout == XP {
        let Some(system_dtb) = processes
            .processes
            .iter()
            .find(|process| process.pid == 4)
            .map(|process| process.directory_table_base)
            .filter(|dtb| *dtb != 0)
        else {
            return Ok(blocked_result(
                image,
                Some(layout),
                max_results,
                dump_directory.is_some(),
                "System process directory-table base is unavailable for XP paging-mode validation.",
            ));
        };
        match detect_xp_paging_mode(image, system_dtb) {
            Ok(mode) => Some(mode),
            Err(_) => {
                return Ok(blocked_result(
                    image,
                    Some(layout),
                    max_results,
                    dump_directory.is_some(),
                    "XP KPCR did not validate uniquely under PAE or non-PAE page tables.",
                ));
            }
        }
    } else {
        None
    };

    let process_by_pid = processes
        .processes
        .iter()
        .map(|process| (process.pid, process))
        .collect::<HashMap<_, _>>();
    let mut candidates = Vec::new();
    let mut executable_write_vads = 0usize;
    let mut dirty_executable_vads = 0usize;
    let mut dirty_page_scans_incomplete = 0usize;
    let mut dump_errors = 0usize;
    let mut partial_dumps = 0usize;
    let mut empty_vads = 0usize;
    let mut unreadable_or_bounded_vads = 0usize;
    let mut truncated = regions.truncated || processes.truncated;
    for region in &regions.regions {
        if !region.protection.contains("EXECUTE") {
            continue;
        }
        let Some(process) = process_by_pid.get(&region.pid).copied() else {
            unreadable_or_bounded_vads = unreadable_or_bounded_vads.saturating_add(1);
            continue;
        };
        let write_execute = region.protection.contains("WRITE");
        let (dirty_page_address, dirty_scan_incomplete) = if write_execute {
            (None, false)
        } else {
            find_dirty_page(
                image,
                process.directory_table_base,
                region,
                layout,
                paging_mode,
            )?
        };
        if dirty_scan_incomplete {
            dirty_page_scans_incomplete = dirty_page_scans_incomplete.saturating_add(1);
            unreadable_or_bounded_vads = unreadable_or_bounded_vads.saturating_add(1);
        }
        if !write_execute && dirty_page_address.is_none() {
            continue;
        }
        if !is_injection_candidate(region) {
            continue;
        }
        if candidates.len() >= max_results {
            truncated = true;
            break;
        }
        if write_execute {
            executable_write_vads = executable_write_vads.saturating_add(1);
        } else {
            dirty_executable_vads = dirty_executable_vads.saturating_add(1);
        }
        let mut page_scan_unverified = false;
        match region_has_nonzero_page(
            image,
            process.directory_table_base,
            region,
            layout,
            paging_mode,
        )? {
            Some(false) => {
                empty_vads = empty_vads.saturating_add(1);
                continue;
            }
            None => {
                unreadable_or_bounded_vads = unreadable_or_bounded_vads.saturating_add(1);
                page_scan_unverified = true;
            }
            Some(true) => {}
        }
        let (data_start_address, data, wiped) = read_vad_sample(
            image,
            process.directory_table_base,
            region,
            layout,
            paging_mode,
        )?;
        let translation = translate(
            image,
            process.directory_table_base,
            data_start_address,
            layout,
            paging_mode,
        )?;
        let data_file_offset = data
            .as_ref()
            .and(translation)
            .and_then(|address| image.page_frame_to_file_offset(address));
        let data_physical_address = data
            .as_ref()
            .and(translation)
            .and_then(|address| image.physical_to_file_offset(address).map(|_| address));
        let content_status = if data.is_some() && data_file_offset.is_some() {
            "read"
        } else {
            "partially_unavailable"
        };
        if content_status != "read" && !page_scan_unverified {
            unreadable_or_bounded_vads = unreadable_or_bounded_vads.saturating_add(1);
        }
        let bitness = if layout == XP || process.wow64 == Some(true) {
            32
        } else {
            64
        };
        let notes = data.as_deref().and_then(classify_sample);
        let disassembly = data
            .as_deref()
            .map(|bytes| disassemble_sample(bytes, data_start_address, bitness))
            .unwrap_or_default();
        let (dump, dump_error) = if let Some(directory) = dump_directory {
            match dump_windows_vad_region(
                image,
                processes,
                process,
                region,
                directory,
                MAX_DUMP_SIZE,
            ) {
                Ok(dump) => {
                    if dump.status != "complete" {
                        partial_dumps = partial_dumps.saturating_add(1);
                    }
                    (Some(dump), None)
                }
                Err(error) => {
                    dump_errors = dump_errors.saturating_add(1);
                    (None, Some(format!("{error:#}")))
                }
            }
        } else {
            (None, None)
        };
        candidates.push(WindowsMalfindCandidate {
            pid: region.pid,
            process_image_name: region.process_image_name.clone(),
            process_object_file_offset: region.process_object_file_offset,
            vad_node_virtual_address: region.vad_node_virtual_address,
            vad_tag: region.vad_tag.clone(),
            start_address: region.start_address,
            end_address: region.end_address,
            protection: region.protection.clone(),
            private_memory: region.private_memory,
            committed: region.committed,
            data_start_address,
            data_file_offset,
            data_physical_address,
            data_hex: data.as_deref().map_or_else(String::new, bytes_hex),
            evidence_type: if write_execute {
                "executable_writable"
            } else {
                "dirty_executable_page"
            },
            dirty_page_address,
            notes,
            disassembly,
            content_status,
            possible_wiped_pe_header: wiped,
            dump,
            dump_error,
        });
    }
    let status = if truncated
        || regions.status != "found"
        || processes.status != "found"
        || dirty_page_scans_incomplete > 0
        || dump_errors > 0
        || partial_dumps > 0
        || unreadable_or_bounded_vads > 0
    {
        "incomplete"
    } else if candidates.is_empty() && unreadable_or_bounded_vads == 0 {
        "not_found"
    } else if candidates.is_empty() {
        "incomplete"
    } else {
        "found"
    };
    let mut completed_checks = regions
        .completed_checks
        .iter()
        .map(|check| (*check).to_string())
        .collect::<Vec<_>>();
    completed_checks
        .push("VAD protection, executable dirty-page bits, and private-memory injection heuristics were checked".into());
    completed_checks.push("candidate page readability and bounded content samples were checked through process page tables".into());
    if dump_directory.is_some() {
        completed_checks.push(
            "candidate VAD dumps were requested and each dump result records missing pages and a content hash".into(),
        );
    }
    if let Some(mode) = paging_mode {
        completed_checks.push(format!(
            "validated XP paging mode: {}",
            if mode == WindowsX86PagingMode::Pae {
                "PAE"
            } else {
                "non-PAE"
            }
        ));
    }
    Ok(WindowsMalfindResult {
        extractor: "windows_malfind",
        status,
        selected_layout: Some(layout),
        page_frame_source: image.page_frame_source(),
        candidates,
        executable_write_vads,
        dirty_executable_vads,
        dirty_page_scans_incomplete,
        dump_requested: dump_directory.is_some(),
        dump_errors,
        partial_dumps,
        empty_vads,
        unreadable_or_bounded_vads,
        result_limit: max_results,
        truncated,
        completed_checks,
        limitations: vec![
            "The Volatility-style heuristic selects write-and-execute VADs, including private VadS allocations and non-private regions other than PAGE_EXECUTE_WRITECOPY; this is not proof of malicious injection.",
            "Candidate VADs are checked for nonzero data across at most 65,536 pages; larger regions without an observed nonzero page remain unverified rather than being treated as empty.",
            "Non-writable executable VADs are selected when a present page-table entry has its dirty bit set; dirty-bit scans stop after 65,536 pages and incomplete walks are reported.",
            "Only the first 64 bytes of each candidate VAD are returned, except a possible wiped-header sample begins at the next page.",
            "Notes and x86/x64 disassembly are derived from the bounded sample; disassembly is illustrative and is not control-flow validation.",
            "Optional candidate VAD dumps are capped at 1 GiB each, create new files without overwriting, and include missing-page ranges and SHA-256; failed or partial dumps are reported per candidate.",
            "Memory contents are unavailable when process pages are absent; a candidate address alone does not establish captured bytes.",
            "Fixed layouts cover Windows 7 SP1 x64 and XP SP3 x86; other AMD64 builds require matching PDB VAD types. XP flat VMware reads without sidecar metadata are a disclosed hypothesis.",
        ],
    })
}

fn is_injection_candidate(region: &WindowsMemoryRegion) -> bool {
    (region.private_memory && region.vad_tag == "VadS")
        || (!region.private_memory && region.protection != "PAGE_EXECUTE_WRITECOPY")
}

fn find_dirty_page(
    image: &MemoryImage,
    dtb: u64,
    region: &WindowsMemoryRegion,
    layout: &str,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<(Option<u64>, bool)> {
    let page_count = region.size_bytes.div_ceil(PAGE_SIZE);
    let pages_to_check = page_count.min(MAX_DIRTY_SCAN_PAGES);
    let mut incomplete = page_count > MAX_DIRTY_SCAN_PAGES;
    for page in 0..pages_to_check {
        let address = region.start_address + page * PAGE_SIZE;
        let dirty = if layout == XP {
            xp_page_dirty(
                image,
                dtb,
                paging_mode.ok_or_else(|| anyhow::anyhow!("XP paging mode was not validated"))?,
                address,
            )
        } else {
            windows_x86_64_page_dirty(image, dtb, address)
        };
        match dirty {
            Ok(Some(true)) => return Ok((Some(address), incomplete)),
            Ok(Some(false)) => {}
            Ok(None) | Err(_) => incomplete = true,
        }
    }
    Ok((None, incomplete))
}

fn region_has_nonzero_page(
    image: &MemoryImage,
    dtb: u64,
    region: &WindowsMemoryRegion,
    layout: &str,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<Option<bool>> {
    let first_page = region.start_address & !(PAGE_SIZE - 1);
    let last_page = region.end_address & !(PAGE_SIZE - 1);
    let page_count = last_page.saturating_sub(first_page) / PAGE_SIZE + 1;
    let pages_to_check = page_count.min(MAX_EMPTY_CHECK_PAGES);
    let mut unreadable_page = false;
    for page in 0..pages_to_check {
        let address = first_page + page * PAGE_SIZE;
        match read_virtual(image, dtb, address, PAGE_SIZE as usize, layout, paging_mode) {
            Ok(bytes) if bytes.iter().any(|byte| *byte != 0) => return Ok(Some(true)),
            Ok(_) => {}
            Err(_) => unreadable_page = true,
        }
    }
    if page_count <= MAX_EMPTY_CHECK_PAGES && !unreadable_page {
        Ok(Some(false))
    } else {
        Ok(None)
    }
}

fn read_vad_sample(
    image: &MemoryImage,
    dtb: u64,
    region: &WindowsMemoryRegion,
    layout: &str,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<(u64, Option<Vec<u8>>, bool)> {
    let Ok(first_page) = read_virtual(
        image,
        dtb,
        region.start_address,
        PAGE_SIZE as usize,
        layout,
        paging_mode,
    ) else {
        return Ok((region.start_address, None, false));
    };
    let first_is_zero = first_page.iter().all(|byte| *byte == 0);
    if first_is_zero
        && region.size_bytes > PAGE_SIZE
        && let Ok(second) = read_virtual(
            image,
            dtb,
            region.start_address + PAGE_SIZE,
            64,
            layout,
            paging_mode,
        )
        && second.starts_with(b"U\x8b")
    {
        return Ok((region.start_address + PAGE_SIZE, Some(second), true));
    }
    Ok((
        region.start_address,
        Some(first_page.into_iter().take(64).collect()),
        false,
    ))
}

fn read_virtual(
    image: &MemoryImage,
    dtb: u64,
    address: u64,
    length: usize,
    layout: &str,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<Vec<u8>> {
    if layout == XP {
        read_xp_range(
            image,
            dtb,
            paging_mode.ok_or_else(|| anyhow::anyhow!("XP paging mode was not validated"))?,
            address,
            length,
        )
    } else {
        crate::x86_paging::read_virtual_range_windows_x86_64(image, dtb, address, length)
    }
}

fn translate(
    image: &MemoryImage,
    dtb: u64,
    address: u64,
    layout: &str,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<Option<u64>> {
    if layout == XP {
        translate_xp_address(
            image,
            dtb,
            paging_mode.ok_or_else(|| anyhow::anyhow!("XP paging mode was not validated"))?,
            address,
        )
    } else {
        translate_windows_x86_64(image, dtb, address)
    }
}

fn bytes_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn classify_sample(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"MZ") {
        Some("MZ header")
    } else if bytes.starts_with(b"\x55\x8b") {
        Some("PE header")
    } else if bytes.starts_with(b"\x55\x48") || bytes.starts_with(b"\x55\x89") {
        Some("Function prologue")
    } else {
        None
    }
}

fn disassemble_sample(bytes: &[u8], address: u64, bitness: u32) -> Vec<String> {
    let mut decoder = Decoder::with_ip(bitness, bytes, address, DecoderOptions::NONE);
    let mut formatter = IntelFormatter::new();
    let mut output = Vec::new();
    while decoder.can_decode() && output.len() < 12 {
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            break;
        }
        let mut text = String::new();
        formatter.format(&instruction, &mut text);
        output.push(format!("{:#x}: {text}", instruction.ip()));
    }
    output
}

fn blocked_result(
    image: &MemoryImage,
    selected_layout: Option<&'static str>,
    result_limit: usize,
    dump_requested: bool,
    diagnostic: &'static str,
) -> WindowsMalfindResult {
    WindowsMalfindResult {
        extractor: "windows_malfind",
        status: "blocked",
        selected_layout,
        page_frame_source: image.page_frame_source(),
        candidates: Vec::new(),
        executable_write_vads: 0,
        dirty_executable_vads: 0,
        dirty_page_scans_incomplete: 0,
        dump_requested,
        dump_errors: 0,
        partial_dumps: 0,
        empty_vads: 0,
        unreadable_or_bounded_vads: 0,
        result_limit,
        truncated: false,
        completed_checks: vec!["Windows build context scan completed".into()],
        limitations: vec![diagnostic],
    }
}
