use anyhow::Result;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::windows_memory_regions::{extract_windows_memory_regions, pdb_vad_supported};
use crate::windows_processes::{
    WindowsProcess, WindowsProcessResult, is_windows_xp_x86_layout, scan_windows_processes,
};
use crate::windows_x86_paging::{
    WindowsX86PagingMode, detect_xp_paging_mode, translate_xp_address,
};
use crate::x86_paging::translate_windows_x86_64;

const PAGE_SIZE: u64 = 4096;
const MAX_MAPPINGS: usize = 100_000;
const MAX_VAD_PAGES: u64 = 16 * 1024 * 1024;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsPageMapping {
    pub pid: u64,
    pub process_image_name: String,
    pub virtual_address: u64,
    pub physical_address: Option<u64>,
    pub page_size: u64,
    pub image_file_offset: Option<u64>,
    pub captured: Option<bool>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsMemmapProcessScan {
    pub pid: u64,
    pub process_image_name: String,
    pub status: &'static str,
    pub mapping_count: usize,
    pub mapped_count: usize,
    pub captured_count: usize,
    pub unmapped_count: usize,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsMemmapResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub process_count: usize,
    pub mapping_count: usize,
    pub mapped_count: usize,
    pub captured_count: usize,
    pub unmapped_count: usize,
    pub mappings: Vec<WindowsPageMapping>,
    pub processes: Vec<WindowsMemmapProcessScan>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

/// Resolve pages inside recovered process VADs to physical memory and source
/// image offsets. This is bounded and supports only layouts already handled by
/// the VAD extractor.
pub fn scan_windows_memmap(
    image: &MemoryImage,
    pid_filter: Option<u64>,
    max_results: usize,
) -> Result<WindowsMemmapResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    extract_windows_memmap(image, &processes, pid_filter, max_results)
}

pub fn extract_windows_memmap(
    image: &MemoryImage,
    process_result: &WindowsProcessResult,
    pid_filter: Option<u64>,
    max_results: usize,
) -> Result<WindowsMemmapResult> {
    let max_results = max_results.clamp(1, MAX_MAPPINGS);
    let vad_scan = extract_windows_memory_regions(image, process_result, pid_filter, 100_000)?;
    let Some(layout) = process_result.selected_layout else {
        return Ok(empty_result(
            max_results,
            None,
            "Windows process layout is unavailable",
        ));
    };
    let x64 = layout == "Windows 6.1.7601 x64" || layout == "PDB-derived AMD64 EPROCESS";
    let pdb_supported = process_result
        .vad_layout
        .as_ref()
        .is_some_and(pdb_vad_supported);
    let xp_mode = if is_windows_xp_x86_layout(layout) {
        process_result
            .processes
            .iter()
            .find(|process| process.pid == 4)
            .and_then(|process| detect_xp_paging_mode(image, process.directory_table_base).ok())
    } else {
        None
    };
    if !(x64 || is_windows_xp_x86_layout(layout))
        || (layout == "PDB-derived AMD64 EPROCESS" && !pdb_supported)
        || (is_windows_xp_x86_layout(layout) && xp_mode.is_none())
    {
        return Ok(empty_result(
            max_results,
            Some(layout),
            "VAD page translation requires a supported Windows 7/XP layout or supported PDB-derived AMD64 VAD data; XP paging mode must validate uniquely",
        ));
    }

    let selected_processes = process_result
        .processes
        .iter()
        .filter(|process| pid_filter.is_none_or(|pid| process.pid == pid))
        .collect::<Vec<_>>();
    let mut mappings = Vec::new();
    let mut scans = Vec::new();
    let mut diagnostics = vad_scan
        .processes
        .iter()
        .filter(|scan| scan.status == "incomplete")
        .filter_map(|scan| {
            scan.detail
                .as_ref()
                .map(|detail| format!("PID {} VAD scan: {detail}", scan.pid))
        })
        .collect::<Vec<_>>();
    let mut truncated = vad_scan.truncated;
    let mut page_budget = MAX_VAD_PAGES;

    for process in selected_processes {
        if mappings.len() >= max_results {
            truncated = true;
            break;
        }
        let before = mappings.len();
        let mut mapped = 0usize;
        let mut captured = 0usize;
        let mut unmapped = 0usize;
        let mut process_diagnostics: Vec<String> = Vec::new();
        let process_regions = vad_scan.regions.iter().filter(|region| {
            region.pid == process.pid && region.process_object_file_offset == process.file_offset
        });

        for region in process_regions {
            let first = region.start_address & !(PAGE_SIZE - 1);
            let last = region.end_address & !(PAGE_SIZE - 1);
            let count = (last - first) / PAGE_SIZE + 1;
            if count > page_budget {
                truncated = true;
                process_diagnostics.push("VAD page scan reached the image-wide page bound".into());
                page_budget = 0;
                break;
            }
            page_budget -= count;
            let mut address = first;
            loop {
                if mappings.len() >= max_results {
                    truncated = true;
                    process_diagnostics
                        .push("result limit reached during VAD page translation".into());
                    break;
                }
                let physical = translate_page(image, process, x64, xp_mode, address);
                let file_offset =
                    physical.and_then(|physical| image.physical_to_file_offset(physical));
                if physical.is_some() {
                    mapped += 1;
                } else {
                    unmapped += 1;
                }
                if file_offset.is_some() {
                    captured += 1;
                }
                mappings.push(WindowsPageMapping {
                    pid: process.pid,
                    process_image_name: process.image_name.clone(),
                    virtual_address: address,
                    physical_address: physical,
                    page_size: PAGE_SIZE,
                    image_file_offset: file_offset,
                    captured: physical.map(|_| file_offset.is_some()),
                });
                if address == last {
                    break;
                }
                let Some(next) = address.checked_add(PAGE_SIZE) else {
                    process_diagnostics.push("virtual page address overflowed".into());
                    break;
                };
                address = next;
            }
            if mappings.len() >= max_results || page_budget == 0 {
                break;
            }
        }

        let mapping_count = mappings.len() - before;
        let matching_vad_scans = vad_scan
            .processes
            .iter()
            .filter(|scan| scan.pid == process.pid && scan.process_image_name == process.image_name)
            .collect::<Vec<_>>();
        let vad_complete = !matching_vad_scans.is_empty()
            && matching_vad_scans
                .iter()
                .all(|scan| scan.status == "complete");
        let status = if process.peb_address.is_none() {
            "not_applicable"
        } else if !process_diagnostics.is_empty() || !vad_complete {
            "incomplete"
        } else {
            "complete"
        };
        if !process_diagnostics.is_empty() {
            diagnostics.extend(
                process_diagnostics
                    .iter()
                    .map(|detail| format!("PID {}: {detail}", process.pid)),
            );
        }
        scans.push(WindowsMemmapProcessScan {
            pid: process.pid,
            process_image_name: process.image_name.clone(),
            status,
            mapping_count,
            mapped_count: mapped,
            captured_count: captured,
            unmapped_count: unmapped,
            diagnostic: (!process_diagnostics.is_empty()).then(|| process_diagnostics.join("; ")),
        });
    }

    let mapped_count = mappings
        .iter()
        .filter(|mapping| mapping.physical_address.is_some())
        .count();
    let captured_count = mappings
        .iter()
        .filter(|mapping| mapping.captured == Some(true))
        .count();
    let unmapped_count = mappings.len().saturating_sub(mapped_count);
    let incomplete = truncated
        || vad_scan.status != "found"
        || scans.iter().any(|scan| scan.status == "incomplete");
    Ok(WindowsMemmapResult {
        extractor: "windows_memmap",
        status: if incomplete { "incomplete" } else { "complete" },
        selected_layout: Some(layout),
        process_count: scans.len(),
        mapping_count: mappings.len(),
        mapped_count,
        captured_count,
        unmapped_count,
        mappings,
        processes: scans,
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks: vec![
            "walked supported process VAD ranges".into(),
            "translated VAD virtual pages through Windows x86/x64 page tables".into(),
            "checked translated physical pages against captured image ranges".into(),
        ],
        limitations: vec![
            "Only pages inside VAD ranges are enumerated; mappings outside recovered VADs are not included.".into(),
            "The result reports source-image offsets and does not create Volatility-style per-process dump files.".into(),
            "Windows 7 SP1 x64, XP SP3 x86, and supported PDB-derived AMD64 VAD layouts are supported; other builds remain unavailable.".into(),
            "PTE translation does not establish that the original process was executing at capture time.".into(),
        ],
    })
}

fn translate_page(
    image: &MemoryImage,
    process: &WindowsProcess,
    x64: bool,
    xp_mode: Option<WindowsX86PagingMode>,
    virtual_address: u64,
) -> Option<u64> {
    if x64 {
        translate_windows_x86_64(image, process.directory_table_base, virtual_address)
            .ok()
            .flatten()
    } else {
        translate_xp_address(
            image,
            process.directory_table_base,
            xp_mode?,
            virtual_address,
        )
        .ok()
        .flatten()
    }
}

fn empty_result(
    result_limit: usize,
    selected_layout: Option<&'static str>,
    diagnostic: &str,
) -> WindowsMemmapResult {
    WindowsMemmapResult {
        extractor: "windows_memmap",
        status: "blocked",
        selected_layout,
        process_count: 0,
        mapping_count: 0,
        mapped_count: 0,
        captured_count: 0,
        unmapped_count: 0,
        mappings: Vec::new(),
        processes: Vec::new(),
        result_limit,
        truncated: false,
        diagnostics: vec![diagnostic.into()],
        completed_checks: Vec::new(),
        limitations: vec![
            "No page mapping is concluded unless the process layout, VADs, and page tables validate.".into(),
        ],
    }
}
