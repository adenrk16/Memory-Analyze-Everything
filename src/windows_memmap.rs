use anyhow::Result;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::windows_processes::{
    WindowsProcessResult, is_windows_xp_x86_layout, scan_windows_processes,
};
use crate::windows_x86_paging::{WindowsX86PagingMode, detect_xp_paging_mode};
use crate::x86_paging::{
    X86VirtualPageMapping, enumerate_windows_mappings_x86_non_pae,
    enumerate_windows_mappings_x86_pae, enumerate_windows_user_mappings_x86_64,
};

const MAX_MAPPINGS: usize = 100_000;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsPageMapping {
    pub pid: u64,
    pub process_image_name: String,
    pub virtual_address: u64,
    pub physical_address: Option<u64>,
    pub page_size: u64,
    pub transition: bool,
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
    pub mapping_source: &'static str,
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

/// Resolve Windows process virtual mappings to physical memory and source-image offsets.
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
    let Some(layout) = process_result.selected_layout else {
        return Ok(empty_result(
            max_results,
            None,
            "Windows process layout is unavailable",
        ));
    };
    let x64 = layout == "Windows 6.1.7601 x64" || layout == "PDB-derived AMD64 EPROCESS";
    if x64 {
        return extract_windows_amd64_memmap(image, process_result, pid_filter, max_results);
    }
    let xp_mode = if is_windows_xp_x86_layout(layout) {
        process_result
            .processes
            .iter()
            .find(|process| process.pid == 4)
            .and_then(|process| detect_xp_paging_mode(image, process.directory_table_base).ok())
    } else {
        None
    };
    if !is_windows_xp_x86_layout(layout) || xp_mode.is_none() {
        return Ok(empty_result(
            max_results,
            Some(layout),
            "full page-table mapping supports Windows 7/PDB-derived AMD64 or XP SP2/SP3 x86 with uniquely validated paging mode",
        ));
    }
    extract_windows_x86_memmap(
        image,
        process_result,
        pid_filter,
        max_results,
        xp_mode.expect("XP paging mode validated above"),
    )
}

fn extract_windows_amd64_memmap(
    image: &MemoryImage,
    process_result: &WindowsProcessResult,
    pid_filter: Option<u64>,
    max_results: usize,
) -> Result<WindowsMemmapResult> {
    extract_windows_page_table_memmap(
        image,
        process_result,
        pid_filter,
        max_results,
        "AMD64",
        |image, dtb, limit| enumerate_windows_user_mappings_x86_64(image, dtb, limit),
    )
}

fn extract_windows_x86_memmap(
    image: &MemoryImage,
    process_result: &WindowsProcessResult,
    pid_filter: Option<u64>,
    max_results: usize,
    mode: WindowsX86PagingMode,
) -> Result<WindowsMemmapResult> {
    extract_windows_page_table_memmap(
        image,
        process_result,
        pid_filter,
        max_results,
        match mode {
            WindowsX86PagingMode::Pae => "x86 PAE",
            WindowsX86PagingMode::NonPae => "x86 non-PAE",
        },
        move |image, dtb, limit| match mode {
            WindowsX86PagingMode::Pae => enumerate_windows_mappings_x86_pae(image, dtb, limit),
            WindowsX86PagingMode::NonPae => {
                enumerate_windows_mappings_x86_non_pae(image, dtb, limit)
            }
        },
    )
}

fn extract_windows_page_table_memmap<F>(
    image: &MemoryImage,
    process_result: &WindowsProcessResult,
    pid_filter: Option<u64>,
    max_results: usize,
    architecture: &'static str,
    enumerate: F,
) -> Result<WindowsMemmapResult>
where
    F: Fn(&MemoryImage, u64, usize) -> anyhow::Result<(Vec<X86VirtualPageMapping>, bool)>,
{
    let mut mappings = Vec::new();
    let mut scans = Vec::new();
    let mut diagnostics = Vec::new();
    let mut truncated = false;
    let selected = process_result
        .processes
        .iter()
        .filter(|process| pid_filter.is_none_or(|pid| process.pid == pid))
        .filter(|process| {
            process_result.active_list_status != "complete"
                || process.active_list_member == Some(true)
        })
        .collect::<Vec<_>>();

    for process in selected {
        if mappings.len() >= max_results {
            truncated = true;
            break;
        }
        let before = mappings.len();
        let mut process_diagnostic = None;
        if process.directory_table_base == 0 {
            process_diagnostic = Some("process has no usable page-table root".to_string());
        } else {
            let remaining = max_results.saturating_sub(mappings.len());
            match enumerate(image, process.directory_table_base, remaining) {
                Ok((page_mappings, page_truncated)) => {
                    truncated |= page_truncated;
                    for page in page_mappings {
                        let file_offset = image.physical_to_file_offset(page.physical_address);
                        mappings.push(WindowsPageMapping {
                            pid: process.pid,
                            process_image_name: process.image_name.clone(),
                            virtual_address: page.virtual_address,
                            physical_address: Some(page.physical_address),
                            page_size: page.page_size,
                            transition: page.transition,
                            image_file_offset: file_offset,
                            captured: Some(file_offset.is_some()),
                        });
                        if mappings.len() >= max_results {
                            break;
                        }
                    }
                    if page_truncated {
                        process_diagnostic = Some(
                            "page-table mapping count reached the configured result bound".into(),
                        );
                    }
                }
                Err(error) => {
                    process_diagnostic = Some(format!("page-table walk failed: {error}"));
                }
            }
        }
        if let Some(detail) = process_diagnostic.as_ref() {
            diagnostics.push(format!("PID {}: {detail}", process.pid));
        }
        let process_mappings = &mappings[before..];
        let mapped_count = process_mappings
            .iter()
            .filter(|mapping| mapping.physical_address.is_some())
            .count();
        let captured_count = process_mappings
            .iter()
            .filter(|mapping| mapping.captured == Some(true))
            .count();
        scans.push(WindowsMemmapProcessScan {
            pid: process.pid,
            process_image_name: process.image_name.clone(),
            status: if process_diagnostic.is_some()
                || process_result.active_list_status != "complete"
            {
                "incomplete"
            } else {
                "complete"
            },
            mapping_count: process_mappings.len(),
            mapped_count,
            captured_count,
            unmapped_count: process_mappings.len().saturating_sub(mapped_count),
            diagnostic: process_diagnostic,
        });
        if truncated {
            break;
        }
    }

    let mapped_count = mappings
        .iter()
        .filter(|mapping| mapping.physical_address.is_some())
        .count();
    let captured_count = mappings
        .iter()
        .filter(|mapping| mapping.captured == Some(true))
        .count();
    let active_list_incomplete = process_result.active_list_status != "complete";
    if active_list_incomplete {
        diagnostics.push(format!(
            "active process-list validation is {}",
            process_result.active_list_status
        ));
    }
    if truncated {
        diagnostics.push(format!(
            "mapping output reached the {max_results} result limit"
        ));
    }
    let incomplete = truncated
        || process_result.status != "found"
        || active_list_incomplete
        || scans.iter().any(|scan| scan.status == "incomplete");
    Ok(WindowsMemmapResult {
        extractor: "windows_memmap",
        status: if incomplete { "incomplete" } else { "complete" },
        selected_layout: process_result.selected_layout,
        mapping_source: "process_page_tables",
        process_count: scans.len(),
        mapping_count: mappings.len(),
        mapped_count,
        captured_count,
        unmapped_count: mappings.len().saturating_sub(mapped_count),
        mappings,
        processes: scans,
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks: vec![
            format!("enumerated present and transition mappings from each selected {architecture} process page table"),
            "checked mapped physical ranges against captured image segments".into(),
        ],
        limitations: vec![
            "Four-level AMD64 user addresses or the full 32-bit x86 address space are enumerated; unsupported paging layouts remain unavailable.".into(),
            "Large pages are returned as mapping extents; captured indicates whether the extent's first physical address is in the image.".into(),
            "The result reports source-image offsets and does not create Volatility-style per-process dump files.".into(),
            "A mapped page-table entry does not establish that the original process was executing at capture time.".into(),
        ],
    })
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
        mapping_source: "none",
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
            "No page mapping is concluded unless the process layout and page tables validate."
                .into(),
        ],
    }
}
