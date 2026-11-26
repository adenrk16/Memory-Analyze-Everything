use anyhow::Result;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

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
const MAX_DUMP_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const DUMP_CHUNK_SIZE: usize = 4096;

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
    pub dump_file_offset: Option<u64>,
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
    pub output_file: Option<PathBuf>,
    pub bytes_written: u64,
    pub sha256: Option<String>,
    pub missing_ranges: Vec<(u64, u64)>,
    pub dump_status: Option<&'static str>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsMemmapResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub mapping_source: &'static str,
    pub page_frame_source: &'static str,
    pub process_count: usize,
    pub mapping_count: usize,
    pub mapped_count: usize,
    pub captured_count: usize,
    pub unmapped_count: usize,
    pub mappings: Vec<WindowsPageMapping>,
    pub processes: Vec<WindowsMemmapProcessScan>,
    pub result_limit: usize,
    pub truncated: bool,
    pub dump_directory: Option<PathBuf>,
    pub max_dump_bytes_per_process: Option<u64>,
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
    scan_windows_memmap_with_dump(image, pid_filter, max_results, None, MAX_DUMP_BYTES)
}

/// Map process address spaces and optionally write Volatility-style packed process dumps.
pub fn scan_windows_memmap_with_dump(
    image: &MemoryImage,
    pid_filter: Option<u64>,
    max_results: usize,
    dump_directory: Option<&Path>,
    max_dump_bytes_per_process: u64,
) -> Result<WindowsMemmapResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    let mut result = extract_windows_memmap(image, &processes, pid_filter, max_results)?;
    if let Some(directory) = dump_directory {
        dump_process_mappings(
            image,
            &mut result,
            directory,
            max_dump_bytes_per_process.clamp(1, MAX_DUMP_BYTES),
        )?;
    }
    Ok(result)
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
            image,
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
            image,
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
                            dump_file_offset: None,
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
            output_file: None,
            bytes_written: 0,
            sha256: None,
            missing_ranges: Vec::new(),
            dump_status: None,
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
        page_frame_source: image.page_frame_source(),
        process_count: scans.len(),
        mapping_count: mappings.len(),
        mapped_count,
        captured_count,
        unmapped_count: mappings.len().saturating_sub(mapped_count),
        mappings,
        processes: scans,
        result_limit: max_results,
        truncated,
        dump_directory: None,
        max_dump_bytes_per_process: None,
        diagnostics,
        completed_checks: vec![
            format!("enumerated present and transition mappings from each selected {architecture} process page table"),
            "checked mapped physical ranges against captured image segments".into(),
        ],
        limitations: vec![
            "Four-level AMD64 user addresses or the full 32-bit x86 address space are enumerated; unsupported paging layouts remain unavailable.".into(),
            "Large pages are returned as mapping extents; captured indicates whether the extent's first physical address is in the image.".into(),
            "A VMware .vmem without snapshot metadata can use MAE's explicit flat-file page-frame hypothesis; physical-to-image offsets remain unverified.".into(),
            "Per-process dump files are written only when an output directory is supplied.".into(),
            "A mapped page-table entry does not establish that the original process was executing at capture time.".into(),
        ],
    })
}

fn dump_process_mappings(
    image: &MemoryImage,
    result: &mut WindowsMemmapResult,
    output_directory: &Path,
    max_bytes_per_process: u64,
) -> Result<()> {
    anyhow::ensure!(
        output_directory.is_dir(),
        "output directory does not exist: {}",
        output_directory.display()
    );
    result.dump_directory = Some(output_directory.to_path_buf());
    result.max_dump_bytes_per_process = Some(max_bytes_per_process);
    let mut any_truncated = false;
    let mut any_partial = false;
    for process in &mut result.processes {
        let enumeration_incomplete = process.status != "complete";
        let output_file = output_directory.join(format!("pid.{}.dmp", process.pid));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&output_file)?;
        let mut digest = Sha256::new();
        let mut bytes_written = 0u64;
        let mut missing_ranges = Vec::new();
        let mut dump_truncated = false;
        for mapping in result
            .mappings
            .iter_mut()
            .filter(|mapping| mapping.pid == process.pid)
        {
            let Some(physical_address) = mapping.physical_address else {
                continue;
            };
            if bytes_written >= max_bytes_per_process {
                dump_truncated = true;
                break;
            }
            let extent_size = mapping.page_size.min(max_bytes_per_process - bytes_written);
            dump_truncated |= extent_size < mapping.page_size;
            mapping.dump_file_offset = Some(bytes_written);
            let mut relative = 0u64;
            while relative < extent_size {
                let length = (extent_size - relative).min(DUMP_CHUNK_SIZE as u64) as usize;
                let data = physical_address
                    .checked_add(relative)
                    .and_then(|address| image.read_page_frame_range(address, length).ok());
                if let Some(data) = data {
                    file.write_all(&data)?;
                    digest.update(&data);
                } else {
                    let zeros = vec![0u8; length];
                    file.write_all(&zeros)?;
                    digest.update(&zeros);
                    push_missing_range(
                        &mut missing_ranges,
                        mapping.virtual_address.saturating_add(relative),
                        length as u64,
                    );
                }
                relative += length as u64;
                bytes_written += length as u64;
            }
            if dump_truncated {
                break;
            }
        }
        file.flush()?;
        process.output_file = Some(output_file);
        process.bytes_written = bytes_written;
        process.sha256 = Some(format!("{:x}", digest.finalize()));
        process.missing_ranges = missing_ranges;
        any_partial |= !process.missing_ranges.is_empty();
        process.dump_status = Some(if dump_truncated {
            any_truncated = true;
            "truncated"
        } else if process.missing_ranges.is_empty() {
            if enumeration_incomplete {
                "incomplete"
            } else {
                "complete"
            }
        } else {
            "partial"
        });
    }
    if any_truncated {
        result.truncated = true;
        result.status = "incomplete";
        result.diagnostics.push(format!(
            "one or more process dumps reached the {max_bytes_per_process}-byte per-process cap"
        ));
    }
    if any_partial {
        result.status = "incomplete";
        result.diagnostics.push(
            "one or more process dumps contain zero-filled ranges whose physical bytes were unavailable in the image".into(),
        );
    }
    result.completed_checks.push(
        "wrote selected process mappings to packed dump files with virtual-address offset manifests"
            .into(),
    );
    result.limitations.push(
        "Process dumps concatenate mapped extents in virtual-address order; missing captured bytes are zero-filled and listed, and each dump is bounded by the configured per-process byte cap.".into(),
    );
    Ok(())
}

fn push_missing_range(ranges: &mut Vec<(u64, u64)>, start: u64, length: u64) {
    let end = start.saturating_add(length);
    if let Some((_, previous_end)) = ranges.last_mut()
        && *previous_end == start
    {
        *previous_end = end;
    } else {
        ranges.push((start, end));
    }
}

fn empty_result(
    image: &MemoryImage,
    result_limit: usize,
    selected_layout: Option<&'static str>,
    diagnostic: &str,
) -> WindowsMemmapResult {
    WindowsMemmapResult {
        extractor: "windows_memmap",
        status: "blocked",
        selected_layout,
        mapping_source: "none",
        page_frame_source: image.page_frame_source(),
        process_count: 0,
        mapping_count: 0,
        mapped_count: 0,
        captured_count: 0,
        unmapped_count: 0,
        mappings: Vec::new(),
        processes: Vec::new(),
        result_limit,
        truncated: false,
        dump_directory: None,
        max_dump_bytes_per_process: None,
        diagnostics: vec![diagnostic.into()],
        completed_checks: Vec::new(),
        limitations: vec![
            "No page mapping is concluded unless the process layout and page tables validate."
                .into(),
        ],
    }
}
