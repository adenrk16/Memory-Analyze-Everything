use anyhow::{Context, Result};
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};

use crate::image::MemoryImage;
use crate::windows_pedump::{WindowsPeDump, WindowsPeProcessScan, extract_windows_pe_dump};
use crate::windows_processes::{WindowsProcessResult, scan_windows_processes};
use crate::x86_paging::read_virtual_range_x86_64;

const MAX_DUMPS: usize = 10_000;
const PEB_IMAGE_BASE_OFFSET_X64: u64 = 0x10;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsProcDumpResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub output_directory: PathBuf,
    pub requested_pid: Option<u64>,
    pub dumps: Vec<WindowsPeDump>,
    pub processes: Vec<WindowsPeProcessScan>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Reconstruct each supported process executable using PEB.ImageBaseAddress.
pub fn scan_windows_procdump(
    image: &MemoryImage,
    pid_filter: Option<u64>,
    output_directory: impl AsRef<Path>,
    max_results: usize,
) -> Result<WindowsProcDumpResult> {
    let process_result = scan_windows_processes(image, 100_000)?;
    extract_windows_procdump(
        image,
        &process_result,
        pid_filter,
        output_directory,
        max_results,
    )
}

pub fn extract_windows_procdump(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    pid_filter: Option<u64>,
    output_directory: impl AsRef<Path>,
    max_results: usize,
) -> Result<WindowsProcDumpResult> {
    let max_results = max_results.clamp(1, MAX_DUMPS);
    let output_directory = output_directory.as_ref();
    let supported_layout = processes
        .selected_layout
        .is_some_and(|layout| layout == "Windows 6.1.7601 x64" || layout.contains("AMD64"));
    if !supported_layout {
        return Ok(WindowsProcDumpResult {
            extractor: "windows_procdump",
            status: "blocked",
            selected_layout: processes.selected_layout,
            output_directory: output_directory.to_path_buf(),
            requested_pid: pid_filter,
            dumps: Vec::new(),
            processes: Vec::new(),
            result_limit: max_results,
            truncated: false,
            diagnostics: vec!["automatic process executable reconstruction currently requires supported AMD64 page tables".into()],
            completed_checks: vec!["Windows process-layout scan completed".into()],
            limitations: vec![
                "Automatic executable dumping currently requires AMD64 process page tables; x86 Windows layouts are not supported by the PE reconstruction backend.",
                "Only PEB.ImageBaseAddress executables are dumped; DLLs, manually mapped images, and process memory outside the PE image are not included.",
                "The result reflects captured process memory, not a byte-identical original disk file; unavailable pages are zero-filled and listed in the manifest.",
                "Unlinked processes are included only when the active-process list is incomplete; image comparison remains pending.",
            ],
        });
    }
    fs::create_dir_all(output_directory).with_context(|| {
        format!(
            "cannot create output directory {}",
            output_directory.display()
        )
    })?;
    let mut dumps = Vec::new();
    let mut process_scans = Vec::new();
    let mut diagnostics = Vec::new();
    let selected_processes = processes
        .processes
        .iter()
        .filter(|process| pid_filter.is_none_or(|pid| pid == process.pid))
        .filter(|process| {
            processes.active_list_status != "complete" || process.active_list_member == Some(true)
        })
        .collect::<Vec<_>>();
    let mut truncated = processes.truncated;
    for process in selected_processes {
        if dumps.len() >= max_results {
            truncated = true;
            break;
        }
        let Some(peb) = process.peb_address else {
            process_scans.push(WindowsPeProcessScan {
                pid: process.pid,
                process_name: process.image_name.clone(),
                status: "unavailable",
                diagnostic: Some("EPROCESS PEB pointer is unavailable".into()),
            });
            continue;
        };
        let Some(image_base_address) = peb.checked_add(PEB_IMAGE_BASE_OFFSET_X64) else {
            process_scans.push(WindowsPeProcessScan {
                pid: process.pid,
                process_name: process.image_name.clone(),
                status: "incomplete",
                diagnostic: Some("PEB.ImageBaseAddress address overflows".into()),
            });
            continue;
        };
        let image_base = match read_virtual_range_x86_64(
            image,
            process.directory_table_base,
            image_base_address,
            8,
        ) {
            Ok(bytes) => u64::from_le_bytes(bytes[..8].try_into()?),
            Err(error) => {
                process_scans.push(WindowsPeProcessScan {
                    pid: process.pid,
                    process_name: process.image_name.clone(),
                    status: "incomplete",
                    diagnostic: Some(format!("could not read PEB.ImageBaseAddress: {error:#}")),
                });
                continue;
            }
        };
        if image_base == 0 {
            process_scans.push(WindowsPeProcessScan {
                pid: process.pid,
                process_name: process.image_name.clone(),
                status: "unavailable",
                diagnostic: Some("PEB.ImageBaseAddress is zero".into()),
            });
            continue;
        }
        let report = extract_windows_pe_dump(
            image,
            processes,
            image_base,
            Some(process.pid),
            output_directory,
            1,
        )?;
        if let Some(dump) = report.dumps.into_iter().next() {
            process_scans.push(WindowsPeProcessScan {
                pid: process.pid,
                process_name: process.image_name.clone(),
                status: dump.status,
                diagnostic: (dump.status != "complete").then(|| {
                    format!(
                        "{} pages were missing from the image reconstruction",
                        dump.missing_page_count
                    )
                }),
            });
            dumps.push(dump);
        } else {
            let diagnostic = report.diagnostics.first().cloned().unwrap_or_else(|| {
                "no valid PE image was reconstructed at PEB.ImageBaseAddress".into()
            });
            process_scans.push(WindowsPeProcessScan {
                pid: process.pid,
                process_name: process.image_name.clone(),
                status: "unavailable",
                diagnostic: Some(diagnostic),
            });
        }
        diagnostics.extend(report.diagnostics);
    }
    let incomplete = truncated
        || processes.status != "found"
        || process_scans
            .iter()
            .any(|process| matches!(process.status, "incomplete" | "unavailable"));
    Ok(WindowsProcDumpResult {
        extractor: "windows_procdump",
        status: if incomplete {
            "incomplete"
        } else if dumps.is_empty() {
            "not_found"
        } else {
            "found"
        },
        selected_layout: processes.selected_layout,
        output_directory: output_directory.to_path_buf(),
        requested_pid: pid_filter,
        dumps,
        processes: process_scans,
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks: vec![
            "selected process candidates using the validated Windows process scan".into(),
            "read each process PEB.ImageBaseAddress through its process page tables".into(),
            "reused bounded PE header/section validation, loaded-image reconstruction, missing-page manifest, and SHA-256 output".into(),
        ],
        limitations: vec![
            "Automatic executable dumping currently requires AMD64 process page tables; x86 Windows layouts are not supported by the PE reconstruction backend.",
            "Only PEB.ImageBaseAddress executables are dumped; DLLs, manually mapped images, and process memory outside the PE image are not included.",
            "The result reflects captured process memory, not a byte-identical original disk file; unavailable pages are zero-filled and listed in the manifest.",
            "Unlinked processes are included only when the active-process list is incomplete; image comparison remains pending.",
        ],
    })
}
