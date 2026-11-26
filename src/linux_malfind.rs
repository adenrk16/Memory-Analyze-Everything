use anyhow::Result;
use iced_x86::{Decoder, DecoderOptions, Formatter, IntelFormatter};
use serde::Serialize;
use std::path::Path;

use crate::image::MemoryImage;
use crate::linux_memory_regions::{
    LinuxMemoryMapDumpResult, LinuxMemoryRegionResult, dump_linux_memory_ranges,
    scan_linux_memory_regions_for_malfind,
};
use crate::linux_processes::LinuxProcessResult;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxMalfindFinding {
    pub pid: u32,
    pub tgid: u32,
    pub process: String,
    pub start: u64,
    pub end: u64,
    pub suspicious_address: u64,
    pub suspicious_size: u64,
    pub path: Option<String>,
    pub protection: String,
    pub evidence: &'static str,
    pub preview_hex: Option<String>,
    pub disassembly: Vec<String>,
    pub dump: Option<LinuxMemoryMapDumpResult>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxMalfindResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub active_list_status: &'static str,
    pub active_list_count: Option<usize>,
    pub pid_filter: Option<u32>,
    pub findings: Vec<LinuxMalfindFinding>,
    pub dump_requested: bool,
    pub dump_count: usize,
    pub dump_partial_count: usize,
    pub dump_failures: usize,
    pub finding_count: usize,
    pub processes_checked: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

/// Locate Linux process mappings flagged by Volatility's Linux malfind rules.
pub fn scan_linux_malfind(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    pid_filter: Option<u32>,
    max_results: usize,
) -> Result<LinuxMalfindResult> {
    scan_linux_malfind_with_dump(image, tasks, pid_filter, max_results, None)
}

pub fn scan_linux_malfind_with_dump(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    pid_filter: Option<u32>,
    max_results: usize,
    dump_directory: Option<&Path>,
) -> Result<LinuxMalfindResult> {
    let max_results = max_results.clamp(1, 100_000);
    let regions = scan_linux_memory_regions_for_malfind(image, tasks, pid_filter, 100_000)?;
    build_result(
        image,
        tasks,
        regions,
        pid_filter,
        max_results,
        dump_directory,
    )
}

fn build_result(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    regions: LinuxMemoryRegionResult,
    pid_filter: Option<u32>,
    result_limit: usize,
    dump_directory: Option<&Path>,
) -> Result<LinuxMalfindResult> {
    let bitness = regions.pointer_width.and_then(|width| match width {
        4 => Some(32),
        8 => Some(64),
        _ => None,
    });
    let mut findings = Vec::new();
    let mut truncated = false;
    let mut processes_checked = 0usize;
    let mut process_incomplete = false;
    for process in regions.processes {
        processes_checked += 1;
        process_incomplete |= !matches!(process.status, "complete" | "not_applicable");
        for region in process.regions {
            if region.is_vdso {
                continue;
            }
            let candidate = if region.permissions == "rwx" {
                Some((
                    "rwx_mapping",
                    region.start,
                    region.size,
                    region.malfind_preview_hex.clone(),
                ))
            } else if region.permissions == "r-x" && region.file_object.is_none() {
                Some((
                    "anonymous_executable_mapping",
                    region.start,
                    region.size,
                    region.malfind_preview_hex.clone(),
                ))
            } else {
                region.dirty_pages.first().map(|page| {
                    (
                        "dirty_executable_page",
                        page.virtual_address,
                        page.page_size,
                        page.preview_hex.clone(),
                    )
                })
            };
            let Some((evidence, suspicious_address, suspicious_size, preview_hex)) = candidate
            else {
                continue;
            };
            if findings.len() == result_limit {
                truncated = true;
                break;
            }
            findings.push(LinuxMalfindFinding {
                pid: process.pid,
                tgid: process.tgid,
                process: process.comm.clone(),
                start: region.start,
                end: region.end,
                suspicious_address,
                suspicious_size,
                path: region.file_path,
                protection: region.permissions,
                evidence,
                disassembly: preview_hex
                    .as_deref()
                    .map(|hex| disassemble_preview(hex, suspicious_address, bitness))
                    .unwrap_or_default(),
                preview_hex,
                dump: None,
            });
        }
        if truncated {
            break;
        }
    }
    let finding_count = findings.len();
    let mut status = if truncated {
        "partial"
    } else if regions.active_list_status != "complete"
        || regions.truncated
        || process_incomplete
        || processes_checked == 0
    {
        "incomplete"
    } else if finding_count == 0 {
        "not_found"
    } else {
        "found"
    };
    let mut limitations = vec![
        "The detector follows Volatility's RWX, anonymous RX, and executable-dirty-page rules; these are indicators for review, not proof of code injection or malicious behavior.".into(),
        "Dirty-page detection reads x86/x86_64 leaf dirty bits. Ambiguous paging mode, unavailable page tables, and bounded walks are reported incomplete.".into(),
        "Hex previews are limited to 64 bytes and disassembly to 12 instructions; decoding uses the profile pointer width and is illustrative, not control-flow validation.".into(),
        "Image comparison with Volatility is pending.".into(),
        "Optional mapping dumps stream to disk; unavailable pages are zero-filled and reported, and output size is limited by available storage.".into(),
    ];
    if regions.active_list_status != "complete" || regions.truncated || process_incomplete {
        limitations.push("One or more active process VMA walks were incomplete, so the findings do not cover every mapped range.".into());
    }
    if truncated {
        limitations.push(format!("The finding limit {result_limit} was reached."));
    }
    let (dump_count, dump_partial_count, dump_failures) = if let Some(directory) = dump_directory {
        let ranges = findings
            .iter()
            .map(|finding| {
                (
                    finding.pid,
                    finding.suspicious_address,
                    finding
                        .suspicious_address
                        .checked_add(finding.suspicious_size)
                        .unwrap_or(finding.suspicious_address),
                )
            })
            .collect::<Vec<_>>();
        let reports = dump_linux_memory_ranges(image, tasks, &ranges, directory)?;
        let mut complete = 0usize;
        let mut partial = 0usize;
        let mut failed = 0usize;
        for (finding, report) in findings.iter_mut().zip(reports) {
            match report.status {
                "complete" => complete = complete.saturating_add(1),
                "partial" => partial = partial.saturating_add(1),
                _ => failed = failed.saturating_add(1),
            }
            finding.dump = Some(report);
        }
        (complete, partial, failed)
    } else {
        (0, 0, 0)
    };
    if dump_failures > 0 && !truncated {
        status = "incomplete";
    } else if dump_partial_count > 0 && status == "found" {
        status = "partial";
    }
    let mut completed_checks = vec![
        "enumerated mappings from verified active Linux process leaders".into(),
        "checked executable mappings for RWX permissions, anonymous RX mappings, and dirty page-table leaf entries".into(),
        "decoded bounded machine-code previews using the matched profile architecture".into(),
    ];
    if dump_directory.is_some() {
        completed_checks.push(
            "attempted candidate mapping dumps with per-range read status and SHA-256 results"
                .into(),
        );
    }
    Ok(LinuxMalfindResult {
        extractor: "linux_malfind",
        status,
        kernel_release: regions.kernel_release,
        profile_source: regions.profile_source,
        active_list_status: regions.active_list_status,
        active_list_count: regions.active_list_count,
        pid_filter,
        findings,
        dump_requested: dump_directory.is_some(),
        dump_count,
        dump_partial_count,
        dump_failures,
        finding_count,
        processes_checked,
        result_limit,
        truncated,
        completed_checks,
        limitations,
    })
}

fn disassemble_preview(hex: &str, address: u64, bitness: Option<u32>) -> Vec<String> {
    let Some(bitness) = bitness.filter(|bits| matches!(bits, 32 | 64)) else {
        return Vec::new();
    };
    if hex.len() % 2 != 0 {
        return Vec::new();
    }
    let Some(bytes) = hex
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            std::str::from_utf8(pair)
                .ok()
                .and_then(|value| u8::from_str_radix(value, 16).ok())
        })
        .collect::<Option<Vec<_>>>()
    else {
        return Vec::new();
    };
    let mut decoder = Decoder::with_ip(bitness, &bytes, address, DecoderOptions::NONE);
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
