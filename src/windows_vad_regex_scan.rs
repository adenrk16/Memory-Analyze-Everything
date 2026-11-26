use anyhow::{Context, Result, bail};
use regex::bytes::RegexBuilder;
use serde::Serialize;
use std::fmt::Write as _;

use crate::image::MemoryImage;
use crate::windows_memory_regions::{
    WindowsMemoryRegion, extract_windows_memory_regions, pdb_vad_supported, read_process_range,
};
use crate::windows_processes::{
    WindowsProcessResult, is_windows_xp_x86_layout, scan_windows_processes,
};
use crate::windows_x86_paging::detect_xp_paging_mode;

const MAX_MATCHES: usize = 100_000;
const MAX_REGION_BYTES: usize = 64 * 1024 * 1024;
const MAX_TOTAL_BYTES: usize = 1024 * 1024 * 1024;
const MAX_CONTEXT_BYTES: usize = 1024 * 1024;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsVadRegexHit {
    pub virtual_address: u64,
    pub region_start: u64,
    pub region_end: u64,
    pub match_length: usize,
    pub text: String,
    pub bytes_hex: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsVadRegexProcessScan {
    pub pid: u64,
    pub process_image_name: String,
    pub status: &'static str,
    pub hits: Vec<WindowsVadRegexHit>,
    pub scanned_regions: usize,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsVadRegexScanResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub pattern: String,
    pub selected_layout: Option<&'static str>,
    pub pid_filter: Option<u64>,
    pub processes: Vec<WindowsVadRegexProcessScan>,
    pub hit_count: usize,
    pub max_region_bytes: usize,
    pub result_limit: usize,
    pub context_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

/// Scan recovered Windows VAD ranges independently using a byte regular expression.
pub fn scan_windows_vad_regex(
    image: &MemoryImage,
    pid_filter: Option<u64>,
    pattern: &str,
    max_region_bytes: usize,
    context_limit: usize,
    max_results: usize,
) -> Result<WindowsVadRegexScanResult> {
    let process_result = scan_windows_processes(image, 100_000)?;
    extract_windows_vad_regex(
        image,
        &process_result,
        pid_filter,
        pattern,
        max_region_bytes,
        context_limit,
        max_results,
    )
}

pub fn extract_windows_vad_regex(
    image: &MemoryImage,
    process_result: &WindowsProcessResult,
    pid_filter: Option<u64>,
    pattern: &str,
    max_region_bytes: usize,
    context_limit: usize,
    max_results: usize,
) -> Result<WindowsVadRegexScanResult> {
    if pattern.is_empty() {
        bail!("regular expression cannot be empty");
    }
    let regex = RegexBuilder::new(pattern)
        .size_limit(64 * 1024 * 1024)
        .dfa_size_limit(64 * 1024 * 1024)
        .build()
        .with_context(|| "invalid or excessively complex byte regular expression")?;
    if regex.is_match(b"") {
        bail!("regular expression matching empty input is not supported");
    }
    let max_region_bytes = max_region_bytes.clamp(4096, MAX_REGION_BYTES);
    let context_limit = context_limit.clamp(1, MAX_CONTEXT_BYTES);
    let max_results = max_results.clamp(1, MAX_MATCHES);
    let Some(layout) = process_result.selected_layout else {
        return Ok(blocked(
            pattern,
            None,
            pid_filter,
            max_region_bytes,
            context_limit,
            max_results,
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
    if (!x64 && !is_windows_xp_x86_layout(layout))
        || (layout == "PDB-derived AMD64 EPROCESS" && !pdb_supported)
        || (is_windows_xp_x86_layout(layout) && xp_mode.is_none())
    {
        return Ok(blocked(
            pattern,
            Some(layout),
            pid_filter,
            max_region_bytes,
            context_limit,
            max_results,
            "VAD regex scanning requires Windows 7/XP layouts or supported PDB-derived AMD64 VAD data; XP paging mode must validate uniquely",
        ));
    }

    let vad_result = extract_windows_memory_regions(image, process_result, pid_filter, 100_000)?;
    let mut remaining_bytes = MAX_TOTAL_BYTES;
    let mut remaining_hits = max_results;
    let mut truncated = vad_result.truncated;
    let mut diagnostics = vad_result
        .processes
        .iter()
        .filter(|scan| scan.status == "incomplete")
        .filter_map(|scan| {
            scan.detail
                .as_ref()
                .map(|detail| format!("PID {} VAD walk: {detail}", scan.pid))
        })
        .collect::<Vec<_>>();
    let mut process_scans = Vec::new();

    for process in process_result
        .processes
        .iter()
        .filter(|process| pid_filter.is_none_or(|pid| process.pid == pid))
    {
        if remaining_hits == 0 || remaining_bytes == 0 {
            truncated = true;
            break;
        }
        let mut hits = Vec::new();
        let mut scanned_regions = 0usize;
        let mut process_diagnostics = Vec::new();
        let regions = vad_result.regions.iter().filter(|region| {
            region.pid == process.pid && region.process_object_file_offset == process.file_offset
        });
        for region in regions {
            if region.size_bytes > max_region_bytes as u64 {
                process_diagnostics.push(format!(
                    "VAD 0x{:x}-0x{:x} exceeds the {} byte per-region limit",
                    region.start_address, region.end_address, max_region_bytes
                ));
                continue;
            }
            let region_len = usize::try_from(region.size_bytes)
                .context("VAD size does not fit host address space")?;
            if region_len > remaining_bytes {
                process_diagnostics.push("image-wide VAD scan byte limit reached".into());
                truncated = true;
                remaining_bytes = 0;
                break;
            }
            remaining_bytes -= region_len;
            let (runs, unreadable_pages) = match read_process_range(
                image,
                process,
                x64,
                region.start_address,
                region_len,
                xp_mode,
            ) {
                Ok(bytes) => (vec![(region.start_address, bytes)], 0),
                Err(_) => read_process_region_runs(
                    image,
                    process,
                    x64,
                    region.start_address,
                    region_len,
                    xp_mode,
                ),
            };
            if !runs.is_empty() {
                scanned_regions += 1;
            }
            if unreadable_pages > 0 {
                process_diagnostics.push(format!(
                    "VAD 0x{:x}-0x{:x} has {unreadable_pages} unreadable pages; readable runs were scanned separately",
                    region.start_address, region.end_address
                ));
            }
            for (run_start, bytes) in runs {
                let Some(run_offset) = run_start
                    .checked_sub(region.start_address)
                    .and_then(|offset| usize::try_from(offset).ok())
                else {
                    continue;
                };
                for found in regex.find_iter(&bytes) {
                    if remaining_hits == 0 {
                        truncated = true;
                        break;
                    }
                    let matched = &bytes[found.start()..found.end()];
                    hits.push(make_hit(
                        region,
                        run_offset.saturating_add(found.start()),
                        matched,
                        context_limit,
                    )?);
                    remaining_hits -= 1;
                    if remaining_hits == 0 {
                        truncated = true;
                    }
                }
                if remaining_hits == 0 {
                    break;
                }
            }
            if remaining_hits == 0 {
                break;
            }
        }
        let process_vad_scans = vad_result
            .processes
            .iter()
            .filter(|scan| scan.pid == process.pid && scan.process_image_name == process.image_name)
            .collect::<Vec<_>>();
        let vad_complete = !process_vad_scans.is_empty()
            && process_vad_scans
                .iter()
                .all(|scan| scan.status == "complete");
        let status = if !vad_complete || !process_diagnostics.is_empty() {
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
        process_scans.push(WindowsVadRegexProcessScan {
            pid: process.pid,
            process_image_name: process.image_name.clone(),
            status,
            hits,
            scanned_regions,
            diagnostic: (!process_diagnostics.is_empty()).then(|| process_diagnostics.join("; ")),
        });
    }
    let hit_count = process_scans.iter().map(|scan| scan.hits.len()).sum();
    let incomplete = truncated
        || vad_result.status != "found"
        || process_scans.iter().any(|scan| scan.status == "incomplete");
    Ok(WindowsVadRegexScanResult {
        extractor: "windows_vad_regex_scan",
        status: if incomplete { "incomplete" } else { "complete" },
        pattern: pattern.to_string(),
        selected_layout: Some(layout),
        pid_filter,
        processes: process_scans,
        hit_count,
        max_region_bytes,
        result_limit: max_results,
        context_limit,
        truncated,
        diagnostics,
        completed_checks: vec![
            "walked supported process VADs and translated captured pages through process page tables".into(),
            "scanned each readable contiguous VAD run independently with a Rust byte regular expression".into(),
        ],
        limitations: vec![
            "Supports Windows 7 SP1 x64, XP SP2/SP3 x86, and AMD64 layouts derived from an identity-matched kernel PDB.".into(),
            "VADs larger than the configured per-region bound are skipped; unreadable pages split a VAD into independently scanned readable runs and leave coverage incomplete.".into(),
            "Scanning is capped at 1 GiB of VAD data per image; matches do not cross VAD boundaries and returned context is clipped.".into(),
            "Image comparison with Volatility is pending.".into(),
        ],
    })
}

fn read_process_region_runs(
    image: &MemoryImage,
    process: &crate::windows_processes::WindowsProcess,
    x64: bool,
    start: u64,
    length: usize,
    paging_mode: Option<crate::windows_x86_paging::WindowsX86PagingMode>,
) -> (Vec<(u64, Vec<u8>)>, usize) {
    const PAGE_BYTES: usize = 4096;
    let mut runs = Vec::new();
    let mut run_start = None;
    let mut run_bytes = Vec::new();
    let mut unreadable_pages = 0usize;
    let mut offset = 0usize;
    while offset < length {
        let amount = (length - offset).min(PAGE_BYTES);
        let Some(address) = start.checked_add(offset as u64) else {
            unreadable_pages += 1;
            offset += amount;
            continue;
        };
        match read_process_range(image, process, x64, address, amount, paging_mode) {
            Ok(bytes) => {
                if run_start.is_none() {
                    run_start = Some(address);
                }
                run_bytes.extend_from_slice(&bytes);
            }
            Err(_) => {
                unreadable_pages += 1;
                if let Some(start) = run_start.take() {
                    runs.push((start, std::mem::take(&mut run_bytes)));
                }
            }
        }
        offset += amount;
    }
    if let Some(start) = run_start {
        runs.push((start, run_bytes));
    }
    (runs, unreadable_pages)
}

fn make_hit(
    region: &WindowsMemoryRegion,
    match_offset: usize,
    matched: &[u8],
    context_limit: usize,
) -> Result<WindowsVadRegexHit> {
    let context = &matched[..matched.len().min(context_limit)];
    let mut bytes_hex = String::with_capacity(context.len().saturating_mul(2));
    for byte in context {
        let _ = write!(&mut bytes_hex, "{byte:02x}");
    }
    Ok(WindowsVadRegexHit {
        virtual_address: region
            .start_address
            .checked_add(match_offset as u64)
            .context("VAD regex match address overflowed")?,
        region_start: region.start_address,
        region_end: region.end_address,
        match_length: matched.len(),
        text: String::from_utf8_lossy(context).into_owned(),
        bytes_hex,
    })
}

fn blocked(
    pattern: &str,
    layout: Option<&'static str>,
    pid_filter: Option<u64>,
    max_region_bytes: usize,
    context_limit: usize,
    max_results: usize,
    reason: &str,
) -> WindowsVadRegexScanResult {
    WindowsVadRegexScanResult {
        extractor: "windows_vad_regex_scan",
        status: "blocked",
        pattern: pattern.to_string(),
        selected_layout: layout,
        pid_filter,
        processes: Vec::new(),
        hit_count: 0,
        max_region_bytes,
        result_limit: max_results,
        context_limit,
        truncated: false,
        diagnostics: vec![reason.to_string()],
        completed_checks: Vec::new(),
        limitations: vec![
            "No process VAD bytes are scanned unless supported layouts and process page tables are available.".into(),
        ],
    }
}
