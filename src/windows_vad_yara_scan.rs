use anyhow::{Context, Result, bail};
use serde::Serialize;
use std::time::Duration;
use yara_x::{Compiler, Scanner};

use crate::image::MemoryImage;
use crate::windows_memory_regions::{
    extract_windows_memory_regions, pdb_vad_supported, read_process_range,
};
use crate::windows_processes::{
    WindowsProcessResult, is_windows_xp_x86_layout, scan_windows_active_processes,
    scan_windows_processes,
};
use crate::windows_sessions::extract_windows_sessions;
use crate::windows_threads::extract_windows_threads;
use crate::windows_x86_paging::detect_xp_paging_mode;

const MAX_RULE_SOURCE_BYTES: usize = 16 * 1024 * 1024;
const MAX_RESULTS: usize = 1_000_000;
const MAX_OVERLAP: usize = 16 * 1024 * 1024;
const CHUNK_BYTES: usize = 1024 * 1024;
const MAX_TOTAL_BYTES: usize = 1024 * 1024 * 1024;
const MAX_TIMEOUT_MS: u64 = 10 * 60 * 1000;
const MAX_PATTERN_MATCHES_PER_CHUNK: usize = 100_000;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsVadYaraHit {
    pub rule: String,
    pub namespace: String,
    pub pattern: String,
    pub virtual_address: u64,
    pub match_length: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsVadYaraProcess {
    pub pid: u64,
    pub parent_pid: u64,
    pub process_image_name: String,
    pub create_time: Option<String>,
    pub session_id: Option<u32>,
    pub active_threads: Option<usize>,
    pub status: &'static str,
    pub vad_count: usize,
    pub scanned_vad_count: usize,
    pub bytes_scanned: u64,
    pub hits: Vec<WindowsVadYaraHit>,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsVadYaraResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub rule_count: usize,
    pub selected_layout: Option<&'static str>,
    pub pid_filter: Option<u64>,
    pub processes: Vec<WindowsVadYaraProcess>,
    pub hit_count: usize,
    pub result_limit: usize,
    pub max_vad_bytes: usize,
    pub total_byte_limit: usize,
    pub chunk_overlap: usize,
    pub timeout_per_chunk_ms: u64,
    pub timed_out: bool,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

/// Compile YARA rules and scan bounded, readable Windows process VADs.
pub fn scan_windows_vad_yara(
    image: &MemoryImage,
    pid_filter: Option<u64>,
    source: &str,
    max_results: usize,
    overlap: usize,
    timeout_ms: u64,
) -> Result<WindowsVadYaraResult> {
    let processes = match scan_windows_active_processes(image, pid_filter, 100_000)? {
        Some(processes)
            if processes.status != "incomplete"
                && (processes.selected_layout != Some("PDB-derived AMD64 EPROCESS")
                    || processes.vad_layout.as_ref().is_some_and(pdb_vad_supported)) =>
        {
            processes
        }
        Some(_) | None => scan_windows_processes(image, 100_000)?,
    };
    extract_windows_vad_yara(
        image,
        &processes,
        pid_filter,
        source,
        max_results,
        overlap,
        timeout_ms,
    )
}

pub fn extract_windows_vad_yara(
    image: &MemoryImage,
    process_result: &WindowsProcessResult,
    pid_filter: Option<u64>,
    source: &str,
    max_results: usize,
    overlap: usize,
    timeout_ms: u64,
) -> Result<WindowsVadYaraResult> {
    if source.len() > MAX_RULE_SOURCE_BYTES {
        bail!("YARA rule source exceeds the 16 MiB safety bound");
    }
    let max_results = max_results.clamp(1, MAX_RESULTS);
    let overlap = overlap.clamp(1, MAX_OVERLAP);
    let timeout_ms = timeout_ms.clamp(1, MAX_TIMEOUT_MS);
    let mut compiler = Compiler::new();
    compiler
        .add_source(source)
        .map_err(|error| anyhow::anyhow!("YARA rule compilation failed: {error}"))?;
    let rules = compiler.build();
    let rule_count = rules.iter().count();
    if rule_count == 0 {
        bail!("YARA source compiled without any rules");
    }
    let mut scanner = Scanner::new(&rules);
    scanner
        .set_timeout(Duration::from_millis(timeout_ms))
        .max_matches_per_pattern(MAX_PATTERN_MATCHES_PER_CHUNK);

    let Some(layout) = process_result.selected_layout else {
        return Ok(blocked(
            rule_count,
            None,
            pid_filter,
            max_results,
            overlap,
            timeout_ms,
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
            rule_count,
            Some(layout),
            pid_filter,
            max_results,
            overlap,
            timeout_ms,
            "VAD YARA scanning requires Windows 7/XP layouts or supported PDB-derived AMD64 VAD data; XP paging mode must validate uniquely",
        ));
    }

    let vad_result = extract_windows_memory_regions(image, process_result, pid_filter, 100_000)?;
    let session_result = extract_windows_sessions(image, process_result, pid_filter, 100_000)?;
    let thread_result = extract_windows_threads(image, process_result, 100_000)?;
    let mut remaining_bytes = MAX_TOTAL_BYTES;
    let mut hit_count = 0usize;
    let mut truncated = vad_result.truncated;
    let mut timed_out = false;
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
    let mut output = Vec::new();

    for process in process_result
        .processes
        .iter()
        .filter(|process| pid_filter.is_none_or(|pid| process.pid == pid))
    {
        if hit_count >= max_results || remaining_bytes == 0 {
            truncated = true;
            break;
        }
        let mut hits = Vec::new();
        let mut scanned_vad_count = 0usize;
        let mut bytes_scanned = 0u64;
        let mut process_diagnostics = Vec::new();
        let process_regions = vad_result
            .regions
            .iter()
            .filter(|region| {
                region.pid == process.pid
                    && region.process_object_file_offset == process.file_offset
            })
            .collect::<Vec<_>>();
        for region in &process_regions {
            let full_region_len = usize::try_from(region.size_bytes)
                .context("VAD size does not fit host address space")?;
            let region_len = full_region_len.min(remaining_bytes);
            if region_len == 0 {
                process_diagnostics.push("image-wide VAD scan byte limit reached".into());
                truncated = true;
                break;
            }
            if region_len < full_region_len {
                process_diagnostics.push(format!(
                    "image-wide byte limit stopped scanning VAD 0x{:x}-0x{:x} after {region_len} bytes",
                    region.start_address, region.end_address
                ));
                truncated = true;
            }
            remaining_bytes -= region_len;
            let mut region_offset = 0usize;
            let mut unreadable_pages = 0usize;
            let mut readable_bytes = 0u64;
            'region: while region_offset < region_len {
                let owned_end = region_offset.saturating_add(CHUNK_BYTES).min(region_len);
                let window_start = region_offset.saturating_sub(overlap);
                let window_end = owned_end.saturating_add(overlap).min(region_len);
                let window_address = region
                    .start_address
                    .checked_add(window_start as u64)
                    .context("VAD chunk address overflow")?;
                let window_len = window_end - window_start;
                let (runs, missing) = match read_process_range(
                    image,
                    process,
                    x64,
                    window_address,
                    window_len,
                    xp_mode,
                ) {
                    Ok(bytes) => (vec![(window_address, bytes)], 0),
                    Err(_) => {
                        let (runs, _) = read_process_region_runs(
                            image,
                            process,
                            x64,
                            window_address,
                            window_len,
                            xp_mode,
                        );
                        let owned_address = region
                            .start_address
                            .checked_add(region_offset as u64)
                            .context("VAD owned-range address overflow")?;
                        let owned_len = owned_end - region_offset;
                        let (_, missing_owned) = read_process_region_runs(
                            image,
                            process,
                            x64,
                            owned_address,
                            owned_len,
                            xp_mode,
                        );
                        (runs, missing_owned)
                    }
                };
                unreadable_pages = unreadable_pages.saturating_add(missing);
                for (run_start, bytes) in runs {
                    let Some(run_offset) = run_start
                        .checked_sub(region.start_address)
                        .and_then(|offset| usize::try_from(offset).ok())
                    else {
                        continue;
                    };
                    let run_end = run_offset.saturating_add(bytes.len());
                    let owned_read_start = run_offset.max(region_offset);
                    let owned_read_end = run_end.min(owned_end);
                    if owned_read_end > owned_read_start {
                        readable_bytes = readable_bytes
                            .saturating_add((owned_read_end - owned_read_start) as u64);
                    }
                    let owned_start_in_window = region_offset.saturating_sub(run_offset);
                    let owned_end_in_window = owned_end.saturating_sub(run_offset).min(bytes.len());
                    if owned_start_in_window >= owned_end_in_window {
                        continue;
                    }
                    let results = match scanner.scan(&bytes) {
                        Ok(results) => results,
                        Err(error) => {
                            timed_out |= matches!(&error, yara_x::ScanError::Timeout);
                            truncated = true;
                            process_diagnostics.push(format!(
                                "YARA scan failed in PID {} VAD at 0x{:x}: {error}",
                                process.pid, run_start
                            ));
                            break 'region;
                        }
                    };
                    for rule in results.matching_rules() {
                        for pattern in rule.patterns().include_private(true) {
                            let found = pattern.matches();
                            if found.len() == MAX_PATTERN_MATCHES_PER_CHUNK {
                                truncated = true;
                                process_diagnostics.push(format!(
                                    "YARA pattern {} in rule {} reached the per-chunk match limit",
                                    pattern.identifier(),
                                    rule.identifier()
                                ));
                            }
                            for matched in found {
                                let range = matched.range();
                                if range.start < owned_start_in_window
                                    || range.start >= owned_end_in_window
                                {
                                    continue;
                                }
                                if hit_count >= max_results {
                                    truncated = true;
                                    break 'region;
                                }
                                hits.push(WindowsVadYaraHit {
                                    rule: rule.identifier().to_string(),
                                    namespace: rule.namespace().to_string(),
                                    pattern: pattern.identifier().to_string(),
                                    virtual_address: run_start.saturating_add(range.start as u64),
                                    match_length: range.end.saturating_sub(range.start),
                                });
                                hit_count += 1;
                            }
                        }
                    }
                }
                region_offset = owned_end;
                if hit_count >= max_results || timed_out {
                    break;
                }
            }
            bytes_scanned = bytes_scanned.saturating_add(readable_bytes);
            if readable_bytes > 0 {
                scanned_vad_count += 1;
            }
            if unreadable_pages > 0 {
                process_diagnostics.push(format!(
                    "VAD 0x{:x}-0x{:x} has {unreadable_pages} unreadable pages in owned ranges; readable runs were scanned separately",
                    region.start_address, region.end_address
                ));
            }
            if hit_count >= max_results || timed_out || (truncated && remaining_bytes == 0) {
                break;
            }
        }
        let vad_scans = vad_result
            .processes
            .iter()
            .filter(|scan| scan.pid == process.pid && scan.process_image_name == process.image_name)
            .collect::<Vec<_>>();
        let vad_complete =
            !vad_scans.is_empty() && vad_scans.iter().all(|scan| scan.status == "complete");
        let session_row = session_result
            .rows
            .iter()
            .find(|row| row.pid == process.pid);
        let create_time = session_row.and_then(|row| row.process_start_time.clone());
        let session_id = session_row.and_then(|row| row.session_id);
        let thread_row = thread_result
            .process_lists
            .iter()
            .find(|row| row.process_id == process.pid);
        let active_threads = thread_row.map(|row| row.thread_count);
        if create_time.is_none() {
            process_diagnostics
                .push("process creation time is unavailable from the selected layout/PDB".into());
        }
        if session_id.is_none() {
            process_diagnostics
                .push("session ID is unavailable from the selected layout/PDB".into());
        }
        if active_threads.is_none_or(|_| thread_row.is_some_and(|row| row.status != "complete")) {
            process_diagnostics.push("active thread count is incomplete or unavailable".into());
        }
        let status = if !vad_complete || !process_diagnostics.is_empty() {
            "incomplete"
        } else {
            "complete"
        };
        diagnostics.extend(
            process_diagnostics
                .iter()
                .map(|detail| format!("PID {}: {detail}", process.pid)),
        );
        output.push(WindowsVadYaraProcess {
            pid: process.pid,
            parent_pid: process.parent_pid,
            process_image_name: process.image_name.clone(),
            create_time,
            session_id,
            active_threads,
            status,
            vad_count: process_regions.len(),
            scanned_vad_count,
            bytes_scanned,
            hits,
            diagnostic: (!process_diagnostics.is_empty()).then(|| process_diagnostics.join("; ")),
        });
    }
    let incomplete = truncated
        || vad_result.status != "found"
        || output.iter().any(|process| process.status == "incomplete");
    Ok(WindowsVadYaraResult {
        extractor: "windows-vad-yara-scan",
        status: if vad_result.status == "blocked" { "blocked" } else if incomplete { "partial" } else if hit_count > 0 { "found" } else { "not_found_after_completed_checks" },
        rule_count,
        selected_layout: Some(layout),
        pid_filter,
        processes: output,
        hit_count,
        result_limit: max_results,
        max_vad_bytes: MAX_TOTAL_BYTES,
        total_byte_limit: MAX_TOTAL_BYTES,
        chunk_overlap: overlap,
        timeout_per_chunk_ms: timeout_ms,
        timed_out,
        truncated,
        diagnostics,
        completed_checks: vec!["walked supported process VADs and translated readable pages through each process page table".into(), format!("compiled {rule_count} YARA rules and scanned {hit_count} VAD matches")],
        limitations: vec![
            "Supports Windows 7 SP1 x64, XP SP2/SP3 x86, and AMD64 layouts derived from an identity-matched kernel PDB.".into(),
            "VAD bytes are scanned in bounded chunks up to the 1 GiB image-wide limit; data beyond that bound is reported incomplete. Readable runs are scanned separately when a VAD contains unreadable pages.".into(),
            "Matches do not cross VAD boundaries; matches crossing chunks require a span within the configured overlap.".into(),
            "CreateTime is recovered through the matching PDB when available; SessionId depends on supported session layouts, and active thread counts depend on a complete PDB-derived process thread list.".into(),
            "YARA-X compatibility and image comparison with Volatility remain pending.".into(),
        ],
    })
}

fn blocked(
    rule_count: usize,
    layout: Option<&'static str>,
    pid_filter: Option<u64>,
    result_limit: usize,
    overlap: usize,
    timeout_ms: u64,
    reason: &str,
) -> WindowsVadYaraResult {
    WindowsVadYaraResult {
        extractor: "windows-vad-yara-scan", status: "blocked", rule_count, selected_layout: layout, pid_filter,
        processes: Vec::new(), hit_count: 0, result_limit, max_vad_bytes: MAX_TOTAL_BYTES,
        total_byte_limit: MAX_TOTAL_BYTES, chunk_overlap: overlap, timeout_per_chunk_ms: timeout_ms,
        timed_out: false, truncated: false, diagnostics: vec![reason.into()], completed_checks: Vec::new(),
        limitations: vec!["No VAD bytes are scanned unless a supported Windows process and page-table layout is available.".into()],
    }
}

fn read_process_region_runs(
    image: &MemoryImage,
    process: &crate::windows_processes::WindowsProcess,
    x64: bool,
    start: u64,
    length: usize,
    paging_mode: Option<crate::windows_x86_paging::WindowsX86PagingMode>,
) -> (Vec<(u64, Vec<u8>)>, usize) {
    const PAGE: usize = 4096;
    let mut runs = Vec::new();
    let mut current_start = None;
    let mut current = Vec::new();
    let mut unreadable_pages = 0usize;
    let mut offset = 0usize;
    while offset < length {
        let amount = (length - offset).min(PAGE);
        let Some(address) = start.checked_add(offset as u64) else {
            unreadable_pages += 1;
            offset += amount;
            continue;
        };
        match read_process_range(image, process, x64, address, amount, paging_mode) {
            Ok(bytes) => {
                if current_start.is_none() {
                    current_start = Some(address);
                }
                current.extend_from_slice(&bytes);
            }
            Err(_) => {
                unreadable_pages += 1;
                if let Some(run_start) = current_start.take() {
                    runs.push((run_start, std::mem::take(&mut current)));
                }
            }
        }
        offset += amount;
    }
    if let Some(run_start) = current_start {
        runs.push((run_start, current));
    }
    (runs, unreadable_pages)
}
