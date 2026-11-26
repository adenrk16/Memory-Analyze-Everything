use anyhow::Result;
use serde::Serialize;
use std::collections::HashMap;
use std::path::Path;

use crate::image::MemoryImage;
use crate::windows_handles::recover_windows_handle_counts_for_candidates;
use crate::windows_pool_scan::{WindowsPoolScanResult, scan_windows_pool_from_process_result};
use crate::windows_processes::{
    WindowsProcess, scan_windows_processes, scan_windows_processes_with_pdb,
};
use crate::windows_sessions::recover_windows_session_ids_for_candidates;
use crate::windows_threads::format_filetime;

const MAX_RESULTS: usize = 100_000;
const PROCESS_POOL_TAG_HEX: [&str; 2] = ["50726fe3", "50726f63"];

#[derive(Clone, Debug, Serialize)]
pub struct WindowsPsScanEntry {
    pub offset: Option<u64>,
    pub physical_offset: Option<u64>,
    pub file_offset: u64,
    pub pid: u64,
    pub ppid: u64,
    pub image_name: String,
    pub pool_tag: String,
    pub pool_tag_hex: String,
    pub threads: Option<u32>,
    pub handles: Option<u64>,
    pub session_id: Option<u32>,
    pub file_output: String,
    pub active_list_member: Option<bool>,
    pub wow64: Option<bool>,
    pub create_time: Option<String>,
    pub exit_time: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsPsScanResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub symbol_source: Option<String>,
    pub pid_filter: Vec<u64>,
    pub physical_offsets: bool,
    pub pool_scan_status: &'static str,
    pub process_scan_status: &'static str,
    pub pool_candidate_count: usize,
    pub structurally_valid_process_count: usize,
    pub candidate_count: usize,
    pub process_count: usize,
    pub processes: Vec<WindowsPsScanEntry>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

/// Recover Windows process candidates confirmed by both a process layout and a Proc pool tag.
pub fn scan_windows_psscan(
    image: &MemoryImage,
    pids: &[u64],
    max_results: usize,
    physical_offsets: bool,
    pdb_path: Option<&Path>,
) -> Result<WindowsPsScanResult> {
    let max_results = max_results.clamp(1, MAX_RESULTS);
    let process_scan = if let Some(path) = pdb_path {
        scan_windows_processes_with_pdb(image, MAX_RESULTS, path)?
    } else {
        scan_windows_processes(image, MAX_RESULTS)?
    };
    let tags = vec!["Proc".to_string(), "Proã".to_string()];
    let pool_scan = scan_windows_pool_from_process_result(image, &tags, 1_000_000, &process_scan)?;
    Ok(build_psscan(
        image,
        &process_scan,
        &pool_scan,
        pids,
        max_results,
        physical_offsets,
    ))
}

fn build_psscan(
    image: &MemoryImage,
    process_scan: &crate::windows_processes::WindowsProcessResult,
    pool_scan: &WindowsPoolScanResult,
    pids: &[u64],
    max_results: usize,
    physical_offsets: bool,
) -> WindowsPsScanResult {
    let (handle_counts, handle_diagnostics) =
        recover_windows_handle_counts_for_candidates(image, process_scan);
    let (session_ids, session_diagnostics) =
        recover_windows_session_ids_for_candidates(image, process_scan);
    let mut pid_multiplicity = HashMap::<u64, usize>::new();
    for process in &process_scan.processes {
        *pid_multiplicity.entry(process.pid).or_default() += 1;
    }
    let pool_offsets = pool_scan
        .candidates
        .iter()
        .filter(|candidate| PROCESS_POOL_TAG_HEX.contains(&candidate.tag_hex.as_str()))
        .map(|candidate| {
            (
                candidate.object_file_offset,
                (
                    if candidate.tag_hex == "50726fe3" {
                        "Pro\\xe3".to_string()
                    } else {
                        "Proc".to_string()
                    },
                    candidate.tag_hex.clone(),
                    candidate.object_physical_address,
                ),
            )
        })
        .collect::<HashMap<_, _>>();
    let structurally_valid_process_count = process_scan.processes.len();
    let mut candidates = process_scan
        .processes
        .iter()
        .filter_map(|process| {
            pool_offsets
                .get(&process.file_offset)
                .map(|(tag, tag_hex, physical_offset)| {
                    (process, tag.as_str(), tag_hex.as_str(), *physical_offset)
                })
        })
        .filter(|(process, _, _, _)| pids.is_empty() || pids.contains(&process.pid))
        .collect::<Vec<_>>();
    candidates.sort_unstable_by_key(|(process, _, _, _)| (process.pid, process.physical_address));
    candidates.dedup_by_key(|(process, _, _, _)| process.file_offset);
    let candidate_count = candidates.len();
    let truncated = process_scan.truncated || pool_scan.truncated || candidate_count > max_results;
    let processes = candidates
        .into_iter()
        .take(max_results)
        .map(|(process, tag, tag_hex, physical_offset)| {
            entry(
                process,
                tag,
                tag_hex,
                physical_offset,
                physical_offsets,
                (pid_multiplicity.get(&process.pid) == Some(&1))
                    .then(|| handle_counts.get(&process.pid).copied())
                    .flatten(),
                (pid_multiplicity.get(&process.pid) == Some(&1))
                    .then(|| session_ids.get(&process.pid).copied())
                    .flatten(),
            )
        })
        .collect::<Vec<_>>();
    let mut diagnostics = pool_scan.diagnostics.clone();
    diagnostics.extend(handle_diagnostics);
    diagnostics.extend(session_diagnostics);
    if let Some(diagnostic) = process_scan.active_list_diagnostic.as_ref() {
        diagnostics.push(format!("Active-list cross-check: {diagnostic}"));
    }
    if truncated {
        diagnostics
            .push("A pool scan, process scan, or result bound truncated the candidate set".into());
    }
    let layout_match = pool_scan.selected_layout == process_scan.selected_layout;
    if !layout_match {
        diagnostics.push(format!(
            "Pool layout {:?} does not match EPROCESS layout {:?}",
            pool_scan.selected_layout, process_scan.selected_layout
        ));
    }
    let status = if !layout_match
        || pool_scan.status == "blocked"
        || process_scan.status == "blocked"
    {
        "unsupported"
    } else if truncated || pool_scan.status == "incomplete" || process_scan.status == "incomplete" {
        "incomplete"
    } else if processes.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    let mut limitations = process_scan
        .limitations
        .iter()
        .map(|limitation| (*limitation).to_string())
        .chain(
            pool_scan
                .limitations
                .iter()
                .map(|limitation| (*limitation).to_string()),
        )
        .collect::<Vec<_>>();
    limitations.push("Candidates must match both a recognized EPROCESS pool tag and MAE's fixed-layout EPROCESS field checks. Pool tags are not proof that a process was executing; stale and freed allocations may remain.".into());
    limitations.push("Windows 7 SP1 x64 and XP SP2/SP3 x86 pool headers are supported. PDB-derived pool headers and modern Windows pool layouts remain unsupported.".into());
    if truncated {
        limitations
            .push("The source scan or returned rows reached a configured result bound.".into());
    }
    let mut completed_checks = vec![
        "scanned for the Volatility EPROCESS pool tags Pro\\xe3 and Proc".into(),
        "intersected pool-tag object addresses with structurally validated EPROCESS candidates"
            .into(),
    ];
    completed_checks.extend(
        process_scan
            .completed_checks
            .iter()
            .map(|check| (*check).to_string()),
    );
    WindowsPsScanResult {
        extractor: "windows_psscan",
        status,
        selected_layout: process_scan.selected_layout,
        symbol_source: process_scan.symbol_source.clone(),
        pid_filter: pids.to_vec(),
        physical_offsets,
        pool_scan_status: pool_scan.status,
        process_scan_status: process_scan.status,
        pool_candidate_count: pool_scan.accepted_candidates,
        structurally_valid_process_count,
        candidate_count,
        process_count: processes.len(),
        processes,
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks,
        limitations,
    }
}

fn entry(
    process: &WindowsProcess,
    tag: &str,
    tag_hex: &str,
    physical_offset: Option<u64>,
    physical_offsets: bool,
    handles: Option<u64>,
    session_id: Option<u32>,
) -> WindowsPsScanEntry {
    let create_time = process
        .create_time_filetime
        .map(format_filetime)
        .filter(|time| !time.is_empty());
    WindowsPsScanEntry {
        offset: if physical_offsets {
            physical_offset
        } else {
            process.kernel_virtual_address.or(physical_offset)
        },
        physical_offset,
        file_offset: process.file_offset,
        pid: process.pid,
        ppid: process.parent_pid,
        image_name: process.image_name.clone(),
        pool_tag: tag.to_string(),
        pool_tag_hex: tag_hex.to_string(),
        threads: process.active_threads,
        handles,
        session_id,
        file_output: "Disabled".into(),
        active_list_member: process.active_list_member,
        wow64: process.wow64,
        create_time,
        exit_time: process
            .exit_time_filetime
            .map(format_filetime)
            .filter(|time| !time.is_empty()),
    }
}
