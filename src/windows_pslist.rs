use anyhow::Result;
use serde::Serialize;
use std::collections::HashMap;
use std::path::Path;

use crate::image::MemoryImage;
use crate::windows_handles::recover_windows_handle_counts;
use crate::windows_processes::{
    WindowsProcessResult, scan_windows_processes, scan_windows_processes_with_pdb,
};
use crate::windows_sessions::recover_windows_session_ids;
use crate::windows_threads::format_filetime;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsPsListEntry {
    pub offset: Option<u64>,
    pub physical_offset: u64,
    pub pid: u64,
    pub ppid: u64,
    pub image_name: String,
    pub threads: Option<u32>,
    pub handles: Option<u64>,
    pub session_id: Option<u32>,
    pub session_id_status: &'static str,
    pub wow64: Option<bool>,
    pub create_time: Option<String>,
    pub create_time_filetime: Option<u64>,
    pub exit_time: Option<String>,
    pub exit_time_filetime: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsPsListResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub symbol_source: Option<String>,
    pub pid_filter: Vec<u64>,
    pub physical_offsets: bool,
    pub active_list_status: &'static str,
    pub active_list_count: Option<usize>,
    pub candidate_count: usize,
    pub active_process_count: usize,
    pub unknown_candidate_count: usize,
    pub process_count: usize,
    pub processes: Vec<WindowsPsListEntry>,
    pub result_limit: usize,
    pub truncated: bool,
    pub active_list_diagnostic: Option<String>,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
    #[serde(skip)]
    pub(crate) process_scan: WindowsProcessResult,
}

/// List processes verified in the supported Windows ActiveProcessLinks walk.
pub fn scan_windows_pslist(
    image: &MemoryImage,
    pids: &[u64],
    max_results: usize,
    physical_offsets: bool,
    pdb_path: Option<&Path>,
) -> Result<WindowsPsListResult> {
    let max_results = max_results.clamp(1, 100_000);
    let source = if let Some(pdb_path) = pdb_path {
        scan_windows_processes_with_pdb(image, 100_000, pdb_path)?
    } else {
        scan_windows_processes(image, 100_000)?
    };
    let (session_ids, session_diagnostics) = recover_windows_session_ids(image, &source);
    let (handle_counts, handle_diagnostics) = recover_windows_handle_counts(image, &source);
    Ok(pslist_from_processes(
        &source,
        pids,
        max_results,
        physical_offsets,
        &session_ids,
        handle_counts,
        session_diagnostics
            .into_iter()
            .chain(handle_diagnostics)
            .collect(),
    ))
}

fn pslist_from_processes(
    source: &WindowsProcessResult,
    pids: &[u64],
    max_results: usize,
    physical_offsets: bool,
    session_ids: &HashMap<u64, u32>,
    handle_counts: HashMap<u64, u64>,
    diagnostics: Vec<String>,
) -> WindowsPsListResult {
    let candidate_count = source.processes.len();
    let active_process_count = source
        .processes
        .iter()
        .filter(|process| process.active_list_member == Some(true))
        .count();
    let unknown_candidate_count = source
        .processes
        .iter()
        .filter(|process| process.active_list_member.is_none())
        .count();
    let mut processes = source
        .processes
        .iter()
        .filter(|process| process.active_list_member == Some(true))
        .filter(|process| pids.is_empty() || pids.contains(&process.pid))
        .map(|process| {
            let create_time = process
                .create_time_filetime
                .map(format_filetime)
                .filter(|time| !time.is_empty());
            WindowsPsListEntry {
                offset: if physical_offsets {
                    Some(process.physical_address)
                } else {
                    process.kernel_virtual_address
                },
                physical_offset: process.physical_address,
                pid: process.pid,
                ppid: process.parent_pid,
                image_name: process.image_name.clone(),
                threads: process.active_threads,
                handles: handle_counts.get(&process.pid).copied(),
                session_id: session_ids.get(&process.pid).copied(),
                session_id_status: if session_ids.contains_key(&process.pid) {
                    "found"
                } else {
                    "unavailable"
                },
                wow64: process.wow64,
                create_time,
                create_time_filetime: process.create_time_filetime,
                exit_time: process
                    .exit_time_filetime
                    .map(format_filetime)
                    .filter(|time| !time.is_empty()),
                exit_time_filetime: process.exit_time_filetime,
            }
        })
        .collect::<Vec<_>>();
    processes.sort_unstable_by_key(|process| process.pid);
    let truncated = source.truncated || processes.len() > max_results;
    processes.truncate(max_results);
    let status = if source.active_list_status == "unsupported" {
        "unsupported"
    } else if source.active_list_status == "blocked" {
        "blocked"
    } else if truncated || source.active_list_status != "complete" {
        "incomplete"
    } else if processes.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    let mut limitations = source
        .limitations
        .iter()
        .map(|limitation| (*limitation).to_string())
        .collect::<Vec<_>>();
    limitations.push("Only EPROCESS candidates verified as members of the active process list are returned; nonmembers and unknown candidates are omitted from the process rows.".into());
    limitations.push("Thread count, WoW64 state, and exit time are decoded from verified fixed layouts or when a matching PDB describes those EPROCESS fields. Session IDs require a readable _EPROCESS.Session pointer and _MM_SESSION_SPACE.SessionId field. Handle counts come from the cached _HANDLE_TABLE.HandleCount field and may be unavailable if the process handle table is unreadable.".into());
    if unknown_candidate_count > 0 {
        limitations.push(format!(
            "The source scan retained {unknown_candidate_count} candidate(s) with unknown active-list membership; the active-list walk did not prove a complete negative result."
        ));
    }
    if truncated {
        limitations.push(
            "The source scan or returned active-process rows reached a configured result bound."
                .into(),
        );
    }
    WindowsPsListResult {
        extractor: "windows_pslist",
        status,
        selected_layout: source.selected_layout,
        symbol_source: source.symbol_source.clone(),
        pid_filter: pids.to_vec(),
        physical_offsets,
        active_list_status: source.active_list_status,
        active_list_count: source.active_list_count,
        candidate_count,
        active_process_count,
        unknown_candidate_count,
        process_count: processes.len(),
        processes,
        result_limit: max_results,
        truncated,
        active_list_diagnostic: source.active_list_diagnostic.clone(),
        diagnostics,
        completed_checks: source
            .completed_checks
            .iter()
            .map(|check| (*check).to_string())
            .chain((!session_ids.is_empty()).then_some(
                "recovered per-process session IDs from session-space structures".to_string(),
            ))
            .collect(),
        limitations,
        process_scan: source.clone(),
    }
}
