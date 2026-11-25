use anyhow::Result;
use serde::Serialize;
use std::collections::HashSet;

use crate::image::MemoryImage;
use crate::windows_memory_regions::{WindowsMemoryRegionResult, extract_windows_memory_regions};
use crate::windows_processes::{WindowsProcessResult, scan_windows_processes};
use crate::windows_threads::extract_windows_threads;
use crate::x86_paging::read_virtual_range_x86_64;

const MAX_RESULTS: usize = 100_000;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsSuspiciousThread {
    pub process_id: u64,
    pub process_name: String,
    pub thread_id: u64,
    pub thread_file_offset: u64,
    pub context: &'static str,
    pub start_address: u64,
    pub vad_start_address: u64,
    pub vad_end_address: u64,
    pub vad_protection: String,
    pub vad_file_name: Option<String>,
    pub reason: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsSuspiciousThreadsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub rows: Vec<WindowsSuspiciousThread>,
    pub process_count: usize,
    pub active_thread_count: usize,
    pub unreadable_thread_count: usize,
    pub vad_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

pub fn scan_windows_suspicious_threads(
    image: &MemoryImage,
    pid_filter: Option<u64>,
    max_results: usize,
) -> Result<WindowsSuspiciousThreadsResult> {
    let processes = scan_windows_processes(image, MAX_RESULTS)?;
    let regions = extract_windows_memory_regions(image, &processes, pid_filter, MAX_RESULTS)?;
    let threads = extract_windows_threads(image, &processes, MAX_RESULTS)?;
    extract_windows_suspicious_threads(
        image,
        &processes,
        &regions,
        &threads,
        pid_filter,
        max_results,
    )
}

pub fn extract_windows_suspicious_threads(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    regions: &WindowsMemoryRegionResult,
    threads: &crate::windows_threads::WindowsThreadResult,
    pid_filter: Option<u64>,
    max_results: usize,
) -> Result<WindowsSuspiciousThreadsResult> {
    let max_results = max_results.clamp(1, MAX_RESULTS);
    let Some(layout) = processes.selected_layout else {
        return Ok(empty(
            None,
            "blocked",
            max_results,
            "Windows process layout is unavailable",
        ));
    };
    if layout != "PDB-derived AMD64 EPROCESS" {
        return Ok(empty(
            Some(layout),
            "blocked",
            max_results,
            "Suspicious-thread checks require supported PDB-derived AMD64 thread lists and VAD metadata",
        ));
    }
    let Some(state_offset) = processes
        .thread_layout
        .as_ref()
        .and_then(|thread| thread.thread_state)
    else {
        return Ok(empty(
            Some(layout),
            "blocked",
            max_results,
            "matching PDB lacks a nested _KTHREAD.State offset",
        ));
    };
    let Some(system) = processes.processes.iter().find(|process| process.pid == 4) else {
        return Ok(empty(
            Some(layout),
            "blocked",
            max_results,
            "PID 4 System process page table was not recovered",
        ));
    };
    let process_by_pid = processes
        .processes
        .iter()
        .filter(|process| pid_filter.is_none_or(|pid| process.pid == pid))
        .map(|process| (process.pid, process))
        .collect::<std::collections::HashMap<_, _>>();
    let mut vads_by_process = std::collections::HashMap::new();
    for vad in &regions.regions {
        if let Some(process) = process_by_pid.get(&vad.pid)
            && process.file_offset == vad.process_object_file_offset
        {
            vads_by_process
                .entry((vad.pid, vad.process_object_file_offset))
                .or_insert_with(Vec::new)
                .push(vad);
        }
    }
    let active_threads = threads
        .threads
        .iter()
        .filter(|thread| {
            thread.active_process_thread_list_member == Some(true)
                && process_by_pid.contains_key(&thread.process_id)
        })
        .collect::<Vec<_>>();
    let mut rows = Vec::new();
    let mut checked = HashSet::new();
    let mut truncated = false;
    let mut unreadable_thread_count = 0usize;
    for thread in &active_threads {
        if thread.exit_time_filetime != 0 {
            continue;
        }
        let Some(thread_va) = thread.thread_virtual_address else {
            unreadable_thread_count += 1;
            continue;
        };
        let Some(state_address) = thread_va.checked_add(state_offset) else {
            unreadable_thread_count += 1;
            continue;
        };
        let state = read_virtual_range_x86_64(image, system.directory_table_base, state_address, 1)
            .ok()
            .and_then(|bytes| bytes.first().copied());
        let Some(state) = state else {
            unreadable_thread_count += 1;
            continue;
        };
        if state == 4 {
            continue;
        }
        let Some(process) = process_by_pid.get(&thread.process_id) else {
            continue;
        };
        let process_vads = vads_by_process
            .get(&(process.pid, process.file_offset))
            .map(Vec::as_slice)
            .unwrap_or_default();
        if process_vads.len() < 5 {
            continue;
        }
        let mut addresses = vec![(thread.start_address, "Start")];
        if let Some(address) = thread.win32_start_address {
            addresses.push((address, "Win32Start"));
        }
        for (address, context) in addresses {
            if !checked.insert((thread.process_id, thread.thread_id, address)) {
                continue;
            }
            let Some(vad) = process_vads
                .iter()
                .find(|vad| vad.start_address <= address && address <= vad.end_address)
            else {
                continue;
            };
            let reason = if vad.mapped_file_name.is_none() {
                Some("thread start address is in a non-file-backed VAD")
            } else if vad.protection != "PAGE_EXECUTE_WRITECOPY" {
                Some(
                    "thread start address is in a VAD whose protection is not PAGE_EXECUTE_WRITECOPY",
                )
            } else {
                None
            };
            let Some(reason) = reason else {
                continue;
            };
            if rows.len() == max_results {
                truncated = true;
                break;
            }
            rows.push(WindowsSuspiciousThread {
                process_id: process.pid,
                process_name: process.image_name.clone(),
                thread_id: thread.thread_id,
                thread_file_offset: thread.file_offset,
                context,
                start_address: address,
                vad_start_address: vad.start_address,
                vad_end_address: vad.end_address,
                vad_protection: vad.protection.clone(),
                vad_file_name: vad.mapped_file_name.clone(),
                reason,
            });
        }
        if truncated {
            break;
        }
    }
    rows.sort_unstable_by_key(|row| (row.process_id, row.thread_id, row.start_address));
    let truncated = truncated || processes.truncated || regions.truncated || threads.truncated;
    let complete = processes.status == "found"
        && !processes.truncated
        && regions.status == "found"
        && matches!(threads.status, "found" | "not_found_after_completed_checks")
        && threads.list_status == "complete"
        && !threads.truncated
        && unreadable_thread_count == 0
        && !truncated;
    let status = if rows.is_empty() {
        if complete {
            "not_found_after_completed_checks"
        } else {
            "incomplete"
        }
    } else if complete {
        "found"
    } else {
        "incomplete"
    };
    let diagnostics = if complete {
        Vec::new()
    } else {
        vec![format!(
            "coverage incomplete: process={}, VAD={}, thread-list={}, unreadable thread states={}",
            processes.status, regions.status, threads.list_status, unreadable_thread_count
        )]
    };
    Ok(WindowsSuspiciousThreadsResult {
        extractor: "windows-suspicious-threads", status, selected_layout: Some(layout), rows,
        process_count: process_by_pid.len(), active_thread_count: active_threads.len(), unreadable_thread_count, vad_count: regions.regions.len(),
        result_limit: max_results, truncated, diagnostics,
        completed_checks: vec!["active EPROCESS thread lists and per-process VADs were joined by PID and EPROCESS offset".into(), "non-terminated thread StartAddress and Win32StartAddress values were checked against containing VADs".into(), "non-file-backed VADs and VAD protections other than PAGE_EXECUTE_WRITECOPY were reported".into()],
        limitations: vec!["Supports matching PDB-derived AMD64 layouts only; fixed Windows 7 and XP layouts are not included.", "Different executable mappings are not compared with the process executable path; Volatility's path-mismatch check is pending.", "Threads whose start addresses fall outside recovered VADs are omitted, as are processes with fewer than five recovered VADs.", "Suspicious VAD/thread relationships are leads for review and do not by themselves prove injection or malware."],
    })
}

fn empty(
    layout: Option<&'static str>,
    status: &'static str,
    result_limit: usize,
    diagnostic: &str,
) -> WindowsSuspiciousThreadsResult {
    WindowsSuspiciousThreadsResult {
        extractor: "windows-suspicious-threads",
        status,
        selected_layout: layout,
        rows: Vec::new(),
        process_count: 0,
        active_thread_count: 0,
        unreadable_thread_count: 0,
        vad_count: 0,
        result_limit,
        truncated: false,
        diagnostics: vec![diagnostic.into()],
        completed_checks: Vec::new(),
        limitations: vec![
            "Supports matching PDB-derived AMD64 layouts only; fixed Windows 7 and XP layouts are not included.",
            "Different executable mappings are not compared with the process executable path; Volatility's path-mismatch check is pending.",
            "Threads whose start addresses fall outside recovered VADs are omitted, as are processes with fewer than five recovered VADs.",
            "Suspicious VAD/thread relationships are leads for review and do not by themselves prove injection or malware.",
        ],
    }
}
