use anyhow::Result;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::windows_processes::{WindowsProcessResult, scan_windows_processes};
use crate::windows_threads::extract_windows_threads;
use crate::x86_paging::read_virtual_range_x86_64;

const MAX_RESULTS: usize = 100_000;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsSuspendedThread {
    pub process_id: u64,
    pub process_name: String,
    pub thread_id: u64,
    pub thread_file_offset: u64,
    pub thread_virtual_address: u64,
    pub suspend_count: u8,
    pub thread_state: u8,
    pub start_address: u64,
    pub win32_start_address: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsSuspendedThreadsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub threads: Vec<WindowsSuspendedThread>,
    pub source_thread_count: usize,
    pub unreadable_thread_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

pub fn scan_windows_suspended_threads(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsSuspendedThreadsResult> {
    let processes = scan_windows_processes(image, MAX_RESULTS)?;
    extract_windows_suspended_threads(image, &processes, max_results)
}

pub fn extract_windows_suspended_threads(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    max_results: usize,
) -> Result<WindowsSuspendedThreadsResult> {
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
            "Suspended-thread state requires matching AMD64 PDB offsets for _ETHREAD.Tcb.SuspendCount and _KTHREAD.State",
        ));
    }
    let Some(thread_layout) = processes.thread_layout.as_ref() else {
        return Ok(empty(
            Some(layout),
            "blocked",
            max_results,
            "matching PDB did not provide an ETHREAD layout",
        ));
    };
    let (Some(suspend_offset), Some(state_offset)) =
        (thread_layout.suspend_count, thread_layout.thread_state)
    else {
        return Ok(empty(
            Some(layout),
            "blocked",
            max_results,
            "matching PDB lacks nested _KTHREAD.SuspendCount or State offsets",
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
    let source = extract_windows_threads(image, processes, MAX_RESULTS)?;
    let mut rows = Vec::new();
    let mut unreadable = 0usize;
    let mut truncated = false;
    for thread in &source.threads {
        let Some(address) = thread.thread_virtual_address else {
            unreadable += 1;
            continue;
        };
        let Some(suspend_count) =
            read_thread_byte(image, system.directory_table_base, address, suspend_offset)
        else {
            unreadable += 1;
            continue;
        };
        let Some(state) =
            read_thread_byte(image, system.directory_table_base, address, state_offset)
        else {
            unreadable += 1;
            continue;
        };
        if suspend_count == 0 || state == 4 {
            continue;
        }
        if rows.len() == max_results {
            truncated = true;
            break;
        }
        let process_name = processes
            .processes
            .iter()
            .find(|process| process.pid == thread.process_id)
            .map(|process| process.image_name.clone())
            .unwrap_or_else(|| "<unknown>".into());
        rows.push(WindowsSuspendedThread {
            process_id: thread.process_id,
            process_name,
            thread_id: thread.thread_id,
            thread_file_offset: thread.file_offset,
            thread_virtual_address: address,
            suspend_count,
            thread_state: state,
            start_address: thread.start_address,
            win32_start_address: thread.win32_start_address,
        });
    }
    rows.sort_unstable_by_key(|thread| (thread.process_id, thread.thread_id));
    let complete = matches!(source.status, "found" | "not_found_after_completed_checks")
        && source.list_status == "complete"
        && unreadable == 0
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
    let mut diagnostics = Vec::new();
    if unreadable > 0 {
        diagnostics.push(format!(
            "{unreadable} thread state records could not be read through PID 4 page tables"
        ));
    }
    if truncated {
        diagnostics.push("result limit reached".into());
    }
    if source.status != "found" || source.list_status != "complete" {
        diagnostics.push(format!(
            "underlying thread scan status is {} with list status {}",
            source.status, source.list_status
        ));
    }
    Ok(WindowsSuspendedThreadsResult {
        extractor: "windows-suspended-threads", status, selected_layout: Some(layout),
        threads: rows, source_thread_count: source.threads.len(), unreadable_thread_count: unreadable,
        result_limit: max_results, truncated, diagnostics,
        completed_checks: vec!["matching PDB _ETHREAD and nested _KTHREAD offsets were used".into(), "threads with SuspendCount greater than zero and state other than Terminated were selected".into()],
        limitations: vec!["Supports matching AMD64 PDB layouts only; fixed Windows 7 and XP layouts are not included.", "Volatility module and symbol attribution for thread start addresses is not included; WorkFoldersShell.dll false-positive filtering is unavailable.", "A suspended thread is a triage lead, not proof of malicious activity."],
    })
}

fn read_thread_byte(image: &MemoryImage, dtb: u64, thread: u64, offset: u64) -> Option<u8> {
    let address = thread.checked_add(offset)?;
    read_virtual_range_x86_64(image, dtb, address, 1)
        .ok()?
        .first()
        .copied()
}

fn empty(
    layout: Option<&'static str>,
    status: &'static str,
    result_limit: usize,
    diagnostic: &str,
) -> WindowsSuspendedThreadsResult {
    WindowsSuspendedThreadsResult {
        extractor: "windows-suspended-threads",
        status,
        selected_layout: layout,
        threads: Vec::new(),
        source_thread_count: 0,
        unreadable_thread_count: 0,
        result_limit,
        truncated: false,
        diagnostics: vec![diagnostic.into()],
        completed_checks: Vec::new(),
        limitations: vec![
            "Supports matching AMD64 PDB layouts only; fixed Windows 7 and XP layouts are not included.",
            "Volatility module and symbol attribution for thread start addresses is not included; WorkFoldersShell.dll false-positive filtering is unavailable.",
            "A suspended thread is a triage lead, not proof of malicious activity.",
        ],
    }
}
