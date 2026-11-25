use anyhow::Result;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::windows_kernel_modules::{WindowsKernelModuleResult, extract_windows_kernel_modules};
use crate::windows_processes::{WindowsProcessResult, scan_windows_processes};
use crate::windows_threads::{WindowsThreadResult, extract_windows_threads};

const MAX_RESULTS: usize = 100_000;
const WINDOWS_7_X64: &str = "Windows 6.1.7601 x64";
const WINDOWS_XP_SP3_X86: &str = "Windows XP SP3 x86";

#[derive(Clone, Debug, Serialize)]
pub struct WindowsOrphanKernelThread {
    pub thread_file_offset: u64,
    pub pool_header_file_offset: Option<u64>,
    pub process_id: u64,
    pub parent_process_id: Option<u64>,
    pub process_name: Option<String>,
    pub thread_id: u64,
    pub start_address: u64,
    pub exit_time_filetime: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsOrphanKernelThreadsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub rows: Vec<WindowsOrphanKernelThread>,
    pub scanned_thread_candidates: usize,
    pub kernel_thread_candidates: usize,
    pub loaded_module_count: usize,
    pub kernel_space_start: Option<u64>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Report pool-scanned kernel threads whose start address is outside loaded modules.
pub fn scan_windows_orphan_kernel_threads(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsOrphanKernelThreadsResult> {
    let processes = scan_windows_processes(image, MAX_RESULTS)?;
    let threads = extract_windows_threads(image, &processes, MAX_RESULTS)?;
    let modules = extract_windows_kernel_modules(image, &processes, MAX_RESULTS)?;
    extract_windows_orphan_kernel_threads(&processes, &threads, &modules, max_results)
}

pub fn extract_windows_orphan_kernel_threads(
    processes: &WindowsProcessResult,
    threads: &WindowsThreadResult,
    modules: &WindowsKernelModuleResult,
    max_results: usize,
) -> Result<WindowsOrphanKernelThreadsResult> {
    let max_results = max_results.clamp(1, MAX_RESULTS);
    let layout = processes.selected_layout;
    let kernel_space_start = match layout {
        Some(WINDOWS_7_X64) => 0xffff_8000_0000_0000,
        Some(WINDOWS_XP_SP3_X86) => 0x8000_0000,
        Some("PDB-derived AMD64 EPROCESS") => {
            return Ok(empty(
                layout,
                max_results,
                "PDB-backed thread lists do not include the pool scan required to identify orphan kernel threads",
            ));
        }
        Some(_) => {
            return Ok(empty(
                layout,
                max_results,
                "orphan kernel-thread analysis currently supports Windows 7 SP1 x64 and XP SP3 x86 pool layouts",
            ));
        }
        None => {
            return Ok(empty(
                None,
                max_results,
                "Windows process layout is unavailable",
            ));
        }
    };
    if threads.selected_layout != layout || modules.selected_layout != layout {
        return Ok(empty(
            layout,
            max_results,
            "thread and loaded-module scans did not select the same Windows layout",
        ));
    }
    let process_by_pid = processes
        .processes
        .iter()
        .map(|process| (process.pid, process))
        .collect::<std::collections::HashMap<_, _>>();
    let kernel_candidates = threads
        .threads
        .iter()
        .filter(|thread| {
            thread.exit_time_filetime == 0
                && thread.start_address >= kernel_space_start
                && process_by_pid
                    .get(&thread.process_id)
                    .is_some_and(|process| process.pid == 4 || process.parent_pid == 4)
        })
        .collect::<Vec<_>>();
    let mut rows = Vec::new();
    let mut truncated = false;
    for thread in &kernel_candidates {
        let mapped = modules.modules.iter().any(|module| {
            let end = module
                .dll_base
                .saturating_add(u64::from(module.size_of_image));
            thread.start_address >= module.dll_base && thread.start_address < end
        });
        if mapped {
            continue;
        }
        if rows.len() == max_results {
            truncated = true;
            break;
        }
        let owner = process_by_pid.get(&thread.process_id);
        rows.push(WindowsOrphanKernelThread {
            thread_file_offset: thread.file_offset,
            pool_header_file_offset: thread.pool_header_file_offset,
            process_id: thread.process_id,
            parent_process_id: owner.map(|process| process.parent_pid),
            process_name: owner.map(|process| process.image_name.clone()),
            thread_id: thread.thread_id,
            start_address: thread.start_address,
            exit_time_filetime: thread.exit_time_filetime,
        });
    }
    rows.sort_unstable_by_key(|thread| {
        (
            thread.process_id,
            thread.thread_id,
            thread.thread_file_offset,
        )
    });
    let truncated = truncated || processes.truncated || threads.truncated || modules.truncated;
    let complete = processes.status == "found"
        && !processes.truncated
        && matches!(threads.status, "found" | "not_found_after_completed_checks")
        && threads.status != "incomplete"
        && matches!(modules.status, "found" | "not_found_after_completed_checks")
        && modules.list_status == "complete"
        && !truncated;
    let status = if complete {
        if rows.is_empty() {
            "not_found_after_completed_checks"
        } else {
            "found"
        }
    } else {
        "incomplete"
    };
    let diagnostics = if complete {
        Vec::new()
    } else {
        vec![format!(
            "coverage incomplete: process={}, threads={}, loaded-modules={} (module-list={})",
            processes.status, threads.status, modules.status, modules.list_status
        )]
    };
    Ok(WindowsOrphanKernelThreadsResult {
        extractor: "windows-orphan-kernel-threads",
        status,
        selected_layout: layout,
        rows,
        scanned_thread_candidates: threads.threads.len(),
        kernel_thread_candidates: kernel_candidates.len(),
        loaded_module_count: modules.modules.len(),
        kernel_space_start: Some(kernel_space_start),
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks: vec![
            "pool-scanned thread candidates were filtered to non-terminated threads owned by PID 4 or an active child process".into(),
            format!("kernel start addresses at or above {kernel_space_start:#x} were checked against loaded module ranges"),
            "threads with no matching loaded kernel module were reported".into(),
        ],
        limitations: vec![
            "Supports Windows 7 SP1 x64 and XP SP3 x86 pool layouts only; matching PDB layouts do not yet have a pool thread scan.",
            "Threads whose owning process is absent from the recovered active process list are skipped; user-mode ownership, thread state, and module-symbol attribution are not resolved.",
            "Pool candidates may be stale or freed; an unmapped start address is a triage lead and does not prove a hidden driver or malicious thread.",
        ],
    })
}

fn empty(
    layout: Option<&'static str>,
    result_limit: usize,
    diagnostic: &str,
) -> WindowsOrphanKernelThreadsResult {
    WindowsOrphanKernelThreadsResult {
        extractor: "windows-orphan-kernel-threads",
        status: "blocked",
        selected_layout: layout,
        rows: Vec::new(),
        scanned_thread_candidates: 0,
        kernel_thread_candidates: 0,
        loaded_module_count: 0,
        kernel_space_start: None,
        result_limit,
        truncated: false,
        diagnostics: vec![diagnostic.into()],
        completed_checks: Vec::new(),
        limitations: vec![
            "Supports Windows 7 SP1 x64 and XP SP3 x86 pool layouts only; matching PDB layouts do not yet have a pool thread scan.",
            "Threads whose owning process is absent from the recovered active process list are skipped; user-mode ownership, thread state, and module-symbol attribution are not resolved.",
            "Pool candidates may be stale or freed; an unmapped start address is a triage lead and does not prove a hidden driver or malicious thread.",
        ],
    }
}
