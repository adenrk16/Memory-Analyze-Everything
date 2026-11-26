use anyhow::Result;
use serde::Serialize;
use std::collections::HashMap;

use crate::image::MemoryImage;
use crate::linux_process_memory::infer_direct_map_base;
use crate::linux_processes::{LinuxTask, scan_linux_processes};

const EXIT_STATES: [u32; 4] = [0x00, 0x10, 0x20, 0x30];

#[derive(Clone, Debug, Serialize)]
pub struct LinuxPsScanEntry {
    pub offset: Option<u64>,
    pub file_offset: u64,
    pub pid: u32,
    pub tid: u32,
    pub ppid: Option<u32>,
    pub comm: String,
    pub exit_state: String,
    pub exit_state_value: u32,
    pub active_list_member: Option<bool>,
    pub thread_group_member: Option<bool>,
    pub validation: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxPsScanResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub pid_filter: Vec<u32>,
    pub candidate_count: usize,
    pub task_count: usize,
    pub tasks: Vec<LinuxPsScanEntry>,
    pub active_list_status: &'static str,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

/// Present physically scanned Linux task candidates in Volatility PsScan form.
pub fn scan_linux_psscan(
    image: &MemoryImage,
    pids: &[u32],
    max_results: usize,
) -> Result<LinuxPsScanResult> {
    let source = scan_linux_processes(image, 100_000)?;
    Ok(psscan_from_tasks(&source, pids, max_results))
}

fn psscan_from_tasks(
    source: &crate::linux_processes::LinuxProcessResult,
    pids: &[u32],
    max_results: usize,
) -> LinuxPsScanResult {
    let max_results = max_results.clamp(1, 100_000);
    let parent_map = candidate_virtual_pids(&source.tasks);
    let mut candidates = source
        .tasks
        .iter()
        .filter_map(|task| {
            let exit_state = task
                .exit_state
                .filter(|state| EXIT_STATES.contains(state))?;
            (task.pid > 0 && task.pid < 65_535).then_some((task, exit_state))
        })
        .filter(|(task, _)| {
            pids.is_empty() || pids.contains(&task.pid) || pids.contains(&task.tgid)
        })
        .collect::<Vec<_>>();
    candidates.sort_unstable_by_key(|(task, _)| (task.tgid, task.pid, task.file_offset));
    let candidate_count = candidates.len();
    let truncated = source.truncated || candidate_count > max_results;
    let tasks = candidates
        .into_iter()
        .take(max_results)
        .map(|(task, exit_state)| LinuxPsScanEntry {
            offset: task.physical_address,
            file_offset: task.file_offset,
            pid: task.tgid,
            tid: task.pid,
            ppid: task
                .parent_pid
                .or_else(|| parent_map.get(&task.real_parent_pointer).copied()),
            comm: task.comm.clone(),
            exit_state: exit_state_name(exit_state).into(),
            exit_state_value: exit_state,
            active_list_member: task.active_list_member,
            thread_group_member: task.thread_group_member,
            validation: task.validation,
        })
        .collect::<Vec<_>>();
    let has_exit_state = source.tasks.iter().any(|task| task.exit_state.is_some());
    let mut limitations = source
        .limitations
        .iter()
        .map(|message| (*message).to_string())
        .collect::<Vec<_>>();
    if !has_exit_state {
        limitations.push(
            "The exact profile did not expose task_struct.exit_state; Volatility-compatible exit-state filtering is unavailable.".into(),
        );
    }
    if source.active_list_status != "complete" {
        limitations.push(format!(
            "active-list comparison status is {}; scanned candidates are retained with unknown membership where appropriate",
            source.active_list_status
        ));
    }
    if truncated {
        limitations.push(
            "The physical candidate scan or returned rows reached a configured result bound."
                .into(),
        );
    }
    let status = if !has_exit_state {
        "unsupported"
    } else if truncated {
        "incomplete"
    } else {
        "partial"
    };
    LinuxPsScanResult {
        extractor: "linux_psscan",
        status,
        kernel_release: source.kernel_release.clone(),
        profile_source: source.profile_source.clone(),
        pid_filter: pids.to_vec(),
        candidate_count,
        task_count: tasks.len(),
        tasks,
        active_list_status: source.active_list_status,
        result_limit: max_results,
        truncated,
        completed_checks: vec![
            "scanned aligned physical task_struct candidates using exact profile offsets".into(),
            "retained only PIDs in Volatility PsScan's 1..65534 range and exit_state values 0, 16, 32, or 48".into(),
            "reported each candidate's independent active-list evidence when available".into(),
        ],
        limitations,
    }
}

fn candidate_virtual_pids(tasks: &[LinuxTask]) -> HashMap<u64, u32> {
    let direct_map = infer_direct_map_base(tasks);
    let mut candidates = HashMap::<u64, Option<u32>>::new();
    for task in tasks {
        let address = task
            .kernel_virtual_address
            .or_else(|| direct_map?.checked_add(task.physical_address?));
        let Some(address) = address else {
            continue;
        };
        candidates
            .entry(address)
            .and_modify(|pid| {
                if *pid != Some(task.tgid) {
                    *pid = None;
                }
            })
            .or_insert(Some(task.tgid));
    }
    candidates
        .into_iter()
        .filter_map(|(address, pid)| pid.map(|pid| (address, pid)))
        .collect()
}

fn exit_state_name(value: u32) -> &'static str {
    match value {
        0x00 => "TASK_RUNNING",
        0x10 => "EXIT_DEAD",
        0x20 => "EXIT_ZOMBIE",
        0x30 => "EXIT_TRACE",
        _ => "UNKNOWN",
    }
}
