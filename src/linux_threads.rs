use anyhow::Result;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::linux_processes::{LinuxProcessResult, LinuxTask, scan_linux_processes_with_threads};

const PF_KTHREAD: u32 = 0x0020_0000;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxThreadEntry {
    pub process_file_offset: u64,
    pub process_physical_address: Option<u64>,
    pub process_kernel_virtual_address: Option<u64>,
    pub process_name: String,
    pub tgid: u32,
    pub thread_file_offset: u64,
    pub thread_physical_address: Option<u64>,
    pub thread_kernel_virtual_address: Option<u64>,
    pub thread_pid: u32,
    pub thread_name: String,
    pub thread_classification: Option<&'static str>,
    pub addr_limit: Option<u64>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub euid: Option<u32>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxThreadsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub entries: Vec<LinuxThreadEntry>,
    pub process_count: usize,
    pub thread_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub thread_list_status: &'static str,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Return Volatility 2-style process/thread rows from verified Linux task lists.
pub fn scan_linux_threads(image: &MemoryImage, max_results: usize) -> Result<LinuxThreadsResult> {
    let max_results = max_results.clamp(1, 100_000);
    let processes = scan_linux_processes_with_threads(image, max_results)?;
    Ok(threads_from_processes(image, &processes, max_results))
}

fn threads_from_processes(
    image: &MemoryImage,
    processes: &LinuxProcessResult,
    max_results: usize,
) -> LinuxThreadsResult {
    let addr_limit_supported = processes
        .kernel_release
        .as_deref()
        .is_some_and(legacy_addr_limit_supported);
    let leaders = processes
        .tasks
        .iter()
        .filter(|task| task.pid == task.tgid && task.active_list_member == Some(true))
        .collect::<Vec<_>>();
    let mut entries = Vec::new();
    let mut diagnostics = Vec::new();
    let mut truncated = processes.truncated;
    let mut result_limit_reached = false;
    for leader in &leaders {
        let mut group = processes
            .tasks
            .iter()
            .filter(|task| {
                task.tgid == leader.pid
                    && (task.pid == leader.pid || task.thread_group_member == Some(true))
            })
            .collect::<Vec<_>>();
        group.sort_unstable_by_key(|task| (task.pid != leader.pid, task.pid, task.file_offset));
        for thread in group {
            if entries.len() >= max_results {
                truncated = true;
                result_limit_reached = true;
                break;
            }
            entries.push(thread_entry(image, leader, thread, addr_limit_supported));
        }
        if result_limit_reached {
            break;
        }
    }
    if processes.thread_list_status != "complete" {
        diagnostics.push(format!(
            "verified user-thread enumeration is {}: {}",
            processes.thread_list_status,
            processes
                .thread_list_diagnostic
                .as_deref()
                .unwrap_or("no thread-list diagnostic was recorded")
        ));
    }
    if processes.active_list_status != "complete" {
        diagnostics.push(format!(
            "verified process enumeration is {}: {}",
            processes.active_list_status,
            processes
                .active_list_diagnostic
                .as_deref()
                .unwrap_or("no active-list diagnostic was recorded")
        ));
    }
    let missing_addr_limits = entries
        .iter()
        .filter(|entry| entry.addr_limit.is_none())
        .count();
    if addr_limit_supported && missing_addr_limits > 0 {
        diagnostics.push(
            format!(
                "thread_info.addr_limit could not be read for {missing_addr_limits} of {} rows; mapped physical thread offsets are required",
                entries.len()
            ),
        );
    } else if !addr_limit_supported && !entries.is_empty() {
        diagnostics.push(
            "thread_info.addr_limit is unavailable for this kernel release; the field was removed from newer Linux layouts or the release could not be parsed".into(),
        );
    }
    if result_limit_reached {
        diagnostics.push(format!(
            "thread rows reached the {max_results}-entry result limit"
        ));
    }
    let status = if truncated || !diagnostics.is_empty() || processes.status != "found" {
        "incomplete"
    } else if entries.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    LinuxThreadsResult {
        extractor: "linux_threads",
        status,
        kernel_release: processes.kernel_release.clone(),
        profile_source: processes.profile_source.clone(),
        process_count: leaders.len(),
        thread_count: entries.len(),
        result_limit: max_results,
        truncated,
        thread_list_status: processes.thread_list_status,
        entries,
        diagnostics,
        completed_checks: vec![
            "active process leaders were selected only after validated init_task.tasks membership"
                .into(),
            "rows combine validated active leaders and members recovered from profile-described thread-group lists".into(),
            "leader credentials and process identity were attached to each recovered thread row"
                .into(),
        ],
        limitations: vec![
            "Requires an exact-release Linux profile and a readable active task list; incomplete thread-group walks retain reachable rows and diagnostics.",
            "thread_info.addr_limit is read at the Volatility 2 legacy offset (+8) only for kernels earlier than 5.10 and requires mapped physical task offsets.",
            "Active kernel-thread leaders are included when found in the task list; kernel-thread-group traversal and image comparison remain pending.",
            "Image comparison with Volatility 2 linux_threads remains pending.",
        ],
    }
}

fn thread_entry(
    image: &MemoryImage,
    leader: &LinuxTask,
    thread: &LinuxTask,
    addr_limit_supported: bool,
) -> LinuxThreadEntry {
    let credentials = leader.credentials.as_ref();
    LinuxThreadEntry {
        process_file_offset: leader.file_offset,
        process_physical_address: leader.physical_address,
        process_kernel_virtual_address: leader.kernel_virtual_address,
        process_name: leader.comm.clone(),
        tgid: leader.tgid,
        thread_file_offset: thread.file_offset,
        thread_physical_address: thread.physical_address,
        thread_kernel_virtual_address: thread.kernel_virtual_address,
        thread_pid: thread.pid,
        thread_name: thread.comm.clone(),
        thread_classification: thread.flags.map(|flags| {
            if flags & PF_KTHREAD != 0 {
                "kernel_thread"
            } else if thread.pid == thread.tgid {
                "process_leader"
            } else {
                "user_thread"
            }
        }),
        addr_limit: addr_limit_supported
            .then(|| read_legacy_addr_limit(image, thread))
            .flatten(),
        uid: credentials.and_then(|cred| cred.uid),
        gid: credentials.and_then(|cred| cred.gid),
        euid: credentials.and_then(|cred| cred.euid),
    }
}

fn legacy_addr_limit_supported(release: &str) -> bool {
    let mut components = release.split('.');
    let (Some(major), Some(minor)) = (components.next(), components.next()) else {
        return false;
    };
    let (Ok(major), Ok(minor)) = (major.parse::<u32>(), minor.parse::<u32>()) else {
        return false;
    };
    major < 5 || (major == 5 && minor < 10)
}

fn read_legacy_addr_limit(image: &MemoryImage, thread: &LinuxTask) -> Option<u64> {
    let physical = thread.physical_address?.checked_add(8)?;
    let pointer_width = if thread.kernel_virtual_address? > u32::MAX as u64 {
        8
    } else {
        4
    };
    let bytes = image.read_physical_range(physical, pointer_width).ok()?;
    match pointer_width {
        4 => Some(u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?) as u64),
        8 => Some(u64::from_le_bytes(bytes.get(..8)?.try_into().ok()?)),
        _ => None,
    }
}
