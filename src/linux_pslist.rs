use anyhow::Result;
use serde::Serialize;
use std::path::Path;

use crate::image::MemoryImage;
use crate::linux_boottime::{format_unix_nanoseconds, scan_linux_boottime_with_tasks};
use crate::linux_memory_regions::{LinuxLibraryDumpResult, scan_linux_procdump_for_pids};
use crate::linux_process_memory::recover_linux_page_table_roots;
use crate::linux_processes::{
    LinuxProcessResult, LinuxTask, scan_linux_processes, scan_linux_processes_with_threads,
};

const PF_KTHREAD: u32 = 0x0020_0000;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxPsListEntry {
    pub offset: Option<u64>,
    pub file_offset: u64,
    pub physical_address: Option<u64>,
    pub dtb: Option<u64>,
    pub pid: u32,
    pub tid: u32,
    pub ppid: Option<u32>,
    pub comm: String,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub euid: Option<u32>,
    pub egid: Option<u32>,
    pub creation_time: Option<String>,
    pub active_list_member: bool,
    pub thread_group_member: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxPsListResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub active_list_status: &'static str,
    pub thread_list_status: &'static str,
    pub thread_list_diagnostic: Option<String>,
    pub pid_filter: Vec<u32>,
    pub include_threads: bool,
    pub decorate_comm: bool,
    pub candidate_count: usize,
    pub task_count: usize,
    pub tasks: Vec<LinuxPsListEntry>,
    pub executable_dump: Option<LinuxLibraryDumpResult>,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

/// Render the active Linux task list with Volatility-style PID/TID fields.
pub fn scan_linux_pslist(
    image: &MemoryImage,
    pids: &[u32],
    include_threads: bool,
    decorate_comm: bool,
    max_results: usize,
) -> Result<LinuxPsListResult> {
    scan_linux_pslist_with_dump(
        image,
        pids,
        include_threads,
        decorate_comm,
        max_results,
        false,
        None,
    )
}

/// Render the active Linux task list and optionally rebuild the selected executables.
pub fn scan_linux_pslist_with_dump(
    image: &MemoryImage,
    pids: &[u32],
    include_threads: bool,
    decorate_comm: bool,
    max_results: usize,
    dump_executables: bool,
    output_directory: Option<&Path>,
) -> Result<LinuxPsListResult> {
    let source = if include_threads {
        scan_linux_processes_with_threads(image, 100_000)?
    } else {
        scan_linux_processes(image, 100_000)?
    };
    let boot_time = scan_linux_boottime_with_tasks(image, &source)?
        .boot_time_unix_nanoseconds
        .map(|timestamp| timestamp.div_euclid(1_000_000_000) * 1_000_000_000);
    let executable_dump = if dump_executables {
        let output_directory = output_directory.ok_or_else(|| {
            anyhow::anyhow!(
                "an existing output directory is required when executable dumping is enabled"
            )
        })?;
        let dump_pids = source
            .tasks
            .iter()
            .filter(|task| task.active_list_member == Some(true) && task.pid == task.tgid)
            .filter(|task| pids.is_empty() || pids.contains(&task.pid))
            .map(|task| task.pid)
            .take(max_results.clamp(1, 100_000))
            .collect::<Vec<_>>();
        Some(scan_linux_procdump_for_pids(
            image,
            output_directory,
            &dump_pids,
            max_results,
        )?)
    } else {
        None
    };
    let page_table_roots = recover_linux_page_table_roots(image, &source, pids, include_threads)?;
    Ok(pslist_from_tasks(
        &source,
        boot_time,
        pids,
        include_threads,
        decorate_comm,
        max_results,
        executable_dump,
        page_table_roots,
    ))
}

fn pslist_from_tasks(
    source: &LinuxProcessResult,
    boot_time_unix_nanoseconds: Option<i64>,
    pids: &[u32],
    include_threads: bool,
    decorate_comm: bool,
    max_results: usize,
    executable_dump: Option<LinuxLibraryDumpResult>,
    page_table_roots: crate::linux_process_memory::LinuxPageTableRoots,
) -> LinuxPsListResult {
    let max_results = max_results.clamp(1, 100_000);
    let active_leaders = source
        .tasks
        .iter()
        .filter(|task| task.active_list_member == Some(true) && task.pid == task.tgid)
        .collect::<Vec<_>>();
    let selected_leaders = active_leaders
        .iter()
        .filter(|task| pids.is_empty() || pids.contains(&task.pid))
        .map(|task| task.pid)
        .collect::<Vec<_>>();
    let selected = source
        .tasks
        .iter()
        .filter(|task| {
            if task.pid == task.tgid {
                task.active_list_member == Some(true) && selected_leaders.contains(&task.pid)
            } else {
                include_threads
                    && task.thread_group_member == Some(true)
                    && task.flags.is_some_and(|flags| flags & PF_KTHREAD == 0)
                    && selected_leaders.contains(&task.tgid)
            }
        })
        .collect::<Vec<_>>();
    let candidate_count = selected.len();
    let mut truncated = source.truncated || candidate_count > max_results;
    let mut tasks = selected
        .into_iter()
        .take(max_results)
        .map(|task| {
            task_entry(
                task,
                decorate_comm,
                boot_time_unix_nanoseconds,
                page_table_roots
                    .roots_by_file_offset
                    .get(&task.file_offset)
                    .copied(),
            )
        })
        .collect::<Vec<_>>();
    if tasks.len() < candidate_count {
        truncated = true;
    }
    let missing_flags = source
        .tasks
        .iter()
        .filter(|task| {
            (task.active_list_member == Some(true) || task.thread_group_member == Some(true))
                && task.flags.is_none()
        })
        .count();
    let mut limitations = source
        .limitations
        .iter()
        .map(|message| (*message).to_string())
        .collect::<Vec<_>>();
    limitations.extend(page_table_roots.diagnostics.iter().cloned());
    let missing_dtbs = tasks.iter().filter(|task| task.dtb.is_none()).count();
    if missing_dtbs > 0 {
        limitations.push(format!(
            "Volatility's DTB field could not be recovered for {missing_dtbs} returned rows; kernel threads have no user page-table root"
        ));
    }
    let missing_start_times = source
        .tasks
        .iter()
        .filter(|task| {
            (task.active_list_member == Some(true) || task.thread_group_member == Some(true))
                && task.start_time_ns.is_none()
        })
        .count();
    if boot_time_unix_nanoseconds.is_none() {
        limitations.push(
            "Volatility's creation-time column needs a recoverable root boot time; creation_time remains null when timekeeper evidence is unavailable.".into(),
        );
    }
    if missing_start_times > 0 {
        limitations.push(format!(
            "task_struct.start_boottime, real_start_time, or start_time as an eight-byte nanosecond value was unavailable for {missing_start_times} active tasks; their creation_time remains null"
        ));
    }
    if executable_dump.is_none() {
        limitations.push(
            "Volatility's --dump executable extraction was not requested; pass --dump with an existing output directory to enable it.".into(),
        );
    } else if let Some(dump) = executable_dump.as_ref() {
        limitations.extend(dump.diagnostics.iter().cloned());
    }
    if include_threads && missing_flags > 0 {
        limitations.push(format!(
            "task_struct.flags was unavailable for {missing_flags} active tasks; user-thread rows could not be classified completely"
        ));
    }
    if include_threads && source.thread_list_status != "complete" {
        limitations.push(format!(
            "user-thread enumeration is {}: {}",
            source.thread_list_status,
            source
                .thread_list_diagnostic
                .as_deref()
                .unwrap_or("no diagnostic available")
        ));
    }
    if source.active_list_status != "complete" {
        limitations.push(format!(
            "active-task traversal is {}; only individually verified active entries are included",
            source.active_list_status
        ));
    }
    if truncated {
        limitations.push(
            "The active-task scan or returned rows reached a configured result bound.".into(),
        );
    }
    let dump_incomplete = executable_dump.as_ref().is_some_and(|dump| {
        dump.truncated
            || dump.files.iter().any(|file| file.status != "complete")
            || dump.status == "incomplete"
    });
    let thread_incomplete = include_threads && source.thread_list_status != "complete";
    let status = if source.active_list_status == "complete"
        && !truncated
        && !dump_incomplete
        && !thread_incomplete
    {
        "partial"
    } else {
        "incomplete"
    };
    LinuxPsListResult {
        extractor: "linux_pslist",
        status,
        kernel_release: source.kernel_release.clone(),
        profile_source: source.profile_source.clone(),
        active_list_status: source.active_list_status,
        thread_list_status: source.thread_list_status,
        thread_list_diagnostic: source.thread_list_diagnostic.clone(),
        pid_filter: pids.to_vec(),
        include_threads,
        decorate_comm,
        candidate_count,
        task_count: tasks.len(),
        tasks: std::mem::take(&mut tasks),
        executable_dump,
        result_limit: max_results,
        truncated,
        completed_checks: vec![
            "selected thread-group leaders verified in init_task.tasks; optional thread rows are separately verified through the leader's profile-described thread list".into(),
            "reported Volatility-style PID (TGID), TID, PPID, comm, UID, GID, EUID, EGID, and creation-time fields when timestamps are available".into(),
            "reported each selected task's user page-table root as a physical DTB address when its mm_struct.pgd was readable".into(),
            if include_threads {
                "included user-thread task_struct entries only when flags were profile-described and PF_KTHREAD was clear".into()
            } else {
                "included thread-group leaders; user threads remain disabled by default".into()
            },
        ],
        limitations,
    }
}

fn task_entry(
    task: &LinuxTask,
    decorate_comm: bool,
    boot_time_unix_nanoseconds: Option<i64>,
    dtb: Option<u64>,
) -> LinuxPsListEntry {
    let is_thread = task.pid != task.tgid;
    let kernel_thread = task.flags.is_some_and(|flags| flags & PF_KTHREAD != 0);
    let user_thread = is_thread && task.flags.is_some_and(|flags| flags & PF_KTHREAD == 0);
    let comm = if decorate_comm && kernel_thread {
        format!("[{}]", task.comm)
    } else if decorate_comm && user_thread {
        format!("{{{}}}", task.comm)
    } else {
        task.comm.clone()
    };
    let credentials = task.credentials.as_ref();
    let creation_time = boot_time_unix_nanoseconds
        .zip(task.start_time_ns)
        .and_then(|(boot_time, start_time)| boot_time.checked_add(i64::try_from(start_time).ok()?))
        .and_then(format_unix_nanoseconds);
    LinuxPsListEntry {
        offset: task.kernel_virtual_address,
        file_offset: task.file_offset,
        physical_address: task.physical_address,
        dtb,
        pid: task.tgid,
        tid: task.pid,
        ppid: if is_thread {
            Some(task.tgid)
        } else {
            task.parent_pid
        },
        comm,
        uid: credentials.and_then(|value| value.uid),
        gid: credentials.and_then(|value| value.gid),
        euid: credentials.and_then(|value| value.euid),
        egid: credentials.and_then(|value| value.egid),
        creation_time,
        active_list_member: task.active_list_member == Some(true),
        thread_group_member: task.thread_group_member == Some(true),
    }
}
