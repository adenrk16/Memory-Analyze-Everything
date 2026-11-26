use anyhow::Result;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::linux_process_memory::{LinuxProcessMemoryResult, scan_linux_process_memory};
use crate::linux_processes::{LinuxProcessResult, scan_linux_processes};

const MAX_RESULTS: usize = 100_000;
const MAX_PSAUX_ARGUMENT_BYTES: u64 = 4096;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxPsAuxEntry {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub comm: String,
    pub arguments: Option<String>,
    pub status: &'static str,
    pub active_list_member: Option<bool>,
    pub argument_range: Option<[u64; 2]>,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxPsAuxResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub active_list_status: &'static str,
    pub process_memory_scan_status: &'static str,
    pub pid_filter: Option<u32>,
    pub process_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub processes: Vec<LinuxPsAuxEntry>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

/// Recover Volatility-style Linux PsAux rows from a shared process inventory.
pub fn scan_linux_psaux(
    image: &MemoryImage,
    pid_filter: Option<u32>,
    max_results: usize,
) -> Result<LinuxPsAuxResult> {
    let process_scan = scan_linux_processes(image, MAX_RESULTS)?;
    scan_linux_psaux_with_tasks(image, &process_scan, pid_filter, max_results)
}

pub(crate) fn scan_linux_psaux_with_tasks(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    pid_filter: Option<u32>,
    max_results: usize,
) -> Result<LinuxPsAuxResult> {
    let max_results = max_results.clamp(1, MAX_RESULTS);
    let memory = scan_linux_process_memory(image, tasks, pid_filter, MAX_RESULTS)?;
    Ok(scan_linux_psaux_from_memory(
        tasks,
        &memory,
        pid_filter,
        max_results,
    ))
}

fn scan_linux_psaux_from_memory(
    tasks: &LinuxProcessResult,
    memory: &LinuxProcessMemoryResult,
    pid_filter: Option<u32>,
    max_results: usize,
) -> LinuxPsAuxResult {
    let mut processes = Vec::new();
    let mut truncated = false;
    let mut unavailable_arguments = 0usize;
    let mut unresolved_parents = 0usize;

    for task in tasks.tasks.iter().filter(|task| {
        task.active_list_member == Some(true)
            && task.pid == task.tgid
            && !pid_filter.is_some_and(|pid| pid != task.pid)
    }) {
        if processes.len() == max_results {
            truncated = true;
            break;
        }
        let process = memory.processes.iter().find(|process| {
            process.pid == task.pid
                && process.tgid == task.tgid
                && process.active_list_member == Some(true)
        });
        let parent_pid = task.parent_pid;
        if parent_pid.is_none() {
            unresolved_parents += 1;
        }
        let (arguments, status, argument_range, diagnostic) = match process {
            None => {
                unavailable_arguments += 1;
                (
                    None,
                    "incomplete",
                    None,
                    Some("process argument range was not recovered".to_owned()),
                )
            }
            Some(process) => {
                let argument_size = process
                    .argument_range
                    .and_then(|[start, end]| end.checked_sub(start));
                let argument_size_supported = argument_size
                    .is_some_and(|size| (1..=MAX_PSAUX_ARGUMENT_BYTES).contains(&size));
                let arguments_available = argument_size_supported
                    && (process.command_line.is_some()
                        || (process.argument_range.is_some()
                            && process.status == "incomplete"
                            && process.diagnostic.as_deref().is_some_and(|diagnostic| {
                                diagnostic.contains("environment range could not be read")
                            })));
                if process.status == "not_applicable" {
                    (
                        Some(format!("[{}]", process.comm)),
                        "not_applicable",
                        process.argument_range,
                        None,
                    )
                } else if arguments_available {
                    (
                        Some(process.command_line.clone().unwrap_or_default()),
                        "found",
                        process.argument_range,
                        None,
                    )
                } else {
                    unavailable_arguments += 1;
                    (
                        None,
                        "incomplete",
                        process.argument_range,
                        Some(if !argument_size_supported {
                            format!(
                                "argument range is unavailable or outside Volatility PsAux's 1..={MAX_PSAUX_ARGUMENT_BYTES}-byte read bound"
                            )
                        } else {
                            process
                                .diagnostic
                                .clone()
                                .unwrap_or_else(|| "process arguments are unavailable".into())
                        }),
                    )
                }
            }
        };
        let diagnostic = if parent_pid.is_none() {
            Some(match diagnostic {
                Some(diagnostic) => format!("{diagnostic}; PPID is unavailable"),
                None => "PPID is unavailable from the recovered task metadata".into(),
            })
        } else {
            diagnostic
        };
        processes.push(LinuxPsAuxEntry {
            pid: task.pid,
            ppid: parent_pid,
            comm: task.comm.clone(),
            arguments,
            status,
            active_list_member: task.active_list_member,
            argument_range,
            diagnostic,
        });
    }

    let process_memory_blocked =
        memory.processes.is_empty() && !matches!(memory.status, "not_found" | "found");
    let incomplete = tasks.active_list_status != "complete"
        || memory.profile_source.is_none()
        || process_memory_blocked
        || memory.truncated
        || unavailable_arguments > 0
        || unresolved_parents > 0
        || truncated;
    let status = if incomplete {
        "incomplete"
    } else if processes.is_empty() {
        "not_found"
    } else {
        "found"
    };
    let mut limitations = vec![
        "Only recovered active process leaders are included; secondary thread rows are not emitted by this MAE view.".into(),
        "PsAux returns command lines only when the argument range is between 1 and 4096 bytes, matching Volatility 3; missing user pages and unsupported paging modes remain incomplete.".into(),
        "Kernel threads are rendered as [comm]. Their task_struct.mm is null by design.".into(),
        "Volatility image comparison remains pending.".into(),
    ];
    if tasks.active_list_status != "complete" {
        limitations.push(format!(
            "The active process list was {}; PsAux coverage may be incomplete.",
            tasks.active_list_status
        ));
    }
    if unavailable_arguments > 0 {
        limitations.push(format!(
            "Arguments were unavailable for {unavailable_arguments} active process leaders."
        ));
    }
    if unresolved_parents > 0 {
        limitations.push(format!(
            "PPIDs were unavailable for {unresolved_parents} process leaders."
        ));
    }
    if truncated {
        limitations.push(format!(
            "Output reached the {max_results} process row limit."
        ));
    }
    LinuxPsAuxResult {
        extractor: "linux_psaux",
        status,
        kernel_release: tasks.kernel_release.clone(),
        profile_source: memory.profile_source.clone(),
        active_list_status: tasks.active_list_status,
        process_memory_scan_status: memory.status,
        pid_filter,
        process_count: processes.len(),
        result_limit: max_results,
        truncated,
        processes,
        completed_checks: vec![
            "reused exact-profile task and mm_struct argument-range recovery".into(),
            "filtered rows to verified active process leaders and joined profile-derived PPIDs"
                .into(),
            "rendered kernel threads using their bracketed comm names".into(),
        ],
        limitations,
    }
}
