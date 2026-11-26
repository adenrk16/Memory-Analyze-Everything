use anyhow::Result;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::linux_process_memory::scan_linux_process_memory;
use crate::linux_processes::LinuxProcessResult;

const MAX_ENVIRONMENT_BYTES: u64 = 8192;
const MAX_RESULTS: usize = 100_000;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxEnvarEntry {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub comm: String,
    pub key: String,
    pub value: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxEnvarsProcessDiagnostic {
    pub pid: u32,
    pub comm: String,
    pub status: &'static str,
    pub diagnostic: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxEnvarsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub active_list_status: &'static str,
    pub pid_filter: Option<u32>,
    pub entry_count: usize,
    pub process_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub entries: Vec<LinuxEnvarEntry>,
    pub process_diagnostics: Vec<LinuxEnvarsProcessDiagnostic>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

/// Recover Volatility 3 Envars rows from active Linux processes.
///
/// The row set follows Volatility's PID, PPID, COMM, KEY, VALUE shape and its
/// default 8192-byte environment-range sanity limit. The underlying process
/// reader has a larger bound, so oversized environments are omitted here.
pub fn scan_linux_envars(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    pid_filter: Option<u32>,
    max_results: usize,
) -> Result<LinuxEnvarsResult> {
    let max_results = max_results.clamp(1, MAX_RESULTS);
    let memory = scan_linux_process_memory(image, tasks, pid_filter, MAX_RESULTS)?;
    let mut entries = Vec::new();
    let mut process_diagnostics = Vec::new();
    let mut seen_processes = std::collections::HashSet::new();
    let mut truncated = false;

    for process in memory.processes.iter().filter(|process| {
        process.active_list_member == Some(true)
            && !pid_filter.is_some_and(|pid| pid != process.pid)
    }) {
        if !seen_processes.insert(process.pid) {
            continue;
        }
        if process.status == "not_applicable" {
            continue;
        }
        let task = tasks.tasks.iter().find(|task| {
            task.pid == process.pid
                && task.tgid == process.tgid
                && task.active_list_member == Some(true)
        });
        let ppid = task.and_then(|task| task.parent_pid);
        if ppid.is_none() {
            process_diagnostics.push(LinuxEnvarsProcessDiagnostic {
                pid: process.pid,
                comm: process.comm.clone(),
                status: "incomplete",
                diagnostic: "PPID is unavailable from the recovered task metadata".into(),
            });
        }
        let Some([start, end]) = process.environment_range else {
            process_diagnostics.push(LinuxEnvarsProcessDiagnostic {
                pid: process.pid,
                comm: process.comm.clone(),
                status: "incomplete",
                diagnostic: process
                    .diagnostic
                    .clone()
                    .unwrap_or_else(|| "environment range is unavailable".into()),
            });
            continue;
        };
        let Some(range_len) = end.checked_sub(start) else {
            process_diagnostics.push(LinuxEnvarsProcessDiagnostic {
                pid: process.pid,
                comm: process.comm.clone(),
                status: "incomplete",
                diagnostic: "environment range end precedes its start".into(),
            });
            continue;
        };
        if range_len == 0 {
            process_diagnostics.push(LinuxEnvarsProcessDiagnostic {
                pid: process.pid,
                comm: process.comm.clone(),
                status: "not_found",
                diagnostic: "environment range is empty".into(),
            });
            continue;
        }
        if range_len > MAX_ENVIRONMENT_BYTES {
            process_diagnostics.push(LinuxEnvarsProcessDiagnostic {
                pid: process.pid,
                comm: process.comm.clone(),
                status: "not_applicable",
                diagnostic: format!(
                    "environment range is {range_len} bytes; Volatility Envars skips ranges above {MAX_ENVIRONMENT_BYTES} bytes"
                ),
            });
            continue;
        }
        if process.status == "incomplete"
            && process.diagnostic.as_deref().is_some_and(|diagnostic| {
                diagnostic.contains("environment") && diagnostic.contains("could not be read")
            })
        {
            process_diagnostics.push(LinuxEnvarsProcessDiagnostic {
                pid: process.pid,
                comm: process.comm.clone(),
                status: "incomplete",
                diagnostic: process
                    .diagnostic
                    .clone()
                    .unwrap_or_else(|| "environment bytes are unavailable".into()),
            });
            continue;
        }

        let mut malformed_entry = false;
        for raw_entry in &process.environment {
            let Some((key, value)) = raw_entry.split_once('=') else {
                // Volatility stops parsing this process at the first entry
                // without a separator to avoid treating adjacent argv bytes as env.
                malformed_entry = true;
                break;
            };
            if entries.len() == max_results {
                truncated = true;
                break;
            }
            entries.push(LinuxEnvarEntry {
                pid: process.pid,
                ppid,
                comm: process.comm.clone(),
                key: key.to_owned(),
                value: value.to_owned(),
            });
        }
        if truncated {
            break;
        }
        if malformed_entry {
            process_diagnostics.push(LinuxEnvarsProcessDiagnostic {
                pid: process.pid,
                comm: process.comm.clone(),
                status: "incomplete",
                diagnostic: "stopped at an environment entry without a KEY=VALUE separator".into(),
            });
        }
    }

    let status = if tasks.active_list_status != "complete"
        || memory.profile_source.is_none()
        || memory.truncated
        || truncated
        || process_diagnostics
            .iter()
            .any(|diagnostic| diagnostic.status == "incomplete")
    {
        "incomplete"
    } else if entries.is_empty() {
        "not_found"
    } else {
        "found"
    };
    let process_count = entries
        .iter()
        .map(|entry| entry.pid)
        .collect::<std::collections::HashSet<_>>()
        .len();
    let mut limitations = vec![
        "Uses the Volatility 3 Envars 8192-byte maximum environment-range sanity limit; larger ranges are omitted.".into(),
        "Only verified active process leaders are included; kernel threads are skipped.".into(),
        "Missing user pages and unsupported x86/x86_64 paging modes remain incomplete; image comparison is pending.".into(),
    ];
    if truncated {
        limitations.push(format!(
            "Output reached the {max_results} environment row limit."
        ));
    }
    if tasks.active_list_status != "complete" {
        limitations.push(format!(
            "The active process list was {}; Envars coverage may be incomplete.",
            tasks.active_list_status
        ));
    }
    Ok(LinuxEnvarsResult {
        extractor: "linux_envars",
        status,
        kernel_release: memory.kernel_release,
        profile_source: memory.profile_source,
        active_list_status: memory.active_list_status,
        pid_filter,
        entry_count: entries.len(),
        process_count,
        result_limit: max_results,
        truncated,
        entries,
        process_diagnostics,
        completed_checks: vec![
            "reused exact-profile mm_struct.env_start/env_end recovery through supported process page tables".into(),
            "rendered PID, PPID, COMM, KEY, VALUE rows and applied the Volatility Envars 8192-byte range limit".into(),
        ],
        limitations,
    })
}
