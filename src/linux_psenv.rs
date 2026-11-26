use anyhow::Result;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::linux_process_memory::scan_linux_process_memory;
use crate::linux_processes::LinuxProcessResult;

const MAX_ENVIRONMENT_READ: u64 = 4085;
const MAX_RESULTS: usize = 100_000;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxPsEnvProcess {
    pub pid: u32,
    pub comm: String,
    pub environment: String,
    pub status: &'static str,
    pub environment_range: Option<[u64; 2]>,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxPsEnvResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub active_list_status: &'static str,
    pub pid_filter: Option<u32>,
    pub process_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub processes: Vec<LinuxPsEnvProcess>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

/// Render the Volatility 2 `linux_psenv` process table shape.
///
/// Volatility 2 reads `env_end - env_start + 10` bytes only when the result is
/// below 4096, then retains entries that split into exactly two `=` parts.
pub fn scan_linux_psenv(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    pid_filter: Option<u32>,
    max_results: usize,
) -> Result<LinuxPsEnvResult> {
    let max_results = max_results.clamp(1, MAX_RESULTS);
    let memory = scan_linux_process_memory(image, tasks, pid_filter, MAX_RESULTS)?;
    let mut processes = Vec::new();
    let mut truncated = false;

    for process in memory.processes.iter().filter(|process| {
        process.active_list_member == Some(true)
            && !pid_filter.is_some_and(|pid| pid != process.pid)
    }) {
        if processes.len() == max_results {
            truncated = true;
            break;
        }
        if process.status == "not_applicable" {
            processes.push(LinuxPsEnvProcess {
                pid: process.pid,
                comm: process.comm.clone(),
                environment: String::new(),
                status: "not_applicable",
                environment_range: process.environment_range,
                diagnostic: None,
            });
            continue;
        }
        let Some([start, end]) = process.environment_range else {
            processes.push(LinuxPsEnvProcess {
                pid: process.pid,
                comm: process.comm.clone(),
                environment: String::new(),
                status: "incomplete",
                environment_range: None,
                diagnostic: process
                    .diagnostic
                    .clone()
                    .or_else(|| Some("environment range is unavailable".into())),
            });
            continue;
        };
        let Some(range_len) = end.checked_sub(start) else {
            processes.push(LinuxPsEnvProcess {
                pid: process.pid,
                comm: process.comm.clone(),
                environment: String::new(),
                status: "incomplete",
                environment_range: Some([start, end]),
                diagnostic: Some("environment range end precedes its start".into()),
            });
            continue;
        };
        if range_len > MAX_ENVIRONMENT_READ {
            processes.push(LinuxPsEnvProcess {
                pid: process.pid,
                comm: process.comm.clone(),
                environment: String::new(),
                status: "not_applicable",
                environment_range: Some([start, end]),
                diagnostic: Some(format!(
                    "environment range is {range_len} bytes; Volatility 2 linux_psenv only reads ranges below 4086 bytes"
                )),
            });
            continue;
        }
        if process.status == "incomplete"
            && process.diagnostic.as_deref().is_some_and(|diagnostic| {
                diagnostic.contains("environment") && diagnostic.contains("could not be read")
            })
        {
            processes.push(LinuxPsEnvProcess {
                pid: process.pid,
                comm: process.comm.clone(),
                environment: String::new(),
                status: "incomplete",
                environment_range: Some([start, end]),
                diagnostic: process.diagnostic.clone(),
            });
            continue;
        }

        let mut pairs = Vec::new();
        for entry in &process.environment {
            let mut split = entry.split('=');
            let (Some(name), Some(value), None) = (split.next(), split.next(), split.next()) else {
                continue;
            };
            pairs.push(format!("{name}={value}"));
        }
        processes.push(LinuxPsEnvProcess {
            pid: process.pid,
            comm: process.comm.clone(),
            environment: pairs.join(" "),
            status: "found",
            environment_range: Some([start, end]),
            diagnostic: None,
        });
    }

    let status = if memory.profile_source.is_none()
        || memory.active_list_status != "complete"
        || memory.truncated
        || truncated
        || processes
            .iter()
            .any(|process| process.status == "incomplete")
    {
        "incomplete"
    } else if processes.is_empty() {
        "not_found"
    } else {
        "found"
    };
    let mut limitations = vec![
        "Follows Volatility 2 linux_psenv's process-level Environment string and single '=' split behavior; values containing '=' are omitted.".into(),
        "Volatility's env_end - env_start + 10 guard is approximated as a maximum 4085-byte range; larger environments are omitted.".into(),
        "Uses MAE profile-backed user page tables; unreadable pages remain incomplete and image comparison is pending.".into(),
    ];
    if truncated {
        limitations.push(format!(
            "Output reached the {max_results} process row limit."
        ));
    }
    if memory.active_list_status != "complete" {
        limitations.push(format!(
            "The active process list was {}; PsEnv coverage may be incomplete.",
            memory.active_list_status
        ));
    }
    Ok(LinuxPsEnvResult {
        extractor: "linux_psenv",
        status,
        kernel_release: memory.kernel_release,
        profile_source: memory.profile_source,
        active_list_status: memory.active_list_status,
        pid_filter,
        process_count: processes.len(),
        result_limit: max_results,
        truncated,
        processes,
        completed_checks: vec![
            "reused profile-described mm_struct environment-range recovery through process page tables".into(),
            "rendered Volatility 2 linux_psenv process-level Environment strings".into(),
        ],
        limitations,
    })
}
