use anyhow::Result;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::linux_process_memory::scan_linux_process_memory;
use crate::linux_processes::LinuxProcessResult;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxDynamicEnvironmentVariable {
    pub name: String,
    pub value: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxDynamicEnvironmentProcess {
    pub pid: u32,
    pub tgid: u32,
    pub comm: String,
    pub status: &'static str,
    pub environment_range: Option<[u64; 2]>,
    pub variables: Vec<LinuxDynamicEnvironmentVariable>,
    pub malformed_entries: usize,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxDynamicEnvironmentResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub active_list_status: &'static str,
    pub active_list_count: Option<usize>,
    pub pid_filter: Option<u32>,
    pub processes: Vec<LinuxDynamicEnvironmentProcess>,
    pub variable_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Recover process environment entries for the Volatility 2 linux_dynamic_env view.
///
/// MAE reads mm_struct.env_start..env_end using supported process page tables;
/// it does not emulate Volatility's Bash-specific environment helper.
pub fn scan_linux_dynamic_environment(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    pid_filter: Option<u32>,
    max_results: usize,
) -> Result<LinuxDynamicEnvironmentResult> {
    let memory = scan_linux_process_memory(image, tasks, pid_filter, max_results)?;
    let processes = memory
        .processes
        .into_iter()
        .map(|process| {
            let mut variables = Vec::new();
            let mut malformed_entries = 0usize;
            for entry in process.environment {
                if let Some((name, value)) = entry.split_once('=') {
                    if !name.is_empty() {
                        variables.push(LinuxDynamicEnvironmentVariable {
                            name: name.to_string(),
                            value: value.to_string(),
                        });
                        continue;
                    }
                }
                malformed_entries += 1;
            }
            let diagnostic = match (process.diagnostic, malformed_entries) {
                (Some(diagnostic), n) if n > 0 => Some(format!(
                    "{diagnostic}; {n} environment entries lacked a nonempty NAME= prefix"
                )),
                (Some(diagnostic), _) => Some(diagnostic),
                (None, n) if n > 0 => Some(format!(
                    "{n} environment entries lacked a nonempty NAME= prefix"
                )),
                (None, _) => None,
            };
            let status = if malformed_entries > 0 && process.status == "found" {
                "incomplete"
            } else {
                process.status
            };
            LinuxDynamicEnvironmentProcess {
                pid: process.pid,
                tgid: process.tgid,
                comm: process.comm,
                status,
                environment_range: process.environment_range,
                variables,
                malformed_entries,
                diagnostic,
            }
        })
        .collect::<Vec<_>>();
    let variable_count = processes
        .iter()
        .map(|process| process.variables.len())
        .sum();
    let status = if processes
        .iter()
        .any(|process| process.status == "incomplete")
    {
        "incomplete"
    } else {
        memory.status
    };
    let mut completed_checks = memory.completed_checks;
    completed_checks.push(format!(
        "parsed {variable_count} NAME=VALUE entries from the recovered process environment ranges"
    ));
    Ok(LinuxDynamicEnvironmentResult {
        extractor: "linux-dynamic-env",
        status,
        kernel_release: memory.kernel_release,
        profile_source: memory.profile_source,
        active_list_status: memory.active_list_status,
        active_list_count: memory.active_list_count,
        pid_filter,
        processes,
        variable_count,
        result_limit: memory.result_limit,
        truncated: memory.truncated,
        completed_checks,
        limitations: vec![
            "Uses profile-described mm_struct.env_start/env_end ranges for recovered process leaders; it does not reproduce Volatility 2's Bash-specific task.bash_environment() implementation.",
            "Environment bytes must remain captured and readable through supported x86/x86_64 user page tables; each process environment is capped at 1 MiB.",
            "Environment values are forensic data and may contain secrets; capture timing and process state can make entries stale or incomplete.",
            "Image comparison with Volatility is pending.",
        ],
    })
}

/// Expose the Volatility 2 `linux_bash_env` plugin name over the same
/// environment enumeration used by `linux_dynamic_env`.
pub fn scan_linux_bash_environment(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    pid_filter: Option<u32>,
    max_results: usize,
) -> Result<LinuxDynamicEnvironmentResult> {
    let mut result = scan_linux_dynamic_environment(image, tasks, pid_filter, max_results)?;
    result.extractor = "linux-bash-env";
    Ok(result)
}
