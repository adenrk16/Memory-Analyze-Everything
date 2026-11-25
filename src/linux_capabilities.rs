use anyhow::Result;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::linux_credentials::LinuxCapabilitySet;
use crate::linux_processes::scan_linux_processes;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxCapabilityRow {
    pub name: String,
    pub tid: u32,
    pub pid: u32,
    pub parent_pid: Option<u32>,
    pub effective_uid: Option<u32>,
    pub cap_inheritable: Option<LinuxCapabilitySet>,
    pub cap_permitted: Option<LinuxCapabilitySet>,
    pub cap_effective: Option<LinuxCapabilitySet>,
    pub cap_bounding: Option<LinuxCapabilitySet>,
    pub cap_ambient: Option<LinuxCapabilitySet>,
    pub credentials_status: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxCapabilitiesResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub active_list_status: &'static str,
    pub active_list_count: Option<usize>,
    pub task_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub rows: Vec<LinuxCapabilityRow>,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Report profile-described capability sets for each recovered Linux task.
/// Task enumeration and credential decoding are shared with `linux-processes`.
pub fn scan_linux_capabilities(
    image: &MemoryImage,
    pids: Option<&[u32]>,
    max_results: usize,
) -> Result<LinuxCapabilitiesResult> {
    let max_results = max_results.clamp(1, 100_000);
    let source = scan_linux_processes(image, 100_000)?;
    let mut rows = Vec::new();
    let mut matched_count = 0usize;
    for task in &source.tasks {
        if pids.is_some_and(|pids| !pids.contains(&task.pid)) {
            continue;
        }
        matched_count = matched_count.saturating_add(1);
        if rows.len() >= max_results {
            continue;
        }
        let credentials = task.credentials.as_ref();
        rows.push(LinuxCapabilityRow {
            name: task.comm.clone(),
            tid: task.pid,
            pid: task.tgid,
            parent_pid: task.parent_pid,
            effective_uid: credentials.and_then(|credentials| credentials.euid),
            cap_inheritable: credentials
                .and_then(|credentials| credentials.cap_inheritable.clone()),
            cap_permitted: credentials.and_then(|credentials| credentials.cap_permitted.clone()),
            cap_effective: credentials.and_then(|credentials| credentials.cap_effective.clone()),
            cap_bounding: credentials.and_then(|credentials| credentials.cap_bounding.clone()),
            cap_ambient: credentials.and_then(|credentials| credentials.cap_ambient.clone()),
            credentials_status: task.credentials_status,
        });
    }
    let mut diagnostics = Vec::new();
    if let Some(diagnostic) = source.active_list_diagnostic.as_ref() {
        diagnostics.push(diagnostic.clone());
    }
    Ok(LinuxCapabilitiesResult {
        extractor: "linux_capabilities",
        status: source.status,
        kernel_release: source.kernel_release,
        profile_source: source.profile_source,
        active_list_status: source.active_list_status,
        active_list_count: source.active_list_count,
        task_count: rows.len(),
        result_limit: max_results,
        truncated: source.truncated || matched_count > max_results,
        rows,
        diagnostics,
        limitations: vec![
            "Task discovery and capability fields use MAE's exact-release Linux process scanner; credentials are raw kernel IDs without user-namespace translation.",
            "A missing capability set means the profile or captured credential structure did not provide a safely readable field.",
            "The initial Volatility plugin parity path supports Intel x86/x86_64 task enumeration; image comparison remains pending.",
        ],
    })
}
