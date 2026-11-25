use anyhow::Result;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::windows_processes::{WindowsProcess, WindowsProcessResult, scan_windows_processes};

const MAX_RESULTS: usize = 100_000;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsPsxviewRow {
    pub pid: u64,
    pub parent_pid: u64,
    pub image_name: String,
    pub process_object_file_offset: u64,
    pub process_virtual_address: Option<u64>,
    pub physical_candidate_scan: Option<bool>,
    pub active_process_list: Option<bool>,
    pub assessment: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsPsxviewResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub rows: Vec<WindowsPsxviewRow>,
    pub physical_candidate_scan_status: &'static str,
    pub active_process_list_status: &'static str,
    pub active_process_list_count: Option<usize>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

pub fn scan_windows_psxview(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsPsxviewResult> {
    let processes = scan_windows_processes(image, MAX_RESULTS)?;
    extract_windows_psxview(&processes, max_results)
}

pub fn extract_windows_psxview(
    processes: &WindowsProcessResult,
    max_results: usize,
) -> Result<WindowsPsxviewResult> {
    let max_results = max_results.clamp(1, MAX_RESULTS);
    let mut rows = processes
        .processes
        .iter()
        .map(process_row)
        .collect::<Vec<_>>();
    rows.sort_unstable_by_key(|row| (row.pid, row.process_object_file_offset));
    let truncated = processes.truncated || rows.len() > max_results;
    rows.truncate(max_results);
    let diagnostics = processes
        .active_list_diagnostic
        .iter()
        .cloned()
        .collect::<Vec<_>>();
    let status =
        if processes.status != "found" || processes.active_list_status != "complete" || truncated {
            "incomplete"
        } else if rows.is_empty() {
            "not_found"
        } else {
            "found"
        };
    Ok(WindowsPsxviewResult {
        extractor: "windows-psxview",
        status,
        selected_layout: processes.selected_layout,
        rows,
        physical_candidate_scan_status: if processes.truncated || processes.status == "incomplete" {
            "incomplete"
        } else if processes.status == "blocked" {
            "blocked"
        } else {
            "complete"
        },
        active_process_list_status: processes.active_list_status,
        active_process_list_count: processes.active_list_count,
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks: vec![
            "validated physical EPROCESS candidate scan results were compared with active process-list membership".into(),
            "active-list membership is true/false only after a complete list walk; otherwise it remains unknown".into(),
        ],
        limitations: vec![
            "The physical view is MAE's validated EPROCESS candidate scan, not Volatility's pool-tag PsScan implementation.",
            "Only the physical candidate scan and active EPROCESS list are compared; PspCidTable, CSRSS handles, session, desktop, and thread-owner views are not included.",
            "An active-list-only or candidate-only process can result from capture smear, termination, corruption, or a hidden process and requires corroboration.",
            "Image-backed parity with Volatility 3 PsXView is pending.",
        ],
    })
}

fn process_row(process: &WindowsProcess) -> WindowsPsxviewRow {
    let physical_candidate_scan = process.physical_candidate_scan_member;
    let active_process_list = process.active_list_member;
    let assessment = match (physical_candidate_scan, active_process_list) {
        (Some(true), Some(true)) => "both_views",
        (Some(true), Some(false)) => "candidate_scan_only",
        (Some(false), Some(true)) => "active_list_only",
        _ => "membership_unknown",
    };
    WindowsPsxviewRow {
        pid: process.pid,
        parent_pid: process.parent_pid,
        image_name: process.image_name.clone(),
        process_object_file_offset: process.file_offset,
        process_virtual_address: process.kernel_virtual_address,
        physical_candidate_scan,
        active_process_list,
        assessment,
    }
}
