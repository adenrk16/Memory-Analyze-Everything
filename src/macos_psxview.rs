use anyhow::Result;
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_pgrp_hash::scan_macos_pgrp_hash_with_process_scan;
use crate::macos_pid_hash::scan_macos_pid_hash_with_process_scan;
use crate::macos_processes::scan_macos_processes;
use crate::macos_sessions::scan_macos_sessions_with_process_scan;
use crate::macos_tasks::scan_macos_tasks_with_process_scan;

const MAX_PROCESSES: usize = 100_000;

#[derive(Clone, Debug, Serialize)]
pub struct MacosProcessView {
    pub process_address: u64,
    pub process_id: i32,
    pub process_name: String,
    pub in_allproc: Option<bool>,
    pub in_tasks: Option<bool>,
    pub in_pid_hash: Option<bool>,
    pub in_pgrp_hash: Option<bool>,
    pub in_sessions: Option<bool>,
    pub metadata_conflict: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosPsxviewResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub symbol_source: Option<String>,
    pub allproc_count: usize,
    pub allproc_status: &'static str,
    pub task_view_count: usize,
    pub task_view_status: &'static str,
    pub pid_hash_count: usize,
    pub pid_hash_status: &'static str,
    pub pgrp_hash_count: usize,
    pub pgrp_hash_status: &'static str,
    pub session_leader_count: usize,
    pub session_view_status: &'static str,
    pub discrepancy_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub processes: Vec<MacosProcessView>,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Compare active process records found by allproc and the independent global tasks queue.
pub fn scan_macos_psxview(
    image: &MemoryImage,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosPsxviewResult> {
    let max_results = max_results.clamp(1, MAX_PROCESSES);
    let process_scan = scan_macos_processes(image, MAX_PROCESSES, symbols_path)?;
    let task_scan = scan_macos_tasks_with_process_scan(image, &process_scan, MAX_PROCESSES)?;
    let hash_scan = scan_macos_pid_hash_with_process_scan(image, &process_scan, MAX_PROCESSES)?;
    let pgrp_scan = scan_macos_pgrp_hash_with_process_scan(image, &process_scan, MAX_PROCESSES)?;
    let session_scan = scan_macos_sessions_with_process_scan(image, &process_scan, MAX_PROCESSES)?;
    let mut views = BTreeMap::<
        u64,
        (
            Option<(i32, String)>,
            Option<(i32, String)>,
            Option<(i32, String)>,
            Option<(i32, String)>,
            Option<(i32, String)>,
        ),
    >::new();
    for process in &process_scan.processes {
        views.entry(process.kernel_virtual_address).or_default().0 =
            Some((process.pid, process.name.clone()));
    }
    for process in &task_scan.processes {
        views.entry(process.process_address).or_default().1 =
            Some((process.process_id, process.name.clone()));
    }
    for process in &hash_scan.processes {
        views.entry(process.process_address).or_default().2 =
            Some((process.process_id, process.process_name.clone()));
    }
    for process in &pgrp_scan.processes {
        views.entry(process.process_address).or_default().3 =
            Some((process.process_id, process.process_name.clone()));
    }
    for session in &session_scan.sessions {
        if let Some(leader) = &session.leader {
            views.entry(leader.process_address).or_default().4 =
                Some((leader.process_id, leader.process_name.clone()));
        }
    }
    let allproc_count = process_scan.processes.len();
    let task_view_count = task_scan.processes.len();
    let pid_hash_count = hash_scan.processes.len();
    let pgrp_hash_count = pgrp_scan.processes.len();
    let session_leader_count = session_scan.leader_count;
    let allproc_complete = process_scan.status == "complete" && !process_scan.truncated;
    let task_view_complete = matches!(
        task_scan.status,
        "complete" | "not_found_after_completed_checks"
    ) && !task_scan.truncated;
    let pid_hash_complete = matches!(
        hash_scan.status,
        "found" | "not_found_after_completed_checks"
    ) && !hash_scan.truncated;
    let pgrp_hash_complete = matches!(
        pgrp_scan.status,
        "found" | "not_found_after_completed_checks"
    ) && !pgrp_scan.truncated;
    let session_view_complete = matches!(
        session_scan.status,
        "found" | "not_found_after_completed_checks"
    ) && !session_scan.truncated;
    let truncated = process_scan.truncated
        || task_scan.truncated
        || hash_scan.truncated
        || pgrp_scan.truncated
        || session_scan.truncated
        || views.len() > max_results;
    let mut processes = Vec::with_capacity(views.len().min(max_results));
    let mut discrepancy_count = 0usize;
    for (address, (allproc, tasks, pid_hash, pgrp_hash, sessions)) in
        views.into_iter().take(max_results)
    {
        let identities = [
            allproc.as_ref(),
            tasks.as_ref(),
            pid_hash.as_ref(),
            pgrp_hash.as_ref(),
            sessions.as_ref(),
        ];
        let mut metadata_conflict = false;
        for left in 0..identities.len() {
            for right in left + 1..identities.len() {
                if let (Some(left), Some(right)) = (identities[left], identities[right]) {
                    metadata_conflict |= left.0 != right.0 || left.1 != right.1;
                }
            }
        }
        let memberships = [
            membership(allproc.is_some(), allproc_complete),
            membership(tasks.is_some(), task_view_complete),
            membership(pid_hash.is_some(), pid_hash_complete),
            membership(pgrp_hash.is_some(), pgrp_hash_complete),
        ];
        let has_present = memberships.contains(&Some(true));
        let has_absent = memberships.contains(&Some(false));
        let discrepancy = (has_present && has_absent) || metadata_conflict;
        if discrepancy {
            discrepancy_count += 1;
        }
        let (pid, name) = allproc
            .clone()
            .or_else(|| tasks.clone())
            .or_else(|| pid_hash.clone())
            .or_else(|| pgrp_hash.clone())
            .or_else(|| sessions.clone())
            .unwrap_or_default();
        processes.push(MacosProcessView {
            process_address: address,
            process_id: pid,
            process_name: name,
            in_allproc: membership(allproc.is_some(), allproc_complete),
            in_tasks: membership(tasks.is_some(), task_view_complete),
            in_pid_hash: membership(pid_hash.is_some(), pid_hash_complete),
            in_pgrp_hash: membership(pgrp_hash.is_some(), pgrp_hash_complete),
            in_sessions: membership(sessions.is_some(), session_view_complete),
            metadata_conflict,
        });
    }
    let mut diagnostics = Vec::new();
    if process_scan.status != "complete" {
        diagnostics.extend(process_scan.limitations.iter().take(20).cloned());
    }
    if task_scan.status != "complete" {
        diagnostics.extend(task_scan.diagnostics.iter().take(20).cloned());
        if diagnostics.is_empty() {
            diagnostics.push(format!("global task-list status is {}", task_scan.status));
        }
    }
    if hash_scan.status != "found" && hash_scan.status != "not_found_after_completed_checks" {
        diagnostics.extend(hash_scan.diagnostics.iter().take(20).cloned());
        if diagnostics.is_empty() {
            diagnostics.push(format!("PID hash-list status is {}", hash_scan.status));
        }
    }
    if pgrp_scan.status != "found" && pgrp_scan.status != "not_found_after_completed_checks" {
        diagnostics.extend(pgrp_scan.diagnostics.iter().take(20).cloned());
        if diagnostics.is_empty() {
            diagnostics.push(format!(
                "process-group hash-list status is {}",
                pgrp_scan.status
            ));
        }
    }
    if session_scan.status != "found" && session_scan.status != "not_found_after_completed_checks" {
        diagnostics.extend(session_scan.diagnostics.iter().take(20).cloned());
        if diagnostics.is_empty() {
            diagnostics.push(format!(
                "session hash-list status is {}",
                session_scan.status
            ));
        }
    }
    let status = if truncated || !diagnostics.is_empty() {
        "incomplete"
    } else if discrepancy_count > 0 {
        "found"
    } else {
        "complete"
    };
    Ok(MacosPsxviewResult {
        extractor: "macos_psxview",
        status,
        kernel_banner: process_scan.kernel_banner.clone(),
        symbol_source: process_scan.symbol_source.clone(),
        allproc_count,
        allproc_status: process_scan.status,
        task_view_count,
        task_view_status: task_scan.status,
        pid_hash_count,
        pid_hash_status: hash_scan.status,
        pgrp_hash_count,
        pgrp_hash_status: pgrp_scan.status,
        session_leader_count,
        session_view_status: session_scan.status,
        discrepancy_count,
        result_limit: max_results,
        truncated,
        processes,
        diagnostics,
        limitations: vec![
            "Cross-checks allproc, the global task queue, PID hash, process-group hash, and session leaders.",
            "Only active task records with a non-null BSD process pointer are compared; exited, detached, and historical process objects are not recovered.",
            "A confirmed membership disagreement or metadata conflict is a review lead, not proof of concealment; incomplete views remain unknown and image comparison remains pending.",
        ],
    })
}

fn membership(found: bool, view_complete: bool) -> Option<bool> {
    if found {
        Some(true)
    } else if view_complete {
        Some(false)
    } else {
        None
    }
}
