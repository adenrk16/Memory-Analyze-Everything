use anyhow::Result;
use serde::Serialize;
use std::collections::HashMap;

use crate::image::MemoryImage;
use crate::linux_pidhashtable::{LinuxPidHashResult, scan_linux_pidhashtable};
use crate::linux_processes::{LinuxProcessResult, scan_linux_processes};
use crate::linux_pslist_cache::{LinuxPsListCacheResult, scan_linux_pslist_cache_with_tasks};

const MAX_RESULTS: usize = 100_000;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxPsxViewRow {
    pub task_address: Option<u64>,
    pub candidate_file_offset: Option<u64>,
    pub pid: u32,
    pub tgid: Option<u32>,
    pub comm: String,
    pub task_scan_candidate: bool,
    pub active_task_list_member: Option<bool>,
    pub init_pid_namespace_idr_member: Option<bool>,
    pub task_struct_cache_member: Option<bool>,
    pub view_state: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxPsxViewResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub candidate_scan_status: &'static str,
    pub active_list_status: &'static str,
    pub pid_table_status: &'static str,
    pub task_cache_status: &'static str,
    pub task_cache_available: bool,
    pub candidate_count: usize,
    pub pid_table_count: usize,
    pub task_cache_count: usize,
    pub row_count: usize,
    pub candidate_absent_from_enumeration_views: usize,
    pub rows: Vec<LinuxPsxViewRow>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

pub fn scan_linux_psxview(image: &MemoryImage, max_results: usize) -> Result<LinuxPsxViewResult> {
    let candidates = scan_linux_processes(image, MAX_RESULTS)?;
    let pid_table = scan_linux_pidhashtable(image, &candidates, MAX_RESULTS)?;
    let task_cache =
        scan_linux_pslist_cache_with_tasks(image, &[], MAX_RESULTS, false, &candidates)?;
    Ok(compare_linux_process_views(
        &candidates,
        &pid_table,
        &task_cache,
        max_results,
    ))
}

pub(crate) fn compare_linux_process_views(
    candidates: &LinuxProcessResult,
    pid_table: &LinuxPidHashResult,
    task_cache: &LinuxPsListCacheResult,
    max_results: usize,
) -> LinuxPsxViewResult {
    let max_results = max_results.clamp(1, MAX_RESULTS);
    let pid_table_complete = pid_table.status == "complete" && !pid_table.truncated;
    let task_cache_complete = task_cache.task_cache_found
        && task_cache.cache_status == "found"
        && !task_cache.truncated
        && task_cache.diagnostics.is_empty()
        && task_cache.cache_candidate_count == task_cache.task_count
        && !task_cache.include_unallocated;
    let task_cache_addresses = task_cache
        .tasks
        .iter()
        .map(|entry| entry.offset)
        .collect::<std::collections::HashSet<_>>();
    let mut rows = Vec::new();
    let mut by_address = HashMap::new();

    for task in &candidates.tasks {
        let row = LinuxPsxViewRow {
            task_address: task.kernel_virtual_address,
            candidate_file_offset: Some(task.file_offset),
            pid: task.pid,
            tgid: Some(task.tgid),
            comm: task.comm.clone(),
            task_scan_candidate: true,
            active_task_list_member: task.active_list_member,
            init_pid_namespace_idr_member: task.kernel_virtual_address.and_then(|address| {
                if pid_table
                    .tasks
                    .iter()
                    .any(|entry| entry.task_address == address)
                {
                    Some(true)
                } else {
                    pid_table_complete.then_some(false)
                }
            }),
            task_struct_cache_member: task.kernel_virtual_address.and_then(|address| {
                if task_cache_addresses.contains(&address) {
                    Some(true)
                } else {
                    task_cache_complete.then_some(false)
                }
            }),
            view_state: "pending",
        };
        if let Some(address) = row.task_address {
            by_address.insert(address, rows.len());
        }
        rows.push(row);
    }

    for entry in &pid_table.tasks {
        if let Some(index) = by_address.get(&entry.task_address).copied() {
            rows[index].init_pid_namespace_idr_member = Some(true);
            if rows[index].active_task_list_member.is_none() {
                rows[index].active_task_list_member = entry.active_list_member;
            }
            continue;
        }
        let row = LinuxPsxViewRow {
            task_address: Some(entry.task_address),
            candidate_file_offset: entry.file_offset,
            pid: entry.pid,
            tgid: None,
            comm: entry.comm.clone(),
            task_scan_candidate: false,
            active_task_list_member: entry.active_list_member,
            init_pid_namespace_idr_member: Some(true),
            task_struct_cache_member: if task_cache_addresses.contains(&entry.task_address) {
                Some(true)
            } else {
                task_cache_complete.then_some(false)
            },
            view_state: "pending",
        };
        by_address.insert(entry.task_address, rows.len());
        rows.push(row);
    }

    for entry in &task_cache.tasks {
        if let Some(index) = by_address.get(&entry.offset).copied() {
            rows[index].task_struct_cache_member = Some(true);
            continue;
        }
        let row = LinuxPsxViewRow {
            task_address: Some(entry.offset),
            candidate_file_offset: None,
            pid: entry.tid,
            tgid: Some(entry.pid),
            comm: entry.comm.clone(),
            task_scan_candidate: false,
            active_task_list_member: entry.active_list_member,
            init_pid_namespace_idr_member: if pid_table
                .tasks
                .iter()
                .any(|task| task.task_address == entry.offset)
            {
                Some(true)
            } else {
                pid_table_complete.then_some(false)
            },
            task_struct_cache_member: Some(true),
            view_state: "pending",
        };
        by_address.insert(entry.offset, rows.len());
        rows.push(row);
    }

    let mut absent_from_enumeration = 0usize;
    for row in &mut rows {
        row.view_state = classify_views(
            row.task_scan_candidate,
            row.active_task_list_member,
            row.init_pid_namespace_idr_member,
            row.task_struct_cache_member,
        );
        if row.view_state == "candidate_absent_from_enumeration_views" {
            absent_from_enumeration += 1;
        }
    }

    let row_count = rows.len();
    let truncated = row_count > max_results;
    rows.truncate(max_results);
    let complete = candidates.status == "complete"
        && candidates.active_list_status == "complete"
        && pid_table_complete
        && task_cache_complete
        && !candidates.truncated
        && !truncated;
    let status = if complete {
        "complete"
    } else if candidates.status == "blocked" {
        "blocked"
    } else {
        "incomplete"
    };
    let mut diagnostics = Vec::new();
    if candidates.status != "complete" {
        diagnostics.push(format!(
            "physical task candidate scan status is {}",
            candidates.status
        ));
    }
    if candidates.active_list_status != "complete" {
        diagnostics.push(format!(
            "active task list status is {}",
            candidates.active_list_status
        ));
    }
    if pid_table.status != "complete" {
        diagnostics.extend(pid_table.diagnostics.iter().cloned());
        if pid_table.diagnostics.is_empty() {
            diagnostics.push(format!(
                "PID namespace table status is {}",
                pid_table.status
            ));
        }
    }
    if !task_cache_complete {
        diagnostics.extend(task_cache.diagnostics.iter().cloned());
        diagnostics.push(format!(
            "task_struct SLAB cache view is incomplete (cache status={}, task cache found={})",
            task_cache.cache_status, task_cache.task_cache_found
        ));
    }
    if truncated {
        diagnostics.push(format!(
            "cross-view rows exceeded the result limit of {max_results}"
        ));
    }
    LinuxPsxViewResult {
        extractor: "linux_psxview",
        status,
        kernel_release: candidates.kernel_release.clone(),
        profile_source: candidates.profile_source.clone(),
        candidate_scan_status: candidates.status,
        active_list_status: candidates.active_list_status,
        pid_table_status: pid_table.status,
        task_cache_status: task_cache.status,
        task_cache_available: task_cache.task_cache_found,
        candidate_count: candidates.tasks.len(),
        pid_table_count: pid_table.candidate_count,
        task_cache_count: task_cache.task_count,
        row_count,
        candidate_absent_from_enumeration_views: absent_from_enumeration,
        rows,
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks: vec![
            format!("compared {} physical task candidates with {} PID-table tasks", candidates.tasks.len(), pid_table.candidate_count),
            format!("compared task candidates with {} allocated task_struct SLAB cache objects", task_cache.task_count),
            "compared task identities by kernel virtual task_struct address across available views".into(),
        ],
        limitations: vec![
            "The view compares physical task candidates, the active task list, the initial PID namespace IDR, and the legacy task_struct SLAB cache; runqueues, parent-pointer and thread-leader views, SLUB caches, and other Volatility psxview sources remain unsupported.".into(),
            "The PID view covers only the initial PID namespace's supported XArray IDR layout; legacy pid_hash and radix-tree IDRs are unsupported.".into(),
            "A candidate absent from enumeration views may be stale, freed, hidden, or affected by incomplete capture data; the mismatch alone does not establish concealment.".into(),
            "Image comparison with Volatility is pending.".into(),
        ],
    }
}

fn classify_views(
    candidate: bool,
    active: Option<bool>,
    pid_table: Option<bool>,
    task_cache: Option<bool>,
) -> &'static str {
    if candidate {
        match (active, pid_table, task_cache) {
            (Some(true), Some(true), Some(true)) => "present_in_all_views",
            (Some(false), Some(false), Some(false)) => "candidate_absent_from_enumeration_views",
            (Some(true), Some(false), Some(false)) => "active_list_only",
            (Some(false), Some(true), Some(false)) => "pid_table_only",
            (Some(false), Some(false), Some(true)) => "task_cache_only",
            (Some(true), Some(true), Some(false)) => "active_list_and_pid_table_only",
            (Some(true), Some(false), Some(true)) => "active_list_and_task_cache_only",
            (Some(false), Some(true), Some(true)) => "pid_table_and_task_cache_only",
            _ => "candidate_with_incomplete_views",
        }
    } else {
        match (active, pid_table, task_cache) {
            (Some(true), Some(true), Some(true)) => "enumeration_views_only",
            (Some(true), Some(false), Some(false)) => "active_list_only",
            (Some(false), Some(true), Some(false)) => "pid_table_only",
            (Some(false), Some(false), Some(true)) => "task_cache_only",
            (Some(true), Some(true), Some(false)) => "active_list_and_pid_table_only",
            (Some(true), Some(false), Some(true)) => "active_list_and_task_cache_only",
            (Some(false), Some(true), Some(true)) => "pid_table_and_task_cache_only",
            _ => "candidate_with_incomplete_views",
        }
    }
}
