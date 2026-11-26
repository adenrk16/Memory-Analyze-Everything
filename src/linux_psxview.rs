use anyhow::Result;
use serde::Serialize;
use std::collections::HashMap;

use crate::image::MemoryImage;
use crate::linux_pidhashtable::{LinuxPidHashResult, scan_linux_pidhashtable};
use crate::linux_process_memory::infer_direct_map_base;
use crate::linux_processes::{LinuxProcessResult, scan_linux_processes};
use crate::linux_pslist_cache::{LinuxPsListCacheResult, scan_linux_pslist_cache_with_tasks};
use crate::linux_psscan::{LinuxPsScanResult, scan_linux_psscan_with_tasks};

const MAX_RESULTS: usize = 100_000;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxPsxViewRow {
    pub task_address: Option<u64>,
    pub candidate_file_offset: Option<u64>,
    pub pid: Option<u32>,
    pub tgid: Option<u32>,
    pub comm: Option<String>,
    pub task_scan_candidate: bool,
    pub active_task_list_member: Option<bool>,
    pub pid_table_member: Option<bool>,
    pub init_pid_namespace_idr_member: Option<bool>,
    pub task_struct_cache_member: Option<bool>,
    pub scheduler_pointer_scan_member: Option<bool>,
    pub parent_pointer_view_member: Option<bool>,
    pub thread_leader_view_member: Option<bool>,
    pub view_state: String,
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
    pub parent_pointer_view_status: &'static str,
    pub thread_leader_view_status: &'static str,
    pub psscan_view_status: &'static str,
    pub candidate_count: usize,
    pub pid_table_count: usize,
    pub task_cache_count: usize,
    pub parent_pointer_count: usize,
    pub thread_leader_count: usize,
    pub psscan_count: usize,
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
    let psscan = scan_linux_psscan_with_tasks(image, &candidates, &[], MAX_RESULTS)?;
    Ok(compare_linux_process_views(
        &candidates,
        &pid_table,
        &task_cache,
        &psscan,
        max_results,
    ))
}

pub(crate) fn compare_linux_process_views(
    candidates: &LinuxProcessResult,
    pid_table: &LinuxPidHashResult,
    task_cache: &LinuxPsListCacheResult,
    psscan: &LinuxPsScanResult,
    max_results: usize,
) -> LinuxPsxViewResult {
    let max_results = max_results.clamp(1, MAX_RESULTS);
    let pid_table_complete =
        matches!(pid_table.status, "found" | "not_found") && !pid_table.truncated;
    let pid_table_is_xarray = pid_table.implementation == "xarray_pid_namespace_idr";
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
    let parent_addresses = candidates
        .tasks
        .iter()
        .filter(|task| task.active_list_member == Some(true))
        .map(|task| task.real_parent_pointer)
        .collect::<std::collections::HashSet<_>>();
    let parent_view_complete = candidates.status == "complete"
        && candidates.active_list_status == "complete"
        && !candidates.truncated;
    let thread_leader_addresses = pid_table
        .tasks
        .iter()
        .filter_map(|task| task.group_leader_address)
        .collect::<std::collections::HashSet<_>>();
    let thread_leader_view_complete = pid_table_complete
        && pid_table
            .tasks
            .iter()
            .all(|task| task.group_leader_address.is_some());
    let psscan_view_complete = psscan.candidate_source == "sched_class_pointer_signatures"
        && matches!(psscan.status, "found" | "not_found")
        && matches!(psscan.candidate_scan_status, "found" | "not_found")
        && !psscan.truncated;
    let direct_map = infer_direct_map_base(&candidates.tasks);
    let psscan_by_address = if psscan.candidate_source == "sched_class_pointer_signatures" {
        psscan
            .tasks
            .iter()
            .filter_map(|task| {
                let physical = task.offset.or_else(|| {
                    // When no physical layer is mapped, the physical scanner's file offset is
                    // also the address in a flat raw image.
                    Some(task.file_offset)
                })?;
                let address = direct_map?.checked_add(physical)?;
                Some((address, task))
            })
            .collect::<HashMap<_, _>>()
    } else {
        HashMap::new()
    };
    let mut rows = Vec::new();
    let mut by_address = HashMap::new();

    for task in &candidates.tasks {
        let row = LinuxPsxViewRow {
            task_address: task.kernel_virtual_address,
            candidate_file_offset: Some(task.file_offset),
            pid: Some(task.pid),
            tgid: Some(task.tgid),
            comm: Some(task.comm.clone()),
            task_scan_candidate: true,
            active_task_list_member: task.active_list_member,
            pid_table_member: task.kernel_virtual_address.and_then(|address| {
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
            init_pid_namespace_idr_member: if pid_table_is_xarray {
                task.kernel_virtual_address.and_then(|address| {
                    if pid_table
                        .tasks
                        .iter()
                        .any(|entry| entry.task_address == address)
                    {
                        Some(true)
                    } else {
                        pid_table_complete.then_some(false)
                    }
                })
            } else {
                None
            },
            task_struct_cache_member: task.kernel_virtual_address.and_then(|address| {
                if task_cache_addresses.contains(&address) {
                    Some(true)
                } else {
                    task_cache_complete.then_some(false)
                }
            }),
            scheduler_pointer_scan_member: task.kernel_virtual_address.and_then(|address| {
                if psscan_by_address.contains_key(&address) {
                    Some(true)
                } else {
                    psscan_view_complete.then_some(false)
                }
            }),
            parent_pointer_view_member: task.kernel_virtual_address.and_then(|address| {
                if parent_addresses.contains(&address) {
                    Some(true)
                } else {
                    parent_view_complete.then_some(false)
                }
            }),
            thread_leader_view_member: task.kernel_virtual_address.and_then(|address| {
                if thread_leader_addresses.contains(&address) {
                    Some(true)
                } else {
                    thread_leader_view_complete.then_some(false)
                }
            }),
            view_state: "pending".into(),
        };
        if let Some(address) = row.task_address {
            by_address.insert(address, rows.len());
        }
        rows.push(row);
    }

    for entry in &pid_table.tasks {
        if let Some(index) = by_address.get(&entry.task_address).copied() {
            rows[index].pid_table_member = Some(true);
            if pid_table_is_xarray {
                rows[index].init_pid_namespace_idr_member = Some(true);
            }
            if rows[index].active_task_list_member.is_none() {
                rows[index].active_task_list_member = entry.active_list_member;
            }
            continue;
        }
        let row = LinuxPsxViewRow {
            task_address: Some(entry.task_address),
            candidate_file_offset: entry.file_offset,
            pid: Some(entry.tid),
            tgid: None,
            comm: Some(entry.comm.clone()),
            task_scan_candidate: false,
            active_task_list_member: entry.active_list_member,
            pid_table_member: Some(true),
            init_pid_namespace_idr_member: pid_table_is_xarray.then_some(true),
            task_struct_cache_member: if task_cache_addresses.contains(&entry.task_address) {
                Some(true)
            } else {
                task_cache_complete.then_some(false)
            },
            scheduler_pointer_scan_member: if psscan_by_address.contains_key(&entry.task_address) {
                Some(true)
            } else {
                psscan_view_complete.then_some(false)
            },
            parent_pointer_view_member: if parent_addresses.contains(&entry.task_address) {
                Some(true)
            } else {
                parent_view_complete.then_some(false)
            },
            thread_leader_view_member: if thread_leader_addresses.contains(&entry.task_address) {
                Some(true)
            } else {
                thread_leader_view_complete.then_some(false)
            },
            view_state: "pending".into(),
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
            pid: Some(entry.tid),
            tgid: Some(entry.pid),
            comm: Some(entry.comm.clone()),
            task_scan_candidate: false,
            active_task_list_member: entry.active_list_member,
            pid_table_member: if pid_table
                .tasks
                .iter()
                .any(|task| task.task_address == entry.offset)
            {
                Some(true)
            } else {
                pid_table_complete.then_some(false)
            },
            init_pid_namespace_idr_member: if pid_table_is_xarray {
                if pid_table
                    .tasks
                    .iter()
                    .any(|task| task.task_address == entry.offset)
                {
                    Some(true)
                } else {
                    pid_table_complete.then_some(false)
                }
            } else {
                None
            },
            task_struct_cache_member: Some(true),
            scheduler_pointer_scan_member: if psscan_by_address.contains_key(&entry.offset) {
                Some(true)
            } else {
                psscan_view_complete.then_some(false)
            },
            parent_pointer_view_member: if parent_addresses.contains(&entry.offset) {
                Some(true)
            } else {
                parent_view_complete.then_some(false)
            },
            thread_leader_view_member: if thread_leader_addresses.contains(&entry.offset) {
                Some(true)
            } else {
                thread_leader_view_complete.then_some(false)
            },
            view_state: "pending".into(),
        };
        by_address.insert(entry.offset, rows.len());
        rows.push(row);
    }

    let mut auxiliary_addresses = parent_addresses.clone();
    auxiliary_addresses.extend(thread_leader_addresses.iter().copied());
    auxiliary_addresses.extend(psscan_by_address.keys().copied());
    for address in auxiliary_addresses {
        if by_address.contains_key(&address) {
            continue;
        }
        let psscan_entry = psscan_by_address.get(&address).copied();
        let row = LinuxPsxViewRow {
            task_address: Some(address),
            candidate_file_offset: psscan_entry.map(|entry| entry.file_offset),
            pid: psscan_entry.map(|entry| entry.tid),
            tgid: psscan_entry.map(|entry| entry.pid),
            comm: psscan_entry.map(|entry| entry.comm.clone()),
            task_scan_candidate: false,
            active_task_list_member: psscan_entry
                .and_then(|entry| entry.active_list_member)
                .or_else(|| {
                    candidates
                        .active_list_status
                        .eq("complete")
                        .then_some(false)
                }),
            pid_table_member: if pid_table
                .tasks
                .iter()
                .any(|task| task.task_address == address)
            {
                Some(true)
            } else {
                pid_table_complete.then_some(false)
            },
            init_pid_namespace_idr_member: if pid_table_is_xarray {
                if pid_table
                    .tasks
                    .iter()
                    .any(|task| task.task_address == address)
                {
                    Some(true)
                } else {
                    pid_table_complete.then_some(false)
                }
            } else {
                None
            },
            task_struct_cache_member: if task_cache_addresses.contains(&address) {
                Some(true)
            } else {
                task_cache_complete.then_some(false)
            },
            scheduler_pointer_scan_member: if psscan_by_address.contains_key(&address) {
                Some(true)
            } else {
                psscan_view_complete.then_some(false)
            },
            parent_pointer_view_member: if parent_addresses.contains(&address) {
                Some(true)
            } else {
                parent_view_complete.then_some(false)
            },
            thread_leader_view_member: if thread_leader_addresses.contains(&address) {
                Some(true)
            } else {
                thread_leader_view_complete.then_some(false)
            },
            view_state: "pending".into(),
        };
        by_address.insert(address, rows.len());
        rows.push(row);
    }

    let mut absent_from_enumeration = 0usize;
    for row in &mut rows {
        row.view_state = classify_views(
            row.task_scan_candidate,
            row.active_task_list_member,
            row.pid_table_member,
            row.task_struct_cache_member,
            row.scheduler_pointer_scan_member,
            row.parent_pointer_view_member,
            row.thread_leader_view_member,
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
        && parent_view_complete
        && thread_leader_view_complete
        && psscan_view_complete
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
    if !pid_table_complete {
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
    if !parent_view_complete {
        diagnostics.push(format!(
            "parent-pointer view is incomplete (active-list status={}, task scan status={})",
            candidates.active_list_status, candidates.status
        ));
    }
    if !thread_leader_view_complete {
        diagnostics.push(
            "thread-leader view is incomplete because the PID table or group_leader pointers are unavailable".into(),
        );
    }
    if !psscan_view_complete {
        diagnostics.push(format!(
            "Volatility-compatible scheduler-pointer psscan is unavailable or incomplete (source={}, scan status={})",
            psscan.candidate_source, psscan.candidate_scan_status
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
        parent_pointer_view_status: if parent_view_complete {
            "complete"
        } else {
            "incomplete"
        },
        thread_leader_view_status: if thread_leader_view_complete {
            "complete"
        } else {
            "incomplete"
        },
        psscan_view_status: psscan.candidate_scan_status,
        candidate_count: candidates.tasks.len(),
        pid_table_count: pid_table.candidate_count,
        task_cache_count: task_cache.task_count,
        parent_pointer_count: parent_addresses.len(),
        thread_leader_count: thread_leader_addresses.len(),
        psscan_count: psscan.candidate_count,
        row_count,
        candidate_absent_from_enumeration_views: absent_from_enumeration,
        rows,
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks: vec![
            format!("compared {} physical task candidates with {} PID-table tasks", candidates.tasks.len(), pid_table.candidate_count),
            format!("compared task candidates with {} allocated task_struct SLAB cache objects", task_cache.task_count),
            format!("collected {} distinct parent task addresses from the active task list", parent_addresses.len()),
            format!("collected {} distinct thread-leader addresses from the PID table", thread_leader_addresses.len()),
            format!("compared {} scheduler-signature psscan candidates", psscan.candidate_count),
            "compared task identities by kernel virtual task_struct address across available views".into(),
        ],
        limitations: vec![
            "The view compares physical task candidates, active task list, initial PID namespace PID table, legacy task_struct SLAB cache, parent pointers, thread leaders, and profile scheduler-pointer psscan. Volatility's pool-signature psscan is only available when exact scheduler symbols and offsets resolve; SLUB caches, radix-tree PID tables, and other sources remain unsupported or non-equivalent.".into(),
            "The PID view supports the initial namespace XArray IDR and profile-described legacy pid_hash table; radix-tree IDRs and nested namespaces are unsupported.".into(),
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
    psscan: Option<bool>,
    parent_pointer: Option<bool>,
    thread_leader: Option<bool>,
) -> String {
    let views = [
        active,
        pid_table,
        task_cache,
        psscan,
        parent_pointer,
        thread_leader,
    ];
    let all_true = views.iter().all(|view| *view == Some(true));
    let all_false = views.iter().all(|view| *view == Some(false));
    if candidate && all_true {
        "present_in_all_views".into()
    } else if candidate && all_false {
        "candidate_absent_from_enumeration_views".into()
    } else if candidate && views.iter().all(Option::is_some) {
        "candidate_in_some_enumeration_views".into()
    } else if candidate {
        "candidate_with_incomplete_views".into()
    } else if views.iter().any(|view| *view == Some(true)) {
        "enumeration_views_only".into()
    } else {
        "candidate_with_incomplete_views".into()
    }
}
