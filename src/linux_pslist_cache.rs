use anyhow::Result;
use serde::Serialize;
use std::collections::HashMap;

use crate::image::MemoryImage;
use crate::linux_processes::{
    LinuxProcessResult, LinuxTask, parse_task_candidate, parse_task_layout_from_profile,
    scan_linux_processes,
};
use crate::linux_slabinfo::{read_kernel_range, scan_linux_slab_cache_objects};

const MAX_TASKS: usize = 100_000;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxPsListCacheEntry {
    pub offset: u64,
    pub pid: u32,
    pub tid: u32,
    pub ppid: Option<u32>,
    pub comm: String,
    pub allocated: bool,
    pub active_list_member: Option<bool>,
    pub validation: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxPsListCacheResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub pid_filter: Vec<u32>,
    pub include_unallocated: bool,
    pub cache_status: &'static str,
    pub task_cache_found: bool,
    pub cache_candidate_count: usize,
    pub task_count: usize,
    pub tasks: Vec<LinuxPsListCacheEntry>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

/// Enumerate task_structs from the legacy SLAB cache, including free objects on request.
pub fn scan_linux_pslist_cache(
    image: &MemoryImage,
    pids: &[u32],
    max_results: usize,
    include_unallocated: bool,
) -> Result<LinuxPsListCacheResult> {
    let max_results = max_results.clamp(1, MAX_TASKS);
    let active = scan_linux_processes(image, MAX_TASKS)?;
    scan_linux_pslist_cache_with_tasks(image, pids, max_results, include_unallocated, &active)
}

pub(crate) fn scan_linux_pslist_cache_with_tasks(
    image: &MemoryImage,
    pids: &[u32],
    max_results: usize,
    include_unallocated: bool,
    active: &LinuxProcessResult,
) -> Result<LinuxPsListCacheResult> {
    let max_results = max_results.clamp(1, MAX_TASKS);
    let mut slab = scan_linux_slab_cache_objects(
        image,
        active,
        "task_struct",
        MAX_TASKS,
        include_unallocated,
    )?;

    let Some(profile) = slab.profile.as_ref() else {
        return Ok(blocked_result(
            &active,
            slab.status,
            pids,
            include_unallocated,
            max_results,
            slab.diagnostics,
            slab.limitations,
        ));
    };
    let Some(layout) = parse_task_layout_from_profile(profile) else {
        let mut limitations = slab.limitations;
        limitations.push("The matched profile does not describe task_struct fields needed to validate cache objects.".into());
        return Ok(blocked_result(
            &active,
            "unsupported",
            pids,
            include_unallocated,
            max_results,
            slab.diagnostics,
            limitations,
        ));
    };
    let Some(root) = slab.kernel_root.or(slab.direct_map_base) else {
        let mut limitations = slab.limitations;
        limitations.push(
            "The kernel mapping needed to read task_struct cache objects is unavailable.".into(),
        );
        return Ok(blocked_result(
            &active,
            "blocked",
            pids,
            include_unallocated,
            max_results,
            slab.diagnostics,
            limitations,
        ));
    };
    if slab.pointer_width != Some(layout.pointer_width) {
        let mut limitations = slab.limitations;
        limitations
            .push("The allocator and task_struct profile pointer widths do not match.".into());
        return Ok(blocked_result(
            &active,
            "unsupported",
            pids,
            include_unallocated,
            max_results,
            slab.diagnostics,
            limitations,
        ));
    }

    let Some(cache) = slab
        .caches
        .iter_mut()
        .find(|cache| cache.name == "task_struct")
    else {
        return Ok(LinuxPsListCacheResult {
            extractor: "linux_pslist_cache",
            status: slab.status,
            kernel_release: active.kernel_release.clone().or(slab.kernel_release),
            profile_source: slab.profile_source,
            pid_filter: pids.to_vec(),
            include_unallocated,
            cache_status: slab.status,
            task_cache_found: false,
            cache_candidate_count: 0,
            task_count: 0,
            tasks: Vec::new(),
            result_limit: max_results,
            truncated: slab.truncated,
            diagnostics: slab.diagnostics,
            completed_checks: slab.completed_checks,
            limitations: vec!["The completed SLAB cache walk did not find a cache named task_struct. SLUB cache enumeration is not supported.".into()],
        });
    };

    let mut active_by_address = HashMap::new();
    let mut active_parents = HashMap::new();
    for task in &active.tasks {
        if let Some(address) = task
            .kernel_virtual_address
            .or_else(|| slab.direct_map_base?.checked_add(task.physical_address?))
        {
            active_by_address.insert(address, task.active_list_member);
            active_parents.insert(address, task.tgid);
        }
    }
    let mut objects = cache
        .object_addresses
        .drain(..)
        .map(|address| (address, true))
        .collect::<Vec<_>>();
    if include_unallocated {
        objects.extend(
            cache
                .unallocated_object_addresses
                .drain(..)
                .map(|address| (address, false)),
        );
    }
    objects.sort_unstable_by_key(|(address, allocated)| (*address, !*allocated));
    objects.dedup_by_key(|(address, _)| *address);
    let cache_candidate_count = objects.len();
    let mut parsed = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for (address, allocated) in objects {
        if !seen.insert(address) {
            continue;
        }
        let Some(bytes) = read_kernel_range(
            image,
            root,
            slab.direct_map_base,
            address,
            layout.size,
            layout.pointer_width,
        ) else {
            slab.diagnostics.push(format!(
                "task_struct cache object at 0x{address:x} is unreadable"
            ));
            continue;
        };
        let physical = slab
            .direct_map_base
            .and_then(|base| address.checked_sub(base));
        let task = parse_task_candidate(&bytes, 0, physical.unwrap_or_default(), physical, &layout);
        let Some(task) = task else {
            continue;
        };
        if !pids.is_empty() && !pids.contains(&task.pid) {
            continue;
        }
        parsed.push((address, allocated, task));
    }
    let mut parent_pids = active_parents;
    for (address, _, task) in &parsed {
        parent_pids.insert(*address, task.tgid);
    }
    let mut rows = parsed
        .iter()
        .map(|(address, allocated, task)| {
            let active_member = active_by_address
                .get(address)
                .copied()
                .flatten()
                .or_else(|| (active.active_list_status == "complete").then_some(false));
            let ppid = task
                .parent_pid
                .or_else(|| parent_pids.get(&task.real_parent_pointer).copied());
            cache_entry(*address, *allocated, task, ppid, active_member)
        })
        .collect::<Vec<_>>();
    rows.sort_unstable_by_key(|row| (row.pid, row.tid, row.offset));
    let truncated = slab.truncated || rows.len() > max_results;
    rows.truncate(max_results);
    let status = if truncated || !slab.diagnostics.is_empty() || slab.status == "incomplete" {
        "incomplete"
    } else if rows.is_empty() {
        slab.status
    } else {
        "partial"
    };
    let mut limitations = slab.limitations;
    limitations.push("Only the legacy SLAB allocator's task_struct cache is enumerated; SLUB kmem_cache_node/slab objects are not supported.".into());
    if truncated {
        limitations.push(
            "The SLAB object walk or returned task rows reached a configured result bound.".into(),
        );
    }
    Ok(LinuxPsListCacheResult {
        extractor: "linux_pslist_cache",
        status,
        kernel_release: active.kernel_release.clone().or(slab.kernel_release),
        profile_source: slab.profile_source,
        pid_filter: pids.to_vec(),
        include_unallocated,
        cache_status: slab.status,
        task_cache_found: true,
        cache_candidate_count,
        task_count: rows.len(),
        tasks: rows,
        result_limit: max_results,
        truncated,
        diagnostics: slab.diagnostics,
        completed_checks: vec![
            "enumerated task_struct objects from the profile-described legacy SLAB cache".into(),
            "validated candidate task_struct fields and optionally retained unallocated objects"
                .into(),
            "cross-referenced cache object addresses against the independent active task scan"
                .into(),
        ],
        limitations,
    })
}

fn cache_entry(
    offset: u64,
    allocated: bool,
    task: &LinuxTask,
    ppid: Option<u32>,
    active_list_member: Option<bool>,
) -> LinuxPsListCacheEntry {
    LinuxPsListCacheEntry {
        offset,
        pid: task.tgid,
        tid: task.pid,
        ppid,
        comm: task.comm.clone(),
        allocated,
        active_list_member,
        validation: task.validation,
    }
}

fn blocked_result(
    active: &LinuxProcessResult,
    status: &'static str,
    pids: &[u32],
    include_unallocated: bool,
    max_results: usize,
    diagnostics: Vec<String>,
    mut limitations: Vec<String>,
) -> LinuxPsListCacheResult {
    limitations.push("Requires an exact Linux profile and a readable legacy task_struct SLAB cache; SLUB caches are unsupported.".into());
    LinuxPsListCacheResult {
        extractor: "linux_pslist_cache",
        status,
        kernel_release: active.kernel_release.clone(),
        profile_source: active.profile_source.clone(),
        pid_filter: pids.to_vec(),
        include_unallocated,
        cache_status: status,
        task_cache_found: false,
        cache_candidate_count: 0,
        task_count: 0,
        tasks: Vec::new(),
        result_limit: max_results,
        truncated: false,
        diagnostics,
        completed_checks: Vec::new(),
        limitations,
    }
}
