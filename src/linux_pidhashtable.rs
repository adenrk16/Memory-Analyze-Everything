use anyhow::Result;
use serde::Serialize;
use std::collections::{HashMap, HashSet};

use crate::image::MemoryImage;
use crate::linux_banner::extract_linux_banners;
use crate::linux_process_memory::infer_direct_map_base;
use crate::linux_processes::{
    LinuxProcessResult, LinuxProfile, attribute_usize, linux_symbol_address,
    linux_symbol_runtime_matches, parse_task_layout_from_profile, visit_linux_profiles_with,
};

const MAX_XARRAY_NODES: usize = 100_000;
const MAX_PID_ENTRIES: usize = 1_000_000;
const MAX_TASK_SIZE: usize = 1024 * 1024;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxPidHashTask {
    pub task_address: u64,
    pub physical_address: u64,
    pub file_offset: Option<u64>,
    pub pid: u32,
    pub tid: u32,
    pub parent_pid: Option<u32>,
    pub comm: String,
    pub group_leader_address: Option<u64>,
    pub active_list_member: Option<bool>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxPidHashResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub implementation: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub namespace_symbol: Option<u64>,
    pub namespace_physical_address: Option<u64>,
    pub active_list_status: &'static str,
    pub active_list_count: Option<usize>,
    pub tasks: Vec<LinuxPidHashTask>,
    pub candidate_count: usize,
    pub pid_object_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PidHashLayout {
    pointer_width: usize,
    pid_namespace_size: usize,
    init_pid_ns_idr: usize,
    idr_rt: usize,
    xarray_head: usize,
    xa_node_size: usize,
    xa_node_shift: usize,
    xa_node_slots: usize,
    xa_slot_count: usize,
    pid_size: usize,
    pid_tasks: usize,
    pidtype_pid: usize,
    hlist_head_first: usize,
    task_size: usize,
    task_pid: usize,
    task_tgid: usize,
    task_parent: usize,
    task_real_parent: usize,
    task_group_leader: Option<usize>,
    task_comm: usize,
    task_comm_len: usize,
    task_pid_links: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LegacyPidHashLayout {
    pointer_width: usize,
    task_size: usize,
    task_pid: usize,
    task_tgid: usize,
    task_parent: usize,
    task_real_parent: usize,
    task_group_leader: Option<usize>,
    task_comm: usize,
    task_comm_len: usize,
    task_pid_links: usize,
    pid_size: usize,
    pid_tasks: usize,
    pid_numbers: usize,
    pidtype_pid: usize,
    upid_size: usize,
    upid_nr: usize,
    upid_pid_chain: usize,
    hlist_head_size: usize,
    hlist_head_first: usize,
    hlist_node_size: usize,
    hlist_node_next: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SupportedPidHashLayout {
    XArray(PidHashLayout),
    Legacy(LegacyPidHashLayout),
}

pub fn scan_linux_pidhashtable(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    max_results: usize,
) -> Result<LinuxPidHashResult> {
    let max_results = max_results.clamp(1, 100_000);
    let Some(release) = tasks.kernel_release.clone() else {
        return Ok(blocked_result(
            tasks,
            max_results,
            "Linux kernel release is unavailable",
        ));
    };
    let Some(source) = tasks.profile_source.as_deref() else {
        return Ok(blocked_result(
            tasks,
            max_results,
            "Linux process scan did not resolve a compatible profile",
        ));
    };
    let banners = extract_linux_banners(image, 100)?;
    let Some(banner) = banners.banners.first() else {
        return Ok(blocked_result(
            tasks,
            max_results,
            "Linux kernel banner is unavailable",
        ));
    };
    let mut result = None;
    visit_linux_profiles_with(
        &release,
        &banner.banner,
        parse_supported_pid_hash_layout,
        |profile, layout| {
            if profile.source != source {
                return Ok(false);
            }
            result = Some(match layout {
                SupportedPidHashLayout::XArray(layout) => {
                    scan_with_layout(image, tasks, &profile, layout, max_results)
                }
                SupportedPidHashLayout::Legacy(layout) => {
                    scan_legacy_with_layout(image, tasks, &profile, layout, max_results)
                }
            });
            Ok(true)
        },
    )?;
    Ok(result.unwrap_or_else(|| {
        blocked_result(
            tasks,
            max_results,
            "the selected profile lacks a supported XArray pid_namespace IDR or legacy pid_hash layout",
        )
    }))
}

fn blocked_result(
    source: &LinuxProcessResult,
    result_limit: usize,
    diagnostic: &'static str,
) -> LinuxPidHashResult {
    LinuxPidHashResult {
        extractor: "linux_pidhashtable",
        status: "blocked",
        implementation: "unavailable",
        kernel_release: source.kernel_release.clone(),
        profile_source: source.profile_source.clone(),
        namespace_symbol: None,
        namespace_physical_address: None,
        active_list_status: source.active_list_status,
        active_list_count: source.active_list_count,
        tasks: Vec::new(),
        candidate_count: 0,
        pid_object_count: 0,
        result_limit,
        truncated: false,
        diagnostics: vec![diagnostic.into()],
        completed_checks: Vec::new(),
        limitations: vec!["The PID table was not inspected because neither a supported exact-profile XArray IDR nor a supported legacy pid_hash layout was available.".into()],
    }
}

fn scan_with_layout(
    image: &MemoryImage,
    source: &LinuxProcessResult,
    profile: &LinuxProfile,
    layout: PidHashLayout,
    result_limit: usize,
) -> LinuxPidHashResult {
    let Some(init_task_symbol) = linux_symbol_address(profile, "init_task") else {
        return blocked_result(source, result_limit, "init_task symbol is unavailable");
    };
    let Some(init_pid_ns_symbol) = linux_symbol_address(profile, "init_pid_ns") else {
        return blocked_result(source, result_limit, "init_pid_ns symbol is unavailable");
    };
    let root_candidates = source
        .tasks
        .iter()
        .filter(|task| task.pid == 0 && task.tgid == 0 && task.comm.starts_with("swapper"))
        .filter(|task| task.physical_address.is_some())
        .collect::<Vec<_>>();
    let Some(root_task) = root_candidates
        .iter()
        .copied()
        .find(|task| task.active_list_member == Some(true))
        .or_else(|| (root_candidates.len() == 1).then(|| root_candidates[0]))
    else {
        return blocked_result(
            source,
            result_limit,
            "a unique profile-validated PID 0 task is unavailable",
        );
    };
    let root_anchor_valid = if layout.pointer_width == 8 {
        linux_symbol_runtime_matches(init_task_symbol, root_task.real_parent_pointer)
            || (root_candidates.len() == 1
                && root_task.validation == "structure_validated"
                && source.active_list_status == "complete")
    } else {
        root_candidates.len() == 1
            && root_task.validation == "structure_validated"
            && source.active_list_status == "complete"
    };
    if !root_anchor_valid {
        return blocked_result(
            source,
            result_limit,
            "PID 0 does not provide a verified init_task symbol anchor",
        );
    }
    let Some(root_physical) = root_task.physical_address else {
        return blocked_result(
            source,
            result_limit,
            "PID 0 physical address is unavailable",
        );
    };
    let Some(namespace_physical) =
        relocate_physical_symbol(init_task_symbol, init_pid_ns_symbol, root_physical)
    else {
        return blocked_result(
            source,
            result_limit,
            "init_pid_ns cannot be relocated from the PID 0 physical anchor",
        );
    };
    let Some(direct_map_base) = infer_direct_map_base(&source.tasks) else {
        return blocked_result(
            source,
            result_limit,
            "kernel direct-map translation could not be inferred",
        );
    };
    let Some(namespace) = image
        .read_physical_range(namespace_physical, layout.pid_namespace_size)
        .ok()
    else {
        return blocked_result(
            source,
            result_limit,
            "relocated init_pid_ns is unreadable in the capture",
        );
    };
    let idr_at = layout.init_pid_ns_idr;
    let Some(idr_root_offset) = idr_at.checked_add(layout.idr_rt) else {
        return blocked_result(source, result_limit, "pid_namespace.idr offset overflowed");
    };
    let Some(xarray_head_offset) = idr_root_offset.checked_add(layout.xarray_head) else {
        return blocked_result(
            source,
            result_limit,
            "pid_namespace IDR xarray head offset overflowed",
        );
    };
    let Some(head) = read_word(&namespace, xarray_head_offset, layout.pointer_width) else {
        return blocked_result(
            source,
            result_limit,
            "pid_namespace IDR xarray head is unreadable",
        );
    };

    let (pid_objects, mut diagnostics, tree_truncated) =
        collect_xarray_entries(image, head, direct_map_base, &layout);
    let mut rows = Vec::new();
    let mut seen_tasks = HashSet::new();
    let mut incomplete = tree_truncated || !diagnostics.is_empty();
    let active_addresses = source
        .tasks
        .iter()
        .filter_map(|task| Some((task.kernel_virtual_address?, task.active_list_member?)))
        .collect::<HashMap<_, _>>();
    for pid_address in &pid_objects {
        if rows.len() >= result_limit {
            break;
        }
        let Some(pid) = read_kernel_range(
            image,
            *pid_address,
            layout.pid_size,
            layout.pointer_width,
            direct_map_base,
        ) else {
            diagnostics.push(format!("pid object at 0x{pid_address:x} is unreadable"));
            incomplete = true;
            continue;
        };
        let Some(tasks_offset) = layout.pid_tasks.checked_add(
            layout
                .pidtype_pid
                .checked_mul(layout.pointer_width)
                .unwrap_or(usize::MAX),
        ) else {
            diagnostics.push("pid.tasks[PIDTYPE_PID] offset overflowed".into());
            incomplete = true;
            break;
        };
        let Some(task_node) = read_word(
            &pid,
            tasks_offset + layout.hlist_head_first,
            layout.pointer_width,
        ) else {
            diagnostics.push(format!(
                "pid.tasks[PIDTYPE_PID].first at pid object 0x{pid_address:x} is unreadable"
            ));
            incomplete = true;
            continue;
        };
        if task_node == 0 {
            continue;
        }
        let Some(task_address) = task_node.checked_sub(layout.task_pid_links as u64) else {
            diagnostics.push(format!(
                "PID link 0x{task_node:x} precedes task_struct.pid_links"
            ));
            incomplete = true;
            continue;
        };
        if !seen_tasks.insert(task_address) {
            continue;
        }
        let Some(task_bytes) = read_kernel_range(
            image,
            task_address,
            layout.task_size,
            layout.pointer_width,
            direct_map_base,
        ) else {
            diagnostics.push(format!("task_struct at 0x{task_address:x} is unreadable"));
            incomplete = true;
            continue;
        };
        let (Some(pid), Some(tgid), Some(parent), Some(real_parent)) = (
            read_word(&task_bytes, layout.task_pid, layout.pointer_width),
            read_word(&task_bytes, layout.task_tgid, layout.pointer_width),
            read_word(&task_bytes, layout.task_parent, layout.pointer_width),
            read_word(&task_bytes, layout.task_real_parent, layout.pointer_width),
        ) else {
            diagnostics.push(format!(
                "task_struct identity or parent fields at 0x{task_address:x} are unreadable"
            ));
            incomplete = true;
            continue;
        };
        if pid == 0
            || pid > 1_000_000
            || tgid == 0
            || tgid > 1_000_000
            || !is_kernel_pointer(parent, layout.pointer_width)
        {
            diagnostics.push(format!(
                "task_struct at 0x{task_address:x} failed PID or parent-pointer validation"
            ));
            incomplete = true;
            continue;
        }
        if read_kernel_range(
            image,
            parent,
            layout.task_size,
            layout.pointer_width,
            direct_map_base,
        )
        .is_none()
        {
            diagnostics.push(format!("parent task at 0x{parent:x} is unreadable"));
            incomplete = true;
            continue;
        }
        let Some(comm_end) = layout.task_comm.checked_add(layout.task_comm_len) else {
            incomplete = true;
            diagnostics.push("task_struct.comm range overflowed".into());
            continue;
        };
        let Some(comm_bytes) = task_bytes.get(layout.task_comm..comm_end) else {
            incomplete = true;
            diagnostics.push(format!(
                "task_struct.comm at 0x{task_address:x} is outside the profile-described task size"
            ));
            continue;
        };
        let comm_end = comm_bytes
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(comm_bytes.len());
        let comm = String::from_utf8_lossy(&comm_bytes[..comm_end]).into_owned();
        if comm.is_empty() {
            incomplete = true;
            diagnostics.push(format!(
                "task_struct.comm at 0x{task_address:x} is empty or unreadable"
            ));
            continue;
        }
        let parent_pid = if is_kernel_pointer(real_parent, layout.pointer_width) {
            read_kernel_word(
                image,
                real_parent.saturating_add(layout.task_tgid as u64),
                layout.pointer_width,
                direct_map_base,
            )
            .and_then(|value| u32::try_from(value).ok())
        } else {
            None
        };
        let group_leader_address = layout
            .task_group_leader
            .and_then(|offset| read_word(&task_bytes, offset, layout.pointer_width))
            .filter(|address| is_kernel_pointer(*address, layout.pointer_width));
        if layout.task_group_leader.is_some() && group_leader_address.is_none() {
            diagnostics.push(format!(
                "group_leader pointer at task_struct 0x{task_address:x} is unreadable or malformed"
            ));
            incomplete = true;
        }
        let Some(physical_address) = task_address.checked_sub(direct_map_base) else {
            diagnostics.push(format!(
                "task_struct address 0x{task_address:x} is outside the inferred direct map"
            ));
            incomplete = true;
            continue;
        };
        rows.push(LinuxPidHashTask {
            task_address,
            physical_address,
            file_offset: image.physical_to_file_offset(physical_address),
            pid: tgid as u32,
            tid: pid as u32,
            parent_pid,
            comm,
            group_leader_address,
            active_list_member: active_addresses.get(&task_address).copied().or_else(|| {
                (source.active_list_status == "complete" && !source.truncated).then_some(false)
            }),
        });
    }
    rows.sort_unstable_by_key(|task| (task.pid, task.tid, task.task_address));
    let truncated =
        tree_truncated || pid_objects.len() > MAX_PID_ENTRIES || rows.len() >= result_limit;
    if truncated {
        incomplete = true;
        diagnostics.push("PID table traversal or result count reached a configured bound".into());
    }
    if source.active_list_status != "complete" || source.truncated {
        incomplete = true;
    }
    let status = if incomplete {
        "incomplete"
    } else if rows.is_empty() {
        "not_found"
    } else {
        "found"
    };
    let mut limitations = vec![
        "This implementation covers the XArray-backed init_pid_ns IDR; legacy pid_hash profiles use a separate supported path when pid.numbers and upid.pid_chain are described.".into(),
        "The PID table reports tasks in the initial PID namespace; nested PID namespace views are not enumerated.".into(),
        "Image comparison with Volatility is pending.".into(),
    ];
    if source.active_list_status != "complete" || source.truncated {
        limitations.push(
            "Active-list comparison and task coverage are limited by the source process scan."
                .into(),
        );
    }
    if truncated {
        limitations.push(format!(
            "The PID table result limit {result_limit} or traversal safety bound was reached."
        ));
    }
    LinuxPidHashResult {
        extractor: "linux_pidhashtable",
        status,
        implementation: "xarray_pid_namespace_idr",
        kernel_release: source.kernel_release.clone(),
        profile_source: Some(profile.source.clone()),
        namespace_symbol: Some(init_pid_ns_symbol),
        namespace_physical_address: Some(namespace_physical),
        active_list_status: source.active_list_status,
        active_list_count: source.active_list_count,
        candidate_count: rows.len(),
        pid_object_count: pid_objects.len(),
        tasks: rows,
        result_limit,
        truncated,
        diagnostics,
        completed_checks: vec![
            "relocated init_pid_ns from the profile init_task symbol and verified PID 0 physical anchor".into(),
            "walked the XArray-backed IDR with pointer-tag, cycle, and node-count checks".into(),
            "resolved PIDTYPE_PID task links and validated task IDs, parent pointer, and comm".into(),
        ],
        limitations,
    }
}

fn collect_xarray_entries(
    image: &MemoryImage,
    head: u64,
    direct_map_base: u64,
    layout: &PidHashLayout,
) -> (Vec<u64>, Vec<String>, bool) {
    let mut entries = Vec::new();
    let mut diagnostics = Vec::new();
    let mut pending = vec![head];
    let mut visited = HashSet::new();
    let mut truncated = false;
    while let Some(entry) = pending.pop() {
        if entry == 0 {
            continue;
        }
        if entry & 3 == 2 {
            let node_address = entry & !3;
            if !visited.insert(node_address) {
                diagnostics.push(format!("XArray revisited node 0x{node_address:x}"));
                continue;
            }
            if visited.len() > MAX_XARRAY_NODES {
                truncated = true;
                break;
            }
            let Some(node) = read_kernel_range(
                image,
                node_address,
                layout.xa_node_size,
                layout.pointer_width,
                direct_map_base,
            ) else {
                diagnostics.push(format!("XArray node 0x{node_address:x} is unreadable"));
                continue;
            };
            let Some(shift) = node.get(layout.xa_node_shift).copied() else {
                diagnostics.push(format!(
                    "XArray node 0x{node_address:x} has no readable shift"
                ));
                continue;
            };
            if shift > 60 {
                diagnostics.push(format!(
                    "XArray node 0x{node_address:x} has implausible shift {shift}"
                ));
                continue;
            }
            let mut children = Vec::new();
            for index in 0..layout.xa_slot_count {
                let Some(offset) = layout
                    .xa_node_slots
                    .checked_add(index.saturating_mul(layout.pointer_width))
                else {
                    truncated = true;
                    break;
                };
                let Some(value) = read_word(&node, offset, layout.pointer_width) else {
                    diagnostics.push(format!(
                        "XArray slot {index} in node 0x{node_address:x} is unreadable"
                    ));
                    continue;
                };
                if value == 0 {
                    continue;
                }
                match value & 3 {
                    2 => children.push(value),
                    0 if is_kernel_pointer(value, layout.pointer_width) => {
                        entries.push(value);
                        if entries.len() >= MAX_PID_ENTRIES {
                            truncated = true;
                            break;
                        }
                    }
                    _ => {} // XArray value, retry, or exceptional tag.
                }
            }
            pending.extend(children.into_iter().rev());
        } else if entry & 3 == 0 && is_kernel_pointer(entry, layout.pointer_width) {
            entries.push(entry);
        }
        if pending.len() > MAX_XARRAY_NODES || entries.len() > MAX_PID_ENTRIES {
            truncated = true;
            break;
        }
    }
    entries.sort_unstable();
    entries.dedup();
    (entries, diagnostics, truncated)
}

fn parse_pid_hash_layout(profile: &LinuxProfile) -> Option<PidHashLayout> {
    let task = parse_task_layout_from_profile(profile)?;
    let pointer_width = task.pointer_width;
    let pid_namespace_size = profile_structure_size(profile, "pid_namespace")?;
    let init_pid_ns_idr = profile_member_offset(profile, "pid_namespace", "idr")?;
    let idr_rt = profile_member_offset(profile, "idr", "idr_rt")?;
    let xarray_head = profile_member_offset(profile, "xarray", "xa_head")?;
    let xa_node_size = profile_structure_size(profile, "xa_node")?;
    let xa_node_shift = profile_member_offset(profile, "xa_node", "shift")?;
    let xa_node_slots = profile_member_offset(profile, "xa_node", "slots")?;
    let xa_slot_count = profile_array_count(profile, "xa_node", "slots")?;
    let pid_size = profile_structure_size(profile, "pid")?;
    let pid_tasks = profile_member_offset(profile, "pid", "tasks")?;
    let pidtype_pid = profile_enum_constant(profile, "pid_type", "PIDTYPE_PID")?;
    let hlist_head_first = profile_member_offset(profile, "hlist_head", "first")?;
    let task_pid = profile_member_offset(profile, "task_struct", "pid")?;
    let task_tgid = profile_member_offset(profile, "task_struct", "tgid")?;
    let task_parent = profile_member_offset(profile, "task_struct", "parent")?;
    let task_real_parent = profile_member_offset(profile, "task_struct", "real_parent")?;
    let task_group_leader = profile_member_offset(profile, "task_struct", "group_leader");
    let task_comm = profile_member_offset(profile, "task_struct", "comm")?;
    let task_comm_len = profile_array_count(profile, "task_struct", "comm")?;
    let task_pid_links = profile_member_offset(profile, "task_struct", "pid_links")
        .or_else(|| profile_member_offset(profile, "task_struct", "pids"))?;
    if !matches!(pointer_width, 4 | 8)
        || xa_slot_count < 4
        || xa_slot_count > 256
        || task_comm_len == 0
        || task_comm_len > 64
    {
        return None;
    }
    if pid_namespace_size > MAX_TASK_SIZE || pid_size > MAX_TASK_SIZE || task.size > MAX_TASK_SIZE {
        return None;
    }
    Some(PidHashLayout {
        pointer_width,
        pid_namespace_size,
        init_pid_ns_idr,
        idr_rt,
        xarray_head,
        xa_node_size,
        xa_node_shift,
        xa_node_slots,
        xa_slot_count,
        pid_size,
        pid_tasks,
        pidtype_pid,
        hlist_head_first,
        task_size: task.size,
        task_pid,
        task_tgid,
        task_parent,
        task_real_parent,
        task_group_leader,
        task_comm,
        task_comm_len,
        task_pid_links,
    })
}

fn parse_supported_pid_hash_layout(profile: &LinuxProfile) -> Option<SupportedPidHashLayout> {
    parse_pid_hash_layout(profile)
        .map(SupportedPidHashLayout::XArray)
        .or_else(|| parse_legacy_pid_hash_layout(profile).map(SupportedPidHashLayout::Legacy))
}

fn parse_legacy_pid_hash_layout(profile: &LinuxProfile) -> Option<LegacyPidHashLayout> {
    let task = parse_task_layout_from_profile(profile)?;
    let pointer_width = task.pointer_width;
    let task_pid = profile_member_offset(profile, "task_struct", "pid")?;
    let task_tgid = profile_member_offset(profile, "task_struct", "tgid")?;
    let task_parent = profile_member_offset(profile, "task_struct", "parent")?;
    let task_real_parent = profile_member_offset(profile, "task_struct", "real_parent")?;
    let task_group_leader = profile_member_offset(profile, "task_struct", "group_leader");
    let task_comm = profile_member_offset(profile, "task_struct", "comm")?;
    let task_comm_len = profile_array_count(profile, "task_struct", "comm")?;
    let task_pid_links = profile_member_offset(profile, "task_struct", "pids")
        .or_else(|| profile_member_offset(profile, "task_struct", "pid_links"))?;
    let pid_size = profile_structure_size(profile, "pid")?;
    let pid_tasks = profile_member_offset(profile, "pid", "tasks")?;
    let pid_numbers = profile_member_offset(profile, "pid", "numbers")?;
    let pidtype_pid = profile_enum_constant(profile, "pid_type", "PIDTYPE_PID")?;
    let upid_size = profile_structure_size(profile, "upid")?;
    let upid_nr = profile_member_offset(profile, "upid", "nr")?;
    let upid_pid_chain = profile_member_offset(profile, "upid", "pid_chain")?;
    let hlist_head_size = profile_structure_size(profile, "hlist_head")?;
    let hlist_head_first = profile_member_offset(profile, "hlist_head", "first")?;
    let hlist_node_size = profile_structure_size(profile, "hlist_node")?;
    let hlist_node_next = profile_member_offset(profile, "hlist_node", "next")?;
    if !matches!(pointer_width, 4 | 8)
        || task.size > MAX_TASK_SIZE
        || pid_size > MAX_TASK_SIZE
        || upid_size > MAX_TASK_SIZE
        || task_comm_len == 0
        || task_comm_len > 64
        || pidtype_pid != 0
        || hlist_head_size < pointer_width
        || hlist_node_size < pointer_width
        || hlist_head_first.checked_add(pointer_width)? > hlist_head_size
        || hlist_node_next.checked_add(pointer_width)? > hlist_node_size
        || pid_tasks.checked_add(pidtype_pid.checked_add(1)?.checked_mul(hlist_head_size)?)?
            > pid_size
        || task_pid.checked_add(pointer_width)? > task.size
        || task_tgid.checked_add(pointer_width)? > task.size
        || task_parent.checked_add(pointer_width)? > task.size
        || task_real_parent.checked_add(pointer_width)? > task.size
        || task_comm.checked_add(task_comm_len)? > task.size
        || upid_nr.checked_add(4)? > upid_size
        || task_pid_links
            .checked_add(pidtype_pid.saturating_mul(hlist_node_size))?
            .checked_add(hlist_node_size)?
            > task.size
        || pid_numbers.checked_add(upid_size)? > pid_size
        || upid_pid_chain.checked_add(hlist_node_size)? > upid_size
    {
        return None;
    }
    Some(LegacyPidHashLayout {
        pointer_width,
        task_size: task.size,
        task_pid,
        task_tgid,
        task_parent,
        task_real_parent,
        task_group_leader,
        task_comm,
        task_comm_len,
        task_pid_links,
        pid_size,
        pid_tasks,
        pid_numbers,
        pidtype_pid,
        upid_size,
        upid_nr,
        upid_pid_chain,
        hlist_head_size,
        hlist_head_first,
        hlist_node_size,
        hlist_node_next,
    })
}

fn scan_legacy_with_layout(
    image: &MemoryImage,
    source: &LinuxProcessResult,
    profile: &LinuxProfile,
    layout: LegacyPidHashLayout,
    result_limit: usize,
) -> LinuxPidHashResult {
    let Some(init_task_symbol) = linux_symbol_address(profile, "init_task") else {
        return blocked_result(source, result_limit, "init_task symbol is unavailable");
    };
    let Some(pid_hash_symbol) = linux_symbol_address(profile, "pid_hash") else {
        return blocked_result(
            source,
            result_limit,
            "legacy pid_hash symbol is unavailable",
        );
    };
    let Some(pidhash_shift_symbol) = linux_symbol_address(profile, "pidhash_shift") else {
        return blocked_result(source, result_limit, "pidhash_shift symbol is unavailable");
    };
    let root_candidates = source
        .tasks
        .iter()
        .filter(|task| {
            task.pid == 0
                && task.tgid == 0
                && task.comm.starts_with("swapper")
                && task.physical_address.is_some()
        })
        .collect::<Vec<_>>();
    let Some(root_task) = root_candidates
        .iter()
        .copied()
        .find(|task| task.active_list_member == Some(true))
        .or_else(|| (root_candidates.len() == 1).then(|| root_candidates[0]))
    else {
        return blocked_result(
            source,
            result_limit,
            "a profile-validated PID 0 task is unavailable",
        );
    };
    let Some(root_physical) = root_task.physical_address else {
        return blocked_result(
            source,
            result_limit,
            "PID 0 physical address is unavailable",
        );
    };
    let root_anchor_valid = if layout.pointer_width == 8 {
        linux_symbol_runtime_matches(init_task_symbol, root_task.real_parent_pointer)
            || (root_candidates.len() == 1
                && root_task.validation == "structure_validated"
                && source.active_list_status == "complete")
    } else {
        root_candidates.len() == 1
            && root_task.validation == "structure_validated"
            && source.active_list_status == "complete"
    };
    if !root_anchor_valid {
        return blocked_result(
            source,
            result_limit,
            "PID 0 does not provide a verified init_task symbol anchor",
        );
    }
    let Some(direct_map_base) = infer_direct_map_base(&source.tasks) else {
        return blocked_result(
            source,
            result_limit,
            "kernel direct-map translation could not be inferred",
        );
    };
    let Some(shift_physical) =
        relocate_physical_symbol(init_task_symbol, pidhash_shift_symbol, root_physical)
    else {
        return blocked_result(
            source,
            result_limit,
            "pidhash_shift physical address overflowed",
        );
    };
    let Ok(shift_bytes) = image.read_page_frame_range(shift_physical, 4) else {
        return blocked_result(
            source,
            result_limit,
            "pidhash_shift is unreadable in the capture",
        );
    };
    let Some(shift) = read_word(&shift_bytes, 0, 4).and_then(|value| u32::try_from(value).ok())
    else {
        return blocked_result(source, result_limit, "pidhash_shift is malformed");
    };
    if !(4..=20).contains(&shift) {
        return blocked_result(
            source,
            result_limit,
            "pidhash_shift is outside the supported bounded range",
        );
    }
    let bucket_count = 1usize << shift;
    let Some(hash_symbol_physical) =
        relocate_physical_symbol(init_task_symbol, pid_hash_symbol, root_physical)
    else {
        return blocked_result(source, result_limit, "pid_hash physical address overflowed");
    };
    let Ok(hash_symbol_bytes) =
        image.read_page_frame_range(hash_symbol_physical, layout.pointer_width)
    else {
        return blocked_result(
            source,
            result_limit,
            "pid_hash pointer is unreadable in the capture",
        );
    };
    let Some(bucket_array) = read_word(&hash_symbol_bytes, 0, layout.pointer_width)
        .filter(|address| is_kernel_pointer(*address, layout.pointer_width))
    else {
        return blocked_result(
            source,
            result_limit,
            "pid_hash pointer is null or malformed",
        );
    };
    let Some(bucket_physical) = bucket_array.checked_sub(direct_map_base) else {
        return blocked_result(
            source,
            result_limit,
            "pid_hash buckets are outside the inferred direct map",
        );
    };
    let Some(bucket_bytes_len) = bucket_count.checked_mul(layout.hlist_head_size) else {
        return blocked_result(
            source,
            result_limit,
            "pid_hash bucket array size overflowed",
        );
    };
    let Ok(bucket_bytes) = image.read_page_frame_range(bucket_physical, bucket_bytes_len) else {
        return blocked_result(
            source,
            result_limit,
            "pid_hash bucket array is unreadable in the capture",
        );
    };
    let active_addresses = source
        .tasks
        .iter()
        .filter_map(|task| Some((task.kernel_virtual_address?, task.active_list_member?)))
        .collect::<HashMap<_, _>>();
    let mut tasks = Vec::new();
    let mut visited_nodes = HashSet::new();
    let mut visited_tasks = HashSet::new();
    let mut diagnostics = Vec::new();
    let mut incomplete = false;
    let mut pid_objects = 0usize;
    let mut truncated = false;
    for bucket_index in 0..bucket_count {
        let bucket_offset = bucket_index.saturating_mul(layout.hlist_head_size);
        let Some(mut node_address) = read_word(
            &bucket_bytes,
            bucket_offset.saturating_add(layout.hlist_head_first),
            layout.pointer_width,
        ) else {
            diagnostics.push(format!(
                "pid_hash bucket {bucket_index} has an unreadable head"
            ));
            incomplete = true;
            continue;
        };
        let mut bucket_nodes = 0usize;
        while node_address != 0 {
            if !is_kernel_pointer(node_address, layout.pointer_width)
                || !visited_nodes.insert(node_address)
            {
                diagnostics.push(format!("pid_hash bucket {bucket_index} has an invalid or repeated node 0x{node_address:x}"));
                incomplete = true;
                break;
            }
            bucket_nodes += 1;
            if bucket_nodes > MAX_PID_ENTRIES || visited_nodes.len() > MAX_PID_ENTRIES {
                truncated = true;
                break;
            }
            let Some(upid_address) = node_address.checked_sub(layout.upid_pid_chain as u64) else {
                diagnostics.push(format!(
                    "pid_hash node 0x{node_address:x} precedes upid.pid_chain"
                ));
                incomplete = true;
                break;
            };
            let Some(pid_address) = upid_address.checked_sub(layout.pid_numbers as u64) else {
                diagnostics.push(format!("upid 0x{upid_address:x} precedes pid.numbers"));
                incomplete = true;
                break;
            };
            pid_objects += 1;
            let upid_bytes = read_kernel_range(
                image,
                upid_address,
                layout.upid_size,
                layout.pointer_width,
                direct_map_base,
            );
            let Some(upid_bytes) = upid_bytes else {
                diagnostics.push(format!("upid at 0x{upid_address:x} is unreadable"));
                incomplete = true;
                node_address = read_kernel_word(
                    image,
                    node_address.saturating_add(layout.hlist_node_next as u64),
                    layout.pointer_width,
                    direct_map_base,
                )
                .unwrap_or(0);
                continue;
            };
            let Some(pid_number) = read_word(&upid_bytes, layout.upid_nr, 4) else {
                diagnostics.push(format!("upid.nr at 0x{upid_address:x} is unreadable"));
                incomplete = true;
                break;
            };
            let pid_number = pid_number as u32;
            if pid_number > 1_000_000 {
                diagnostics.push(format!(
                    "upid at 0x{upid_address:x} has implausible PID {pid_number}"
                ));
                incomplete = true;
            } else if pid_number != 0 {
                if let Some(pid_bytes) = read_kernel_range(
                    image,
                    pid_address,
                    layout.pid_size,
                    layout.pointer_width,
                    direct_map_base,
                ) {
                    let head_offset = layout
                        .pid_tasks
                        .checked_add(layout.pidtype_pid.saturating_mul(layout.hlist_head_size))
                        .and_then(|offset| offset.checked_add(layout.hlist_head_first));
                    let Some(task_node) = head_offset
                        .and_then(|offset| read_word(&pid_bytes, offset, layout.pointer_width))
                    else {
                        diagnostics.push(format!(
                            "pid.tasks[PIDTYPE_PID].first at pid object 0x{pid_address:x} is unreadable"
                        ));
                        incomplete = true;
                        node_address = read_kernel_word(
                            image,
                            node_address.saturating_add(layout.hlist_node_next as u64),
                            layout.pointer_width,
                            direct_map_base,
                        )
                        .unwrap_or(0);
                        continue;
                    };
                    if task_node != 0 {
                        let task_links_offset = layout
                            .task_pid_links
                            .checked_add(layout.pidtype_pid.saturating_mul(layout.hlist_node_size));
                        let task_address = task_links_offset
                            .and_then(|offset| task_node.checked_sub(offset as u64));
                        if let Some(task_address) =
                            task_address.filter(|address| visited_tasks.insert(*address))
                        {
                            if tasks.len() >= result_limit {
                                truncated = true;
                                break;
                            }
                            if let Some(row) = parse_legacy_pid_task(
                                image,
                                task_address,
                                &layout,
                                direct_map_base,
                                &active_addresses,
                                source.active_list_status == "complete" && !source.truncated,
                            ) {
                                tasks.push(row);
                            } else {
                                diagnostics.push(format!("task_struct resolved from pid object 0x{pid_address:x} failed validation"));
                                incomplete = true;
                            }
                        }
                    }
                } else {
                    diagnostics.push(format!("pid object at 0x{pid_address:x} is unreadable"));
                    incomplete = true;
                }
            }
            let Some(next) = read_kernel_word(
                image,
                node_address.saturating_add(layout.hlist_node_next as u64),
                layout.pointer_width,
                direct_map_base,
            ) else {
                diagnostics.push(format!(
                    "pid_hash node 0x{node_address:x} has an unreadable next pointer"
                ));
                incomplete = true;
                break;
            };
            node_address = next;
        }
        if truncated {
            break;
        }
    }
    tasks.sort_unstable_by_key(|task| (task.pid, task.tid, task.task_address));
    if source.active_list_status != "complete" || source.truncated {
        incomplete = true;
    }
    if truncated {
        incomplete = true;
        diagnostics
            .push("legacy PID hash traversal or result count reached a configured bound".into());
    }
    let status = if incomplete {
        "incomplete"
    } else if tasks.is_empty() {
        "not_found"
    } else {
        "found"
    };
    let mut limitations = vec![
        "This implementation covers the legacy pid_hash/pidhash_shift table for profiles exposing pid.numbers and upid.pid_chain; namespace-specific PID hash views are not enumerated.".into(),
        "The legacy PID hash is a separate view from active-task enumeration; stale or reused PID objects may remain in the table.".into(),
        "Image comparison with Volatility is pending.".into(),
    ];
    if truncated {
        limitations.push(format!(
            "The legacy PID hash result limit {result_limit} or traversal safety bound was reached."
        ));
    }
    LinuxPidHashResult {
        extractor: "linux_pidhashtable",
        status,
        implementation: "legacy_pid_hash",
        kernel_release: source.kernel_release.clone(),
        profile_source: Some(profile.source.clone()),
        namespace_symbol: None,
        namespace_physical_address: None,
        active_list_status: source.active_list_status,
        active_list_count: source.active_list_count,
        candidate_count: tasks.len(),
        pid_object_count: pid_objects,
        tasks,
        result_limit,
        truncated,
        diagnostics,
        completed_checks: vec![
            "resolved pid_hash and pidhash_shift from the selected exact-release profile".into(),
            format!("walked {bucket_count} hlist buckets with pointer, cycle, and traversal-bound checks"),
            "resolved each legacy pid.numbers entry through pid.tasks[PIDTYPE_PID] and validated task identity".into(),
        ],
        limitations,
    }
}

fn parse_legacy_pid_task(
    image: &MemoryImage,
    task_address: u64,
    layout: &LegacyPidHashLayout,
    direct_map_base: u64,
    active_addresses: &HashMap<u64, bool>,
    active_list_complete: bool,
) -> Option<LinuxPidHashTask> {
    if !is_kernel_pointer(task_address, layout.pointer_width) {
        return None;
    }
    let task_bytes = read_kernel_range(
        image,
        task_address,
        layout.task_size,
        layout.pointer_width,
        direct_map_base,
    )?;
    let pid = read_word(&task_bytes, layout.task_pid, layout.pointer_width)?;
    let tgid = read_word(&task_bytes, layout.task_tgid, layout.pointer_width)?;
    let parent = read_word(&task_bytes, layout.task_parent, layout.pointer_width)?;
    let real_parent = read_word(&task_bytes, layout.task_real_parent, layout.pointer_width)?;
    if pid == 0
        || pid > 1_000_000
        || tgid == 0
        || tgid > 1_000_000
        || !is_kernel_pointer(parent, layout.pointer_width)
    {
        return None;
    }
    read_kernel_range(
        image,
        parent,
        layout.task_size,
        layout.pointer_width,
        direct_map_base,
    )?;
    let comm_end = layout.task_comm.checked_add(layout.task_comm_len)?;
    let comm_bytes = task_bytes.get(layout.task_comm..comm_end)?;
    let comm_end = comm_bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(comm_bytes.len());
    let comm = String::from_utf8_lossy(&comm_bytes[..comm_end]).into_owned();
    if comm.is_empty() {
        return None;
    }
    let parent_pid = if is_kernel_pointer(real_parent, layout.pointer_width) {
        read_kernel_word(
            image,
            real_parent.saturating_add(layout.task_tgid as u64),
            layout.pointer_width,
            direct_map_base,
        )
        .and_then(|value| u32::try_from(value).ok())
    } else {
        None
    };
    let group_leader_address = layout
        .task_group_leader
        .and_then(|offset| read_word(&task_bytes, offset, layout.pointer_width))
        .filter(|address| is_kernel_pointer(*address, layout.pointer_width));
    let physical_address = task_address.checked_sub(direct_map_base)?;
    Some(LinuxPidHashTask {
        task_address,
        physical_address,
        file_offset: image.physical_to_file_offset(physical_address),
        pid: tgid as u32,
        tid: pid as u32,
        parent_pid,
        comm,
        group_leader_address,
        active_list_member: active_addresses
            .get(&task_address)
            .copied()
            .or_else(|| active_list_complete.then_some(false)),
    })
}

fn profile_member_offset(profile: &LinuxProfile, structure: &str, member: &str) -> Option<usize> {
    if let Some(isf) = &profile.isf {
        return isf
            .pointer(&format!("/user_types/{structure}/fields/{member}/offset"))?
            .as_u64()
            .and_then(|value| usize::try_from(value).ok());
    }
    let mut in_structure = false;
    for line in profile.dwarf.lines() {
        if line.contains(&format!("DW_TAG_structure_type> DW_AT_name<{structure}>")) {
            in_structure = true;
            continue;
        }
        if in_structure && line.starts_with("<1>") {
            break;
        }
        if in_structure
            && line.contains("DW_TAG_member")
            && crate::linux_processes::attribute_text(line, "DW_AT_name") == Some(member)
        {
            return attribute_usize(line, "DW_AT_data_member_location");
        }
    }
    None
}

fn profile_structure_size(profile: &LinuxProfile, structure: &str) -> Option<usize> {
    if let Some(isf) = &profile.isf {
        return isf
            .pointer(&format!("/user_types/{structure}/size"))?
            .as_u64()
            .and_then(|value| usize::try_from(value).ok());
    }
    let prefix = format!("DW_TAG_structure_type> DW_AT_name<{structure}>");
    profile
        .dwarf
        .lines()
        .find(|line| line.contains(&prefix))
        .and_then(|line| attribute_usize(line, "DW_AT_byte_size"))
}

fn profile_array_count(profile: &LinuxProfile, structure: &str, member: &str) -> Option<usize> {
    if let Some(isf) = &profile.isf {
        return isf
            .pointer(&format!(
                "/user_types/{structure}/fields/{member}/type/count"
            ))?
            .as_u64()
            .and_then(|value| usize::try_from(value).ok());
    }
    let mut in_structure = false;
    let mut member_type = None;
    for line in profile.dwarf.lines() {
        if line.contains(&format!("DW_TAG_structure_type> DW_AT_name<{structure}>")) {
            in_structure = true;
            continue;
        }
        if in_structure && line.starts_with("<1>") {
            break;
        }
        if in_structure
            && line.contains("DW_TAG_member")
            && crate::linux_processes::attribute_text(line, "DW_AT_name") == Some(member)
        {
            member_type = crate::linux_processes::type_reference(line, "DW_AT_type");
            break;
        }
    }
    let member_type = member_type?;
    let wanted = format!("0x{member_type:x}");
    let lines = profile.dwarf.lines().collect::<Vec<_>>();
    let mut in_array = false;
    for line in lines {
        if line.starts_with("<1>") && line.contains("DW_TAG_array_type") {
            in_array = crate::linux_processes::die_identifier(line) == Some(wanted.as_str());
            continue;
        }
        if in_array && line.starts_with("<1>") {
            in_array = false;
        }
        if in_array && let Some(upper) = attribute_usize(line, "DW_AT_upper_bound") {
            return upper.checked_add(1);
        }
    }
    None
}

fn profile_enum_constant(profile: &LinuxProfile, enum_name: &str, constant: &str) -> Option<usize> {
    if let Some(isf) = &profile.isf {
        return isf
            .pointer(&format!("/enums/{enum_name}/constants/{constant}"))?
            .as_u64()
            .and_then(|value| usize::try_from(value).ok());
    }
    let enum_prefix = format!("DW_TAG_enumeration_type> DW_AT_name<{enum_name}>");
    let mut in_enum = false;
    for line in profile.dwarf.lines() {
        if line.contains(&enum_prefix) {
            in_enum = true;
            continue;
        }
        if in_enum && line.starts_with("<1>") {
            break;
        }
        if in_enum
            && line.contains("DW_TAG_enumerator")
            && crate::linux_processes::attribute_text(line, "DW_AT_name") == Some(constant)
        {
            return attribute_usize(line, "DW_AT_const_value");
        }
    }
    None
}

fn read_kernel_range(
    image: &MemoryImage,
    address: u64,
    length: usize,
    pointer_width: usize,
    direct_map_base: u64,
) -> Option<Vec<u8>> {
    if length == 0 || length > MAX_TASK_SIZE || !is_kernel_pointer(address, pointer_width) {
        return None;
    }
    let physical = address.checked_sub(direct_map_base)?;
    image.read_page_frame_range(physical, length).ok()
}

fn read_kernel_word(
    image: &MemoryImage,
    address: u64,
    pointer_width: usize,
    direct_map_base: u64,
) -> Option<u64> {
    let physical = address.checked_sub(direct_map_base)?;
    let bytes = image.read_page_frame_range(physical, pointer_width).ok()?;
    read_word(&bytes, 0, pointer_width)
}

fn relocate_physical_symbol(
    anchor_symbol: u64,
    target_symbol: u64,
    anchor_physical: u64,
) -> Option<u64> {
    if target_symbol >= anchor_symbol {
        anchor_physical.checked_add(target_symbol - anchor_symbol)
    } else {
        anchor_physical.checked_sub(anchor_symbol - target_symbol)
    }
}

fn read_word(bytes: &[u8], offset: usize, width: usize) -> Option<u64> {
    match width {
        4 => Some(
            u32::from_le_bytes(bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?) as u64,
        ),
        8 => Some(u64::from_le_bytes(
            bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?,
        )),
        _ => None,
    }
}

fn is_kernel_pointer(address: u64, width: usize) -> bool {
    match width {
        4 => (0xc000_0000..=u32::MAX as u64).contains(&address) && address & 3 == 0,
        8 => {
            ((0xffff_8000_0000_0000..0xffff_c000_0000_0000).contains(&address)
                || (0xff00_0000_0000_0000..0xff80_0000_0000_0000).contains(&address))
                && address & 7 == 0
        }
        _ => false,
    }
}
