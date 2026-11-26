use anyhow::Result;
use serde::Serialize;
use std::collections::HashSet;

use crate::image::MemoryImage;
use crate::linux_banner::extract_linux_banners;
use crate::linux_dmesg::{
    read_kernel_virtual_range, resolve_kernel_symbol_runtime, resolve_kernel_symbol_runtime_x86,
};
use crate::linux_process_memory::{infer_direct_map_base, isf_member_offset, isf_structure_size};
use crate::linux_processes::{
    LinuxProcessResult, LinuxProfile, isf_pointer_width, linux_symbol_address,
    scan_linux_processes, visit_linux_profiles_with,
};
use crate::x86_paging::read_virtual_range_x86_auto;

const MAX_EVENTS_PER_TASK: usize = 65_536;
const MAX_EVENTS: usize = 500_000;
const MAX_EVENT_NAME: usize = 64;
const MAX_PROGRAM_NAME: usize = 256;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxPerfEvent {
    pub pid: u32,
    pub task_name: String,
    pub active_list_member: Option<bool>,
    pub event_address: u64,
    pub event_name: Option<String>,
    pub program_address: Option<u64>,
    pub program_name: Option<String>,
    pub full_program_name: Option<String>,
    pub status: &'static str,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxPerfEventsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub architecture: Option<&'static str>,
    pub event_count: usize,
    pub task_count: usize,
    pub events: Vec<LinuxPerfEvent>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct PerfLayout {
    pointer_width: usize,
    task_size: usize,
    task_comm: usize,
    task_pid: usize,
    task_perf_event_list: usize,
    list_head_size: usize,
    list_next: usize,
    list_prev: usize,
    event_size: usize,
    event_owner_entry: usize,
    event_pmu: usize,
    event_prog: Option<usize>,
    pmu_size: usize,
    pmu_name: usize,
    program_size: Option<usize>,
    program_aux: Option<usize>,
    aux_size: Option<usize>,
    aux_name: Option<usize>,
    aux_name_len: usize,
    aux_ksym_name: Option<usize>,
    full_name_len: usize,
}

/// Enumerate Linux perf events attached to recovered tasks, including BPF program names.
pub fn scan_linux_perf_events(
    image: &MemoryImage,
    max_results: usize,
) -> Result<LinuxPerfEventsResult> {
    let tasks = scan_linux_processes(image, 100_000)?;
    scan_linux_perf_events_with_tasks(image, &tasks, max_results)
}

pub(crate) fn scan_linux_perf_events_with_tasks(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    max_results: usize,
) -> Result<LinuxPerfEventsResult> {
    let max_results = max_results.clamp(1, MAX_EVENTS);
    let Some(release) = tasks.kernel_release.as_deref() else {
        return Ok(empty(
            tasks,
            max_results,
            "blocked",
            "Linux kernel release is unavailable",
        ));
    };
    let Some(banner) = extract_linux_banners(image, 100)?
        .banners
        .into_iter()
        .find(|banner| banner.banner.split_whitespace().nth(2) == Some(release))
    else {
        return Ok(empty(
            tasks,
            max_results,
            "blocked",
            "Linux banner is unavailable for exact-profile matching",
        ));
    };
    let mut selected = None;
    visit_linux_profiles_with(release, &banner.banner, parse_layout, |profile, layout| {
        if tasks
            .profile_source
            .as_deref()
            .is_some_and(|source| source != profile.source)
        {
            return Ok(false);
        }
        let result = scan_profile(image, tasks, &profile, layout, max_results);
        let retry = result.status == "unsupported";
        selected = Some(result);
        Ok(!retry)
    })?;
    Ok(selected.unwrap_or_else(|| {
        empty(
            tasks,
            max_results,
            "unsupported",
            "no exact-compatible x86 or x86_64 ISF describes task_struct.perf_event_list and perf_event",
        )
    }))
}

fn parse_layout(profile: &LinuxProfile) -> Option<PerfLayout> {
    let isf = profile.isf.as_ref()?;
    let pointer_width = isf_pointer_width(isf)?;
    if !matches!(pointer_width, 4 | 8) || linux_symbol_address(profile, "init_task").is_none() {
        return None;
    }
    let member = |ty: &str, field: &str| isf_member_offset(isf, ty, field);
    let size = |ty: &str| isf_structure_size(isf, ty);
    let aux_name_len = isf
        .pointer("/user_types/bpf_prog_aux/fields/name/type/count")
        .and_then(serde_json::Value::as_u64)
        .and_then(|value| usize::try_from(value).ok())
        .filter(|value| *value > 0 && *value <= MAX_PROGRAM_NAME)
        .unwrap_or(16);
    let full_name_len = isf
        .pointer("/user_types/bpf_ksym/fields/name/type/count")
        .and_then(serde_json::Value::as_u64)
        .and_then(|value| usize::try_from(value).ok())
        .filter(|value| *value > 0 && *value <= MAX_PROGRAM_NAME)
        .or_else(|| {
            let ksym_size = size("bpf_ksym")?;
            let name_offset = member("bpf_ksym", "name")?;
            ksym_size
                .checked_sub(name_offset)
                .filter(|value| *value > 0 && *value <= MAX_PROGRAM_NAME)
        })
        .unwrap_or(128);
    let aux_ksym_name = member("bpf_prog_aux", "ksym").and_then(|offset| {
        member("bpf_ksym", "name").and_then(|nested| offset.checked_add(nested))
    });
    let layout = PerfLayout {
        pointer_width,
        task_size: size("task_struct")?,
        task_comm: member("task_struct", "comm")?,
        task_pid: member("task_struct", "pid")?,
        task_perf_event_list: member("task_struct", "perf_event_list")?,
        list_head_size: size("list_head")?,
        list_next: member("list_head", "next")?,
        list_prev: member("list_head", "prev")?,
        event_size: size("perf_event")?,
        event_owner_entry: member("perf_event", "owner_entry")?,
        event_pmu: member("perf_event", "pmu")?,
        event_prog: member("perf_event", "prog"),
        pmu_size: size("pmu")?,
        pmu_name: member("pmu", "name")?,
        program_size: size("bpf_prog"),
        program_aux: member("bpf_prog", "aux"),
        aux_size: size("bpf_prog_aux"),
        aux_name: member("bpf_prog_aux", "name"),
        aux_name_len,
        aux_ksym_name,
        full_name_len,
    };
    if !(pointer_width..=1024 * 1024).contains(&layout.task_size)
        || !(pointer_width..=4096).contains(&layout.list_head_size)
        || !(pointer_width..=1024 * 1024).contains(&layout.event_size)
        || !(pointer_width..=4096).contains(&layout.pmu_size)
        || layout.task_comm.checked_add(16)? > layout.task_size
        || layout.task_pid.checked_add(4)? > layout.task_size
        || layout
            .task_perf_event_list
            .checked_add(layout.list_head_size)?
            > layout.task_size
        || layout.list_next.checked_add(pointer_width)? > layout.list_head_size
        || layout.list_prev.checked_add(pointer_width)? > layout.list_head_size
        || layout
            .event_owner_entry
            .checked_add(layout.list_head_size)?
            > layout.event_size
        || layout.event_pmu.checked_add(pointer_width)? > layout.event_size
        || layout.event_prog.is_some_and(|offset| {
            offset
                .checked_add(pointer_width)
                .is_none_or(|end| end > layout.event_size)
        })
        || layout.pmu_name.checked_add(pointer_width)? > layout.pmu_size
        || layout.program_aux.is_some_and(|offset| {
            offset
                .checked_add(pointer_width)
                .is_none_or(|end| end > layout.program_size.unwrap_or(0))
        })
        || layout.aux_name.is_some_and(|offset| {
            offset
                .checked_add(layout.aux_name_len)
                .is_none_or(|end| end > layout.aux_size.unwrap_or(0))
        })
        || layout.aux_ksym_name.is_some_and(|offset| {
            offset
                .checked_add(layout.full_name_len)
                .is_none_or(|end| end > layout.aux_size.unwrap_or(0))
        })
    {
        return None;
    }
    Some(layout)
}

fn scan_profile(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    profile: &LinuxProfile,
    layout: PerfLayout,
    result_limit: usize,
) -> LinuxPerfEventsResult {
    let direct_map = infer_direct_map_base(&tasks.tasks);
    let resolved = if layout.pointer_width == 4 {
        resolve_kernel_symbol_runtime_x86(image, profile, &tasks.tasks, direct_map, "init_task")
    } else {
        resolve_kernel_symbol_runtime(image, profile, &tasks.tasks, direct_map, "init_task")
    };
    let Some((root, _)) = resolved else {
        return unsupported(
            tasks,
            profile,
            layout.pointer_width,
            result_limit,
            "kernel page-table mapping could not be validated from init_task",
        );
    };
    let mut events = Vec::new();
    let mut diagnostics = Vec::new();
    let mut visited_events = HashSet::new();
    let mut tasks_checked = 0usize;
    let mut truncated = tasks.truncated;
    for task in &tasks.tasks {
        let Some(task_address) = task.kernel_virtual_address else {
            continue;
        };
        if task.validation != "structure_validated" || task.active_list_member == Some(false) {
            continue;
        }
        tasks_checked += 1;
        let Some(task_bytes) = read_kernel_range_for_arch(
            image,
            root,
            direct_map,
            layout.pointer_width,
            task_address,
            layout.task_size,
        ) else {
            diagnostics.push(format!("task {} ({}) is unreadable", task.pid, task.comm));
            continue;
        };
        let head_address = match task_address.checked_add(layout.task_perf_event_list as u64) {
            Some(address) => address,
            None => {
                diagnostics.push(format!(
                    "task {} perf_event_list address overflowed",
                    task.pid
                ));
                continue;
            }
        };
        let Some(head) = read_kernel_range_for_arch(
            image,
            root,
            direct_map,
            layout.pointer_width,
            head_address,
            layout.list_head_size,
        ) else {
            diagnostics.push(format!(
                "task {} perf_event_list head is unreadable",
                task.pid
            ));
            continue;
        };
        let Some(first) = read_word(&head, layout.list_next, layout.pointer_width) else {
            continue;
        };
        let Some(tail) = read_word(&head, layout.list_prev, layout.pointer_width) else {
            continue;
        };
        if first == head_address && tail == head_address {
            continue;
        }
        if !is_kernel_pointer(first, layout.pointer_width)
            || !is_kernel_pointer(tail, layout.pointer_width)
        {
            diagnostics.push(format!(
                "task {} perf_event_list contains invalid links",
                task.pid
            ));
            continue;
        }
        let mut current = first;
        let mut previous = head_address;
        let mut task_seen = HashSet::new();
        let mut complete = false;
        for _ in 0..MAX_EVENTS_PER_TASK {
            if current == head_address {
                complete = previous == tail;
                if !complete {
                    diagnostics.push(format!("task {} perf_event_list tail mismatch", task.pid));
                }
                break;
            }
            if !is_kernel_pointer(current, layout.pointer_width) || !task_seen.insert(current) {
                diagnostics.push(format!(
                    "task {} perf_event_list is invalid or cyclic",
                    task.pid
                ));
                break;
            }
            let Some(node) = read_kernel_range_for_arch(
                image,
                root,
                direct_map,
                layout.pointer_width,
                current,
                layout.list_head_size,
            ) else {
                diagnostics.push(format!(
                    "task {} perf_event_list node 0x{current:x} is unreadable",
                    task.pid
                ));
                break;
            };
            let Some(next) = read_word(&node, layout.list_next, layout.pointer_width) else {
                break;
            };
            let Some(back) = read_word(&node, layout.list_prev, layout.pointer_width) else {
                break;
            };
            if back != previous || !is_kernel_pointer(next, layout.pointer_width) {
                diagnostics.push(format!(
                    "task {} perf_event_list reciprocity failed",
                    task.pid
                ));
                break;
            }
            let Some(next_node) = read_kernel_range_for_arch(
                image,
                root,
                direct_map,
                layout.pointer_width,
                next,
                layout.list_head_size,
            ) else {
                diagnostics.push(format!(
                    "task {} perf_event_list next node is unreadable",
                    task.pid
                ));
                break;
            };
            if read_word(&next_node, layout.list_prev, layout.pointer_width) != Some(current) {
                diagnostics.push(format!(
                    "task {} perf_event_list next reciprocity failed",
                    task.pid
                ));
                break;
            }
            let Some(event_address) = current.checked_sub(layout.event_owner_entry as u64) else {
                diagnostics.push(format!("task {} perf_event address underflowed", task.pid));
                break;
            };
            if !visited_events.insert(event_address) {
                diagnostics.push(format!(
                    "perf_event 0x{event_address:x} is shared or repeated"
                ));
                previous = current;
                current = next;
                continue;
            }
            let Some(event_bytes) = read_kernel_range_for_arch(
                image,
                root,
                direct_map,
                layout.pointer_width,
                event_address,
                layout.event_size,
            ) else {
                diagnostics.push(format!("perf_event 0x{event_address:x} is unreadable"));
                previous = current;
                current = next;
                continue;
            };
            if events.len() >= result_limit {
                truncated = true;
                break;
            }
            let event_name = read_word(&event_bytes, layout.event_pmu, layout.pointer_width)
                .filter(|pointer| is_kernel_pointer(*pointer, layout.pointer_width))
                .and_then(|pmu| {
                    read_kernel_range_for_arch(
                        image,
                        root,
                        direct_map,
                        layout.pointer_width,
                        pmu,
                        layout.pmu_size,
                    )
                })
                .and_then(|pmu| read_word(&pmu, layout.pmu_name, layout.pointer_width))
                .filter(|pointer| is_kernel_pointer(*pointer, layout.pointer_width))
                .and_then(|pointer| {
                    read_c_string(
                        image,
                        root,
                        direct_map,
                        layout.pointer_width,
                        pointer,
                        MAX_EVENT_NAME,
                    )
                });
            let (program_address, program_name, full_program_name) =
                read_bpf_program(image, root, direct_map, &event_bytes, layout);
            // Volatility's PerfEvents focuses on perf events with an attached BPF program
            // when the kernel exposes the perf_event.prog field.
            if layout.event_prog.is_some() && program_address.is_none() {
                previous = current;
                current = next;
                continue;
            }
            if event_name.is_none() && program_name.is_none() && full_program_name.is_none() {
                previous = current;
                current = next;
                continue;
            }
            let task_name = read_fixed_string(&task_bytes, layout.task_comm, 16)
                .unwrap_or_else(|| task.comm.clone());
            let pid = read_u32(&task_bytes, layout.task_pid).unwrap_or(task.pid);
            events.push(LinuxPerfEvent {
                pid,
                task_name,
                active_list_member: task.active_list_member,
                event_address,
                event_name,
                program_address,
                program_name,
                full_program_name,
                status: "found",
                diagnostic: None,
            });
            previous = current;
            current = next;
        }
        if !complete {
            diagnostics.push(format!(
                "task {} perf_event_list traversal was incomplete",
                task.pid
            ));
        }
        if task_seen.len() >= MAX_EVENTS_PER_TASK {
            truncated = true;
            diagnostics.push(format!(
                "task {} perf_event_list reached its entry bound",
                task.pid
            ));
        }
        if truncated {
            break;
        }
    }
    let status = if truncated || !diagnostics.is_empty() || tasks.active_list_status != "complete" {
        "incomplete"
    } else if events.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    LinuxPerfEventsResult {
        extractor: "linux_perf_events",
        status,
        kernel_release: tasks.kernel_release.clone(),
        profile_source: Some(profile.source.clone()),
        architecture: Some(if layout.pointer_width == 4 { "x86" } else { "x86_64" }),
        event_count: events.len(),
        task_count: tasks_checked,
        events,
        result_limit,
        truncated,
        diagnostics,
        completed_checks: vec![
            format!("used exact-profile {} task_struct.perf_event_list and perf_event.owner_entry layouts", if layout.pointer_width == 4 { "x86" } else { "x86_64" }),
            "validated per-task list links and decoded PMU and attached BPF program metadata".into(),
        ],
        limitations: vec![
            "Supports x86 and x86_64 ISFs with exact profile-described perf_event, PMU, and BPF auxiliary layouts; image comparison is pending.".into(),
            "Only recovered validated tasks and resident event/program structures are checked; events without a BPF program are omitted when the profile has perf_event.prog.".into(),
        ],
    }
}

fn read_bpf_program(
    image: &MemoryImage,
    root: u64,
    direct_map: Option<u64>,
    event: &[u8],
    layout: PerfLayout,
) -> (Option<u64>, Option<String>, Option<String>) {
    let Some(prog_offset) = layout.event_prog else {
        return (None, None, None);
    };
    let Some(program_address) = read_word(event, prog_offset, layout.pointer_width)
        .filter(|value| is_kernel_pointer(*value, layout.pointer_width))
    else {
        return (None, None, None);
    };
    let (Some(program_size), Some(aux_offset), Some(aux_size)) =
        (layout.program_size, layout.program_aux, layout.aux_size)
    else {
        return (Some(program_address), None, None);
    };
    let Some(program) = read_kernel_range_for_arch(
        image,
        root,
        direct_map,
        layout.pointer_width,
        program_address,
        program_size,
    ) else {
        return (Some(program_address), None, None);
    };
    let Some(aux_address) = read_word(&program, aux_offset, layout.pointer_width)
        .filter(|value| is_kernel_pointer(*value, layout.pointer_width))
    else {
        return (Some(program_address), None, None);
    };
    let Some(aux) = read_kernel_range_for_arch(
        image,
        root,
        direct_map,
        layout.pointer_width,
        aux_address,
        aux_size,
    ) else {
        return (Some(program_address), None, None);
    };
    let program_name = layout
        .aux_name
        .and_then(|offset| read_fixed_string(&aux, offset, layout.aux_name_len));
    let full_program_name = layout
        .aux_ksym_name
        .and_then(|offset| read_fixed_string(&aux, offset, layout.full_name_len));
    (Some(program_address), program_name, full_program_name)
}

fn read_c_string(
    image: &MemoryImage,
    root: u64,
    direct_map: Option<u64>,
    pointer_width: usize,
    address: u64,
    limit: usize,
) -> Option<String> {
    let mut bytes = Vec::new();
    while bytes.len() < limit {
        let current = address.checked_add(bytes.len() as u64)?;
        let amount = (4096 - (current as usize % 4096)).min(limit - bytes.len());
        let chunk =
            read_kernel_range_for_arch(image, root, direct_map, pointer_width, current, amount)?;
        if let Some(end) = chunk.iter().position(|byte| *byte == 0) {
            bytes.extend_from_slice(&chunk[..end]);
            break;
        }
        bytes.extend_from_slice(&chunk);
    }
    (!bytes.is_empty()).then(|| String::from_utf8_lossy(&bytes).into_owned())
}

fn read_fixed_string(bytes: &[u8], offset: usize, length: usize) -> Option<String> {
    let field = bytes.get(offset..offset.checked_add(length)?)?;
    let end = field
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(field.len());
    (!field[..end].is_empty()).then(|| String::from_utf8_lossy(&field[..end]).into_owned())
}

fn read_word(bytes: &[u8], offset: usize, width: usize) -> Option<u64> {
    match width {
        4 => Some(u64::from(u32::from_le_bytes(
            bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
        ))),
        8 => Some(u64::from_le_bytes(
            bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?,
        )),
        _ => None,
    }
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn is_kernel_pointer(value: u64, pointer_width: usize) -> bool {
    match pointer_width {
        4 => (0x8000_0000..=u32::MAX as u64).contains(&value),
        8 => value >= 0xffff_8000_0000_0000,
        _ => false,
    }
}

fn read_kernel_range_for_arch(
    image: &MemoryImage,
    root: u64,
    direct_map: Option<u64>,
    pointer_width: usize,
    address: u64,
    length: usize,
) -> Option<Vec<u8>> {
    if pointer_width == 4 {
        read_virtual_range_x86_auto(image, root, address, length).ok()
    } else {
        read_kernel_virtual_range(image, root, direct_map, address, length)
    }
}

fn unsupported(
    tasks: &LinuxProcessResult,
    profile: &LinuxProfile,
    pointer_width: usize,
    limit: usize,
    diagnostic: &str,
) -> LinuxPerfEventsResult {
    LinuxPerfEventsResult {
        extractor: "linux_perf_events", status: "unsupported", kernel_release: tasks.kernel_release.clone(),
        profile_source: Some(profile.source.clone()), architecture: Some(if pointer_width == 4 { "x86" } else { "x86_64" }), event_count: 0,
        task_count: 0, events: Vec::new(), result_limit: limit, truncated: false,
        diagnostics: vec![diagnostic.into()], completed_checks: Vec::new(),
        limitations: vec!["Perf events are not reported without exact profile layouts and validated kernel mappings.".into()],
    }
}

fn empty(
    tasks: &LinuxProcessResult,
    limit: usize,
    status: &'static str,
    diagnostic: &str,
) -> LinuxPerfEventsResult {
    LinuxPerfEventsResult {
        extractor: "linux_perf_events", status, kernel_release: tasks.kernel_release.clone(),
        profile_source: tasks.profile_source.clone(), architecture: None, event_count: 0,
        task_count: 0, events: Vec::new(), result_limit: limit, truncated: false,
        diagnostics: vec![diagnostic.into()], completed_checks: Vec::new(),
        limitations: vec!["A missing profile or kernel mapping does not establish that no perf events are present.".into()],
    }
}
