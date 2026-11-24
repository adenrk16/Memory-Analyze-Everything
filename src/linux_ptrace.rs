use anyhow::Result;
use serde::Serialize;
use std::collections::{HashMap, HashSet};

use crate::image::MemoryImage;
use crate::linux_banner::extract_linux_banners;
use crate::linux_processes::{
    LinuxProcessResult, LinuxProfile, LinuxTask, attribute_usize, parse_task_layout_from_profile,
    visit_linux_profiles_with,
};

const MAX_TRACEES_PER_TRACER: usize = 65_536;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxPtraceRecord {
    pub process: String,
    pub tgid: u32,
    pub tid: u32,
    pub tracer_tid: Option<u32>,
    pub tracee_tid: Option<u32>,
    pub flags: Option<String>,
    pub flags_raw: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxPtraceTaskScan {
    pub pid: u32,
    pub tid: u32,
    pub status: &'static str,
    pub record_count: usize,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxPtraceResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub active_list_status: &'static str,
    pub active_list_count: Option<usize>,
    pub records: Vec<LinuxPtraceRecord>,
    pub tasks_checked: usize,
    pub incomplete_task_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PtraceLayout {
    pointer_width: usize,
    task_parent: usize,
    task_ptrace: usize,
    task_ptraced: usize,
    task_ptrace_entry: usize,
}

pub fn scan_linux_ptrace(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    max_results: usize,
) -> Result<LinuxPtraceResult> {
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
        parse_ptrace_layout,
        |profile, layout| {
            if profile.source != source {
                return Ok(false);
            }
            result = Some(scan_with_layout(
                image,
                tasks,
                &profile,
                layout,
                max_results,
            ));
            Ok(true)
        },
    )?;
    Ok(result.unwrap_or_else(|| {
        blocked_result(
            tasks,
            max_results,
            "the selected profile does not expose task_struct parent and ptrace list fields",
        )
    }))
}

fn blocked_result(
    tasks: &LinuxProcessResult,
    result_limit: usize,
    diagnostic: &'static str,
) -> LinuxPtraceResult {
    LinuxPtraceResult {
        extractor: "linux_ptrace",
        status: "blocked",
        kernel_release: tasks.kernel_release.clone(),
        profile_source: tasks.profile_source.clone(),
        active_list_status: tasks.active_list_status,
        active_list_count: tasks.active_list_count,
        records: Vec::new(),
        tasks_checked: 0,
        incomplete_task_count: 0,
        result_limit,
        truncated: false,
        completed_checks: vec![diagnostic.into()],
        limitations: vec!["Ptrace absence is not established when the matching profile or active task list is unavailable.".into()],
    }
}

fn scan_with_layout(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    profile: &LinuxProfile,
    layout: PtraceLayout,
    result_limit: usize,
) -> LinuxPtraceResult {
    let active = tasks
        .tasks
        .iter()
        .filter(|task| task.active_list_member == Some(true))
        .filter(|task| task.kernel_virtual_address.is_some())
        .collect::<Vec<_>>();
    let active_by_address = active
        .iter()
        .filter_map(|task| Some((task.kernel_virtual_address?, *task)))
        .collect::<HashMap<_, _>>();
    let direct_map_base = active.iter().find_map(|task| {
        task.kernel_virtual_address?
            .checked_sub(task.physical_address?)
    });
    let Some(direct_map_base) = direct_map_base else {
        return blocked_result(
            tasks,
            result_limit,
            "kernel direct-map translation could not be inferred from active tasks",
        );
    };

    let mut records = Vec::new();
    let mut incomplete_task_count = 0usize;
    let mut tasks_checked = 0usize;
    let mut truncated = false;
    for task in active {
        tasks_checked += 1;
        let ptrace_flags = read_task_word(image, task, layout.task_ptrace, layout.pointer_width);
        let parent = read_task_word(image, task, layout.task_parent, layout.pointer_width);
        let task_address = task.kernel_virtual_address.unwrap_or_default();
        let head_address = task_address.checked_add(layout.task_ptraced as u64);
        let head_next = head_address
            .and_then(|head| read_kernel_word(image, head, layout.pointer_width, direct_map_base));
        let mut tracees = Vec::new();
        let mut diagnostic = None;
        if ptrace_flags.is_none() {
            diagnostic = Some(format!(
                "task ptrace flags at 0x{task_address:x} are unreadable"
            ));
        }
        match (head_address, head_next) {
            (Some(head), Some(next)) => {
                let mut current = next;
                let mut visited = HashSet::new();
                while current != head {
                    if tracees.len() >= MAX_TRACEES_PER_TRACER {
                        diagnostic =
                            Some("ptraced list exceeded its 65,536-entry safety bound".into());
                        break;
                    }
                    if !is_kernel_pointer(current, layout.pointer_width) || !visited.insert(current)
                    {
                        diagnostic = Some(format!(
                            "ptraced list contains an invalid pointer or cycle at 0x{current:x}"
                        ));
                        break;
                    }
                    let Some(tracee_address) = current.checked_sub(layout.task_ptrace_entry as u64)
                    else {
                        diagnostic = Some(
                            "ptrace_entry address underflowed while deriving task_struct".into(),
                        );
                        break;
                    };
                    if let Some(tracee) = active_by_address.get(&tracee_address) {
                        tracees.push(tracee.pid);
                    } else {
                        diagnostic = Some(format!(
                            "ptrace tracee task at 0x{tracee_address:x} is missing from the recovered active task list"
                        ));
                        break;
                    }
                    let Some(next_address) = current.checked_add(layout.pointer_width as u64)
                    else {
                        diagnostic = Some("ptrace list pointer address overflowed".into());
                        break;
                    };
                    let Some(next_node) = read_kernel_word(
                        image,
                        next_address,
                        layout.pointer_width,
                        direct_map_base,
                    ) else {
                        diagnostic = Some(format!(
                            "ptrace list next pointer at 0x{current:x} is unreadable"
                        ));
                        break;
                    };
                    current = next_node;
                }
            }
            _ => diagnostic = Some("task ptraced list head is unreadable".into()),
        }

        let is_tracee = ptrace_flags.is_some_and(|flags| flags != 0);
        let is_tracer = head_next.is_some_and(|next| head_address.is_some_and(|head| next != head));
        if !is_tracee && !is_tracer {
            if diagnostic.is_some() {
                incomplete_task_count += 1;
            }
            continue;
        }
        let tracer_tid = if is_tracee {
            parent.and_then(|parent_address| {
                active_by_address
                    .get(&parent_address)
                    .map(|tracer| tracer.pid)
            })
        } else {
            None
        };
        if is_tracee && tracer_tid.is_none() {
            diagnostic.get_or_insert_with(|| {
                "tracer task referenced by task_struct.parent is absent from the active task list".into()
            });
        }
        if diagnostic.is_some() {
            incomplete_task_count += 1;
        }
        let flags_raw = is_tracee.then_some(ptrace_flags.unwrap_or_default());
        let flags = flags_raw.map(format_ptrace_flags);
        let mut tracee_rows = tracees;
        if tracee_rows.is_empty() {
            tracee_rows.push(0);
        }
        for tracee_tid in tracee_rows {
            if records.len() >= result_limit {
                truncated = true;
                break;
            }
            records.push(LinuxPtraceRecord {
                process: task.comm.clone(),
                tgid: task.tgid,
                tid: task.pid,
                tracer_tid,
                tracee_tid: (tracee_tid != 0).then_some(tracee_tid),
                flags: flags.clone(),
                flags_raw,
            });
        }
        if truncated {
            break;
        }
    }
    let status = if truncated {
        "partial"
    } else if tasks.active_list_status != "complete" || tasks.truncated || incomplete_task_count > 0
    {
        "incomplete"
    } else if records.is_empty() {
        "not_found"
    } else {
        "found"
    };
    let mut limitations = vec![
        "Only tasks in the verified active task list are included; exited tasks and tasks lost from that list are not covered.".into(),
        "Ptrace flags are returned as raw bits and known symbolic names; unknown bits remain visible in flags_raw.".into(),
        "Image comparison with Volatility is pending.".into(),
    ];
    if tasks.active_list_status != "complete" {
        limitations.push(
            "The active task list is incomplete, so ptrace task coverage is incomplete.".into(),
        );
    }
    if tasks.truncated {
        limitations.push("The source task candidate scan reached its configured bound.".into());
    }
    if incomplete_task_count > 0 {
        limitations.push(format!(
            "Ptrace relationships were incomplete for {incomplete_task_count} active tasks."
        ));
    }
    if truncated {
        limitations.push(format!("The result limit {result_limit} was reached."));
    }
    LinuxPtraceResult {
        extractor: "linux_ptrace",
        status,
        kernel_release: tasks.kernel_release.clone(),
        profile_source: Some(profile.source.clone()),
        active_list_status: tasks.active_list_status,
        active_list_count: tasks.active_list_count,
        records,
        tasks_checked,
        incomplete_task_count,
        result_limit,
        truncated,
        completed_checks: vec![
            "read task_struct.ptrace and parent pointers for recovered active tasks".into(),
            "walked profile-described ptraced and ptrace_entry list_head relationships with cycle and bounds checks".into(),
        ],
        limitations,
    }
}

fn parse_ptrace_layout(profile: &LinuxProfile) -> Option<PtraceLayout> {
    let task = parse_task_layout_from_profile(profile)?;
    let offsets = ["parent", "ptrace", "ptraced", "ptrace_entry"]
        .map(|member| profile_member_offset(profile, member));
    let [
        Some(task_parent),
        Some(task_ptrace),
        Some(task_ptraced),
        Some(task_ptrace_entry),
    ] = offsets
    else {
        return None;
    };
    let pointer_width = task.pointer_width;
    let in_bounds =
        |offset: usize, size: usize| offset.checked_add(size).is_some_and(|end| end <= task.size);
    (matches!(pointer_width, 4 | 8)
        && in_bounds(task_parent, pointer_width)
        && in_bounds(task_ptrace, pointer_width)
        && in_bounds(task_ptraced, pointer_width * 2)
        && in_bounds(task_ptrace_entry, pointer_width * 2))
    .then_some(PtraceLayout {
        pointer_width,
        task_parent,
        task_ptrace,
        task_ptraced,
        task_ptrace_entry,
    })
}

fn profile_member_offset(profile: &LinuxProfile, member: &str) -> Option<usize> {
    if let Some(isf) = &profile.isf {
        return isf
            .pointer(&format!("/user_types/task_struct/fields/{member}/offset"))
            .and_then(serde_json::Value::as_u64)
            .and_then(|offset| usize::try_from(offset).ok());
    }
    let mut in_task_struct = false;
    for line in profile.dwarf.lines() {
        if line.contains("DW_TAG_structure_type> DW_AT_name<task_struct>") {
            in_task_struct = true;
            continue;
        }
        if in_task_struct && line.starts_with("<1>") {
            break;
        }
        if in_task_struct
            && line.contains("DW_TAG_member")
            && crate::linux_processes::attribute_text(line, "DW_AT_name") == Some(member)
        {
            return attribute_usize(line, "DW_AT_data_member_location");
        }
    }
    None
}

fn read_task_word(
    image: &MemoryImage,
    task: &LinuxTask,
    offset: usize,
    width: usize,
) -> Option<u64> {
    let file_offset = task.file_offset.checked_add(offset as u64)?;
    let bytes = image.read_file_range(file_offset, width).ok()?;
    read_word(&bytes, 0, width)
}

fn read_kernel_word(
    image: &MemoryImage,
    address: u64,
    width: usize,
    direct_map_base: u64,
) -> Option<u64> {
    if !is_kernel_pointer(address, width) {
        return None;
    }
    let physical = address.checked_sub(direct_map_base)?;
    let bytes = image.read_page_frame_range(physical, width).ok()?;
    read_word(&bytes, 0, width)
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

fn format_ptrace_flags(flags: u64) -> String {
    let known = [
        (0x00001, "PT_PTRACED"),
        (0x00008, "PT_TRACESYSGOOD"),
        (0x00010, "PT_TRACE_FORK"),
        (0x00020, "PT_TRACE_VFORK"),
        (0x00040, "PT_TRACE_CLONE"),
        (0x00080, "PT_TRACE_EXEC"),
        (0x00100, "PT_TRACE_VFORK_DONE"),
        (0x00200, "PT_TRACE_EXIT"),
        (0x00400, "PT_TRACE_SECCOMP"),
        (0x10000, "PT_SEIZED"),
        (0x800000, "PT_EXITKILL"),
        (0x1000000, "PT_SUSPEND_SECCOMP"),
    ];
    let mut names = known
        .iter()
        .filter(|(mask, _)| flags & mask != 0)
        .map(|(_, name)| (*name).to_string())
        .collect::<Vec<_>>();
    let known_mask = known.iter().fold(0, |mask, (flag, _)| mask | flag);
    let unknown = flags & !known_mask;
    if unknown != 0 {
        names.push(format!("UNKNOWN(0x{unknown:x})"));
    }
    if names.is_empty() {
        format!("0x{flags:x}")
    } else {
        names.join("|")
    }
}
