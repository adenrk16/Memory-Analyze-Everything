use anyhow::Result;
use serde::Serialize;
use std::collections::HashMap;

use crate::image::MemoryImage;
use crate::linux_banner::extract_linux_banners;
use crate::linux_processes::{
    LinuxProcessResult, LinuxProfile, LinuxTask, attribute_text, attribute_usize, dwarf_type_size,
    isf_pointer_width, parse_task_layout_from_profile, visit_linux_profiles_with,
};
use crate::linux_vmcoreinfo::read_linux_virtual_range_x86_64_with_kernel_mapping;
use crate::x86_paging::read_virtual_range_x86;

const MAX_ARGUMENT_BYTES: usize = 1024 * 1024;
const MAX_ENVIRONMENT_BYTES: usize = 1024 * 1024;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxProcessMemory {
    pub pid: u32,
    pub tgid: u32,
    pub comm: String,
    pub active_list_member: Option<bool>,
    pub status: &'static str,
    pub arguments: Vec<String>,
    pub command_line: Option<String>,
    pub environment: Vec<String>,
    pub argument_range: Option<[u64; 2]>,
    pub environment_range: Option<[u64; 2]>,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxProcessMemoryResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub active_list_status: &'static str,
    pub active_list_count: Option<usize>,
    pub pid_filter: Option<u32>,
    pub processes: Vec<LinuxProcessMemory>,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProcessMemoryLayout {
    pub(crate) pointer_width: usize,
    pub(crate) task_mm: usize,
    pub(crate) mm_size: usize,
    pub(crate) exe_file: Option<usize>,
    pub(crate) pgd: usize,
    pub(crate) heap_start: Option<usize>,
    pub(crate) heap_end: Option<usize>,
    arg_start: usize,
    arg_end: usize,
    env_start: usize,
    env_end: usize,
}

#[derive(Clone, Debug)]
pub(crate) struct LinuxPageTableRoots {
    pub(crate) roots_by_file_offset: HashMap<u64, u64>,
    pub(crate) diagnostics: Vec<String>,
}

/// Recover user page-table roots from each selected task's profile-described mm_struct.
pub(crate) fn recover_linux_page_table_roots(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    selected_pids: &[u32],
    include_threads: bool,
) -> Result<LinuxPageTableRoots> {
    let Some(release) = tasks.kernel_release.as_deref() else {
        return Ok(LinuxPageTableRoots {
            roots_by_file_offset: HashMap::new(),
            diagnostics: vec!["Linux kernel release is unavailable for DTB recovery".into()],
        });
    };
    if tasks.profile_source.is_none() {
        return Ok(LinuxPageTableRoots {
            roots_by_file_offset: HashMap::new(),
            diagnostics: vec![
                "Linux process scan did not resolve a profile for DTB recovery".into(),
            ],
        });
    }
    let banners = extract_linux_banners(image, 100)?;
    let Some(banner) = banners.banners.first() else {
        return Ok(LinuxPageTableRoots {
            roots_by_file_offset: HashMap::new(),
            diagnostics: vec!["Linux kernel banner is unavailable for DTB recovery".into()],
        });
    };
    let selected = tasks
        .tasks
        .iter()
        .filter(|task| task.active_list_member == Some(true))
        .filter(|task| {
            if task.pid == task.tgid {
                selected_pids.is_empty() || selected_pids.contains(&task.pid)
            } else {
                include_threads && (selected_pids.is_empty() || selected_pids.contains(&task.tgid))
            }
        })
        .collect::<Vec<_>>();
    let direct_map_base = infer_direct_map_base(&tasks.tasks);
    let expected_profile = tasks.profile_source.as_deref();
    let mut result = None;
    visit_linux_profiles_with(
        release,
        &banner.banner,
        parse_page_table_root_layout,
        |profile, layout| {
            if expected_profile != Some(profile.source.as_str()) {
                return Ok(false);
            }
            let mut roots_by_file_offset = HashMap::new();
            let mut diagnostics = Vec::new();
            let Some(direct_map_base) = direct_map_base else {
                diagnostics
                    .push("kernel direct-map base is unavailable; DTB values remain null".into());
                result = Some(LinuxPageTableRoots {
                    roots_by_file_offset,
                    diagnostics,
                });
                return Ok(true);
            };
            for task in &selected {
                let Some(mm_field) = task.file_offset.checked_add(layout.task_mm as u64) else {
                    diagnostics.push(format!("PID {} task mm field offset overflows", task.pid));
                    continue;
                };
                let Some(mm_virtual) = read_pointer_at_file(image, mm_field, layout.pointer_width)
                else {
                    diagnostics.push(format!("PID {} task mm pointer is unreadable", task.pid));
                    continue;
                };
                if mm_virtual == 0 {
                    continue;
                }
                let Some(mm_physical) = mm_virtual.checked_sub(direct_map_base) else {
                    diagnostics.push(format!(
                        "PID {} mm_struct is outside the inferred direct map",
                        task.pid
                    ));
                    continue;
                };
                let Ok(mm) = image.read_page_frame_range(mm_physical, layout.mm_size) else {
                    diagnostics.push(format!(
                        "PID {} mm_struct is absent from the image",
                        task.pid
                    ));
                    continue;
                };
                let Some(root_virtual) = read_pointer(&mm, layout.pgd, layout.pointer_width) else {
                    diagnostics.push(format!("PID {} mm_struct.pgd is unreadable", task.pid));
                    continue;
                };
                let Some(root_physical) = root_virtual.checked_sub(direct_map_base) else {
                    diagnostics.push(format!(
                        "PID {} page-table root is outside the inferred direct map",
                        task.pid
                    ));
                    continue;
                };
                if root_physical == 0 || root_physical & 0xfff != 0 {
                    diagnostics.push(format!(
                        "PID {} page-table root is invalid or unaligned",
                        task.pid
                    ));
                    continue;
                }
                roots_by_file_offset.insert(task.file_offset, root_physical);
            }
            if !selected.is_empty() && roots_by_file_offset.is_empty() {
                diagnostics.push(format!(
                    "profile {} yielded no readable user page-table roots",
                    profile.source
                ));
            }
            result = Some(LinuxPageTableRoots {
                roots_by_file_offset,
                diagnostics,
            });
            Ok(true)
        },
    )?;
    Ok(result.unwrap_or_else(|| LinuxPageTableRoots {
        roots_by_file_offset: HashMap::new(),
        diagnostics: vec![
            "the task-scan profile did not expose compatible task_struct.mm and mm_struct.pgd fields".into(),
        ],
    }))
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct PageTableRootLayout {
    pointer_width: usize,
    task_mm: usize,
    mm_size: usize,
    pgd: usize,
}

fn parse_page_table_root_layout(profile: &LinuxProfile) -> Option<PageTableRootLayout> {
    let pointer_width = profile
        .isf
        .as_ref()
        .and_then(isf_pointer_width)
        .or_else(|| {
            let member = dwarf_member_type(&profile.dwarf, "task_struct", "mm")?;
            dwarf_type_size(&profile.dwarf.lines().collect::<Vec<_>>(), member, 0)
        })?;
    let offset = |structure: &str, member: &str| {
        profile
            .isf
            .as_ref()
            .and_then(|isf| isf_member_offset(isf, structure, member))
            .or_else(|| dwarf_member_offset(&profile.dwarf, structure, member))
    };
    let size = profile
        .isf
        .as_ref()
        .and_then(|isf| isf_structure_size(isf, "mm_struct"))
        .or_else(|| dwarf_structure_size(&profile.dwarf, "mm_struct"))?;
    let task_layout = parse_task_layout_from_profile(profile)?;
    let layout = PageTableRootLayout {
        pointer_width,
        task_mm: offset("task_struct", "mm")?,
        mm_size: size,
        pgd: offset("mm_struct", "pgd")?,
    };
    (layout.pointer_width == task_layout.pointer_width
        && layout.mm_size > 0
        && layout.mm_size <= 1024 * 1024
        && layout.task_mm.checked_add(pointer_width)? <= task_layout.size
        && layout.pgd.checked_add(pointer_width)? <= layout.mm_size)
        .then_some(layout)
}

/// Extract Linux process arguments and environment strings through each task's
/// mm_struct and user page tables. Results are limited to process leaders.
pub fn scan_linux_process_memory(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    pid_filter: Option<u32>,
    max_results: usize,
) -> Result<LinuxProcessMemoryResult> {
    let max_results = max_results.clamp(1, 100_000);
    let Some(release) = tasks.kernel_release.as_deref() else {
        return Ok(blocked_result(
            max_results,
            pid_filter,
            None,
            None,
            "Linux kernel release is unavailable",
        ));
    };
    if tasks.profile_source.is_none() {
        return Ok(blocked_result(
            max_results,
            pid_filter,
            Some(release.to_string()),
            None,
            "Linux process scan did not resolve a compatible profile",
        ));
    }
    let banner = extract_linux_banners(image, 100)?;
    let Some(banner) = banner.banners.first() else {
        return Ok(blocked_result(
            max_results,
            pid_filter,
            Some(release.to_string()),
            None,
            "Linux kernel banner is unavailable",
        ));
    };

    let mut last_result = None;
    let mut attempts = 0usize;
    let mut attempt_history = Vec::new();
    visit_linux_profiles_with(
        release,
        &banner.banner,
        parse_process_memory_layout,
        |profile, layout| {
            attempts += 1;
            let direct_map_base = infer_direct_map_base(&tasks.tasks);
            let mut processes = Vec::new();
            let mut truncated = false;
            let mut seen = std::collections::HashSet::new();
            for task in tasks
                .tasks
                .iter()
                .filter(|task| task.pid == task.tgid)
                .filter(|task| pid_filter.is_none_or(|pid| task.pid == pid))
            {
                if !seen.insert(task.tgid) {
                    continue;
                }
                if processes.len() == max_results {
                    truncated = true;
                    break;
                }
                processes.push(extract_process_memory(
                    image,
                    task,
                    &layout,
                    direct_map_base,
                ));
            }
            let available = processes.iter().any(|process| process.status == "found");
            let count = processes.len();
            let status = if truncated || processes.is_empty() || !available {
                "incomplete"
            } else {
                "found"
            };
            let pid_check = match pid_filter {
                Some(pid) if processes.is_empty() => format!(
                    "no recovered process leader matched PID {pid}; this does not establish that the process was absent"
                ),
                Some(pid) => format!("restricted extraction to recovered process leader PID {pid}"),
                None => "no process PID filter applied".to_string(),
            };
            attempt_history.push(format!(
                "process-memory profile scan source={} process_leaders={} available={} truncated={}",
                profile.source,
                count,
                available,
                truncated
            ));
            last_result = Some(LinuxProcessMemoryResult {
                extractor: "linux_process_memory",
                status,
                kernel_release: Some(release.to_string()),
                profile_source: Some(profile.source),
                active_list_status: tasks.active_list_status,
                active_list_count: tasks.active_list_count,
                pid_filter,
                processes,
                result_limit: max_results,
                truncated,
                completed_checks: vec![
                    "task_struct and mm_struct offsets loaded from an exact-release DWARF profile or exact-banner ISF".into(),
                    "process leader mm_struct pointers and user argument/environment ranges checked".into(),
                    format!("translated user pages and read bounded process memory for {count} process leaders"),
                    pid_check,
                ],
                limitations: vec![
                    "Only process leaders are returned; kernel threads without an mm_struct are marked not_applicable.",
                    "Arguments and environment are read only when the relevant user pages remain in the capture and page-table mode is supported.",
                    "Argument and environment buffers are each capped at 1 MiB; larger ranges are reported incomplete.",
                    "Five-level x86_64 paging is selected from the runtime VMCOREINFO flag or an exact task-address-to-physical mapping check; wider user addresses can identify LA57 when the flag is absent. Ambiguous low-address paging modes remain incomplete, and architectures other than x86/x86_64 remain unsupported.",
                ],
            });
            Ok(available)
        },
    )?;

    if let Some(mut result) = last_result {
        if attempts > 1 {
            result.completed_checks.push(format!(
                "retried {attempts} extractor-compatible profile layouts after earlier scans recovered no readable process memory"
            ));
        }
        result.completed_checks.extend(attempt_history);
        if result.processes.is_empty() && !result.truncated {
            result.completed_checks.push(format!(
                "no process leaders matched the requested scope across {attempts} compatible profile layout scans; absence is not established"
            ));
        }
        return Ok(result);
    }
    Ok(blocked_result(
        max_results,
        pid_filter,
        Some(release.to_string()),
        None,
        "no exact-compatible profile exposed task_struct.mm and mm_struct argument, environment, and pgd fields",
    ))
}

fn blocked_result(
    result_limit: usize,
    pid_filter: Option<u32>,
    kernel_release: Option<String>,
    profile_source: Option<String>,
    diagnostic: &'static str,
) -> LinuxProcessMemoryResult {
    LinuxProcessMemoryResult {
        extractor: "linux_process_memory",
        status: "blocked",
        kernel_release,
        profile_source,
        active_list_status: "not_attempted",
        active_list_count: None,
        pid_filter,
        processes: Vec::new(),
        result_limit,
        truncated: false,
        completed_checks: vec![diagnostic.into()],
        limitations: vec![
            "No process-memory artifacts are reported when symbols or user-page mappings cannot be validated.",
        ],
    }
}

pub(crate) fn infer_direct_map_base(tasks: &[LinuxTask]) -> Option<u64> {
    tasks.iter().find_map(|task| {
        task.kernel_virtual_address?
            .checked_sub(task.physical_address?)
    })
}

fn extract_process_memory(
    image: &MemoryImage,
    task: &LinuxTask,
    layout: &ProcessMemoryLayout,
    direct_map_base: Option<u64>,
) -> LinuxProcessMemory {
    let unavailable = |status, diagnostic: String| LinuxProcessMemory {
        pid: task.pid,
        tgid: task.tgid,
        comm: task.comm.clone(),
        active_list_member: task.active_list_member,
        status,
        arguments: Vec::new(),
        command_line: None,
        environment: Vec::new(),
        argument_range: None,
        environment_range: None,
        diagnostic: Some(diagnostic),
    };
    let Some(direct_map_base) = direct_map_base else {
        return unavailable(
            "incomplete",
            "kernel direct-map translation could not be inferred from a verified active task"
                .into(),
        );
    };
    let Some(mm_pointer) = read_pointer_at_file(
        image,
        task.file_offset + layout.task_mm as u64,
        layout.pointer_width,
    ) else {
        return unavailable("incomplete", "task_struct.mm is not readable".into());
    };
    if mm_pointer == 0 {
        return LinuxProcessMemory {
            pid: task.pid,
            tgid: task.tgid,
            comm: task.comm.clone(),
            active_list_member: task.active_list_member,
            status: "not_applicable",
            arguments: Vec::new(),
            command_line: None,
            environment: Vec::new(),
            argument_range: None,
            environment_range: None,
            diagnostic: Some("kernel thread has no user mm_struct".into()),
        };
    }
    let Some(mm_physical) = mm_pointer.checked_sub(direct_map_base) else {
        return unavailable(
            "incomplete",
            format!("mm_struct pointer 0x{mm_pointer:x} is outside the inferred direct map"),
        );
    };
    let Ok(mm) = image.read_page_frame_range(mm_physical, layout.mm_size) else {
        return unavailable(
            "incomplete",
            "mm_struct bytes are not present in the image".into(),
        );
    };
    let Some(root_virtual) = read_pointer(&mm, layout.pgd, layout.pointer_width) else {
        return unavailable("incomplete", "mm_struct.pgd is not readable".into());
    };
    let Some(root) = root_virtual.checked_sub(direct_map_base) else {
        return unavailable(
            "incomplete",
            format!("page-table root 0x{root_virtual:x} is outside the inferred direct map"),
        );
    };
    let Some(arg_start) = read_pointer(&mm, layout.arg_start, layout.pointer_width) else {
        return unavailable("incomplete", "mm_struct.arg_start is not readable".into());
    };
    let Some(arg_end) = read_pointer(&mm, layout.arg_end, layout.pointer_width) else {
        return unavailable("incomplete", "mm_struct.arg_end is not readable".into());
    };
    let Some(env_start) = read_pointer(&mm, layout.env_start, layout.pointer_width) else {
        return unavailable("incomplete", "mm_struct.env_start is not readable".into());
    };
    let Some(env_end) = read_pointer(&mm, layout.env_end, layout.pointer_width) else {
        return unavailable("incomplete", "mm_struct.env_end is not readable".into());
    };
    let args = read_user_range(
        image,
        root,
        layout.pointer_width,
        arg_start,
        arg_end,
        MAX_ARGUMENT_BYTES,
        task.kernel_virtual_address.zip(task.physical_address),
    );
    let env = read_user_range(
        image,
        root,
        layout.pointer_width,
        env_start,
        env_end,
        MAX_ENVIRONMENT_BYTES,
        task.kernel_virtual_address.zip(task.physical_address),
    );
    let arguments = args
        .as_ref()
        .map(|bytes| split_nul_strings(bytes))
        .unwrap_or_default();
    let environment = env
        .as_ref()
        .map(|bytes| split_nul_strings(bytes))
        .unwrap_or_default();
    let status = if args.is_some() && env.is_some() {
        "found"
    } else {
        "incomplete"
    };
    let diagnostic = match (args.is_some(), env.is_some()) {
        (true, true) => None,
        (false, false) => Some(
            "argument and environment ranges could not be read through the process page tables"
                .into(),
        ),
        (false, true) => {
            Some("argument range could not be read through the process page tables".into())
        }
        (true, false) => {
            Some("environment range could not be read through the process page tables".into())
        }
    };
    LinuxProcessMemory {
        pid: task.pid,
        tgid: task.tgid,
        comm: task.comm.clone(),
        active_list_member: task.active_list_member,
        status,
        command_line: (!arguments.is_empty()).then(|| arguments.join(" ")),
        arguments,
        environment,
        argument_range: Some([arg_start, arg_end]),
        environment_range: Some([env_start, env_end]),
        diagnostic,
    }
}

pub(crate) fn read_user_range(
    image: &MemoryImage,
    root: u64,
    pointer_width: usize,
    start: u64,
    end: u64,
    limit: usize,
    known_kernel_mapping: Option<(u64, u64)>,
) -> Option<Vec<u8>> {
    if end == start {
        return Some(Vec::new());
    }
    let length = usize::try_from(end.checked_sub(start)?).ok()?;
    if length > limit || end <= start {
        return None;
    }
    if pointer_width == 8 {
        if end > 0x0100_0000_0000_0000 {
            return None;
        }
        read_linux_virtual_range_x86_64_with_kernel_mapping(
            image,
            root,
            start,
            length,
            known_kernel_mapping,
        )
        .ok()
    } else if pointer_width == 4 {
        if end > 0xc000_0000 {
            return None;
        }
        // Linux x86 captures can use either legacy paging mode. Try the PAE
        // walker first, then non-PAE; only a complete bounded range is accepted.
        crate::x86_paging::read_virtual_range_x86_pae(image, root, start, length)
            .ok()
            .or_else(|| read_virtual_range_x86(image, root, start, length).ok())
    } else {
        None
    }
}

fn split_nul_strings(bytes: &[u8]) -> Vec<String> {
    let mut parts = bytes.split(|byte| *byte == 0).collect::<Vec<_>>();
    while parts.last().is_some_and(|part| part.is_empty()) {
        parts.pop();
    }
    parts
        .into_iter()
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect()
}

pub(crate) fn read_pointer_at_file(image: &MemoryImage, offset: u64, width: usize) -> Option<u64> {
    let bytes = image.read_file_range(offset, width).ok()?;
    read_pointer(bytes, 0, width)
}

pub(crate) fn read_pointer(bytes: &[u8], offset: usize, width: usize) -> Option<u64> {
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

pub(crate) fn parse_process_memory_layout(profile: &LinuxProfile) -> Option<ProcessMemoryLayout> {
    let task = parse_task_layout_from_profile(profile)?;
    let pointer_width = if let Some(isf) = &profile.isf {
        isf_pointer_width(isf)?
    } else {
        let member = dwarf_member_type(&profile.dwarf, "task_struct", "mm")?;
        dwarf_type_size(&profile.dwarf.lines().collect::<Vec<_>>(), member, 0)?
    };
    if pointer_width != task.pointer_width {
        return None;
    }
    let get = |structure: &str, member: &str| {
        profile
            .isf
            .as_ref()
            .and_then(|isf| isf_member_offset(isf, structure, member))
            .or_else(|| dwarf_member_offset(&profile.dwarf, structure, member))
    };
    let task_mm = get("task_struct", "mm")?;
    let mm_size = profile
        .isf
        .as_ref()
        .and_then(|isf| isf_structure_size(isf, "mm_struct"))
        .or_else(|| dwarf_structure_size(&profile.dwarf, "mm_struct"))?;
    let layout = ProcessMemoryLayout {
        pointer_width,
        task_mm,
        mm_size,
        exe_file: get("mm_struct", "exe_file"),
        pgd: get("mm_struct", "pgd")?,
        arg_start: get("mm_struct", "arg_start")?,
        arg_end: get("mm_struct", "arg_end")?,
        env_start: get("mm_struct", "env_start")?,
        env_end: get("mm_struct", "env_end")?,
        heap_start: get("mm_struct", "start_brk"),
        heap_end: get("mm_struct", "brk"),
    };
    if layout.mm_size == 0
        || layout.mm_size > 1024 * 1024
        || layout.task_mm >= task.size
        || layout.exe_file.is_some_and(|offset| {
            offset
                .checked_add(pointer_width)
                .is_none_or(|end| end > layout.mm_size)
        })
        || [
            layout.pgd,
            layout.arg_start,
            layout.arg_end,
            layout.env_start,
            layout.env_end,
        ]
        .into_iter()
        .any(|offset| {
            offset
                .checked_add(pointer_width)
                .is_none_or(|end| end > layout.mm_size)
        })
    {
        return None;
    }
    Some(layout)
}

pub(crate) fn isf_member_offset(
    isf: &serde_json::Value,
    structure: &str,
    member: &str,
) -> Option<usize> {
    isf_member_offset_recursive(isf, structure, member, 0)
}

pub(crate) fn isf_member_type_name(
    isf: &serde_json::Value,
    structure: &str,
    member: &str,
) -> Option<String> {
    isf.get("user_types")?
        .get(structure)?
        .get("fields")?
        .get(member)?
        .get("type")?
        .get("name")?
        .as_str()
        .map(str::to_string)
}

fn isf_member_offset_recursive(
    isf: &serde_json::Value,
    structure: &str,
    member: &str,
    depth: usize,
) -> Option<usize> {
    if depth > 8 {
        return None;
    }
    let fields = isf
        .pointer(&format!("/user_types/{structure}/fields"))?
        .as_object()?;
    for (field_name, field) in fields {
        let Some(offset) = field
            .get("offset")
            .and_then(serde_json::Value::as_u64)
            .and_then(|value| usize::try_from(value).ok())
        else {
            continue;
        };
        if field_name == member {
            return Some(offset);
        }
        let field_type = field.get("type")?;
        if matches!(
            field_type.get("kind").and_then(serde_json::Value::as_str),
            Some("struct" | "union")
        ) {
            let nested_name = field_type.get("name")?.as_str()?;
            if let Some(nested_offset) =
                isf_member_offset_recursive(isf, nested_name, member, depth + 1)
            {
                return offset.checked_add(nested_offset);
            }
        }
    }
    None
}

pub(crate) fn isf_structure_size(isf: &serde_json::Value, structure: &str) -> Option<usize> {
    isf.pointer(&format!("/user_types/{structure}/size"))?
        .as_u64()
        .and_then(|value| usize::try_from(value).ok())
}

pub(crate) fn dwarf_member_offset(dwarf: &str, structure: &str, member: &str) -> Option<usize> {
    let lines = dwarf.lines().collect::<Vec<_>>();
    let type_id = lines.iter().find_map(|line| {
        (line.starts_with("<1>")
            && line.contains("DW_TAG_structure_type")
            && attribute_text(line, "DW_AT_name") == Some(structure))
        .then(|| crate::linux_processes::die_identifier(line))
        .flatten()
        .and_then(|id| usize::from_str_radix(id.strip_prefix("0x")?, 16).ok())
    })?;
    dwarf_member_offset_in_type(&lines, type_id, member, 0)
}

fn dwarf_member_offset_in_type(
    lines: &[&str],
    type_id: usize,
    member: &str,
    depth: usize,
) -> Option<usize> {
    if depth > 8 {
        return None;
    }
    let wanted = format!("0x{type_id:x}");
    let start = lines
        .iter()
        .position(|line| crate::linux_processes::die_identifier(line) == Some(wanted.as_str()))?;
    let die = lines[start];
    let die_depth = line_depth(die)?;
    if die.contains("DW_TAG_typedef") {
        return crate::linux_processes::type_reference(die, "DW_AT_type")
            .and_then(|next| dwarf_member_offset_in_type(lines, next, member, depth + 1));
    }
    if !die.contains("DW_TAG_structure_type") && !die.contains("DW_TAG_union_type") {
        return None;
    }
    for line in &lines[start + 1..] {
        if line_depth(line).is_some_and(|line_depth| line_depth <= die_depth) {
            break;
        }
        if !line.contains("DW_TAG_member") {
            continue;
        }
        let offset = attribute_usize(line, "DW_AT_data_member_location").unwrap_or(0);
        if attribute_text(line, "DW_AT_name") == Some(member) {
            return Some(offset);
        }
        if let Some(nested_type) = crate::linux_processes::type_reference(line, "DW_AT_type")
            && let Some(nested_offset) =
                dwarf_member_offset_in_type(lines, nested_type, member, depth + 1)
        {
            return offset.checked_add(nested_offset);
        }
    }
    None
}

fn line_depth(line: &str) -> Option<usize> {
    let tail = line.strip_prefix('<')?;
    let (depth, _) = tail.split_once('>')?;
    depth.parse().ok()
}

pub(crate) fn dwarf_member_type(dwarf: &str, structure: &str, member: &str) -> Option<usize> {
    let mut inside = false;
    for line in dwarf.lines() {
        if line.starts_with("<1>") && line.contains("DW_TAG_structure_type") {
            inside = attribute_text(line, "DW_AT_name") == Some(structure);
            continue;
        }
        if inside && line.starts_with("<1>") {
            inside = false;
        }
        if inside
            && line.contains("DW_TAG_member")
            && attribute_text(line, "DW_AT_name") == Some(member)
        {
            return crate::linux_processes::type_reference(line, "DW_AT_type");
        }
    }
    None
}

pub(crate) fn dwarf_member_array_count(
    dwarf: &str,
    structure: &str,
    member: &str,
) -> Option<usize> {
    let type_id = dwarf_member_type(dwarf, structure, member)?;
    let wanted = format!("0x{type_id:x}");
    let lines = dwarf.lines().collect::<Vec<_>>();
    let start = lines
        .iter()
        .position(|line| crate::linux_processes::die_identifier(line) == Some(wanted.as_str()))?;
    let line = lines[start];
    if !line.contains("DW_TAG_array_type") {
        return None;
    }
    let depth = line_depth(line)?;
    lines[start + 1..]
        .iter()
        .take_while(|line| line_depth(line).is_some_and(|child_depth| child_depth > depth))
        .find(|line| line.contains("DW_TAG_subrange_type"))
        .and_then(|line| attribute_usize(line, "DW_AT_upper_bound"))
        .and_then(|upper| upper.checked_add(1))
}

pub(crate) fn dwarf_member_type_name(dwarf: &str, structure: &str, member: &str) -> Option<String> {
    let member_type = dwarf_member_type(dwarf, structure, member)?;
    let wanted = format!("0x{member_type:x}");
    dwarf.lines().find_map(|line| {
        (crate::linux_processes::die_identifier(line) == Some(wanted.as_str()))
            .then(|| attribute_text(line, "DW_AT_name").map(str::to_string))
            .flatten()
    })
}

pub(crate) fn dwarf_structure_size(dwarf: &str, structure: &str) -> Option<usize> {
    dwarf.lines().find_map(|line| {
        (line.starts_with("<1>")
            && line.contains("DW_TAG_structure_type")
            && attribute_text(line, "DW_AT_name") == Some(structure))
        .then(|| attribute_usize(line, "DW_AT_byte_size"))
        .flatten()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nul_delimited_arguments_and_environment() {
        assert_eq!(
            split_nul_strings(b"/usr/bin/python\0script.py\0"),
            ["/usr/bin/python", "script.py"]
        );
        assert_eq!(split_nul_strings(b"one\0\0three\0"), ["one", "", "three"]);
        assert_eq!(
            split_nul_strings(b"A=1\0B=two words\0"),
            ["A=1", "B=two words"]
        );
    }

    #[test]
    fn rejects_user_ranges_larger_than_the_bound() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dummy.raw");
        std::fs::write(&path, [0u8; 4096]).unwrap();
        let image = MemoryImage::open(path).unwrap();
        assert!(
            read_user_range(&image, 0, 8, 1, 1024 * 1024 + 2, MAX_ARGUMENT_BYTES, None).is_none()
        );
    }

    #[test]
    fn resolves_isf_members_nested_in_anonymous_structs() {
        let isf = serde_json::json!({
            "user_types": {
                "mm_struct": {"fields": {
                    "unnamed_field_0": {"offset": 16, "type": {"kind": "struct", "name": "mm_union"}}
                }},
                "mm_union": {"fields": {
                    "arg_start": {"offset": 8, "type": {"kind": "base", "name": "long unsigned int"}}
                }}
            }
        });
        assert_eq!(isf_member_offset(&isf, "mm_struct", "arg_start"), Some(24));
    }

    #[test]
    fn reads_isf_direct_member_type_names() {
        let isf = serde_json::json!({
            "user_types": {
                "mount": {"fields": {
                    "mnt_hash": {"offset": 0, "type": {"kind": "struct", "name": "hlist_node"}}
                }}
            }
        });
        assert_eq!(
            isf_member_type_name(&isf, "mount", "mnt_hash").as_deref(),
            Some("hlist_node")
        );
    }

    #[test]
    fn reads_dwarf_direct_member_type_names() {
        let dwarf = "<1><0x1><DW_TAG_structure_type> DW_AT_name<mount> DW_AT_byte_size<16>\n<2><0x2><DW_TAG_member> DW_AT_name<mnt_hash> DW_AT_type<<0x10>> DW_AT_data_member_location<0>\n<1><0x10><DW_TAG_structure_type> DW_AT_name<hlist_node> DW_AT_byte_size<16>\n";
        assert_eq!(
            dwarf_member_type_name(dwarf, "mount", "mnt_hash").as_deref(),
            Some("hlist_node")
        );
    }

    #[test]
    fn resolves_dwarf_members_nested_in_anonymous_unions() {
        let dwarf = "<1><0x10><DW_TAG_structure_type> DW_AT_name<mm_struct> DW_AT_byte_size<64>\n<2><0x20><DW_TAG_union_type> DW_AT_byte_size<32>\n<3><0x30><DW_TAG_member> DW_AT_type<<0x40>> DW_AT_data_member_location<16>\n<1><0x40><DW_TAG_structure_type> DW_AT_name<anonymous> DW_AT_byte_size<32>\n<2><0x50><DW_TAG_member> DW_AT_name<arg_start> DW_AT_data_member_location<8>\n";
        assert_eq!(
            dwarf_member_offset(dwarf, "mm_struct", "arg_start"),
            Some(24)
        );
    }
}
