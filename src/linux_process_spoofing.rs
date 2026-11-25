use anyhow::Result;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::linux_banner::extract_linux_banners;
use crate::linux_file_descriptors::recover_file_path_from_address;
use crate::linux_process_memory::LinuxProcessMemoryResult;
use crate::linux_process_memory::{
    ProcessMemoryLayout, infer_direct_map_base, parse_process_memory_layout, read_pointer,
    read_pointer_at_file,
};
use crate::linux_processes::{
    LinuxProcessResult, LinuxProfile, LinuxTask, visit_linux_profiles_with,
};

const MAX_PROCESSES: usize = 100_000;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxProcessSpoofingFinding {
    pub pid: u32,
    pub parent_pid: Option<u32>,
    pub comm: String,
    pub executable_path: Option<String>,
    pub executable_basename: Option<String>,
    pub cmdline_basename: Option<String>,
    pub cmdline_spoofed: Option<bool>,
    pub comm_spoofed: Option<bool>,
    pub executable_deleted: Option<bool>,
    pub spoofing_suspected: bool,
    pub status: &'static str,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxProcessSpoofingResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub active_list_status: &'static str,
    pub findings: Vec<LinuxProcessSpoofingFinding>,
    pub process_count: usize,
    pub suspicious_count: usize,
    pub incomplete_count: usize,
    pub result_limit: usize,
    pub pid_filter: Option<u32>,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

pub fn scan_linux_process_spoofing(
    image: &MemoryImage,
    pid_filter: Option<u32>,
    max_results: usize,
) -> Result<LinuxProcessSpoofingResult> {
    let tasks = crate::linux_processes::scan_linux_processes(image, MAX_PROCESSES)?;
    let memory = crate::linux_process_memory::scan_linux_process_memory(
        image,
        &tasks,
        pid_filter,
        MAX_PROCESSES,
    )?;
    scan_linux_process_spoofing_with_context(image, &tasks, &memory, pid_filter, max_results)
}

pub(crate) fn scan_linux_process_spoofing_with_context(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    process_memory: &LinuxProcessMemoryResult,
    pid_filter: Option<u32>,
    max_results: usize,
) -> Result<LinuxProcessSpoofingResult> {
    let max_results = max_results.clamp(1, MAX_PROCESSES);
    let Some(release) = tasks.kernel_release.as_deref() else {
        return Ok(blocked(
            tasks,
            pid_filter,
            max_results,
            "Linux kernel release is unavailable",
        ));
    };
    let Some(banner) = extract_linux_banners(image, 100)?
        .banners
        .into_iter()
        .find(|banner| banner.banner.split_whitespace().nth(2) == Some(release))
    else {
        return Ok(blocked(
            tasks,
            pid_filter,
            max_results,
            "Linux banner is unavailable for exact-profile matching",
        ));
    };
    let mut result = None;
    visit_linux_profiles_with(
        release,
        &banner.banner,
        parse_process_memory_layout,
        |profile, layout| {
            if tasks
                .profile_source
                .as_deref()
                .is_some_and(|source| source != profile.source)
                || process_memory
                    .profile_source
                    .as_deref()
                    .is_some_and(|source| source != profile.source)
            {
                return Ok(false);
            }
            result = Some(scan_with_profile(
                image,
                tasks,
                process_memory,
                &profile,
                &layout,
                pid_filter,
                max_results,
            ));
            Ok(true)
        },
    )?;
    Ok(result.unwrap_or_else(|| unsupported(tasks, pid_filter, max_results, "no exact-compatible profile provides task_struct.mm, mm_struct.exe_file, and user argument layouts")))
}

fn scan_with_profile(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    process_memory: &LinuxProcessMemoryResult,
    profile: &LinuxProfile,
    layout: &ProcessMemoryLayout,
    pid_filter: Option<u32>,
    result_limit: usize,
) -> LinuxProcessSpoofingResult {
    let Some(exe_file_offset) = layout.exe_file else {
        return unsupported(
            tasks,
            pid_filter,
            result_limit,
            "the exact profile does not describe mm_struct.exe_file",
        );
    };
    let Some(direct_map) = infer_direct_map_base(&tasks.tasks) else {
        return unsupported(
            tasks,
            pid_filter,
            result_limit,
            "kernel direct-map base could not be inferred",
        );
    };
    let mut findings = Vec::new();
    let mut truncated = false;
    for task in tasks.tasks.iter().filter(|task| {
        task.tgid == task.pid
            && task.active_list_member == Some(true)
            && pid_filter.is_none_or(|pid| task.pid == pid)
    }) {
        if findings.len() == result_limit {
            truncated = true;
            break;
        }
        let process_args = process_memory
            .processes
            .iter()
            .find(|process| process.pid == task.pid);
        let cmdline_basename = process_args
            .and_then(|process| process.arguments.first())
            .and_then(|argument| path_basename(argument));
        findings.push(analyze_task(
            image,
            task,
            process_args.is_some(),
            cmdline_basename,
            layout,
            exe_file_offset,
            direct_map,
            profile,
        ));
    }
    let incomplete_count = findings
        .iter()
        .filter(|finding| finding.status == "incomplete")
        .count();
    let suspicious_count = findings
        .iter()
        .filter(|finding| finding.spoofing_suspected)
        .count();
    let status = if tasks.active_list_status != "complete"
        || truncated
        || incomplete_count > 0
        || findings.is_empty()
    {
        "incomplete"
    } else if suspicious_count > 0 {
        "found"
    } else {
        "not_found"
    };
    let mut limitations = vec![
        "A mismatch is a lead for review, not proof of malicious intent; legitimate wrappers, renamed executables, and process transitions can produce differences.".into(),
        "Executable paths use MAE's dentry and mount-chain reconstruction; per-process mount namespaces and root-relative path semantics are not fully reproduced.".into(),
        "Image comparison with Volatility is pending.".into(),
    ];
    if truncated {
        limitations.push(format!("The result limit {result_limit} was reached."));
    }
    if tasks.active_list_status != "complete" {
        limitations.push("Only process leaders confirmed on the active task list are included; active task-list coverage is incomplete.".into());
    }
    LinuxProcessSpoofingResult {
        extractor: "linux_process_spoofing",
        status,
        kernel_release: tasks.kernel_release.clone(),
        profile_source: Some(profile.source.clone()),
        active_list_status: tasks.active_list_status,
        process_count: findings.len(),
        suspicious_count,
        incomplete_count,
        findings,
        result_limit,
        pid_filter,
        truncated,
        completed_checks: vec![
            "compared executable-path basename, argv[0] basename, and task_struct.comm for active process leaders".into(),
            "applied Volatility's executable-basename and 15-character comm comparisons".into(),
        ],
        limitations,
    }
}

#[allow(clippy::too_many_arguments)]
fn analyze_task(
    image: &MemoryImage,
    task: &LinuxTask,
    has_process_memory: bool,
    cmdline_basename: Option<String>,
    layout: &ProcessMemoryLayout,
    exe_file_offset: usize,
    direct_map: u64,
    profile: &LinuxProfile,
) -> LinuxProcessSpoofingFinding {
    let unavailable = |status, diagnostic: &str| LinuxProcessSpoofingFinding {
        pid: task.pid,
        parent_pid: task.parent_pid,
        comm: task.comm.clone(),
        executable_path: None,
        executable_basename: None,
        cmdline_basename: cmdline_basename.clone(),
        cmdline_spoofed: None,
        comm_spoofed: None,
        executable_deleted: None,
        spoofing_suspected: false,
        status,
        diagnostic: Some(diagnostic.into()),
    };
    let Some(task_mm_file_offset) = task.file_offset.checked_add(layout.task_mm as u64) else {
        return unavailable("incomplete", "task_struct.mm offset overflowed");
    };
    let Some(mm_address) = read_pointer_at_file(image, task_mm_file_offset, layout.pointer_width)
    else {
        return unavailable("incomplete", "task_struct.mm is unreadable");
    };
    if mm_address == 0 {
        return unavailable("not_applicable", "kernel thread has no user mm_struct");
    }
    let Some(mm_physical) = mm_address.checked_sub(direct_map) else {
        return unavailable("incomplete", "mm_struct is outside the inferred direct map");
    };
    let Ok(mm_bytes) = image.read_page_frame_range(mm_physical, layout.mm_size) else {
        return unavailable("incomplete", "mm_struct bytes are not present in the image");
    };
    let Some(exe_file) = read_pointer(&mm_bytes, exe_file_offset, layout.pointer_width) else {
        return unavailable("incomplete", "mm_struct.exe_file is unreadable");
    };
    if exe_file == 0 {
        return unavailable(
            "incomplete",
            "process has no readable mm_struct.exe_file pointer",
        );
    }
    let Some(executable_path) =
        recover_file_path_from_address(image, exe_file, direct_map, profile)
    else {
        return unavailable(
            "incomplete",
            "executable file path could not be reconstructed from its file and dentry objects",
        );
    };
    let executable_deleted = executable_path.ends_with(" (deleted)");
    let mut executable_basename = path_basename(&executable_path);
    if let Some(name) = executable_basename.as_mut()
        && let Some(stripped) = name.strip_suffix(" (deleted)")
    {
        *name = stripped.to_string();
    }
    let available_sources = usize::from(executable_basename.is_some())
        + usize::from(cmdline_basename.is_some())
        + usize::from(!task.comm.is_empty());
    let (cmdline_spoofed, comm_spoofed) = if available_sources < 2 {
        (Some(false), Some(false))
    } else {
        (
            executable_basename
                .as_ref()
                .zip(cmdline_basename.as_ref())
                .map(|(executable, cmdline)| executable != cmdline),
            executable_basename
                .as_ref()
                .map(|executable| executable.chars().take(15).collect::<String>() != task.comm),
        )
    };
    let spoofing_suspected = cmdline_spoofed == Some(true) || comm_spoofed == Some(true);
    let diagnostic = if !has_process_memory || cmdline_basename.is_none() {
        Some("process argv bytes were unavailable, so cmdline comparison is partial".into())
    } else if available_sources < 2 {
        Some("fewer than two process-name sources were recovered".into())
    } else {
        None
    };
    LinuxProcessSpoofingFinding {
        pid: task.pid,
        parent_pid: task.parent_pid,
        comm: task.comm.clone(),
        executable_path: Some(executable_path),
        executable_basename,
        cmdline_basename,
        cmdline_spoofed,
        comm_spoofed,
        executable_deleted: Some(executable_deleted),
        spoofing_suspected,
        status: if diagnostic.is_some() {
            "incomplete"
        } else {
            "found"
        },
        diagnostic,
    }
}

fn path_basename(path: &str) -> Option<String> {
    let name = path.rsplit('/').next()?;
    (!name.is_empty()).then(|| name.to_string())
}

fn blocked(
    tasks: &LinuxProcessResult,
    pid_filter: Option<u32>,
    result_limit: usize,
    diagnostic: &str,
) -> LinuxProcessSpoofingResult {
    empty_result(tasks, pid_filter, result_limit, "blocked", diagnostic)
}

fn unsupported(
    tasks: &LinuxProcessResult,
    pid_filter: Option<u32>,
    result_limit: usize,
    diagnostic: &str,
) -> LinuxProcessSpoofingResult {
    empty_result(tasks, pid_filter, result_limit, "unsupported", diagnostic)
}

fn empty_result(
    tasks: &LinuxProcessResult,
    pid_filter: Option<u32>,
    result_limit: usize,
    status: &'static str,
    diagnostic: &str,
) -> LinuxProcessSpoofingResult {
    LinuxProcessSpoofingResult {
        extractor: "linux_process_spoofing", status, kernel_release: tasks.kernel_release.clone(),
        profile_source: tasks.profile_source.clone(), active_list_status: tasks.active_list_status,
        findings: Vec::new(), process_count: 0, suspicious_count: 0, incomplete_count: 0,
        result_limit, pid_filter, truncated: false, completed_checks: Vec::new(),
        limitations: vec![diagnostic.into(), "No process-spoofing conclusion is made without readable executable and process-name sources.".into()],
    }
}
