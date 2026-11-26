use anyhow::Result;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::linux_banner::extract_linux_banners;
use crate::linux_file_descriptors::recover_path_components;
use crate::linux_process_memory::{
    dwarf_member_offset, dwarf_structure_size, infer_direct_map_base, isf_member_offset,
    isf_structure_size, read_pointer,
};
use crate::linux_processes::{
    LinuxProcessResult, LinuxProfile, LinuxTask, isf_pointer_width, parse_task_layout_from_profile,
    scan_linux_processes, visit_linux_profiles_with,
};

#[derive(Clone, Debug, Serialize)]
pub struct LinuxCwdProcess {
    pub pid: u32,
    pub tgid: u32,
    pub comm: String,
    pub task_kernel_virtual_address: Option<u64>,
    pub active_list_member: Option<bool>,
    pub fs_struct_address: Option<u64>,
    pub pwd_mount_address: Option<u64>,
    pub pwd_dentry_address: Option<u64>,
    pub cwd: Option<String>,
    pub status: &'static str,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxGetcwdResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub result_limit: usize,
    pub candidate_count: usize,
    pub resolved_count: usize,
    pub truncated: bool,
    pub processes: Vec<LinuxCwdProcess>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct GetcwdLayout {
    pointer_width: usize,
    task_size: usize,
    task_fs: usize,
    fs_size: usize,
    fs_pwd: usize,
    path_size: usize,
    path_mount: usize,
    path_dentry: usize,
}

/// Recover each scanned Linux task's current working directory from fs_struct.pwd.
pub fn scan_linux_getcwd(image: &MemoryImage, max_results: usize) -> Result<LinuxGetcwdResult> {
    let tasks = scan_linux_processes(image, 100_000)?;
    scan_linux_getcwd_with_tasks(image, &tasks, max_results)
}

pub(crate) fn scan_linux_getcwd_with_tasks(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    max_results: usize,
) -> Result<LinuxGetcwdResult> {
    let max_results = max_results.clamp(1, 100_000);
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
    let Some(direct_map) = infer_direct_map_base(&tasks.tasks) else {
        return Ok(empty(
            tasks,
            max_results,
            "incomplete",
            "kernel direct-map base could not be inferred",
        ));
    };

    let mut result = None;
    visit_linux_profiles_with(
        release,
        &banner.banner,
        parse_getcwd_layout,
        |profile, layout| {
            if tasks.profile_source.as_deref() != Some(profile.source.as_str()) {
                return Ok(false);
            }
            result = Some(scan_profile(
                image,
                tasks,
                &profile,
                layout,
                direct_map,
                max_results,
            ));
            Ok(true)
        },
    )?;
    Ok(result.unwrap_or_else(|| {
        empty(
            tasks,
            max_results,
            "unsupported",
            "the exact profile does not describe task_struct.fs, fs_struct.pwd, and struct path",
        )
    }))
}

fn parse_getcwd_layout(profile: &LinuxProfile) -> Option<GetcwdLayout> {
    let pointer_width = profile
        .isf
        .as_ref()
        .and_then(isf_pointer_width)
        .or_else(|| parse_task_layout_from_profile(profile).map(|layout| layout.pointer_width))?;
    if !matches!(pointer_width, 4 | 8) {
        return None;
    }
    let (task_size, task_fs, fs_size, fs_pwd, path_size, path_mount, path_dentry) =
        if let Some(isf) = profile.isf.as_ref() {
            (
                isf_structure_size(isf, "task_struct")?,
                isf_member_offset(isf, "task_struct", "fs")?,
                isf_structure_size(isf, "fs_struct")?,
                isf_member_offset(isf, "fs_struct", "pwd")?,
                isf_structure_size(isf, "path")?,
                isf_member_offset(isf, "path", "mnt")?,
                isf_member_offset(isf, "path", "dentry")?,
            )
        } else {
            (
                dwarf_structure_size(&profile.dwarf, "task_struct")?,
                dwarf_member_offset(&profile.dwarf, "task_struct", "fs")?,
                dwarf_structure_size(&profile.dwarf, "fs_struct")?,
                dwarf_member_offset(&profile.dwarf, "fs_struct", "pwd")?,
                dwarf_structure_size(&profile.dwarf, "path")?,
                dwarf_member_offset(&profile.dwarf, "path", "mnt")?,
                dwarf_member_offset(&profile.dwarf, "path", "dentry")?,
            )
        };
    let path_end = path_mount
        .checked_add(pointer_width)?
        .max(path_dentry.checked_add(pointer_width)?);
    if task_fs.checked_add(pointer_width)? > task_size
        || fs_pwd.checked_add(path_size)? > fs_size
        || path_end > path_size
    {
        return None;
    }
    Some(GetcwdLayout {
        pointer_width,
        task_size,
        task_fs,
        fs_size,
        fs_pwd,
        path_size,
        path_mount,
        path_dentry,
    })
}

fn scan_profile(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    profile: &LinuxProfile,
    layout: GetcwdLayout,
    direct_map: u64,
    result_limit: usize,
) -> LinuxGetcwdResult {
    let candidates = tasks
        .tasks
        .iter()
        .filter(|task| task.pid != 0)
        .collect::<Vec<_>>();
    let truncated = candidates.len() > result_limit;
    let mut processes = Vec::with_capacity(candidates.len().min(result_limit));
    for task in candidates.into_iter().take(result_limit) {
        processes.push(recover_one(image, task, layout, direct_map, profile));
    }
    let resolved_count = processes
        .iter()
        .filter(|process| process.cwd.is_some())
        .count();
    let incomplete_count = processes.len().saturating_sub(resolved_count);
    let status = if truncated || incomplete_count > 0 || tasks.status != "complete" {
        "incomplete"
    } else {
        "complete"
    };
    LinuxGetcwdResult {
        extractor: "linux_getcwd",
        status,
        kernel_release: tasks.kernel_release.clone(),
        profile_source: Some(profile.source.clone()),
        result_limit,
        candidate_count: tasks.tasks.len().saturating_sub(usize::from(
            tasks.tasks.iter().any(|task| task.pid == 0),
        )),
        resolved_count,
        truncated,
        processes,
        completed_checks: vec![
            "matched the process scan's exact-release profile".into(),
            "read task_struct.fs and fs_struct.pwd using profile offsets".into(),
            format!(
                "reconstructed dentry and mount paths using x86{} pointer layouts",
                if layout.pointer_width == 4 { " 32-bit" } else { "_64" }
            ),
        ],
        limitations: vec![
            "Supports x86 and x86_64 profiles when task, filesystem, dentry, and mount objects are resident in the inferred direct map.".into(),
            "Paths depend on captured dentry and mount objects; unavailable pages and malformed links remain unresolved.".into(),
            "The scan includes recovered task candidates, including candidates whose active-list membership is unknown.".into(),
            "Image comparison with Volatility remains pending.".into(),
        ],
    }
}

fn recover_one(
    image: &MemoryImage,
    task: &LinuxTask,
    layout: GetcwdLayout,
    direct_map: u64,
    profile: &LinuxProfile,
) -> LinuxCwdProcess {
    let mut row = LinuxCwdProcess {
        pid: task.pid,
        tgid: task.tgid,
        comm: task.comm.clone(),
        task_kernel_virtual_address: task.kernel_virtual_address,
        active_list_member: task.active_list_member,
        fs_struct_address: None,
        pwd_mount_address: None,
        pwd_dentry_address: None,
        cwd: None,
        status: "incomplete",
        diagnostic: None,
    };
    let Some(task_address) = task.kernel_virtual_address else {
        row.diagnostic = Some("task kernel virtual address is unavailable".into());
        return row;
    };
    let Some(task_physical) = task_address.checked_sub(direct_map) else {
        row.diagnostic = Some("task address is outside the inferred direct map".into());
        return row;
    };
    let Ok(task_bytes) = image.read_page_frame_range(task_physical, layout.task_size) else {
        row.diagnostic = Some("task_struct bytes are unavailable".into());
        return row;
    };
    let Some(fs_address) = read_pointer(&task_bytes, layout.task_fs, layout.pointer_width)
        .filter(|address| *address != 0)
    else {
        row.diagnostic = Some("task_struct.fs is null or unreadable".into());
        return row;
    };
    row.fs_struct_address = Some(fs_address);
    let Some(fs_physical) = fs_address.checked_sub(direct_map) else {
        row.diagnostic = Some("fs_struct address is outside the inferred direct map".into());
        return row;
    };
    let Ok(fs_bytes) = image.read_page_frame_range(fs_physical, layout.fs_size) else {
        row.diagnostic = Some("fs_struct bytes are unavailable".into());
        return row;
    };
    let Some(pwd_end) = layout.fs_pwd.checked_add(layout.path_size) else {
        row.diagnostic = Some("profile pwd path range overflowed".into());
        return row;
    };
    let Some(pwd) = fs_bytes.get(layout.fs_pwd..pwd_end) else {
        row.diagnostic = Some("fs_struct.pwd lies outside the profile-described structure".into());
        return row;
    };
    let Some(mount) =
        read_pointer(pwd, layout.path_mount, layout.pointer_width).filter(|p| *p != 0)
    else {
        row.diagnostic = Some("pwd mount pointer is null or unreadable".into());
        return row;
    };
    let Some(dentry) =
        read_pointer(pwd, layout.path_dentry, layout.pointer_width).filter(|p| *p != 0)
    else {
        row.diagnostic = Some("pwd dentry pointer is null or unreadable".into());
        return row;
    };
    row.pwd_mount_address = Some(mount);
    row.pwd_dentry_address = Some(dentry);
    row.cwd = recover_path_components(image, dentry, mount, direct_map, profile);
    row.status = if row.cwd.is_some() {
        "found"
    } else {
        "incomplete"
    };
    if row.cwd.is_none() {
        row.diagnostic = Some(
            "pwd dentry and mount were recovered, but the full path could not be reconstructed"
                .into(),
        );
    }
    row
}

fn empty(
    tasks: &LinuxProcessResult,
    result_limit: usize,
    status: &'static str,
    diagnostic: &str,
) -> LinuxGetcwdResult {
    LinuxGetcwdResult {
        extractor: "linux_getcwd",
        status,
        kernel_release: tasks.kernel_release.clone(),
        profile_source: tasks.profile_source.clone(),
        result_limit,
        candidate_count: 0,
        resolved_count: 0,
        truncated: false,
        processes: Vec::new(),
        completed_checks: Vec::new(),
        limitations: vec![diagnostic.into()],
    }
}
