use anyhow::Result;
use serde::Serialize;
use std::collections::HashSet;

use crate::image::MemoryImage;
use crate::linux_banner::extract_linux_banners;
use crate::linux_process_memory::{
    dwarf_member_offset, dwarf_structure_size, infer_direct_map_base, isf_member_offset,
    isf_structure_size, read_pointer,
};
use crate::linux_processes::{
    LinuxProcessResult, LinuxProfile, LinuxTask, is_kernel_pointer, parse_task_layout_from_profile,
    visit_linux_profiles_with,
};

const MAX_FDS_PER_PROCESS: usize = 65_536;
const MAX_PATH_DEPTH: usize = 128;
const MAX_MOUNT_DEPTH: usize = 32;
const MAX_PATH_BYTES: usize = 4096;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxFileDescriptor {
    pub fd: u32,
    pub file_object: u64,
    pub file_operations: Option<u64>,
    pub socket_kernel_address: Option<u64>,
    pub object_file_offset: Option<u64>,
    pub path: Option<String>,
    pub path_status: &'static str,
    pub flags: Option<u32>,
    pub mode: Option<u32>,
    pub position: Option<i64>,
    pub inode_number: Option<u64>,
    pub inode_kernel_address: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxProcessFiles {
    pub pid: u32,
    pub tgid: u32,
    pub comm: String,
    pub active_list_member: Option<bool>,
    pub task_kernel_virtual_address: Option<u64>,
    pub status: &'static str,
    pub files_object: Option<u64>,
    pub fd_table_object: Option<u64>,
    pub fd_limit: Option<usize>,
    pub open_descriptor_count: usize,
    pub descriptors: Vec<LinuxFileDescriptor>,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxFileDescriptorResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub active_list_status: &'static str,
    pub active_list_count: Option<usize>,
    pub pid_filter: Option<u32>,
    pub processes: Vec<LinuxProcessFiles>,
    pub total_descriptors: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
    #[serde(skip)]
    pub(crate) profile: Option<LinuxProfile>,
    #[serde(skip)]
    pub(crate) direct_map_base: Option<u64>,
    #[serde(skip)]
    pub(crate) pointer_width: Option<usize>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct FileLayout {
    pointer_width: usize,
    task_mm: usize,
    task_files: usize,
    files_size: usize,
    files_fdt: Option<usize>,
    files_fdtab: Option<usize>,
    fdtable_size: usize,
    fdtable_max_fds: usize,
    fdtable_fd: usize,
    file_size: usize,
    file_operations: Option<usize>,
    file_private_data: Option<usize>,
    socket_size: Option<usize>,
    socket_sk: Option<usize>,
    file_mount: Option<usize>,
    file_dentry: Option<usize>,
    file_inode: Option<usize>,
    file_flags: Option<usize>,
    file_mode: Option<usize>,
    file_position: Option<usize>,
    dentry_size: Option<usize>,
    dentry_parent: Option<usize>,
    dentry_inode: Option<usize>,
    dentry_name_len: Option<usize>,
    dentry_name: Option<usize>,
    mount_size: Option<usize>,
    mount_parent: Option<usize>,
    mount_mountpoint: Option<usize>,
    mount_root: Option<usize>,
    mount_container_size: Option<usize>,
    mount_container_vfsmount: Option<usize>,
    mount_container_parent: Option<usize>,
    mount_container_mountpoint: Option<usize>,
    inode_size: Option<usize>,
    inode_number: Option<usize>,
    inode_mode: Option<usize>,
}

#[derive(Clone, Copy)]
struct DentryPathLayout {
    pointer_width: usize,
    size: usize,
    parent: usize,
    name_len: usize,
    name: usize,
}

/// Recover process file descriptors through profile-described files_struct and fdtable layouts.
pub fn scan_linux_file_descriptors(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    pid_filter: Option<u32>,
    max_results: usize,
) -> Result<LinuxFileDescriptorResult> {
    scan_linux_file_descriptors_inner(image, tasks, pid_filter, max_results, false)
}

/// Recover file descriptors for each recovered task, including user threads.
/// This preserves Volatility Lsof's per-TID rows while the regular descriptor
/// extractor continues to emit one row set per process leader.
pub fn scan_linux_file_descriptors_with_threads(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    pid_filter: Option<u32>,
    max_results: usize,
) -> Result<LinuxFileDescriptorResult> {
    scan_linux_file_descriptors_inner(image, tasks, pid_filter, max_results, true)
}

fn scan_linux_file_descriptors_inner(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    pid_filter: Option<u32>,
    max_results: usize,
    include_threads: bool,
) -> Result<LinuxFileDescriptorResult> {
    let max_results = max_results.clamp(1, 100_000);
    let Some(release) = tasks.kernel_release.as_deref() else {
        return Ok(blocked_result(
            max_results,
            pid_filter,
            None,
            tasks,
            "Linux kernel release is unavailable",
        ));
    };
    if tasks.profile_source.is_none() {
        return Ok(blocked_result(
            max_results,
            pid_filter,
            Some(release.to_string()),
            tasks,
            "Linux process scan did not resolve a compatible profile",
        ));
    }
    let banners = extract_linux_banners(image, 100)?;
    let Some(banner) = banners.banners.first() else {
        return Ok(blocked_result(
            max_results,
            pid_filter,
            Some(release.to_string()),
            tasks,
            "Linux kernel banner is unavailable",
        ));
    };

    let mut last_result = None;
    let mut attempts = 0usize;
    let mut attempt_history = Vec::new();
    visit_linux_profiles_with(
        release,
        &banner.banner,
        parse_file_layout,
        |profile, layout| {
            attempts += 1;
            let direct_map_base = infer_direct_map_base(&tasks.tasks);
            let process_limit = max_results.min(tasks.tasks.len().max(1));
            let mut processes = Vec::new();
            let mut seen_tgids = HashSet::new();
            let mut total_descriptors = 0usize;
            let mut truncated = false;
            for task in tasks.tasks.iter().filter(|task| {
                (if include_threads {
                    task.active_list_member == Some(true) || task.thread_group_member == Some(true)
                } else {
                    task.pid == task.tgid
                }) && pid_filter.is_none_or(|pid| task.pid == pid)
            }) {
                if !include_threads && !seen_tgids.insert(task.tgid) {
                    continue;
                }
                if processes.len() == process_limit {
                    truncated = true;
                    break;
                }
                let remaining = max_results.saturating_sub(total_descriptors).max(1);
                let mut process =
                    scan_process_files(image, task, &layout, direct_map_base, remaining);
                total_descriptors += process.descriptors.len();
                if total_descriptors >= max_results {
                    truncated = true;
                    process.diagnostic.get_or_insert_with(|| {
                        "global file-descriptor result limit reached".into()
                    });
                }
                processes.push(process);
                if total_descriptors >= max_results {
                    break;
                }
            }
            let has_incomplete = processes
                .iter()
                .any(|process| process.status == "incomplete");
            let no_matching_process = pid_filter.is_some() && processes.is_empty();
            let status = if truncated || has_incomplete || processes.is_empty() {
                "incomplete"
            } else if total_descriptors > 0 {
                "found"
            } else {
                "not_found"
            };
            let process_count = processes.len();
            let pid_check = match pid_filter {
                Some(pid) if no_matching_process => format!(
                    "no recovered task matched PID/TID {pid}; open-file absence is not established"
                ),
                Some(pid) if include_threads => {
                    format!("restricted descriptor scan to task PID/TID {pid}")
                }
                Some(pid) => format!("restricted descriptor scan to process leader PID {pid}"),
                None => "no process PID filter applied".to_string(),
            };
            attempt_history.push(format!(
                "file-descriptor profile scan source={} processes={} descriptors={} truncated={}",
                profile.source, process_count, total_descriptors, truncated
            ));
            last_result = Some(LinuxFileDescriptorResult {
            extractor: "linux_file_descriptors",
            status,
            kernel_release: Some(release.to_string()),
            profile_source: Some(profile.source.clone()),
            active_list_status: tasks.active_list_status,
            active_list_count: tasks.active_list_count,
            pid_filter,
            processes,
            total_descriptors,
            result_limit: max_results,
            truncated,
            completed_checks: vec![
                "loaded task_struct.files, files_struct, fdtable, and file offsets from an exact-release DWARF profile or exact-banner ISF".into(),
                format!(
                    "checked open descriptor slots for {process_count} {} and recovered {total_descriptors} descriptors",
                    if include_threads { "tasks including user threads" } else { "process leaders" }
                ),
                pid_check,
            ],
            limitations: vec![
                "Kernel pointers must resolve through the inferred direct map; vmalloc-backed or absent objects remain incomplete.",
                "Paths follow dentry and mount chains when profile metadata and kernel objects are available; missing mount context falls back to a dentry-only path, and process-relative roots may differ.",
                "Descriptor tables are sampled from the capture and do not prove the process was active at acquisition time.",
                "Descriptor scanning is capped at 65,536 slots per task and the caller's result limit.",
            ],
            profile: Some(profile.clone()),
            direct_map_base,
            pointer_width: Some(layout.pointer_width),
        });
            Ok(total_descriptors > 0)
        },
    )?;

    if let Some(mut result) = last_result {
        if attempts > 1 {
            result.completed_checks.push(format!(
                "retried {attempts} extractor-compatible profile layouts after earlier scans recovered no descriptors"
            ));
        }
        result.completed_checks.extend(attempt_history);
        if result.total_descriptors == 0 && !result.truncated && pid_filter.is_none() {
            result.completed_checks.push(format!(
                "no open descriptors recovered across {attempts} compatible profile layout scans"
            ));
        }
        return Ok(result);
    }
    Ok(blocked_result(
        max_results,
        pid_filter,
        Some(release.to_string()),
        tasks,
        "no exact-compatible profile exposed task_struct.files and fdtable fields",
    ))
}

fn blocked_result(
    result_limit: usize,
    pid_filter: Option<u32>,
    kernel_release: Option<String>,
    tasks: &LinuxProcessResult,
    diagnostic: &'static str,
) -> LinuxFileDescriptorResult {
    LinuxFileDescriptorResult {
        extractor: "linux_file_descriptors",
        status: "blocked",
        kernel_release,
        profile_source: None,
        active_list_status: tasks.active_list_status,
        active_list_count: tasks.active_list_count,
        pid_filter,
        processes: Vec::new(),
        total_descriptors: 0,
        result_limit,
        truncated: false,
        completed_checks: vec![diagnostic.into()],
        limitations: vec![
            "Open-file absence is not established when symbols or a supported fdtable layout are unavailable.",
        ],
        profile: None,
        direct_map_base: None,
        pointer_width: None,
    }
}

fn scan_process_files(
    image: &MemoryImage,
    task: &LinuxTask,
    layout: &FileLayout,
    direct_map_base: Option<u64>,
    max_descriptors: usize,
) -> LinuxProcessFiles {
    let mut result = LinuxProcessFiles {
        pid: task.pid,
        tgid: task.tgid,
        comm: task.comm.clone(),
        active_list_member: task.active_list_member,
        task_kernel_virtual_address: task.kernel_virtual_address,
        status: "incomplete",
        files_object: None,
        fd_table_object: None,
        fd_limit: None,
        open_descriptor_count: 0,
        descriptors: Vec::new(),
        diagnostic: None,
    };
    let Some(direct_map_base) = direct_map_base else {
        result.diagnostic =
            Some("kernel direct-map translation could not be inferred from a verified task".into());
        return result;
    };
    let Some(mm) = read_pointer_at_file(
        image,
        task.file_offset + layout.task_mm as u64,
        layout.pointer_width,
    ) else {
        result.diagnostic = Some("task_struct.mm is unreadable".into());
        return result;
    };
    if mm == 0 {
        result.status = "not_applicable";
        result.diagnostic =
            Some("kernel thread has no user mm_struct or process file table".into());
        return result;
    }
    let Some(files) = read_pointer_at_file(
        image,
        task.file_offset + layout.task_files as u64,
        layout.pointer_width,
    ) else {
        result.diagnostic = Some("task_struct.files is unreadable".into());
        return result;
    };
    if files == 0 {
        result.status = "not_applicable";
        result.diagnostic = Some("task has no files_struct".into());
        return result;
    }
    result.files_object = Some(files);
    let Some(files_offset) = files.checked_sub(direct_map_base) else {
        result.diagnostic = Some("files_struct pointer is outside the inferred direct map".into());
        return result;
    };
    let Ok(files_bytes) = image.read_page_frame_range(files_offset, layout.files_size) else {
        result.diagnostic = Some("files_struct bytes are absent from the image".into());
        return result;
    };
    let fdtable = layout
        .files_fdt
        .and_then(|offset| read_pointer(&files_bytes, offset, layout.pointer_width))
        .filter(|pointer| *pointer != 0)
        .or_else(|| layout.files_fdtab.map(|offset| files + offset as u64));
    let Some(fdtable) = fdtable else {
        result.diagnostic = Some("files_struct exposes neither fdt nor fdtab".into());
        return result;
    };
    result.fd_table_object = Some(fdtable);
    let Some(fdtable_offset) = fdtable.checked_sub(direct_map_base) else {
        result.diagnostic = Some("fdtable pointer is outside the inferred direct map".into());
        return result;
    };
    let Ok(fdtable_bytes) = image.read_page_frame_range(fdtable_offset, layout.fdtable_size) else {
        result.diagnostic = Some("fdtable bytes are absent from the image".into());
        return result;
    };
    let Some(fd_limit) = read_u32(&fdtable_bytes, layout.fdtable_max_fds).map(|v| v as usize)
    else {
        result.diagnostic = Some("fdtable.max_fds is unreadable".into());
        return result;
    };
    if fd_limit > MAX_FDS_PER_PROCESS {
        result.diagnostic = Some(format!(
            "fdtable.max_fds={fd_limit} exceeds the safety limit"
        ));
        result.fd_limit = Some(fd_limit);
        return result;
    }
    result.fd_limit = Some(fd_limit);
    let Some(fd_array) = read_pointer(&fdtable_bytes, layout.fdtable_fd, layout.pointer_width)
        .filter(|pointer| *pointer != 0)
    else {
        result.diagnostic = Some("fdtable.fd is null or unreadable".into());
        return result;
    };
    let mut incomplete_slots = 0usize;
    for fd in 0..fd_limit {
        if result.descriptors.len() >= max_descriptors {
            result.diagnostic = Some("per-process descriptor result limit reached".into());
            break;
        }
        let Some(address) = fd_array.checked_add((fd * layout.pointer_width) as u64) else {
            incomplete_slots += 1;
            continue;
        };
        let Some(file) = read_kernel_pointer(image, address, layout.pointer_width, direct_map_base)
        else {
            incomplete_slots += 1;
            continue;
        };
        if file == 0 {
            continue;
        }
        let Some(file_offset) = file.checked_sub(direct_map_base) else {
            incomplete_slots += 1;
            continue;
        };
        let Ok(file_bytes) = image.read_page_frame_range(file_offset, layout.file_size) else {
            incomplete_slots += 1;
            continue;
        };
        let socket_kernel_address = layout
            .file_private_data
            .and_then(|offset| read_pointer(&file_bytes, offset, layout.pointer_width))
            .filter(|pointer| *pointer != 0)
            .and_then(|socket| {
                let sk_offset = layout.socket_sk?;
                let end = sk_offset.checked_add(layout.pointer_width)?;
                if end > layout.socket_size? {
                    return None;
                }
                read_kernel_pointer(
                    image,
                    socket.checked_add(sk_offset as u64)?,
                    layout.pointer_width,
                    direct_map_base,
                )
                .filter(|pointer| *pointer != 0)
            });
        let dentry = layout.file_dentry.and_then(|offset| {
            read_pointer(&file_bytes, offset, layout.pointer_width).filter(|pointer| *pointer != 0)
        });
        let dentry_name =
            dentry.and_then(|dentry| read_dentry_name(image, dentry, layout, direct_map_base));
        let mount = layout.file_mount.and_then(|offset| {
            read_pointer(&file_bytes, offset, layout.pointer_width).filter(|pointer| *pointer != 0)
        });
        let (path, mount_path_available) = dentry
            .map(|dentry| read_dentry_path(image, dentry, mount, layout, direct_map_base))
            .unwrap_or((None, false));
        let inode = layout
            .file_inode
            .and_then(|offset| read_pointer(&file_bytes, offset, layout.pointer_width))
            .filter(|pointer| is_kernel_pointer(*pointer, layout.pointer_width))
            .or_else(|| {
                dentry.and_then(|dentry| {
                    layout.dentry_inode.and_then(|offset| {
                        read_kernel_pointer(
                            image,
                            dentry + offset as u64,
                            layout.pointer_width,
                            direct_map_base,
                        )
                    })
                })
            });
        let inode_number = inode.and_then(|inode| {
            let offset = inode.checked_sub(direct_map_base)?;
            let bytes = image
                .read_page_frame_range(offset, layout.inode_size?)
                .ok()?;
            read_u32(&bytes, layout.inode_number?).map(u64::from)
        });
        let inode_mode = inode.and_then(|inode| {
            let offset = inode.checked_sub(direct_map_base)?;
            let bytes = image
                .read_page_frame_range(offset, layout.inode_size?)
                .ok()?;
            read_u32(&bytes, layout.inode_mode?)
        });
        let path = format_descriptor_path(path, dentry_name.as_deref(), inode_mode, inode_number);
        result.descriptors.push(LinuxFileDescriptor {
            fd: fd as u32,
            file_object: file,
            file_operations: layout
                .file_operations
                .and_then(|offset| read_pointer(&file_bytes, offset, layout.pointer_width))
                .filter(|pointer| *pointer != 0),
            socket_kernel_address,
            object_file_offset: image.page_frame_to_file_offset(file_offset),
            path_status: if path.as_deref().is_some_and(|path| {
                path.starts_with("socket:[")
                    || path.starts_with("pipe:[")
                    || path.starts_with("anon_inode:")
            }) {
                "special_dentry_name"
            } else if path.is_some() && mount_path_available {
                "dentry_and_mount_chain"
            } else if path.is_some() {
                "dentry_chain_partial"
            } else {
                "unavailable"
            },
            path,
            flags: layout
                .file_flags
                .and_then(|offset| read_u32(&file_bytes, offset)),
            mode: layout
                .file_mode
                .and_then(|offset| read_u32(&file_bytes, offset)),
            position: layout
                .file_position
                .and_then(|offset| read_u64(&file_bytes, offset))
                .map(|v| v as i64),
            inode_number,
            inode_kernel_address: inode,
        });
    }
    result.open_descriptor_count = result.descriptors.len();
    result.status = if incomplete_slots > 0 || result.diagnostic.is_some() {
        result
            .diagnostic
            .get_or_insert_with(|| format!("{incomplete_slots} descriptor slots were unreadable"));
        "incomplete"
    } else {
        "complete"
    };
    result
}

fn parse_file_layout(profile: &LinuxProfile) -> Option<FileLayout> {
    let task = parse_task_layout_from_profile(profile)?;
    let get = |structure: &str, member: &str| {
        profile
            .isf
            .as_ref()
            .and_then(|isf| isf_member_offset(isf, structure, member))
            .or_else(|| dwarf_member_offset(&profile.dwarf, structure, member))
    };
    let size = |structure: &str| {
        profile
            .isf
            .as_ref()
            .and_then(|isf| isf_structure_size(isf, structure))
            .or_else(|| dwarf_structure_size(&profile.dwarf, structure))
    };
    let pointer_width = task.pointer_width;
    let files_size = size("files_struct")?;
    let fdtable_size = size("fdtable")?;
    let file_size = size("file")?;
    let dentry_name = get("dentry", "d_name");
    let layout = FileLayout {
        pointer_width,
        task_mm: get("task_struct", "mm")?,
        task_files: get("task_struct", "files")?,
        files_size,
        files_fdt: get("files_struct", "fdt"),
        files_fdtab: get("files_struct", "fdtab"),
        fdtable_size,
        fdtable_max_fds: get("fdtable", "max_fds")?,
        fdtable_fd: get("fdtable", "fd")?,
        file_size,
        file_operations: get("file", "f_op"),
        file_private_data: get("file", "private_data"),
        socket_size: size("socket"),
        socket_sk: get("socket", "sk"),
        file_mount: get("file", "mnt").or_else(|| {
            get("file", "f_path")
                .zip(get("path", "mnt"))
                .and_then(|(path, mount)| path.checked_add(mount))
        }),
        file_dentry: get("file", "dentry")
            .or_else(|| get("file", "f_dentry"))
            .or_else(|| {
                get("file", "f_path")
                    .zip(get("path", "dentry"))
                    .and_then(|(path, dentry)| path.checked_add(dentry))
            }),
        file_inode: get("file", "f_inode"),
        file_flags: get("file", "f_flags"),
        file_mode: get("file", "f_mode"),
        file_position: get("file", "f_pos"),
        dentry_size: size("dentry"),
        dentry_parent: get("dentry", "d_parent"),
        dentry_inode: get("dentry", "d_inode"),
        dentry_name_len: dentry_name
            .and_then(|offset| get("qstr", "len").and_then(|nested| offset.checked_add(nested))),
        dentry_name: dentry_name
            .and_then(|offset| get("qstr", "name").and_then(|nested| offset.checked_add(nested))),
        mount_size: size("vfsmount"),
        mount_parent: get("vfsmount", "mnt_parent"),
        mount_mountpoint: get("vfsmount", "mnt_mountpoint"),
        mount_root: get("vfsmount", "mnt_root"),
        mount_container_size: size("mount"),
        mount_container_vfsmount: get("mount", "mnt"),
        mount_container_parent: get("mount", "mnt_parent"),
        mount_container_mountpoint: get("mount", "mnt_mountpoint"),
        inode_size: size("inode"),
        inode_number: get("inode", "i_ino"),
        inode_mode: get("inode", "i_mode"),
    };
    if !matches!(pointer_width, 4 | 8)
        || [files_size, fdtable_size, file_size].contains(&0)
        || layout
            .task_mm
            .checked_add(pointer_width)
            .is_none_or(|end| end > task.size)
        || layout
            .task_files
            .checked_add(pointer_width)
            .is_none_or(|end| end > task.size)
        || layout.files_fdt.is_some_and(|offset| {
            offset
                .checked_add(pointer_width)
                .is_none_or(|end| end > files_size)
        })
        || layout.files_fdtab.is_some_and(|offset| {
            offset
                .checked_add(fdtable_size)
                .is_none_or(|end| end > files_size)
        })
        || layout.fdtable_max_fds + 4 > fdtable_size
        || layout.fdtable_fd + pointer_width > fdtable_size
        || layout.file_dentry.is_none_or(|offset| {
            offset
                .checked_add(pointer_width)
                .is_none_or(|end| end > file_size)
        })
        || layout.file_inode.is_some_and(|offset| {
            offset
                .checked_add(pointer_width)
                .is_none_or(|end| end > file_size)
        })
        || layout.file_operations.is_some_and(|offset| {
            offset
                .checked_add(pointer_width)
                .is_none_or(|end| end > file_size)
        })
        || [layout.file_flags, layout.file_mode]
            .into_iter()
            .flatten()
            .any(|offset| offset.checked_add(4).is_none_or(|end| end > file_size))
        || layout
            .file_position
            .is_some_and(|offset| offset.checked_add(8).is_none_or(|end| end > file_size))
        || layout.file_private_data.is_some_and(|offset| {
            offset
                .checked_add(pointer_width)
                .is_none_or(|end| end > file_size)
        })
        || layout
            .socket_size
            .zip(layout.socket_sk)
            .is_some_and(|(size, offset)| {
                offset
                    .checked_add(pointer_width)
                    .is_none_or(|end| end > size)
            })
        || layout
            .dentry_size
            .zip(layout.dentry_parent)
            .is_some_and(|(size, offset)| {
                offset
                    .checked_add(pointer_width)
                    .is_none_or(|end| end > size)
            })
        || layout
            .dentry_size
            .zip(layout.dentry_name_len)
            .is_some_and(|(size, offset)| offset.checked_add(4).is_none_or(|end| end > size))
        || layout
            .dentry_size
            .zip(layout.dentry_name)
            .is_some_and(|(size, offset)| {
                offset
                    .checked_add(pointer_width)
                    .is_none_or(|end| end > size)
            })
    {
        return None;
    }
    Some(layout)
}

/// Recover the kernel path for a profile-described `struct file` pointer.
/// This is shared by focused extractors such as Linux executable-name checks.
pub(crate) fn recover_file_path_from_address(
    image: &MemoryImage,
    file_address: u64,
    direct_map_base: u64,
    profile: &LinuxProfile,
) -> Option<String> {
    let layout = parse_file_layout(profile)?;
    let file_physical = file_address.checked_sub(direct_map_base)?;
    let file = image
        .read_page_frame_range(file_physical, layout.file_size)
        .ok()?;
    let dentry = read_pointer(&file, layout.file_dentry?, layout.pointer_width)?;
    if dentry == 0 {
        return None;
    }
    let mount = layout
        .file_mount
        .and_then(|offset| read_pointer(&file, offset, layout.pointer_width))
        .filter(|address| *address != 0);
    read_dentry_path(image, dentry, mount, &layout, direct_map_base).0
}

/// Reconstruct a profile-described `struct path` from its dentry and vfsmount pointers.
pub(crate) fn recover_path_components(
    image: &MemoryImage,
    dentry: u64,
    mount: u64,
    direct_map_base: u64,
    profile: &LinuxProfile,
) -> Option<String> {
    let layout = parse_mount_path_layout(profile)?;
    read_dentry_path(image, dentry, Some(mount), &layout, direct_map_base).0
}

fn parse_mount_path_layout(profile: &LinuxProfile) -> Option<FileLayout> {
    let get = |structure: &str, member: &str| {
        profile
            .isf
            .as_ref()
            .and_then(|isf| isf_member_offset(isf, structure, member))
            .or_else(|| dwarf_member_offset(&profile.dwarf, structure, member))
    };
    let size = |structure: &str| {
        profile
            .isf
            .as_ref()
            .and_then(|isf| isf_structure_size(isf, structure))
            .or_else(|| dwarf_structure_size(&profile.dwarf, structure))
    };
    let pointer_width = profile
        .isf
        .as_ref()
        .and_then(crate::linux_processes::isf_pointer_width)
        .or_else(|| parse_task_layout_from_profile(profile).map(|layout| layout.pointer_width))?;
    let qstr = get("dentry", "d_name")?;
    let layout = FileLayout {
        pointer_width,
        task_mm: 0,
        task_files: 0,
        files_size: 0,
        files_fdt: None,
        files_fdtab: None,
        fdtable_size: 0,
        fdtable_max_fds: 0,
        fdtable_fd: 0,
        file_size: 0,
        file_operations: None,
        file_private_data: None,
        socket_size: None,
        socket_sk: None,
        file_mount: None,
        file_dentry: None,
        file_inode: None,
        file_flags: None,
        file_mode: None,
        file_position: None,
        dentry_size: size("dentry"),
        dentry_parent: get("dentry", "d_parent"),
        dentry_inode: None,
        dentry_name_len: get("qstr", "len").and_then(|offset| qstr.checked_add(offset)),
        dentry_name: get("qstr", "name").and_then(|offset| qstr.checked_add(offset)),
        mount_size: size("vfsmount"),
        mount_parent: get("vfsmount", "mnt_parent"),
        mount_mountpoint: get("vfsmount", "mnt_mountpoint"),
        mount_root: get("vfsmount", "mnt_root"),
        mount_container_size: size("mount"),
        mount_container_vfsmount: get("mount", "mnt"),
        mount_container_parent: get("mount", "mnt_parent"),
        mount_container_mountpoint: get("mount", "mnt_mountpoint"),
        inode_size: None,
        inode_number: None,
        inode_mode: None,
    };
    if !matches!(pointer_width, 4 | 8)
        || layout.dentry_size.is_none()
        || layout.dentry_parent.is_none()
        || layout.dentry_name_len.is_none()
        || layout.dentry_name.is_none()
        || layout.mount_size.is_none()
        || layout.mount_root.is_none()
        || (layout.mount_parent.is_none() || layout.mount_mountpoint.is_none())
            && (layout.mount_container_size.is_none()
                || layout.mount_container_vfsmount.is_none()
                || layout.mount_container_parent.is_none()
                || layout.mount_container_mountpoint.is_none())
    {
        return None;
    }
    Some(layout)
}

fn read_dentry_path(
    image: &MemoryImage,
    dentry: u64,
    mount: Option<u64>,
    layout: &FileLayout,
    direct_map_base: u64,
) -> (Option<String>, bool) {
    let (Some(size), Some(parent), Some(name_len), Some(name)) = (
        layout.dentry_size,
        layout.dentry_parent,
        layout.dentry_name_len,
        layout.dentry_name,
    ) else {
        return (None, false);
    };
    let dentry_layout = DentryPathLayout {
        pointer_width: layout.pointer_width,
        size,
        parent,
        name_len,
        name,
    };
    let mounted = read_mounted_dentry_path(image, dentry, mount, layout, direct_map_base);
    let mounted_succeeded = mounted.is_some();
    (
        mounted.or_else(|| read_dentry_chain(image, dentry, &dentry_layout, direct_map_base)),
        mounted_succeeded,
    )
}

fn read_mounted_dentry_path(
    image: &MemoryImage,
    mut dentry: u64,
    mount: Option<u64>,
    layout: &FileLayout,
    direct_map_base: u64,
) -> Option<String> {
    let dentry_layout = DentryPathLayout {
        pointer_width: layout.pointer_width,
        size: layout.dentry_size?,
        parent: layout.dentry_parent?,
        name_len: layout.dentry_name_len?,
        name: layout.dentry_name?,
    };
    let (Some(mount), Some(mount_size), Some(mount_root)) =
        (mount, layout.mount_size, layout.mount_root)
    else {
        return None;
    };

    let mut names = Vec::new();
    let mut seen_mounts = HashSet::new();
    let mut current_mount = mount;
    let embedded_vfsmount_offset =
        if layout.mount_parent.is_none() || layout.mount_mountpoint.is_none() {
            Some(layout.mount_container_vfsmount? as u64)
        } else {
            None
        };
    for _ in 0..MAX_MOUNT_DEPTH {
        if !seen_mounts.insert(current_mount) {
            return None;
        }
        let physical = current_mount.checked_sub(direct_map_base)?;
        let bytes = image.read_page_frame_range(physical, mount_size).ok()?;
        let (parent_mount, mountpoint_dentry, current_mount_container) = if let (
            Some(parent),
            Some(mountpoint),
        ) =
            (layout.mount_parent, layout.mount_mountpoint)
        {
            (
                read_pointer(&bytes, parent, layout.pointer_width)?,
                read_pointer(&bytes, mountpoint, layout.pointer_width)?,
                current_mount,
            )
        } else {
            let container_size = layout.mount_container_size?;
            let vfsmount_offset = layout.mount_container_vfsmount?;
            let parent_offset = layout.mount_container_parent?;
            let mountpoint_offset = layout.mount_container_mountpoint?;
            let container_address = current_mount.checked_sub(vfsmount_offset as u64)?;
            let container_physical = container_address.checked_sub(direct_map_base)?;
            let container = image
                .read_page_frame_range(container_physical, container_size)
                .ok()?;
            (
                read_pointer(&container, parent_offset, layout.pointer_width)?,
                read_pointer(&container, mountpoint_offset, layout.pointer_width)?,
                container_address,
            )
        };
        let root_dentry = read_pointer(&bytes, mount_root, layout.pointer_width)?;
        if parent_mount == 0 || mountpoint_dentry == 0 || root_dentry == 0 {
            return None;
        }
        if !append_dentries_until(
            image,
            &mut dentry,
            root_dentry,
            &mut names,
            direct_map_base,
            &dentry_layout,
        ) {
            return None;
        }
        if parent_mount == current_mount_container {
            names.reverse();
            return Some(format!("/{}", names.join("/")));
        }
        dentry = mountpoint_dentry;
        current_mount = match embedded_vfsmount_offset {
            Some(offset) => parent_mount.checked_add(offset)?,
            None => parent_mount,
        };
    }
    None
}

fn read_dentry_chain(
    image: &MemoryImage,
    mut dentry: u64,
    layout: &DentryPathLayout,
    direct_map_base: u64,
) -> Option<String> {
    let mut names = Vec::new();
    let mut visited = HashSet::new();
    for _ in 0..MAX_PATH_DEPTH {
        if !visited.insert(dentry) {
            return None;
        }
        let parent = append_one_dentry(image, dentry, &mut names, layout, direct_map_base)?;
        if parent == dentry {
            break;
        }
        dentry = parent;
    }
    names.reverse();
    Some(format!("/{}", names.join("/")))
}

fn append_dentries_until(
    image: &MemoryImage,
    dentry: &mut u64,
    stop: u64,
    names: &mut Vec<String>,
    direct_map_base: u64,
    dentry_layout: &DentryPathLayout,
) -> bool {
    let mut visited = HashSet::new();
    for _ in 0..MAX_PATH_DEPTH {
        if *dentry == stop {
            return true;
        }
        if !visited.insert(*dentry) {
            return false;
        }
        let Some(parent) = append_one_dentry(image, *dentry, names, dentry_layout, direct_map_base)
        else {
            return false;
        };
        if parent == *dentry {
            return false;
        }
        *dentry = parent;
    }
    false
}

fn append_one_dentry(
    image: &MemoryImage,
    dentry: u64,
    names: &mut Vec<String>,
    layout: &DentryPathLayout,
    direct_map_base: u64,
) -> Option<u64> {
    let physical = dentry.checked_sub(direct_map_base)?;
    let bytes = image.read_page_frame_range(physical, layout.size).ok()?;
    let parent = read_pointer(&bytes, layout.parent, layout.pointer_width)?;
    let len = read_u32(&bytes, layout.name_len)? as usize;
    let name_pointer = read_pointer(&bytes, layout.name, layout.pointer_width)?;
    if len > MAX_PATH_BYTES {
        return None;
    }
    if len > 0 {
        let name_address = name_pointer.checked_sub(direct_map_base)?;
        let name = image.read_page_frame_range(name_address, len).ok()?;
        if parent == dentry && name.as_slice() == b"/" {
            return Some(parent);
        }
        if name.iter().any(|byte| *byte == 0 || *byte == b'/') {
            return None;
        }
        names.push(String::from_utf8_lossy(&name).into_owned());
    }
    Some(parent)
}

fn read_dentry_name(
    image: &MemoryImage,
    dentry: u64,
    layout: &FileLayout,
    direct_map_base: u64,
) -> Option<String> {
    let physical = dentry.checked_sub(direct_map_base)?;
    let bytes = image
        .read_page_frame_range(physical, layout.dentry_size?)
        .ok()?;
    let len = read_u32(&bytes, layout.dentry_name_len?)? as usize;
    if len > MAX_PATH_BYTES {
        return None;
    }
    let name_pointer = read_pointer(&bytes, layout.dentry_name?, layout.pointer_width)?;
    let name_address = name_pointer.checked_sub(direct_map_base)?;
    let name = image.read_page_frame_range(name_address, len).ok()?;
    if name.iter().any(|byte| *byte == 0 || *byte == b'/') {
        return None;
    }
    Some(String::from_utf8_lossy(&name).into_owned())
}

fn format_descriptor_path(
    chain_path: Option<String>,
    dentry_name: Option<&str>,
    inode_mode: Option<u32>,
    inode_number: Option<u64>,
) -> Option<String> {
    if inode_mode.is_some_and(|mode| mode & 0xf000 == 0xc000) {
        return inode_number.map(|inode| format!("socket:[{inode}]"));
    }
    if dentry_name.is_none_or(|name| name.is_empty() || name == "pipe:")
        && inode_mode.is_some_and(|mode| mode & 0xf000 == 0x1000)
    {
        return inode_number.map(|inode| format!("pipe:[{inode}]"));
    }
    if dentry_name == Some("inotify") {
        return Some("anon_inode:inotify".to_string());
    }
    chain_path.map(|path| match (path.rsplit('/').next(), inode_number) {
        (Some("socket:"), Some(inode)) => format!("socket:[{inode}]"),
        (Some("pipe:"), Some(inode)) => format!("pipe:[{inode}]"),
        (Some("inotify"), _) => "anon_inode:inotify".to_string(),
        _ => path,
    })
}

fn read_kernel_pointer(
    image: &MemoryImage,
    address: u64,
    width: usize,
    direct_map_base: u64,
) -> Option<u64> {
    let physical = address.checked_sub(direct_map_base)?;
    let bytes = image.read_page_frame_range(physical, width).ok()?;
    read_pointer(&bytes, 0, width)
}

fn read_pointer_at_file(image: &MemoryImage, offset: u64, width: usize) -> Option<u64> {
    let bytes = image.read_file_range(offset, width).ok()?;
    read_pointer(bytes, 0, width)
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_socket_pipe_and_anonymous_inode_paths() {
        assert_eq!(
            format_descriptor_path(Some("/".into()), Some("socket:"), Some(0xc000), Some(2190)),
            Some("socket:[2190]".into())
        );
        assert_eq!(
            format_descriptor_path(Some("/".into()), Some("pipe:"), Some(0x1000), Some(2192)),
            Some("pipe:[2192]".into())
        );
        assert_eq!(
            format_descriptor_path(Some("/".into()), Some("inotify"), Some(0), Some(1)),
            Some("anon_inode:inotify".into())
        );
    }

    #[test]
    fn does_not_mistake_named_fifo_for_pipefs() {
        assert_eq!(
            format_descriptor_path(
                Some("/dev/xconsole".into()),
                Some("xconsole"),
                Some(0x1000),
                Some(4605)
            ),
            Some("/dev/xconsole".into())
        );
    }
}
