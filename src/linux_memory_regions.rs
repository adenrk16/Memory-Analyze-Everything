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
    LinuxProcessResult, LinuxProfile, LinuxTask, parse_task_layout_from_profile,
    visit_linux_profiles_with,
};

const MAX_VMAS_PER_PROCESS: usize = 100_000;
const MAPLE_NODE_SIZE: usize = 256;
const MAPLE_NODE_MASK: u64 = 0xff;
const MAX_MOUNT_DEPTH: usize = 32;
const MAX_DENTRY_DEPTH: usize = 128;
const MAX_NAME_BYTES: usize = 4096;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxMemoryRegion {
    pub object_file_offset: Option<u64>,
    pub object_physical_address: Option<u64>,
    pub object_kernel_virtual_address: u64,
    pub start: u64,
    pub end: u64,
    pub size: u64,
    pub flags: u64,
    pub permissions: String,
    pub shared: bool,
    pub page_offset: u64,
    pub file_offset: u64,
    pub file_object: Option<u64>,
    pub inode_kernel_address: Option<u64>,
    pub file_path: Option<String>,
    pub path_status: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxProcessRegionScan {
    pub pid: u32,
    pub tgid: u32,
    pub comm: String,
    pub active_list_member: Option<bool>,
    pub status: &'static str,
    pub expected_region_count: Option<usize>,
    pub regions: Vec<LinuxMemoryRegion>,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxMemoryRegionResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub active_list_status: &'static str,
    pub active_list_count: Option<usize>,
    pub processes: Vec<LinuxProcessRegionScan>,
    pub total_regions: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RegionLayout {
    pointer_width: usize,
    task_mm: usize,
    mm_size: usize,
    mm_mmap: Option<usize>,
    mm_mt: Option<usize>,
    maple_tree_size: Option<usize>,
    maple_root: Option<usize>,
    mm_map_count: Option<usize>,
    mm_start_brk: Option<usize>,
    mm_brk: Option<usize>,
    mm_start_stack: Option<usize>,
    vma_size: usize,
    vm_start: usize,
    vm_end: usize,
    vm_next: Option<usize>,
    vm_flags: usize,
    vm_pgoff: usize,
    vm_file: usize,
    file_size: Option<usize>,
    file_mount: Option<usize>,
    file_dentry: Option<usize>,
    dentry_inode: Option<usize>,
    vfsmount_size: Option<usize>,
    vfsmount_parent: Option<usize>,
    vfsmount_mountpoint: Option<usize>,
    vfsmount_root: Option<usize>,
    mount_size: Option<usize>,
    mount_vfsmount: Option<usize>,
    mount_parent: Option<usize>,
    mount_mountpoint: Option<usize>,
    dentry_size: Option<usize>,
    dentry_parent: Option<usize>,
    dentry_name_len: Option<usize>,
    dentry_name: Option<usize>,
}

/// Traverse profile-described Linux VMA lists or x86_64 maple trees and return
/// process memory map metadata.
pub fn scan_linux_memory_regions(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    pid_filter: Option<u32>,
    max_results: usize,
) -> Result<LinuxMemoryRegionResult> {
    let max_results = max_results.clamp(1, 100_000);
    let Some(release) = tasks.kernel_release.as_deref() else {
        return Ok(blocked_result(
            max_results,
            None,
            None,
            tasks,
            "Linux kernel release is unavailable",
        ));
    };
    if tasks.profile_source.is_none() {
        return Ok(blocked_result(
            max_results,
            Some(release.to_string()),
            None,
            tasks,
            "Linux process scan did not resolve a compatible profile",
        ));
    }
    let banner = extract_linux_banners(image, 100)?;
    let Some(banner) = banner.banners.first() else {
        return Ok(blocked_result(
            max_results,
            Some(release.to_string()),
            None,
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
        parse_region_layout,
        |profile, layout| {
            attempts += 1;
            let direct_map_base = infer_direct_map_base(&tasks.tasks);
            let mut scans = Vec::new();
            let mut seen_pids = HashSet::new();
            let mut truncated = false;
            let mut total_regions = 0usize;
            let process_limit = max_results.min(tasks.tasks.len().max(1));
            for task in tasks.tasks.iter().filter(|task| {
                task.pid == task.tgid && pid_filter.is_none_or(|pid| task.pid == pid)
            }) {
                if !seen_pids.insert(task.tgid) {
                    continue;
                }
                if scans.len() == process_limit {
                    truncated = true;
                    break;
                }
                let remaining = max_results.saturating_sub(total_regions).max(1);
                let mut scan = scan_process_regions(
                    image,
                    task,
                    &layout,
                    direct_map_base,
                    remaining.min(MAX_VMAS_PER_PROCESS),
                );
                total_regions = total_regions.saturating_add(scan.regions.len());
                if total_regions >= max_results {
                    truncated = true;
                    scan.diagnostic
                        .get_or_insert_with(|| "global memory-region result limit reached".into());
                }
                scans.push(scan);
                if total_regions >= max_results {
                    break;
                }
            }
            let incomplete = scans.iter().any(|scan| scan.status == "incomplete");
            let any_regions = total_regions > 0;
            let status = if truncated || incomplete || !any_regions {
                "incomplete"
            } else {
                "found"
            };
            let process_count = scans.len();
            let region_count = total_regions;
            attempt_history.push(format!(
                "memory-region profile scan source={} processes={} regions={} truncated={}",
                profile.source, process_count, region_count, truncated
            ));
            last_result = Some(LinuxMemoryRegionResult {
                extractor: "linux_memory_regions",
                status,
                kernel_release: Some(release.to_string()),
                profile_source: Some(profile.source),
                active_list_status: tasks.active_list_status,
                active_list_count: tasks.active_list_count,
                processes: scans,
                total_regions: region_count,
                result_limit: max_results,
                truncated,
                completed_checks: vec![
                    "Linux task_struct.mm and mm_struct offsets loaded from an exact-release DWARF profile or exact-banner ISF".into(),
                    "walked legacy VMA lists or bounded x86_64 maple trees and checked map_count where available".into(),
                    format!("traversed memory maps for {process_count} process leaders and recovered {region_count} regions"),
                ],
                limitations: vec![
                    "Maple-tree traversal currently supports the 64-bit node layout; 32-bit maple trees and unknown node layouts are reported unsupported.",
                    "Mapped paths follow profile-described dentry and mount chains when available; missing mount metadata falls back to a dentry-only path that may omit bind-mount prefixes.",
                    "VMA metadata does not prove that the mapped pages are resident in the capture or that their contents were recovered.",
                    "Per-process traversal is capped at 100,000 regions and the caller's global result limit.",
                ],
            });
            Ok(any_regions)
        },
    )?;

    if let Some(mut result) = last_result {
        if attempts > 1 {
            result.completed_checks.push(format!(
                "retried {attempts} extractor-compatible profile layouts after earlier scans recovered no VMAs"
            ));
        }
        result.completed_checks.extend(attempt_history);
        if result.total_regions == 0 && !result.truncated {
            result.completed_checks.push(format!(
                "no VMAs recovered across {attempts} compatible profile layout scans; absence is not established"
            ));
        }
        return Ok(result);
    }
    Ok(blocked_result(
        max_results,
        Some(release.to_string()),
        None,
        tasks,
        "no exact-compatible profile exposed a supported Linux VMA list or maple-tree layout",
    ))
}

fn blocked_result(
    result_limit: usize,
    kernel_release: Option<String>,
    profile_source: Option<String>,
    tasks: &LinuxProcessResult,
    diagnostic: &'static str,
) -> LinuxMemoryRegionResult {
    LinuxMemoryRegionResult {
        extractor: "linux_memory_regions",
        status: "blocked",
        kernel_release,
        profile_source,
        active_list_status: tasks.active_list_status,
        active_list_count: tasks.active_list_count,
        processes: Vec::new(),
        total_regions: 0,
        result_limit,
        truncated: false,
        completed_checks: vec![diagnostic.into()],
        limitations: vec![
            "Memory-map absence is not established when symbols or a supported mapping layout are unavailable.",
        ],
    }
}

fn collect_legacy_vma_addresses(
    image: &MemoryImage,
    mut current: u64,
    next_offset: usize,
    layout: &RegionLayout,
    direct_map_base: u64,
) -> (Vec<u64>, Option<String>) {
    let mut addresses = Vec::new();
    let mut visited = HashSet::new();
    while current != 0 {
        if addresses.len() >= MAX_VMAS_PER_PROCESS || !visited.insert(current) {
            return (
                addresses,
                Some("VMA list cycled or exceeded its safety bound".into()),
            );
        }
        addresses.push(current);
        let Some(next_address) = current.checked_add(next_offset as u64) else {
            return (
                addresses,
                Some("VMA next pointer address overflowed".into()),
            );
        };
        let Some(next) =
            read_kernel_pointer(image, next_address, layout.pointer_width, direct_map_base)
        else {
            return (
                addresses,
                Some(format!("VMA next pointer at 0x{current:x} is unreadable")),
            );
        };
        current = next;
    }
    (addresses, None)
}

fn collect_maple_vma_addresses(
    image: &MemoryImage,
    root: u64,
    layout: &RegionLayout,
    direct_map_base: u64,
) -> (Vec<u64>, Option<String>) {
    if root < 4096 {
        return (Vec::new(), None);
    }
    // MAPLE_ROOT_NODE marks a node root. A non-node root is the sole VMA entry.
    if root & 0x2 == 0 {
        return (vec![root], None);
    }
    let mut addresses = Vec::new();
    let mut pending = vec![root];
    let mut visited_nodes = HashSet::new();
    while let Some(encoded_node) = pending.pop() {
        if visited_nodes.len() >= MAX_VMAS_PER_PROCESS
            || !visited_nodes.insert(encoded_node & !MAPLE_NODE_MASK)
        {
            return (
                addresses,
                Some("maple tree repeated a node or exceeded its safety bound".into()),
            );
        }
        let node_type = ((encoded_node >> 3) & 0x0f) as u8;
        let (slots_offset, slot_count, is_leaf) = match node_type {
            // maple_dense: parent pointer followed by 31 direct slots.
            0 => (8usize, 31usize, true),
            // maple_leaf_64 and maple_range_64 share the 16-slot range layout.
            1 => (128usize, 16usize, true),
            2 => (128usize, 16usize, false),
            // maple_arange_64: parent, nine pivots, then ten slots.
            3 => (80usize, 10usize, false),
            other => {
                return (
                    addresses,
                    Some(format!("maple tree uses unsupported node type {other}")),
                );
            }
        };
        let node_address = encoded_node & !MAPLE_NODE_MASK;
        let Some(node_offset) = node_address.checked_sub(direct_map_base) else {
            return (
                addresses,
                Some(format!(
                    "maple node 0x{node_address:x} is outside the inferred direct map"
                )),
            );
        };
        let Ok(node) = image.read_page_frame_range(node_offset, MAPLE_NODE_SIZE) else {
            return (
                addresses,
                Some(format!(
                    "maple node at 0x{node_address:x} is absent from the image"
                )),
            );
        };
        let mut entries = Vec::new();
        for slot in 0..slot_count {
            let Some(entry) = read_pointer(
                &node,
                slots_offset + slot * layout.pointer_width,
                layout.pointer_width,
            ) else {
                return (
                    addresses,
                    Some(format!(
                        "maple node at 0x{node_address:x} has unreadable slots"
                    )),
                );
            };
            if entry != 0 {
                entries.push(entry);
            }
        }
        if is_leaf {
            // Maple trees reserve low XArray-style values for internal markers;
            // a VMA kernel pointer cannot be in this range.
            addresses.extend(entries.into_iter().filter(|entry| *entry >= 4096));
            if addresses.len() > MAX_VMAS_PER_PROCESS {
                addresses.truncate(MAX_VMAS_PER_PROCESS);
                return (
                    addresses,
                    Some("maple tree exceeded its VMA safety bound".into()),
                );
            }
        } else {
            // Slots in range nodes point to lower-level nodes; reverse the push
            // order so a stack walk emits mappings in ascending address order.
            pending.extend(entries.into_iter().rev());
        }
    }
    (addresses, None)
}

fn scan_process_regions(
    image: &MemoryImage,
    task: &LinuxTask,
    layout: &RegionLayout,
    direct_map_base: Option<u64>,
    max_regions: usize,
) -> LinuxProcessRegionScan {
    let empty = |status, expected_region_count, diagnostic| LinuxProcessRegionScan {
        pid: task.pid,
        tgid: task.tgid,
        comm: task.comm.clone(),
        active_list_member: task.active_list_member,
        status,
        expected_region_count,
        regions: Vec::new(),
        diagnostic,
    };
    let Some(direct_map_base) = direct_map_base else {
        return empty(
            "incomplete",
            None,
            Some("kernel direct-map translation could not be inferred from a verified task".into()),
        );
    };
    let Some(mm) = read_pointer_at_file(
        image,
        task.file_offset + layout.task_mm as u64,
        layout.pointer_width,
    ) else {
        return empty(
            "incomplete",
            None,
            Some("task_struct.mm is not readable".into()),
        );
    };
    if mm == 0 {
        return empty(
            "not_applicable",
            None,
            Some("kernel thread has no user mm_struct".into()),
        );
    }
    let Some(mm_offset) = mm.checked_sub(direct_map_base) else {
        return empty(
            "incomplete",
            None,
            Some("mm_struct pointer is outside the inferred direct map".into()),
        );
    };
    let Ok(mm_bytes) = image.read_page_frame_range(mm_offset, layout.mm_size) else {
        return empty(
            "incomplete",
            None,
            Some("mm_struct bytes are absent from the image".into()),
        );
    };
    let expected_count = layout
        .mm_map_count
        .and_then(|offset| read_i32(&mm_bytes, offset))
        .and_then(|value| usize::try_from(value).ok())
        .filter(|value| *value <= MAX_VMAS_PER_PROCESS);
    let (mut vma_addresses, mut diagnostic) =
        if let (Some(mmap_offset), Some(next_offset)) = (layout.mm_mmap, layout.vm_next) {
            let Some(head) = read_pointer(&mm_bytes, mmap_offset, layout.pointer_width) else {
                return empty(
                    "incomplete",
                    expected_count,
                    Some("mm_struct.mmap is unreadable".into()),
                );
            };
            collect_legacy_vma_addresses(image, head, next_offset, layout, direct_map_base)
        } else if let (Some(tree_offset), Some(root_offset)) = (layout.mm_mt, layout.maple_root) {
            let Some(root_field) = tree_offset.checked_add(root_offset) else {
                return empty(
                    "incomplete",
                    expected_count,
                    Some("mm_struct.mm_mt.ma_root offset overflowed".into()),
                );
            };
            let Some(root) = read_pointer(&mm_bytes, root_field, layout.pointer_width) else {
                return empty(
                    "incomplete",
                    expected_count,
                    Some("mm_struct.mm_mt.ma_root is unreadable".into()),
                );
            };
            collect_maple_vma_addresses(image, root, layout, direct_map_base)
        } else {
            return empty(
                "incomplete",
                expected_count,
                Some("profile has neither a VMA list nor a supported maple tree layout".into()),
            );
        };
    if vma_addresses.len() > max_regions {
        vma_addresses.truncate(max_regions);
        diagnostic.get_or_insert_with(|| "per-process memory-region result limit reached".into());
    }
    if vma_addresses.is_empty() && expected_count.is_some_and(|count| count > 0) {
        diagnostic
            .get_or_insert_with(|| "mm_struct reports VMAs but its tree/list is empty".into());
    }
    let mut regions = Vec::new();
    let mut visited = HashSet::new();
    let mut previous_end = 0u64;
    for current in vma_addresses {
        if regions.len() == max_regions {
            diagnostic = Some("per-process memory-region result limit reached".into());
            break;
        }
        if regions.len() >= MAX_VMAS_PER_PROCESS || !visited.insert(current) {
            diagnostic = Some("VMA list cycled or exceeded its safety bound".into());
            break;
        }
        let Some(vma_offset) = current.checked_sub(direct_map_base) else {
            diagnostic = Some(format!(
                "VMA pointer 0x{current:x} is outside the inferred direct map"
            ));
            break;
        };
        let Ok(vma) = image.read_page_frame_range(vma_offset, layout.vma_size) else {
            diagnostic = Some(format!("VMA at 0x{current:x} is absent from the image"));
            break;
        };
        let (Some(start), Some(end), Some(flags), Some(page_offset), Some(file_pointer)) = (
            read_pointer(&vma, layout.vm_start, layout.pointer_width),
            read_pointer(&vma, layout.vm_end, layout.pointer_width),
            read_pointer(&vma, layout.vm_flags, layout.pointer_width),
            read_pointer(&vma, layout.vm_pgoff, layout.pointer_width),
            read_pointer(&vma, layout.vm_file, layout.pointer_width),
        ) else {
            diagnostic = Some(format!("VMA at 0x{current:x} has unreadable fields"));
            break;
        };
        let max_user = if layout.pointer_width == 8 {
            0x0000_8000_0000_0000
        } else {
            0xc000_0000
        };
        if start >= end
            || end > max_user
            || end - start > 0x1000_0000_0000
            || (!regions.is_empty() && start < previous_end)
        {
            diagnostic = Some(format!(
                "VMA 0x{start:x}-0x{end:x} failed bounds or ordering checks"
            ));
            break;
        }
        previous_end = end;
        let dentry = layout.file_dentry.and_then(|offset| {
            (file_pointer != 0)
                .then(|| file_pointer.checked_add(offset as u64))
                .flatten()
                .and_then(|address| {
                    read_kernel_pointer(image, address, layout.pointer_width, direct_map_base)
                })
        });
        let inode_kernel_address = dentry.and_then(|dentry| {
            let address = dentry.checked_add(layout.dentry_inode? as u64)?;
            read_kernel_pointer(image, address, layout.pointer_width, direct_map_base)
                .filter(|inode| *inode != 0)
        });
        let (file_path, mount_path_available) = if file_pointer == 0 {
            (None, false)
        } else {
            let mount = layout.file_mount.and_then(|offset| {
                file_pointer.checked_add(offset as u64).and_then(|address| {
                    read_kernel_pointer(image, address, layout.pointer_width, direct_map_base)
                })
            });
            dentry
                .map(|dentry| read_dentry_path(image, dentry, mount, layout, direct_map_base))
                .unwrap_or((None, false))
        };
        let (permissions, shared) = decode_vm_flags(flags);
        let file_offset = if file_pointer == 0 {
            0
        } else {
            page_offset.saturating_mul(4096)
        };
        let mut mapping_name = file_path.clone();
        if mapping_name.is_none() && file_pointer == 0 {
            mapping_name = anonymous_mapping_name(&mm_bytes, layout, start, end);
        }
        regions.push(LinuxMemoryRegion {
            object_file_offset: image.page_frame_to_file_offset(vma_offset),
            object_physical_address: image
                .physical_to_file_offset(vma_offset)
                .map(|_| vma_offset),
            object_kernel_virtual_address: current,
            start,
            end,
            size: end - start,
            flags,
            permissions,
            shared,
            page_offset,
            file_offset,
            file_object: (file_pointer != 0).then_some(file_pointer),
            inode_kernel_address,
            file_path: mapping_name,
            path_status: if file_pointer == 0 {
                "anonymous_mapping"
            } else if file_path.is_some() && mount_path_available {
                "dentry_and_mount_chain"
            } else if file_path.is_some() {
                "dentry_chain"
            } else {
                "unavailable"
            },
        });
    }
    if diagnostic.is_none()
        && let Some(expected) = expected_count
        && regions.len() != expected
    {
        diagnostic = Some(format!(
            "walked {} VMAs but mm_struct.map_count reports {expected}",
            regions.len()
        ));
    }
    LinuxProcessRegionScan {
        pid: task.pid,
        tgid: task.tgid,
        comm: task.comm.clone(),
        active_list_member: task.active_list_member,
        status: if diagnostic.is_some() {
            "incomplete"
        } else {
            "complete"
        },
        expected_region_count: expected_count,
        regions,
        diagnostic,
    }
}

fn parse_region_layout(profile: &LinuxProfile) -> Option<RegionLayout> {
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
    let file_size = size("file");
    let file_path = get("file", "f_path");
    let file_dentry = get("file", "dentry")
        .or_else(|| get("file", "f_dentry"))
        .or_else(|| {
            file_path
                .zip(get("path", "dentry"))
                .and_then(|(path, dentry)| path.checked_add(dentry))
        });
    let file_mount = get("file", "mnt").or_else(|| {
        file_path
            .zip(get("path", "mnt"))
            .and_then(|(path, mount)| path.checked_add(mount))
    });
    let dentry_size = size("dentry");
    let layout = RegionLayout {
        pointer_width: task.pointer_width,
        task_mm: get("task_struct", "mm")?,
        mm_size: size("mm_struct")?,
        mm_mmap: get("mm_struct", "mmap"),
        mm_mt: get("mm_struct", "mm_mt"),
        maple_tree_size: size("maple_tree"),
        maple_root: get("maple_tree", "ma_root"),
        mm_map_count: get("mm_struct", "map_count"),
        mm_start_brk: get("mm_struct", "start_brk"),
        mm_brk: get("mm_struct", "brk"),
        mm_start_stack: get("mm_struct", "start_stack"),
        vma_size: size("vm_area_struct")?,
        vm_start: get("vm_area_struct", "vm_start")?,
        vm_end: get("vm_area_struct", "vm_end")?,
        vm_next: get("vm_area_struct", "vm_next"),
        vm_flags: get("vm_area_struct", "vm_flags")?,
        vm_pgoff: get("vm_area_struct", "vm_pgoff")?,
        vm_file: get("vm_area_struct", "vm_file")?,
        file_size,
        file_mount,
        file_dentry,
        dentry_inode: get("dentry", "d_inode"),
        vfsmount_size: size("vfsmount"),
        vfsmount_parent: get("vfsmount", "mnt_parent"),
        vfsmount_mountpoint: get("vfsmount", "mnt_mountpoint"),
        vfsmount_root: get("vfsmount", "mnt_root"),
        mount_size: size("mount"),
        mount_vfsmount: get("mount", "mnt"),
        mount_parent: get("mount", "mnt_parent"),
        mount_mountpoint: get("mount", "mnt_mountpoint"),
        dentry_size,
        dentry_parent: get("dentry", "d_parent"),
        dentry_name_len: get("dentry", "d_name")
            .and_then(|offset| get("qstr", "len").and_then(|name| offset.checked_add(name))),
        dentry_name: get("dentry", "d_name")
            .and_then(|offset| get("qstr", "name").and_then(|name| offset.checked_add(name))),
    };
    if !matches!(layout.pointer_width, 4 | 8)
        || layout.mm_size == 0
        || layout.mm_size > 1024 * 1024
        || layout.vma_size < 32
        || layout.vma_size > 1024 * 1024
        || layout
            .task_mm
            .checked_add(layout.pointer_width)
            .is_none_or(|end| end > task.size)
        || [layout.mm_mmap, layout.mm_mt]
            .into_iter()
            .flatten()
            .any(|offset| {
                offset
                    .checked_add(layout.pointer_width)
                    .is_none_or(|end| end > layout.mm_size)
            })
        || layout
            .mm_mt
            .zip(layout.maple_tree_size)
            .is_some_and(|(offset, size)| {
                offset
                    .checked_add(size)
                    .is_none_or(|end| end > layout.mm_size)
            })
        || (layout.mm_mmap.is_some() && layout.vm_next.is_none())
        || (layout.mm_mmap.is_none()
            && (layout.pointer_width != 8
                || layout.mm_mt.is_none()
                || layout.maple_tree_size.is_none()
                || layout.maple_root.is_none_or(|offset| {
                    offset
                        .checked_add(layout.pointer_width)
                        .is_none_or(|end| end > layout.maple_tree_size.unwrap_or(0))
                })))
        || [
            Some(layout.vm_start),
            Some(layout.vm_end),
            layout.vm_next,
            Some(layout.vm_flags),
            Some(layout.vm_pgoff),
            Some(layout.vm_file),
        ]
        .into_iter()
        .flatten()
        .any(|offset| {
            offset
                .checked_add(layout.pointer_width)
                .is_none_or(|end| end > layout.vma_size)
        })
        || layout
            .file_dentry
            .zip(layout.file_size)
            .is_some_and(|(offset, size)| {
                offset
                    .checked_add(layout.pointer_width)
                    .is_none_or(|end| end > size)
            })
        || layout
            .file_mount
            .zip(layout.file_size)
            .is_some_and(|(offset, size)| {
                offset
                    .checked_add(layout.pointer_width)
                    .is_none_or(|end| end > size)
            })
        || layout
            .dentry_inode
            .zip(layout.dentry_size)
            .is_some_and(|(offset, size)| {
                offset
                    .checked_add(layout.pointer_width)
                    .is_none_or(|end| end > size)
            })
    {
        return None;
    }
    Some(layout)
}

fn decode_vm_flags(flags: u64) -> (String, bool) {
    let mut permissions = String::with_capacity(3);
    permissions.push(if flags & 1 != 0 { 'r' } else { '-' });
    permissions.push(if flags & 2 != 0 { 'w' } else { '-' });
    permissions.push(if flags & 4 != 0 { 'x' } else { '-' });
    (permissions, flags & 8 != 0)
}

fn anonymous_mapping_name(
    mm: &[u8],
    layout: &RegionLayout,
    start: u64,
    end: u64,
) -> Option<String> {
    if let (Some(start_brk), Some(brk)) = (layout.mm_start_brk, layout.mm_brk)
        && read_pointer(mm, start_brk, layout.pointer_width)
            .zip(read_pointer(mm, brk, layout.pointer_width))
            .is_some_and(|(heap_start, heap_end)| {
                start <= heap_start && end >= heap_end && heap_end > heap_start
            })
    {
        return Some("[heap]".into());
    }
    if let Some(stack_offset) = layout.mm_start_stack
        && read_pointer(mm, stack_offset, layout.pointer_width)
            .is_some_and(|stack| start <= stack && stack < end)
    {
        return Some("[stack]".into());
    }
    Some("[anonymous]".into())
}

fn read_dentry_path(
    image: &MemoryImage,
    dentry: u64,
    mount: Option<u64>,
    layout: &RegionLayout,
    direct_map_base: u64,
) -> (Option<String>, bool) {
    let dentry_layout = match dentry_path_layout(layout) {
        Some(layout) => layout,
        None => return (None, false),
    };
    let mounted = read_mounted_dentry_path(
        image,
        dentry,
        mount,
        layout,
        direct_map_base,
        &dentry_layout,
    );
    let mount_succeeded = mounted.is_some();
    (
        mounted.or_else(|| read_dentry_chain(image, dentry, &dentry_layout, direct_map_base)),
        mount_succeeded,
    )
}

#[derive(Clone, Copy)]
struct DentryPathLayout {
    pointer_width: usize,
    size: usize,
    parent: usize,
    name_len: usize,
    name: usize,
}

fn dentry_path_layout(layout: &RegionLayout) -> Option<DentryPathLayout> {
    let (Some(size), Some(parent_offset), Some(name_len_offset), Some(name_pointer_offset)) = (
        layout.dentry_size,
        layout.dentry_parent,
        layout.dentry_name_len,
        layout.dentry_name,
    ) else {
        return None;
    };
    Some(DentryPathLayout {
        pointer_width: layout.pointer_width,
        size,
        parent: parent_offset,
        name_len: name_len_offset,
        name: name_pointer_offset,
    })
}

fn read_mounted_dentry_path(
    image: &MemoryImage,
    mut dentry: u64,
    mount: Option<u64>,
    layout: &RegionLayout,
    direct_map_base: u64,
    dentry_layout: &DentryPathLayout,
) -> Option<String> {
    let (Some(mut current_mount), Some(vfsmount_size), Some(vfsmount_root)) =
        (mount, layout.vfsmount_size, layout.vfsmount_root)
    else {
        return None;
    };
    let embedded_offset =
        if layout.vfsmount_parent.is_none() || layout.vfsmount_mountpoint.is_none() {
            Some(layout.mount_vfsmount? as u64)
        } else {
            None
        };
    let mut names = Vec::new();
    let mut seen_mounts = HashSet::new();
    for _ in 0..MAX_MOUNT_DEPTH {
        if !seen_mounts.insert(current_mount) {
            return None;
        }
        let physical = current_mount.checked_sub(direct_map_base)?;
        let vfsmount = image.read_page_frame_range(physical, vfsmount_size).ok()?;
        let (parent_mount, mountpoint, current_container) =
            if let (Some(parent), Some(mountpoint)) =
                (layout.vfsmount_parent, layout.vfsmount_mountpoint)
            {
                (
                    read_pointer(&vfsmount, parent, layout.pointer_width)?,
                    read_pointer(&vfsmount, mountpoint, layout.pointer_width)?,
                    current_mount,
                )
            } else {
                let container_address = current_mount.checked_sub(embedded_offset?)?;
                let container_physical = container_address.checked_sub(direct_map_base)?;
                let container = image
                    .read_page_frame_range(container_physical, layout.mount_size?)
                    .ok()?;
                (
                    read_pointer(&container, layout.mount_parent?, layout.pointer_width)?,
                    read_pointer(&container, layout.mount_mountpoint?, layout.pointer_width)?,
                    container_address,
                )
            };
        let root_dentry = read_pointer(&vfsmount, vfsmount_root, layout.pointer_width)?;
        if parent_mount == 0 || mountpoint == 0 || root_dentry == 0 {
            return None;
        }
        if !append_dentries_until(
            image,
            &mut dentry,
            root_dentry,
            &mut names,
            direct_map_base,
            dentry_layout,
        ) {
            return None;
        }
        if parent_mount == current_container {
            names.reverse();
            return Some(format!("/{}", names.join("/")));
        }
        dentry = mountpoint;
        current_mount = match embedded_offset {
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
    for _ in 0..MAX_DENTRY_DEPTH {
        if !visited.insert(dentry) {
            return None;
        }
        let physical = dentry.checked_sub(direct_map_base)?;
        let bytes = image.read_page_frame_range(physical, layout.size).ok()?;
        let parent = read_pointer(&bytes, layout.parent, layout.pointer_width)?;
        let len = read_u32(&bytes, layout.name_len)? as usize;
        let name_pointer = read_pointer(&bytes, layout.name, layout.pointer_width)?;
        if len > MAX_NAME_BYTES {
            return None;
        }
        if len > 0 {
            let name_address = name_pointer.checked_sub(direct_map_base)?;
            let name = image.read_page_frame_range(name_address, len).ok()?;
            if parent == dentry && name.as_slice() == b"/" {
                break;
            }
            if name.iter().any(|byte| *byte == 0 || *byte == b'/') {
                return None;
            }
            names.push(String::from_utf8_lossy(&name).into_owned());
        }
        if parent == dentry {
            break;
        }
        dentry = parent;
    }
    if names.is_empty() {
        return Some("/".into());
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
    layout: &DentryPathLayout,
) -> bool {
    let mut visited = HashSet::new();
    for _ in 0..MAX_DENTRY_DEPTH {
        if *dentry == stop {
            return true;
        }
        if !visited.insert(*dentry) {
            return false;
        }
        let Some(physical) = dentry.checked_sub(direct_map_base) else {
            return false;
        };
        let Ok(bytes) = image.read_page_frame_range(physical, layout.size) else {
            return false;
        };
        let (Some(parent), Some(len), Some(name_pointer)) = (
            read_pointer(&bytes, layout.parent, layout.pointer_width),
            read_u32(&bytes, layout.name_len).map(|value| value as usize),
            read_pointer(&bytes, layout.name, layout.pointer_width),
        ) else {
            return false;
        };
        if len > MAX_NAME_BYTES {
            return false;
        }
        if len > 0 {
            let Some(name_address) = name_pointer.checked_sub(direct_map_base) else {
                return false;
            };
            let Ok(name) = image.read_page_frame_range(name_address, len) else {
                return false;
            };
            if name.iter().any(|byte| *byte == 0 || *byte == b'/') {
                return false;
            }
            names.push(String::from_utf8_lossy(&name).into_owned());
        }
        if parent == *dentry {
            return false;
        }
        *dentry = parent;
    }
    false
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

fn read_i32(bytes: &[u8], offset: usize) -> Option<i32> {
    Some(i32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[test]
    fn decodes_linux_vma_permissions_and_shared_flag() {
        assert_eq!(decode_vm_flags(0x1 | 0x4), ("r-x".into(), false));
        assert_eq!(decode_vm_flags(0x1 | 0x2 | 0x8), ("rw-".into(), true));
    }

    #[test]
    fn walks_x86_64_maple_range_node_to_leaf_vmas() {
        static NEXT_IMAGE: AtomicU64 = AtomicU64::new(0);
        let image_path = std::env::temp_dir().join(format!(
            "mae-maple-test-{}-{}.raw",
            std::process::id(),
            NEXT_IMAGE.fetch_add(1, Ordering::Relaxed)
        ));
        let mut bytes = vec![0u8; 0x4000];
        let root_node = 0x1000usize;
        let leaf_node = 0x2000usize;
        let put_u64 = |bytes: &mut [u8], offset: usize, value: u64| {
            bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        };
        // maple_range_64 internal root, with one maple_leaf_64 child.
        put_u64(
            &mut bytes,
            root_node + 128,
            (leaf_node as u64) | (1 << 3) | 4,
        );
        put_u64(&mut bytes, leaf_node + 128, 0xffff_8880_1000_0000);
        put_u64(&mut bytes, leaf_node + 136, 0xffff_8880_2000_0000);
        // Low XArray-style internal markers are not VMA pointers.
        put_u64(&mut bytes, leaf_node + 144, 0x0d);
        fs::write(&image_path, bytes).unwrap();
        let image = MemoryImage::open(&image_path).unwrap();
        let layout = RegionLayout {
            pointer_width: 8,
            task_mm: 0,
            mm_size: 0,
            mm_mmap: None,
            mm_mt: None,
            maple_tree_size: None,
            maple_root: None,
            mm_map_count: None,
            mm_start_brk: None,
            mm_brk: None,
            mm_start_stack: None,
            vma_size: 0,
            vm_start: 0,
            vm_end: 8,
            vm_next: None,
            vm_flags: 16,
            vm_pgoff: 24,
            vm_file: 32,
            file_size: None,
            file_mount: None,
            file_dentry: None,
            dentry_inode: None,
            vfsmount_size: None,
            vfsmount_parent: None,
            vfsmount_mountpoint: None,
            vfsmount_root: None,
            mount_size: None,
            mount_vfsmount: None,
            mount_parent: None,
            mount_mountpoint: None,
            dentry_size: None,
            dentry_parent: None,
            dentry_name_len: None,
            dentry_name: None,
        };
        let root = (root_node as u64) | (2 << 3) | 4 | 2;
        let (vmas, diagnostic) = collect_maple_vma_addresses(&image, root, &layout, 0);
        drop(image);
        fs::remove_file(image_path).unwrap();
        assert_eq!(diagnostic, None);
        assert_eq!(vmas, [0xffff_8880_1000_0000, 0xffff_8880_2000_0000]);
    }
}
