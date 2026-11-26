use anyhow::Result;
use serde::Serialize;
use std::collections::HashSet;

use crate::image::MemoryImage;
use crate::linux_memory_regions::recover_mount_cache_path;
use crate::linux_process_memory::{
    dwarf_member_offset, dwarf_structure_size, isf_member_offset, isf_structure_size, read_pointer,
};
use crate::linux_processes::{LinuxProcessResult, LinuxProfile, scan_linux_processes};
use crate::linux_slabinfo::{
    LinuxSlabCache, LinuxSlabInfoResult, read_kernel_range, scan_linux_slab_cache_objects,
};

const MAX_MOUNTS: usize = 100_000;
const MAX_STRING_BYTES: usize = 256;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxMountCacheEntry {
    pub mount_address: u64,
    pub vfsmount_address: u64,
    pub mount_id: Option<u32>,
    pub parent_mount_id: Option<u32>,
    pub mount_namespace_address: Option<u64>,
    pub mount_namespace_id: Option<u32>,
    pub namespace_process_ids: Vec<u32>,
    pub device_major: Option<u32>,
    pub device_minor: Option<u32>,
    pub superblock_flags: Option<u64>,
    pub mount_group_id: Option<u32>,
    pub mount_master_group_id: Option<u32>,
    pub propagation_fields: Vec<String>,
    pub mount_options: Vec<String>,
    pub superblock_options: Vec<String>,
    pub parent_mount: Option<u64>,
    pub mountpoint_dentry: Option<u64>,
    pub root_dentry: Option<u64>,
    pub superblock: Option<u64>,
    pub device_name: Option<String>,
    pub filesystem_type: Option<String>,
    pub filesystem_id: Option<String>,
    pub flags: Option<u64>,
    pub read_only: Option<bool>,
    pub path: Option<String>,
    pub allocation: &'static str,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxMountCacheResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub cache_name: Option<String>,
    pub mount_count: usize,
    pub allocated_count: usize,
    pub unallocated_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub entries: Vec<LinuxMountCacheEntry>,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone)]
struct MountLayout {
    pointer_width: usize,
    mount_size: Option<usize>,
    mount_vfsmount: Option<usize>,
    mount_parent: Option<usize>,
    mount_mountpoint: Option<usize>,
    vfsmount_size: usize,
    vfsmount_parent: Option<usize>,
    vfsmount_mountpoint: Option<usize>,
    vfsmount_root: usize,
    vfsmount_superblock: usize,
    vfsmount_flags: Option<usize>,
    mount_devname: Option<usize>,
    vfsmount_devname: Option<usize>,
    mount_id: Option<usize>,
    mount_namespace: Option<usize>,
    mount_group_id: Option<usize>,
    mount_master: Option<usize>,
    mount_namespace_size: Option<usize>,
    mount_namespace_proc_inum: Option<usize>,
    mount_namespace_ns: Option<usize>,
    ns_common_size: Option<usize>,
    ns_common_inum: Option<usize>,
    mount_namespace_list: Option<usize>,
    mount_namespace_mounts: Option<usize>,
    mount_list: Option<usize>,
    vfsmount_list: Option<usize>,
    list_head_next: Option<usize>,
    list_head_prev: Option<usize>,
    rb_root_rb_node: Option<usize>,
    rb_node_size: Option<usize>,
    rb_node_left: Option<usize>,
    rb_node_right: Option<usize>,
    mount_rb_node: Option<usize>,
    task_struct_size: Option<usize>,
    task_nsproxy: Option<usize>,
    nsproxy_size: Option<usize>,
    nsproxy_mount_namespace: Option<usize>,
    superblock_size: usize,
    superblock_type: Option<usize>,
    superblock_id: Option<usize>,
    superblock_flags: Option<usize>,
    superblock_device: Option<usize>,
    superblock_root: Option<usize>,
    fs_type_size: Option<usize>,
    fs_type_name: Option<usize>,
}

impl MountLayout {
    fn parse(profile: &LinuxProfile, pointer_width: usize) -> Option<Self> {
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
        let layout = Self {
            pointer_width,
            mount_size: size("mount"),
            mount_vfsmount: get("mount", "mnt"),
            mount_parent: get("mount", "mnt_parent"),
            mount_mountpoint: get("mount", "mnt_mountpoint"),
            vfsmount_size: size("vfsmount")?,
            vfsmount_parent: get("vfsmount", "mnt_parent"),
            vfsmount_mountpoint: get("vfsmount", "mnt_mountpoint"),
            vfsmount_root: get("vfsmount", "mnt_root")?,
            vfsmount_superblock: get("vfsmount", "mnt_sb")?,
            vfsmount_flags: get("vfsmount", "mnt_flags"),
            mount_devname: get("mount", "mnt_devname"),
            vfsmount_devname: get("vfsmount", "mnt_devname"),
            mount_id: get("mount", "mnt_id"),
            mount_namespace: get("mount", "mnt_ns"),
            mount_group_id: get("mount", "mnt_group_id"),
            mount_master: get("mount", "mnt_master"),
            mount_namespace_size: size("mnt_namespace"),
            mount_namespace_proc_inum: get("mnt_namespace", "proc_inum"),
            mount_namespace_ns: get("mnt_namespace", "ns"),
            ns_common_size: size("ns_common"),
            ns_common_inum: get("ns_common", "inum"),
            mount_namespace_list: get("mnt_namespace", "list"),
            mount_namespace_mounts: get("mnt_namespace", "mounts"),
            mount_list: get("mount", "mnt_list"),
            vfsmount_list: get("vfsmount", "mnt_list"),
            list_head_next: get("list_head", "next"),
            list_head_prev: get("list_head", "prev"),
            rb_root_rb_node: get("rb_root", "rb_node"),
            rb_node_size: size("rb_node"),
            rb_node_left: get("rb_node", "rb_left"),
            rb_node_right: get("rb_node", "rb_right"),
            mount_rb_node: get("mount", "mnt_node"),
            task_struct_size: size("task_struct"),
            task_nsproxy: get("task_struct", "nsproxy"),
            nsproxy_size: size("nsproxy"),
            nsproxy_mount_namespace: get("nsproxy", "mnt_ns"),
            superblock_size: size("super_block")?,
            superblock_type: get("super_block", "s_type"),
            superblock_id: get("super_block", "s_id"),
            superblock_flags: get("super_block", "s_flags"),
            superblock_device: get("super_block", "s_dev"),
            superblock_root: get("super_block", "s_root"),
            fs_type_size: size("file_system_type"),
            fs_type_name: get("file_system_type", "name"),
        };
        let fits = |offset: Option<usize>, width: usize, size: Option<usize>| {
            offset.is_none_or(|offset| {
                size.is_some_and(|size| offset.checked_add(width).is_some_and(|end| end <= size))
            })
        };
        if !matches!(pointer_width, 4 | 8)
            || layout.vfsmount_size == 0
            || layout.superblock_size == 0
            || (layout.mount_vfsmount.is_some() && layout.mount_size.is_none())
            || layout
                .mount_vfsmount
                .zip(layout.mount_size)
                .is_some_and(|(offset, size)| {
                    offset
                        .checked_add(layout.vfsmount_size)
                        .is_none_or(|end| end > size)
                })
            || !fits(
                Some(layout.vfsmount_root),
                pointer_width,
                Some(layout.vfsmount_size),
            )
            || !fits(
                Some(layout.vfsmount_superblock),
                pointer_width,
                Some(layout.vfsmount_size),
            )
            || !fits(
                layout.vfsmount_parent,
                pointer_width,
                Some(layout.vfsmount_size),
            )
            || !fits(
                layout.vfsmount_mountpoint,
                pointer_width,
                Some(layout.vfsmount_size),
            )
            || !fits(layout.vfsmount_flags, 4, Some(layout.vfsmount_size))
            || !fits(
                layout.vfsmount_devname,
                pointer_width,
                Some(layout.vfsmount_size),
            )
            || !fits(layout.mount_parent, pointer_width, layout.mount_size)
            || !fits(layout.mount_mountpoint, pointer_width, layout.mount_size)
            || !fits(layout.mount_id, 4, layout.mount_size)
            || !fits(layout.mount_namespace, pointer_width, layout.mount_size)
            || !fits(layout.mount_group_id, 4, layout.mount_size)
            || !fits(layout.mount_master, pointer_width, layout.mount_size)
            || !fits(
                layout.mount_namespace_proc_inum,
                4,
                layout.mount_namespace_size,
            )
            || (layout.mount_namespace_ns.is_some() && layout.ns_common_size.is_none())
            || !fits(
                layout.mount_namespace_ns,
                layout.ns_common_size.unwrap_or(0),
                layout.mount_namespace_size,
            )
            || !fits(layout.ns_common_inum, 4, layout.ns_common_size)
            || !fits(
                layout.mount_namespace_list,
                pointer_width.saturating_mul(2),
                layout.mount_namespace_size,
            )
            || !fits(
                layout.mount_list,
                pointer_width.saturating_mul(2),
                layout.mount_size,
            )
            || !fits(
                layout.vfsmount_list,
                pointer_width.saturating_mul(2),
                Some(layout.vfsmount_size),
            )
            || !fits(
                layout.mount_namespace_mounts,
                layout
                    .rb_root_rb_node
                    .and_then(|offset| offset.checked_add(pointer_width))
                    .unwrap_or(0),
                layout.mount_namespace_size,
            )
            || !fits(
                layout.mount_rb_node,
                layout.rb_node_size.unwrap_or(0),
                layout.mount_size,
            )
            || !fits(layout.rb_node_left, pointer_width, layout.rb_node_size)
            || !fits(layout.rb_node_right, pointer_width, layout.rb_node_size)
            || !fits(layout.task_nsproxy, pointer_width, layout.task_struct_size)
            || !fits(
                layout.nsproxy_mount_namespace,
                pointer_width,
                layout.nsproxy_size,
            )
            || !fits(layout.mount_devname, pointer_width, layout.mount_size)
            || !fits(
                layout.superblock_type,
                pointer_width,
                Some(layout.superblock_size),
            )
            || !fits(
                layout.superblock_root,
                pointer_width,
                Some(layout.superblock_size),
            )
            || !fits(
                layout.superblock_flags,
                pointer_width,
                Some(layout.superblock_size),
            )
            || !fits(layout.superblock_device, 4, Some(layout.superblock_size))
            || !fits(layout.superblock_id, 32, Some(layout.superblock_size))
            || !fits(layout.fs_type_name, pointer_width, layout.fs_type_size)
        {
            return None;
        }
        Some(layout)
    }
}

pub fn scan_linux_mount_cache(
    image: &MemoryImage,
    max_results: usize,
    include_unallocated: bool,
) -> Result<LinuxMountCacheResult> {
    let max_results = max_results.clamp(1, MAX_MOUNTS);
    let tasks = scan_linux_processes(image, 100_000)?;
    let mut slab =
        scan_linux_slab_cache_objects(image, &tasks, "mount", max_results, include_unallocated)?;
    if slab.profile.is_some()
        && slab.caches.is_empty()
        && slab.status == "not_found_after_completed_checks"
    {
        slab = scan_linux_slab_cache_objects(
            image,
            &tasks,
            "mnt_cache",
            max_results,
            include_unallocated,
        )?;
    }
    extract_mounts(image, &tasks, slab, max_results, include_unallocated)
}

fn extract_mounts(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    slab: LinuxSlabInfoResult,
    max_results: usize,
    include_unallocated: bool,
) -> Result<LinuxMountCacheResult> {
    let Some(profile) = slab.profile.as_ref() else {
        return Ok(blocked(
            slab,
            max_results,
            "exact-release profile is unavailable",
        ));
    };
    let Some(pointer_width) = slab.pointer_width else {
        return Ok(blocked(
            slab,
            max_results,
            "profile pointer width is unavailable",
        ));
    };
    let Some(layout) = MountLayout::parse(profile, pointer_width) else {
        return Ok(blocked(
            slab,
            max_results,
            "profile does not provide a supported mount/vfsmount and superblock layout",
        ));
    };
    let Some(root) = slab.kernel_root else {
        return Ok(blocked(
            slab,
            max_results,
            "kernel page-table root is unavailable",
        ));
    };
    let read_virtual = |address, length| {
        read_kernel_range(
            image,
            root,
            slab.direct_map_base,
            address,
            length,
            pointer_width,
        )
    };
    let namespace_process_ids = linux_mount_namespace_process_ids(tasks, &layout, &read_virtual);
    let (namespace_mounts, namespace_supported, namespace_truncated, mut namespace_diagnostics) =
        scan_namespace_mount_objects(&namespace_process_ids, &layout, &read_virtual);
    let cache = slab.caches.first();
    let mut combined_cache = cache.cloned().unwrap_or_else(|| LinuxSlabCache {
        name: if layout.mount_namespace_list.is_some() {
            "mnt_namespace.list".into()
        } else {
            "mnt_namespace.mounts".into()
        },
        active_objects: 0,
        total_objects: 0,
        object_size: 0,
        objects_per_slab: 0,
        pages_per_slab: None,
        active_slabs: 0,
        total_slabs: 0,
        address: 0,
        validation: "validated active mount namespace collection",
        object_addresses: Vec::new(),
        unallocated_object_addresses: Vec::new(),
    });
    let mut object_set = combined_cache
        .object_addresses
        .iter()
        .copied()
        .collect::<HashSet<_>>();
    for mount in namespace_mounts.iter().copied() {
        if object_set.insert(mount) {
            combined_cache.object_addresses.push(mount);
        }
    }
    if include_unallocated {
        combined_cache
            .unallocated_object_addresses
            .retain(|mount| !object_set.contains(mount));
    }
    if namespace_supported && !namespace_diagnostics.is_empty() {
        namespace_diagnostics.insert(
            0,
            "one or more mount namespace list walks were incomplete".into(),
        );
    }
    if cache.is_none() && !namespace_supported {
        namespace_diagnostics.extend(slab.diagnostics.iter().cloned());
        namespace_diagnostics.push(
            "no usable mount SLAB cache or supported mnt_namespace mount collection layout was found".into(),
        );
        return Ok(LinuxMountCacheResult {
            extractor: "linux_mount_cache",
            status: slab.status,
            kernel_release: tasks.kernel_release.clone().or(slab.kernel_release),
            profile_source: slab.profile_source,
            cache_name: None,
            mount_count: 0,
            allocated_count: 0,
            unallocated_count: 0,
            result_limit: max_results,
            truncated: slab.truncated,
            entries: Vec::new(),
            diagnostics: namespace_diagnostics,
            completed_checks: slab.completed_checks,
            limitations: limitations(),
        });
    }
    let cache_name = combined_cache.name.clone();
    let (entries, allocated_count, unallocated_count, truncated, mut diagnostics) =
        read_cache_objects(
            image,
            profile,
            slab.direct_map_base,
            &read_virtual,
            &layout,
            &combined_cache,
            &namespace_process_ids,
            include_unallocated,
            max_results,
        );
    diagnostics.append(&mut namespace_diagnostics);
    diagnostics.extend(slab.diagnostics.clone());
    let status = if truncated
        || !diagnostics.is_empty()
        || slab.status == "incomplete"
        || namespace_truncated
    {
        "incomplete"
    } else if entries.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    Ok(LinuxMountCacheResult {
        extractor: "linux_mount_cache",
        status,
        kernel_release: tasks.kernel_release.clone().or(slab.kernel_release),
        profile_source: slab.profile_source,
        cache_name: Some(cache_name),
        mount_count: entries.len(),
        allocated_count,
        unallocated_count,
        result_limit: max_results,
        truncated: truncated || slab.truncated || namespace_truncated,
        entries,
        diagnostics,
        completed_checks: {
            let mut checks = vec![
                "enumerated mount or vfsmount objects from the profile-selected legacy SLAB cache and active namespace list or RB-tree when available".into(),
                "recovered profile-available mount/parent IDs, namespace process ownership, and superblock/device/filesystem metadata".into(),
            ];
            if namespace_supported {
                checks.push(format!(
                    "enumerated {} mount objects through readable active namespace metadata",
                    namespace_mounts.len()
                ));
            } else {
                checks.push(
                    "profile does not expose a supported mnt_namespace mount collection layout"
                        .into(),
                );
            }
            checks
        },
        limitations: limitations(),
    })
}

fn read_cache_objects<F>(
    image: &MemoryImage,
    profile: &LinuxProfile,
    direct_map_base: Option<u64>,
    read_virtual: &F,
    layout: &MountLayout,
    cache: &LinuxSlabCache,
    namespace_process_ids: &std::collections::HashMap<u64, Vec<u32>>,
    include_unallocated: bool,
    max_results: usize,
) -> (Vec<LinuxMountCacheEntry>, usize, usize, bool, Vec<String>)
where
    F: Fn(u64, usize) -> Option<Vec<u8>>,
{
    let mut entries = Vec::new();
    let mut allocated_count = 0;
    let mut unallocated_count = 0;
    let mut truncated = false;
    let mut diagnostics = Vec::new();
    let mut objects = cache
        .object_addresses
        .iter()
        .map(|address| (*address, "allocated"))
        .collect::<Vec<_>>();
    if include_unallocated {
        objects.extend(
            cache
                .unallocated_object_addresses
                .iter()
                .map(|address| (*address, "unallocated")),
        );
    }
    for (object, allocation) in objects {
        if entries.len() >= max_results {
            truncated = true;
            break;
        }
        let (vfsmount_address, parent_offset, mountpoint_offset) =
            if let Some(container_offset) = layout.mount_vfsmount {
                let Some(vfsmount) = object.checked_add(container_offset as u64) else {
                    diagnostics.push(format!(
                        "mount object 0x{object:x} vfsmount address overflows"
                    ));
                    continue;
                };
                (vfsmount, layout.mount_parent, layout.mount_mountpoint)
            } else {
                (object, layout.vfsmount_parent, layout.vfsmount_mountpoint)
            };
        let vfsmount_bytes = match read_virtual(vfsmount_address, layout.vfsmount_size) {
            Some(bytes) => bytes,
            None => {
                diagnostics.push(format!("vfsmount at 0x{vfsmount_address:x} is unreadable"));
                continue;
            }
        };
        let mount_bytes = if layout.mount_vfsmount.is_some() {
            layout
                .mount_size
                .and_then(|size| read_virtual(object, size))
        } else {
            None
        };
        let mut diagnostic = None;
        let root_dentry = read_pointer(&vfsmount_bytes, layout.vfsmount_root, layout.pointer_width)
            .filter(|address| *address != 0);
        let superblock = read_pointer(
            &vfsmount_bytes,
            layout.vfsmount_superblock,
            layout.pointer_width,
        )
        .filter(|address| *address != 0);
        let flags = layout
            .vfsmount_flags
            .and_then(|offset| read_uint(&vfsmount_bytes, offset, 4));
        let parent_mount = parent_offset
            .and_then(|offset| {
                read_virtual(object, offset.saturating_add(layout.pointer_width))
                    .and_then(|bytes| read_pointer(&bytes, offset, layout.pointer_width))
            })
            .filter(|pointer| *pointer != 0);
        let mount_id = layout.mount_id.and_then(|offset| {
            mount_bytes
                .as_ref()
                .and_then(|bytes| read_uint(bytes, offset, 4))
                .and_then(|value| u32::try_from(value).ok())
        });
        let parent_mount_id = parent_mount.and_then(|parent| {
            let parent_size = layout.mount_size?;
            let parent_bytes = read_virtual(parent, parent_size)?;
            let offset = layout.mount_id?;
            read_uint(&parent_bytes, offset, 4).and_then(|value| u32::try_from(value).ok())
        });
        let mount_namespace_address = layout.mount_namespace.and_then(|offset| {
            mount_bytes
                .as_ref()
                .and_then(|bytes| read_pointer(bytes, offset, layout.pointer_width))
                .filter(|address| *address != 0)
        });
        let mount_namespace_id = mount_namespace_address.and_then(|namespace| {
            let bytes = read_virtual(namespace, layout.mount_namespace_size?)?;
            if let Some(offset) = layout.mount_namespace_proc_inum {
                return read_uint(&bytes, offset, 4).and_then(|value| u32::try_from(value).ok());
            }
            let ns_offset = layout.mount_namespace_ns?;
            let inum_offset = layout.ns_common_inum?;
            let ns_size = layout.ns_common_size?;
            let ns_end = ns_offset.checked_add(ns_size)?;
            let ns = bytes.get(ns_offset..ns_end)?;
            read_uint(ns, inum_offset, 4).and_then(|value| u32::try_from(value).ok())
        });
        let mount_group_id = layout.mount_group_id.and_then(|offset| {
            mount_bytes
                .as_ref()
                .and_then(|bytes| read_uint(bytes, offset, 4))
                .and_then(|value| u32::try_from(value).ok())
        });
        let mount_master_address = layout.mount_master.and_then(|offset| {
            mount_bytes
                .as_ref()
                .and_then(|bytes| read_pointer(bytes, offset, layout.pointer_width))
                .filter(|address| *address != 0)
        });
        let mount_master_group_id = mount_master_address.and_then(|master| {
            let bytes = read_virtual(master, layout.mount_size?)?;
            let offset = layout.mount_group_id?;
            read_uint(&bytes, offset, 4).and_then(|value| u32::try_from(value).ok())
        });
        let mountpoint_dentry = mountpoint_offset
            .and_then(|offset| {
                read_virtual(object, offset.saturating_add(layout.pointer_width))
                    .and_then(|bytes| read_pointer(&bytes, offset, layout.pointer_width))
            })
            .filter(|pointer| *pointer != 0);
        let device_name = layout
            .mount_devname
            .and_then(|offset| {
                mount_bytes
                    .as_ref()
                    .and_then(|bytes| read_pointer(bytes, offset, layout.pointer_width))
            })
            .or_else(|| {
                layout
                    .vfsmount_devname
                    .and_then(|offset| read_pointer(&vfsmount_bytes, offset, layout.pointer_width))
            })
            .filter(|pointer| *pointer != 0)
            .and_then(|pointer| read_kernel_string(read_virtual, pointer));
        let (
            filesystem_type,
            filesystem_id,
            filesystem_root,
            superblock_flags,
            device_major,
            device_minor,
        ) = if let Some(sb) = superblock {
            let sb_data = read_virtual(sb, layout.superblock_size);
            let fs_name = sb_data
                .as_ref()
                .and_then(|bytes| {
                    layout
                        .superblock_type
                        .and_then(|offset| read_pointer(bytes, offset, layout.pointer_width))
                })
                .filter(|pointer| *pointer != 0)
                .and_then(|fs| {
                    layout
                        .fs_type_size
                        .and_then(|size| read_virtual(fs, size))
                        .and_then(|bytes| {
                            layout.fs_type_name.and_then(|offset| {
                                read_pointer(&bytes, offset, layout.pointer_width)
                            })
                        })
                        .filter(|pointer| *pointer != 0)
                })
                .and_then(|name| read_kernel_string(read_virtual, name));
            let sb_id = sb_data.as_ref().and_then(|bytes| {
                layout
                    .superblock_id
                    .and_then(|offset| read_fixed_string(bytes, offset, 32))
            });
            let sb_root = sb_data
                .as_ref()
                .and_then(|bytes| {
                    layout
                        .superblock_root
                        .and_then(|offset| read_pointer(bytes, offset, layout.pointer_width))
                })
                .filter(|pointer| *pointer != 0);
            let sb_flags = sb_data.as_ref().and_then(|bytes| {
                layout
                    .superblock_flags
                    .and_then(|offset| read_uint(bytes, offset, layout.pointer_width))
            });
            let (device_major, device_minor) = sb_data
                .as_ref()
                .and_then(|bytes| {
                    layout
                        .superblock_device
                        .and_then(|offset| read_uint(bytes, offset, 4))
                })
                .map(|device| {
                    (
                        u32::try_from(device >> 20).ok(),
                        u32::try_from(device & ((1 << 20) - 1)).ok(),
                    )
                })
                .unwrap_or((None, None));
            (
                fs_name,
                sb_id,
                sb_root,
                sb_flags,
                device_major,
                device_minor,
            )
        } else {
            diagnostic = Some("super_block pointer is unavailable".into());
            (None, None, None, None, None, None)
        };
        if root_dentry.is_none() {
            diagnostic.get_or_insert_with(|| "mount root dentry is unavailable".into());
        }
        let path = filesystem_root.and_then(|super_root| {
            direct_map_base.and_then(|direct_map| {
                recover_mount_cache_path(image, profile, direct_map, object, super_root)
            })
        });
        if path.is_none() {
            diagnostic.get_or_insert_with(|| {
                "mount path could not be reconstructed from available dentry and parent-mount chains".into()
            });
        }
        let read_only = flags
            .zip(superblock_flags)
            .map(|(mount_flags, sb_flags)| mount_flags & 0x40 != 0 || sb_flags & 0x1 != 0);
        let mount_options = flags.map(mount_option_strings).unwrap_or_default();
        let superblock_options = superblock_flags
            .map(superblock_option_strings)
            .unwrap_or_default();
        let mut propagation_fields = Vec::new();
        if flags.is_some_and(|flags| flags & 0x1000 != 0) {
            if let Some(group_id) = mount_group_id {
                propagation_fields.push(format!("shared:{group_id}"));
            } else {
                diagnostic.get_or_insert_with(|| "shared mount group ID is unavailable".into());
            }
        }
        if mount_master_address.is_some() {
            if let Some(master_group_id) = mount_master_group_id {
                propagation_fields.push(format!("master:{master_group_id}"));
            } else {
                diagnostic.get_or_insert_with(|| "mount master group ID is unavailable".into());
            }
        }
        if flags.is_some_and(|flags| flags & 0x2000 != 0) {
            propagation_fields.push("unbindable".into());
        }
        if device_name.is_none() {
            diagnostic.get_or_insert_with(|| "mount device name is unavailable".into());
        }
        if filesystem_type.is_none() {
            diagnostic.get_or_insert_with(|| "filesystem type name is unavailable".into());
        }
        if allocation == "allocated" {
            allocated_count += 1;
        } else {
            unallocated_count += 1;
        }
        entries.push(LinuxMountCacheEntry {
            mount_address: object,
            vfsmount_address,
            mount_id,
            parent_mount_id,
            mount_namespace_address,
            mount_namespace_id,
            namespace_process_ids: mount_namespace_address
                .and_then(|namespace| namespace_process_ids.get(&namespace).cloned())
                .unwrap_or_default(),
            device_major,
            device_minor,
            superblock_flags,
            mount_group_id,
            mount_master_group_id,
            propagation_fields,
            mount_options,
            superblock_options,
            parent_mount,
            mountpoint_dentry,
            root_dentry,
            superblock,
            device_name,
            filesystem_type,
            filesystem_id,
            flags,
            read_only,
            path,
            allocation,
            diagnostic,
        });
    }
    (
        entries,
        allocated_count,
        unallocated_count,
        truncated,
        diagnostics,
    )
}

fn linux_mount_namespace_process_ids<F>(
    tasks: &LinuxProcessResult,
    layout: &MountLayout,
    read_virtual: &F,
) -> std::collections::HashMap<u64, Vec<u32>>
where
    F: Fn(u64, usize) -> Option<Vec<u8>>,
{
    let mut result = std::collections::HashMap::<u64, Vec<u32>>::new();
    let (Some(task_size), Some(task_nsproxy), Some(nsproxy_size), Some(nsproxy_mount_namespace)) = (
        layout.task_struct_size,
        layout.task_nsproxy,
        layout.nsproxy_size,
        layout.nsproxy_mount_namespace,
    ) else {
        return result;
    };
    for task in tasks.tasks.iter().filter(|task| {
        task.pid == task.tgid && task.pid != 0 && task.active_list_member == Some(true)
    }) {
        let Some(task_address) = task.kernel_virtual_address else {
            continue;
        };
        let Some(task_bytes) = read_virtual(task_address, task_size) else {
            continue;
        };
        let Some(nsproxy_address) = read_pointer(&task_bytes, task_nsproxy, layout.pointer_width)
            .filter(|address| *address != 0)
        else {
            continue;
        };
        let Some(nsproxy_bytes) = read_virtual(nsproxy_address, nsproxy_size) else {
            continue;
        };
        let Some(namespace) = read_pointer(
            &nsproxy_bytes,
            nsproxy_mount_namespace,
            layout.pointer_width,
        )
        .filter(|address| *address != 0) else {
            continue;
        };
        let process_ids = result.entry(namespace).or_default();
        if !process_ids.contains(&task.pid) {
            process_ids.push(task.pid);
        }
    }
    for process_ids in result.values_mut() {
        process_ids.sort_unstable();
    }
    result
}

fn scan_namespace_mount_objects<F>(
    namespace_process_ids: &std::collections::HashMap<u64, Vec<u32>>,
    layout: &MountLayout,
    read_virtual: &F,
) -> (Vec<u64>, bool, bool, Vec<String>)
where
    F: Fn(u64, usize) -> Option<Vec<u8>>,
{
    let has_list_layout = layout.mount_namespace_list.is_some()
        && layout.list_head_next.is_some()
        && layout.list_head_prev.is_some()
        && (layout.mount_list.is_some()
            || layout
                .vfsmount_list
                .is_some_and(|_| layout.mount_vfsmount.is_some()));
    if has_list_layout {
        return scan_namespace_mount_list_objects(namespace_process_ids, layout, read_virtual);
    }
    let has_tree_layout = layout.mount_namespace_mounts.is_some()
        && layout.rb_root_rb_node.is_some()
        && layout.rb_node_size.is_some()
        && layout.rb_node_left.is_some()
        && layout.rb_node_right.is_some()
        && layout.mount_rb_node.is_some()
        && layout.mount_size.is_some();
    if has_tree_layout {
        return scan_namespace_mount_tree_objects(namespace_process_ids, layout, read_virtual);
    }
    (Vec::new(), false, false, Vec::new())
}

fn scan_namespace_mount_list_objects<F>(
    namespace_process_ids: &std::collections::HashMap<u64, Vec<u32>>,
    layout: &MountLayout,
    read_virtual: &F,
) -> (Vec<u64>, bool, bool, Vec<String>)
where
    F: Fn(u64, usize) -> Option<Vec<u8>>,
{
    let (Some(namespace_list_offset), Some(next_offset), Some(prev_offset)) = (
        layout.mount_namespace_list,
        layout.list_head_next,
        layout.list_head_prev,
    ) else {
        return (Vec::new(), false, false, Vec::new());
    };
    let list_size = layout.pointer_width.saturating_mul(2);
    if next_offset
        .checked_add(layout.pointer_width)
        .is_none_or(|end| end > list_size)
        || prev_offset
            .checked_add(layout.pointer_width)
            .is_none_or(|end| end > list_size)
    {
        return (
            Vec::new(),
            true,
            false,
            vec!["profile list_head.next/prev offsets exceed the two-pointer layout".into()],
        );
    }
    let (mount_list_offset, mount_object_size) =
        if let (Some(offset), Some(size)) = (layout.mount_list, layout.mount_size) {
            (offset, size)
        } else if let (Some(mount_offset), Some(list_offset), Some(mount_size)) = (
            layout.mount_vfsmount,
            layout.vfsmount_list,
            layout.mount_size,
        ) {
            let Some(offset) = mount_offset.checked_add(list_offset) else {
                return (
                    Vec::new(),
                    true,
                    false,
                    vec!["mount.vfsmount + vfsmount.mnt_list offset overflows".into()],
                );
            };
            (offset, mount_size)
        } else if let Some(offset) = layout.vfsmount_list {
            (offset, layout.vfsmount_size)
        } else {
            return (Vec::new(), false, false, Vec::new());
        };
    if mount_list_offset
        .checked_add(list_size)
        .is_none_or(|end| end > mount_object_size)
    {
        return (
            Vec::new(),
            true,
            false,
            vec!["profile mount list node exceeds its container structure".into()],
        );
    }
    if namespace_process_ids.is_empty() {
        return (
            Vec::new(),
            true,
            false,
            vec!["no active process mount namespace pointers were readable".into()],
        );
    }
    let mut namespaces = namespace_process_ids.keys().copied().collect::<Vec<_>>();
    namespaces.sort_unstable();
    let mut mounts = Vec::new();
    let mut seen_mounts = HashSet::new();
    let mut diagnostics = Vec::new();
    let mut truncated = false;
    for namespace in namespaces {
        if mounts.len() >= MAX_MOUNTS {
            truncated = true;
            break;
        }
        let Some(head_address) = namespace.checked_add(namespace_list_offset as u64) else {
            diagnostics.push(format!(
                "mount namespace 0x{namespace:x} list-head address overflows"
            ));
            continue;
        };
        let Some(head) = read_virtual(head_address, list_size) else {
            diagnostics.push(format!(
                "mount namespace 0x{namespace:x} list head is unreadable"
            ));
            continue;
        };
        let Some(mut current) = read_pointer(&head, next_offset, layout.pointer_width) else {
            diagnostics.push(format!(
                "mount namespace 0x{namespace:x} list next pointer is unreadable"
            ));
            continue;
        };
        let Some(tail) = read_pointer(&head, prev_offset, layout.pointer_width) else {
            diagnostics.push(format!(
                "mount namespace 0x{namespace:x} list prev pointer is unreadable"
            ));
            continue;
        };
        let mut previous = head_address;
        let mut visited_nodes = HashSet::new();
        while current != head_address {
            if mounts.len() >= MAX_MOUNTS {
                truncated = true;
                break;
            }
            if visited_nodes.len() >= MAX_MOUNTS {
                truncated = true;
                diagnostics.push(format!(
                    "mount namespace 0x{namespace:x} list reached the {MAX_MOUNTS} node safety bound"
                ));
                break;
            }
            if current == 0 || !visited_nodes.insert(current) {
                diagnostics.push(format!(
                    "mount namespace 0x{namespace:x} list contains a null pointer or cycle"
                ));
                break;
            }
            let Some(link) = read_virtual(current, list_size) else {
                diagnostics.push(format!(
                    "mount namespace 0x{namespace:x} list node 0x{current:x} is unreadable"
                ));
                break;
            };
            let Some(next) = read_pointer(&link, next_offset, layout.pointer_width) else {
                diagnostics.push(format!(
                    "mount namespace 0x{namespace:x} list node 0x{current:x} has no readable next pointer"
                ));
                break;
            };
            let Some(prev) = read_pointer(&link, prev_offset, layout.pointer_width) else {
                diagnostics.push(format!(
                    "mount namespace 0x{namespace:x} list node 0x{current:x} has no readable prev pointer"
                ));
                break;
            };
            if prev != previous || next == 0 {
                diagnostics.push(format!(
                    "mount namespace 0x{namespace:x} list node 0x{current:x} has inconsistent links"
                ));
                break;
            }
            let Some(object) = current.checked_sub(mount_list_offset as u64) else {
                diagnostics.push(format!(
                    "mount namespace 0x{namespace:x} list node 0x{current:x} precedes its container"
                ));
                break;
            };
            let Some(object_bytes) = read_virtual(object, mount_object_size) else {
                diagnostics.push(format!(
                    "mount object at 0x{object:x} from namespace 0x{namespace:x} is unreadable"
                ));
                break;
            };
            if let Some(namespace_offset) = layout.mount_namespace {
                let object_namespace =
                    read_pointer(&object_bytes, namespace_offset, layout.pointer_width);
                if object_namespace != Some(namespace) {
                    diagnostics.push(format!(
                        "mount object at 0x{object:x} has a different or unreadable namespace pointer"
                    ));
                    break;
                }
            }
            if seen_mounts.insert(object) {
                mounts.push(object);
            }
            let Some(next_link) = read_virtual(next, list_size) else {
                diagnostics.push(format!(
                    "mount namespace 0x{namespace:x} next list node 0x{next:x} is unreadable"
                ));
                break;
            };
            if read_pointer(&next_link, prev_offset, layout.pointer_width) != Some(current) {
                diagnostics.push(format!(
                    "mount namespace 0x{namespace:x} list backlink from 0x{next:x} is inconsistent"
                ));
                break;
            }
            previous = current;
            current = next;
        }
        if current == head_address && previous != tail {
            diagnostics.push(format!(
                "mount namespace 0x{namespace:x} list tail does not match the head backlink"
            ));
        }
    }
    (mounts, true, truncated, diagnostics)
}

fn scan_namespace_mount_tree_objects<F>(
    namespace_process_ids: &std::collections::HashMap<u64, Vec<u32>>,
    layout: &MountLayout,
    read_virtual: &F,
) -> (Vec<u64>, bool, bool, Vec<String>)
where
    F: Fn(u64, usize) -> Option<Vec<u8>>,
{
    let (
        Some(mounts_offset),
        Some(root_node_offset),
        Some(node_size),
        Some(left_offset),
        Some(right_offset),
        Some(mount_node_offset),
        Some(mount_size),
    ) = (
        layout.mount_namespace_mounts,
        layout.rb_root_rb_node,
        layout.rb_node_size,
        layout.rb_node_left,
        layout.rb_node_right,
        layout.mount_rb_node,
        layout.mount_size,
    )
    else {
        return (Vec::new(), false, false, Vec::new());
    };
    if left_offset
        .checked_add(layout.pointer_width)
        .is_none_or(|end| end > node_size)
        || right_offset
            .checked_add(layout.pointer_width)
            .is_none_or(|end| end > node_size)
        || mount_node_offset
            .checked_add(node_size)
            .is_none_or(|end| end > mount_size)
        || mounts_offset
            .checked_add(root_node_offset)
            .and_then(|offset| offset.checked_add(layout.pointer_width))
            .is_none_or(|end| layout.mount_namespace_size.is_none_or(|size| end > size))
    {
        return (
            Vec::new(),
            true,
            false,
            vec!["profile red-black mount tree fields exceed their container structures".into()],
        );
    }
    if namespace_process_ids.is_empty() {
        return (
            Vec::new(),
            true,
            false,
            vec!["no active process mount namespace pointers were readable".into()],
        );
    }
    let mut namespaces = namespace_process_ids.keys().copied().collect::<Vec<_>>();
    namespaces.sort_unstable();
    let mut mounts = Vec::new();
    let mut seen_mounts = HashSet::new();
    let mut diagnostics = Vec::new();
    let mut truncated = false;
    for namespace in namespaces {
        if mounts.len() >= MAX_MOUNTS {
            truncated = true;
            break;
        }
        let Some(root_address) = namespace
            .checked_add(mounts_offset as u64)
            .and_then(|address| address.checked_add(root_node_offset as u64))
        else {
            diagnostics.push(format!(
                "mount namespace 0x{namespace:x} RB-tree root address overflows"
            ));
            continue;
        };
        let Some(root_bytes) = read_virtual(root_address, layout.pointer_width) else {
            diagnostics.push(format!(
                "mount namespace 0x{namespace:x} RB-tree root is unreadable"
            ));
            continue;
        };
        let Some(root_node) = read_pointer(&root_bytes, 0, layout.pointer_width) else {
            diagnostics.push(format!(
                "mount namespace 0x{namespace:x} RB-tree root pointer is unreadable"
            ));
            continue;
        };
        let mut pending = Vec::new();
        let mut current = root_node;
        let mut visited_nodes = HashSet::new();
        while current >= 4096 || !pending.is_empty() {
            while current >= 4096 {
                if mounts.len() >= MAX_MOUNTS || visited_nodes.len() >= MAX_MOUNTS {
                    truncated = true;
                    break;
                }
                if !visited_nodes.insert(current) {
                    diagnostics.push(format!(
                        "mount namespace 0x{namespace:x} RB tree repeats node 0x{current:x}"
                    ));
                    break;
                }
                pending.push(current);
                let Some(node_bytes) = read_virtual(current, node_size) else {
                    diagnostics.push(format!(
                        "mount namespace 0x{namespace:x} RB node 0x{current:x} is unreadable"
                    ));
                    break;
                };
                let Some(left) = read_pointer(&node_bytes, left_offset, layout.pointer_width)
                else {
                    diagnostics.push(format!(
                        "mount namespace 0x{namespace:x} RB node 0x{current:x} has no readable left pointer"
                    ));
                    break;
                };
                current = left;
            }
            if truncated || current >= 4096 {
                break;
            }
            let Some(node_address) = pending.pop() else {
                break;
            };
            let Some(object) = node_address.checked_sub(mount_node_offset as u64) else {
                diagnostics.push(format!(
                    "mount namespace 0x{namespace:x} RB node 0x{node_address:x} precedes its mount"
                ));
                break;
            };
            let Some(object_bytes) = read_virtual(object, mount_size) else {
                diagnostics.push(format!(
                    "mount object 0x{object:x} from namespace 0x{namespace:x} is unreadable"
                ));
                break;
            };
            if let Some(namespace_offset) = layout.mount_namespace {
                if read_pointer(&object_bytes, namespace_offset, layout.pointer_width)
                    != Some(namespace)
                {
                    diagnostics.push(format!(
                        "mount object 0x{object:x} has a different or unreadable namespace pointer"
                    ));
                    break;
                }
            }
            if seen_mounts.insert(object) {
                mounts.push(object);
            }
            let Some(node_bytes) = read_virtual(node_address, node_size) else {
                diagnostics.push(format!(
                    "mount namespace 0x{namespace:x} RB node 0x{node_address:x} is unreadable"
                ));
                break;
            };
            let Some(right) = read_pointer(&node_bytes, right_offset, layout.pointer_width) else {
                diagnostics.push(format!(
                    "mount namespace 0x{namespace:x} RB node 0x{node_address:x} has no readable right pointer"
                ));
                break;
            };
            current = right;
        }
        if truncated {
            diagnostics.push(format!(
                "mount namespace 0x{namespace:x} RB tree reached the {MAX_MOUNTS} node safety bound"
            ));
            break;
        }
    }
    (mounts, true, truncated, diagnostics)
}

fn read_kernel_string<F>(read_virtual: &F, address: u64) -> Option<String>
where
    F: Fn(u64, usize) -> Option<Vec<u8>>,
{
    let bytes = read_virtual(address, MAX_STRING_BYTES)?;
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    Some(String::from_utf8_lossy(&bytes[..end]).into_owned())
}

fn read_fixed_string(bytes: &[u8], offset: usize, length: usize) -> Option<String> {
    let field = bytes.get(offset..offset.checked_add(length)?)?;
    let end = field
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(field.len());
    Some(String::from_utf8_lossy(&field[..end]).into_owned())
}

fn read_uint(bytes: &[u8], offset: usize, width: usize) -> Option<u64> {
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

fn mount_option_strings(flags: u64) -> Vec<String> {
    let mut options = vec![if flags & 0x40 != 0 { "ro" } else { "rw" }.into()];
    for (mask, name) in [
        (0x01, "nosuid"),
        (0x02, "nodev"),
        (0x04, "noexec"),
        (0x08, "noatime"),
        (0x10, "nodiratime"),
        (0x20, "relatime"),
    ] {
        if flags & mask != 0 {
            options.push(name.into());
        }
    }
    options
}

fn superblock_option_strings(flags: u64) -> Vec<String> {
    let mut options = vec![if flags & 0x01 != 0 { "ro" } else { "rw" }.into()];
    for (mask, name) in [
        (0x10, "sync"),
        (0x80, "dirsync"),
        (0x40, "mand"),
        (1 << 25, "lazytime"),
    ] {
        if flags & mask != 0 {
            options.push(name.into());
        }
    }
    options
}

fn blocked(
    slab: LinuxSlabInfoResult,
    max_results: usize,
    diagnostic: &str,
) -> LinuxMountCacheResult {
    LinuxMountCacheResult {
        extractor: "linux_mount_cache",
        status: if slab.status == "blocked" {
            "blocked"
        } else {
            "unsupported"
        },
        kernel_release: slab.kernel_release,
        profile_source: slab.profile_source,
        cache_name: None,
        mount_count: 0,
        allocated_count: 0,
        unallocated_count: 0,
        result_limit: max_results,
        truncated: slab.truncated,
        entries: Vec::new(),
        diagnostics: slab
            .diagnostics
            .into_iter()
            .chain(std::iter::once(diagnostic.to_string()))
            .collect(),
        completed_checks: slab.completed_checks,
        limitations: limitations(),
    }
}

fn limitations() -> Vec<String> {
    vec![
        "Enumerates the legacy mount or mnt_cache SLAB cache when available and supplements it with active mount namespace lists or RB trees; global SLUB cache scanning remains unsupported.".into(),
        "Mount namespace pointers are matched to active process leaders when task_struct.nsproxy and mount.mnt_ns fields are available; the mount namespace inode number and namespaces with no active process are not recovered.".into(),
        "Mount IDs, parent IDs, device/filesystem/superblock fields, flags, and paths are returned only when the exact profile exposes their layouts and the image pages are readable; image comparison with Volatility remains pending.".into(),
    ]
}
