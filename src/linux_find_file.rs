use anyhow::Result;
use serde::Serialize;
use std::collections::{HashSet, VecDeque};

use crate::image::MemoryImage;
use crate::linux_banner::extract_linux_banners;
use crate::linux_process_memory::{
    dwarf_member_offset, dwarf_member_type_name, dwarf_structure_size, infer_direct_map_base,
    isf_member_offset, isf_member_type_name, isf_structure_size, read_pointer,
};
use crate::linux_processes::{
    LinuxProcessResult, LinuxProfile, linux_symbol_address, linux_symbol_runtime_matches,
    visit_linux_profiles_with,
};

const MOUNT_HASH_BUCKETS: usize = 8_200;
const MAX_MOUNT_HASH_BUCKETS: usize = 1_048_576;
const MAX_MOUNTS: usize = 16_384;
const MAX_DENTRIES: usize = 1_000_000;
const MAX_PATH_BYTES: usize = 4096;
const MAX_NAME_BYTES: usize = 255;
const MAX_DEPTH: usize = 512;
const MAX_PROCESS_PATH_VIEWS: usize = 16;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct LinuxProcessPathView {
    pub mount_namespace_address: u64,
    pub process_root_mount_address: u64,
    pub process_ids: Vec<u32>,
    pub process_id_count: usize,
    pub process_ids_truncated: bool,
    pub process_root_path: String,
    pub path_from_process_root: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct LinuxProcessRootPath {
    mount_kernel_address: u64,
    process_ids: Vec<u32>,
    process_root_path: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxCachedFile {
    pub path: Option<String>,
    pub dentry_alias_names: Vec<String>,
    pub discovery_source: &'static str,
    pub inode_kernel_address: u64,
    pub inode_number: Option<u64>,
    pub size_bytes: Option<u64>,
    pub mode: Option<u16>,
    pub mount_kernel_address: u64,
    pub mount_namespace_addresses: Vec<u64>,
    pub namespace_process_ids: Vec<u32>,
    pub process_path_views: Vec<LinuxProcessPathView>,
    pub process_path_view_count: usize,
    pub process_path_views_truncated: bool,
    pub dentry_kernel_address: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxFindFileResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub mount_count: usize,
    pub mount_bucket_count: usize,
    pub mount_buckets_scanned: usize,
    pub mount_bucket_extent: String,
    pub visited_dentry_count: usize,
    pub visited_inode_count: usize,
    pub pathless_inode_count: usize,
    pub files: Vec<LinuxCachedFile>,
    pub total_file_count: usize,
    pub unreadable_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct FindFileLayout {
    pointer_width: usize,
    mount_size: usize,
    mount_vfsmount_offset: usize,
    mount_hash: usize,
    mount_hash_is_hlist: bool,
    mount_hash_bucket_stride: usize,
    mount_hash_next: usize,
    mount_hash_prev: Option<usize>,
    mount_hash_head_first: usize,
    mount_parent: usize,
    mount_mountpoint: usize,
    mount_root: usize,
    dentry_size: usize,
    dentry_parent: usize,
    dentry_inode: usize,
    dentry_name_len: usize,
    dentry_name: usize,
    dentry_subdirs: usize,
    dentry_child: Option<usize>,
    dentry_children: Option<usize>,
    dentry_sib: Option<usize>,
    list_next: usize,
    list_prev: usize,
    hlist_next: Option<usize>,
    inode_size: usize,
    inode_number: Option<usize>,
    inode_file_size: Option<usize>,
    inode_mode: Option<usize>,
    mount_superblock: Option<usize>,
    superblock_size: Option<usize>,
    superblock_inodes: Option<usize>,
    inode_superblock: Option<usize>,
    inode_sb_list: Option<usize>,
    inode_dentry_aliases: Option<usize>,
    dentry_alias_node: Option<usize>,
    alias_hlist_next: Option<usize>,
    alias_hlist_prev: Option<usize>,
    alias_head_first: Option<usize>,
    mount_namespace: Option<usize>,
    task_struct_size: Option<usize>,
    task_nsproxy: Option<usize>,
    nsproxy_size: Option<usize>,
    nsproxy_mount_namespace: Option<usize>,
    fs_struct_size: Option<usize>,
    task_fs: Option<usize>,
    fs_root_path: Option<usize>,
    path_size: Option<usize>,
    path_mount: Option<usize>,
    path_dentry: Option<usize>,
}

/// Enumerate cached Linux filesystem dentries and expose inode addresses for
/// follow-up page-cache inspection or recovery.
pub fn scan_linux_find_files(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    max_results: usize,
    path_filter: Option<&str>,
) -> Result<LinuxFindFileResult> {
    let max_results = max_results.clamp(1, 100_000);
    let banner_result = extract_linux_banners(image, 100)?;
    let Some(banner) = banner_result.banners.first() else {
        return Ok(blocked(
            max_results,
            None,
            None,
            "Linux kernel banner is unavailable",
        ));
    };
    let release = banner
        .banner
        .split_whitespace()
        .nth(2)
        .unwrap_or_default()
        .to_owned();
    if release.is_empty() {
        return Ok(blocked(
            max_results,
            None,
            None,
            "Linux banner has no parseable release",
        ));
    }

    let mut last = None;
    visit_linux_profiles_with(&release, &banner.banner, parse_layout, |profile, layout| {
        let mut result = scan_profile(image, tasks, &profile, &layout, max_results, path_filter);
        result.kernel_release = Some(release.clone());
        result.profile_source = Some(profile.source.clone());
        let complete = result.status == "found" || result.status == "not_found";
        last = Some(result);
        Ok(complete)
    })?;
    Ok(last.unwrap_or_else(|| {
        blocked(
            max_results,
            Some(release),
            None,
            "No exact-compatible Linux profile exposes a mount hash and dentry layout",
        )
    }))
}

fn blocked(
    result_limit: usize,
    kernel_release: Option<String>,
    profile_source: Option<String>,
    diagnostic: &str,
) -> LinuxFindFileResult {
    LinuxFindFileResult {
        extractor: "linux_find_file",
        status: "blocked",
        kernel_release,
        profile_source,
        mount_count: 0,
        mount_bucket_count: 0,
        mount_buckets_scanned: 0,
        mount_bucket_extent: "unknown".into(),
        visited_dentry_count: 0,
        visited_inode_count: 0,
        pathless_inode_count: 0,
        files: Vec::new(),
        total_file_count: 0,
        unreadable_count: 0,
        result_limit,
        truncated: false,
        diagnostics: vec![diagnostic.to_string()],
        completed_checks: Vec::new(),
        limitations: limitations(),
    }
}

fn limitations() -> Vec<&'static str> {
    vec![
        "Filesystem traversal walks resident mounted dentry trees and, when exact profile fields exist, each mounted superblock's inode list and inode-to-dentry alias lists. Alias names are not promoted to full paths unless the dentry is reachable from a mounted root; files whose inode and dentry have both left these kernel structures are not discoverable through this view.",
        "Mount hash chains and bucket strides first follow profile-described list_head or hlist_node layouts. When that strategy produces invalid buckets, MAE retries the alternate chain layout and selects it only when reciprocal-link and mount-field validation yields more mounts without increasing invalid buckets, or the same mount count with fewer invalid buckets. Exact bucket counts use m_hash_mask when available; otherwise traversal uses a bounded 8,200-bucket fallback and keeps the extent uncertainty visible.",
        "Identical path/inode results are collapsed across repeated mount views while retaining exact mount-namespace pointers and process IDs when task_struct.nsproxy and mount.mnt_ns are described. When profile fields and process pointers resolve, process_path_views derive chroot-relative paths from task_struct.fs_struct.root; these paths do not prove that the process had the file open or account for all bind-mount and permission effects.",
    ]
}

fn parse_layout(profile: &LinuxProfile) -> Option<FindFileLayout> {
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
    let pointer_width =
        crate::linux_processes::parse_task_layout_from_profile(profile)?.pointer_width;
    if !matches!(pointer_width, 4 | 8) || linux_symbol_address(profile, "mount_hashtable").is_none()
    {
        return None;
    }
    let qstr = get("dentry", "d_name")?;
    let qstr_len = get("qstr", "len")?;
    let qstr_name = get("qstr", "name")?;
    let mount_layout =
        if let (Some(mount_size), Some(hash), Some(parent), Some(mountpoint), Some(mnt)) = (
            size("mount"),
            get("mount", "mnt_hash"),
            get("mount", "mnt_parent"),
            get("mount", "mnt_mountpoint"),
            get("mount", "mnt"),
        ) {
            Some((mount_size, hash, parent, mountpoint, mnt))
        } else {
            None
        };
    let mount_layout = mount_layout.or_else(|| {
        Some((
            size("vfsmount")?,
            get("vfsmount", "mnt_hash")?,
            get("vfsmount", "mnt_parent")?,
            get("vfsmount", "mnt_mountpoint")?,
            0,
        ))
    })?;
    let (mount_size, mount_hash, mount_parent, mount_mountpoint, vfsmount_offset) = mount_layout;
    let mount_hash_type = profile
        .isf
        .as_ref()
        .and_then(|isf| isf_member_type_name(isf, "mount", "mnt_hash"))
        .or_else(|| dwarf_member_type_name(&profile.dwarf, "mount", "mnt_hash"));
    let mount_hash_is_hlist = mount_hash_type.as_deref() == Some("hlist_node");
    let (mount_hash_next, mount_hash_prev, mount_hash_bucket_stride, mount_hash_head_first) =
        if mount_hash_is_hlist {
            (
                get("hlist_node", "next")?,
                Some(get("hlist_node", "pprev")?),
                pointer_width,
                get("hlist_head", "first").unwrap_or(0),
            )
        } else {
            (
                get("list_head", "next")?,
                Some(get("list_head", "prev")?),
                pointer_width.checked_mul(2)?,
                0,
            )
        };
    let mount_root = vfsmount_offset.checked_add(get("vfsmount", "mnt_root")?)?;
    let mount_superblock = vfsmount_offset.checked_add(get("vfsmount", "mnt_sb")?);
    let subdirs = get("dentry", "d_subdirs");
    let children = get("dentry", "d_children");
    let child = get("dentry", "d_child");
    let sib = get("dentry", "d_sib");
    if subdirs.is_none() && children.is_none() {
        return None;
    }
    Some(FindFileLayout {
        pointer_width,
        mount_size,
        mount_vfsmount_offset: vfsmount_offset,
        mount_hash,
        mount_hash_is_hlist,
        mount_hash_bucket_stride,
        mount_hash_next,
        mount_hash_prev,
        mount_hash_head_first,
        mount_parent,
        mount_mountpoint,
        mount_root,
        dentry_size: size("dentry")?,
        dentry_parent: get("dentry", "d_parent")?,
        dentry_inode: get("dentry", "d_inode")?,
        dentry_name_len: qstr.checked_add(qstr_len)?,
        dentry_name: qstr.checked_add(qstr_name)?,
        dentry_subdirs: subdirs.unwrap_or(0),
        dentry_child: child,
        dentry_children: children,
        dentry_sib: sib,
        list_next: get("list_head", "next")?,
        list_prev: get("list_head", "prev")?,
        hlist_next: get("hlist_node", "next"),
        inode_size: size("inode")?,
        inode_number: get("inode", "i_ino"),
        inode_file_size: get("inode", "i_size"),
        inode_mode: get("inode", "i_mode"),
        mount_superblock,
        superblock_size: size("super_block"),
        superblock_inodes: get("super_block", "s_inodes"),
        inode_superblock: get("inode", "i_sb"),
        inode_sb_list: get("inode", "i_sb_list"),
        inode_dentry_aliases: get("inode", "i_dentry"),
        dentry_alias_node: get("dentry", "d_alias"),
        alias_hlist_next: get("hlist_node", "next"),
        alias_hlist_prev: get("hlist_node", "pprev"),
        alias_head_first: get("hlist_head", "first"),
        mount_namespace: get("mount", "mnt_ns"),
        task_struct_size: size("task_struct"),
        task_nsproxy: get("task_struct", "nsproxy"),
        nsproxy_size: size("nsproxy"),
        nsproxy_mount_namespace: get("nsproxy", "mnt_ns"),
        fs_struct_size: size("fs_struct"),
        task_fs: get("task_struct", "fs"),
        fs_root_path: get("fs_struct", "root"),
        path_size: size("path"),
        path_mount: get("path", "mnt"),
        path_dentry: get("path", "dentry"),
    })
}

fn scan_profile(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    profile: &LinuxProfile,
    layout: &FindFileLayout,
    result_limit: usize,
    path_filter: Option<&str>,
) -> LinuxFindFileResult {
    let mut result = blocked(
        result_limit,
        tasks.kernel_release.clone(),
        Some(profile.source.clone()),
        "filesystem traversal has not completed",
    );
    let mut roots = tasks
        .tasks
        .iter()
        .filter(|task| {
            task.pid == 0
                && task.tgid == 0
                && if layout.pointer_width == 8 {
                    task.comm == "swapper/0"
                } else {
                    task.comm.starts_with("swapper")
                }
        })
        .collect::<Vec<_>>();
    roots.sort_by_key(|task| task.validation != "structure_validated");
    let Some(root_task) = roots.first().copied() else {
        result.completed_checks = vec!["Validated PID 0 task is unavailable".into()];
        return result;
    };
    let Some(direct_map_base) = infer_direct_map_base(&tasks.tasks) else {
        result.completed_checks = vec!["Kernel direct-map base could not be inferred".into()];
        return result;
    };
    let (Some(init_symbol), Some(init_physical)) = (
        linux_symbol_address(profile, "init_task"),
        root_task.physical_address,
    ) else {
        result.completed_checks =
            vec!["Exact init_task symbol or PID 0 physical address is unavailable".into()];
        return result;
    };
    if !root_task
        .kernel_virtual_address
        .is_some_and(|address| linux_symbol_runtime_matches(init_symbol, address))
        && !(roots.len() == 1 && root_task.validation == "structure_validated")
    {
        result.completed_checks =
            vec!["PID 0 symbol anchor is ambiguous or not profile-validated".into()];
        return result;
    }
    let symbol_physical = |symbol: u64| -> Option<u64> {
        if symbol >= init_symbol {
            init_physical.checked_add(symbol - init_symbol)
        } else {
            init_physical.checked_sub(init_symbol - symbol)
        }
    };
    let Some(table_symbol) = linux_symbol_address(profile, "mount_hashtable") else {
        result.completed_checks = vec!["Exact profile lacks mount_hashtable".into()];
        return result;
    };
    let inode_lists_supported = layout.mount_superblock.is_some()
        && layout.superblock_size.is_some()
        && layout.superblock_inodes.is_some()
        && layout.inode_superblock.is_some()
        && layout.inode_sb_list.is_some();
    let dentry_result_limit = if path_filter.is_none() && inode_lists_supported {
        (result_limit.saturating_mul(3) / 4).max(1)
    } else {
        result_limit
    };
    let pathless_result_limit = result_limit.saturating_sub(dentry_result_limit);
    let Some(table_virtual) =
        symbol_physical(table_symbol).and_then(|p| p.checked_add(direct_map_base))
    else {
        result.completed_checks = vec!["mount_hashtable runtime address cannot be resolved".into()];
        return result;
    };
    let read_virtual = |address: u64, length: usize| -> Option<Vec<u8>> {
        let physical = address.checked_sub(direct_map_base)?;
        image.read_physical_range(physical, length).ok()
    };
    let namespace_process_ids = linux_mount_namespace_process_ids(tasks, layout, &read_virtual);
    let Some(table_base) = read_virtual(table_virtual, layout.pointer_width)
        .and_then(|bytes| read_pointer(&bytes, 0, layout.pointer_width))
        .filter(|address| *address != 0)
    else {
        result.completed_checks = vec!["mount_hashtable pointer is null or unreadable".into()];
        return result;
    };

    let (bucket_count, bucket_extent) = linux_symbol_address(profile, "m_hash_mask")
        .and_then(symbol_physical)
        .and_then(|physical| physical.checked_add(direct_map_base))
        .and_then(|address| read_virtual(address, 4))
        .and_then(|bytes| read_u32(&bytes, 0))
        .and_then(|mask| {
            let count = usize::try_from(mask).ok()?.checked_add(1)?;
            (count.is_power_of_two() && count <= MAX_MOUNT_HASH_BUCKETS)
                .then_some((count, "exact profile m_hash_mask".to_string()))
        })
        .unwrap_or((
            MOUNT_HASH_BUCKETS,
            format!("fallback bound of {MOUNT_HASH_BUCKETS} buckets; exact extent unavailable"),
        ));
    result.mount_bucket_count = bucket_count;
    result.mount_bucket_extent = bucket_extent.clone();

    let (mut mounts, mut buckets_scanned, mut unreadable, mut diagnostics, mut scan_extent) =
        scan_mount_table(
            table_base,
            bucket_count,
            &read_virtual,
            layout,
            &bucket_extent,
        );
    if unreadable > 0 {
        let mut alternate = layout.clone();
        alternate.mount_hash_is_hlist = !layout.mount_hash_is_hlist;
        alternate.mount_hash_bucket_stride = if alternate.mount_hash_is_hlist {
            layout.pointer_width
        } else {
            layout.pointer_width * 2
        };
        let (
            alternate_mounts,
            alternate_scanned,
            alternate_unreadable,
            alternate_diagnostics,
            alternate_extent,
        ) = scan_mount_table(
            table_base,
            bucket_count,
            &read_virtual,
            &alternate,
            &bucket_extent,
        );
        if (alternate_mounts.len() > mounts.len() && alternate_unreadable <= unreadable)
            || (alternate_mounts.len() == mounts.len() && alternate_unreadable < unreadable)
        {
            let primary_mount_count = mounts.len();
            let primary_unreadable = unreadable;
            mounts = alternate_mounts;
            buckets_scanned = alternate_scanned;
            unreadable = alternate_unreadable;
            diagnostics = alternate_diagnostics;
            scan_extent = alternate_extent;
            diagnostics.insert(
                0,
                format!(
                    "selected alternate {} mount-hash layout: it validated {} mounts and had {} invalid buckets, compared with {} mounts and {} invalid buckets for the profile-described layout",
                    if alternate.mount_hash_is_hlist { "hlist" } else { "list_head" },
                    mounts.len(),
                    unreadable,
                    primary_mount_count,
                    primary_unreadable,
                ),
            );
        }
    }
    let hash_mount_count = mounts.len();
    let mut mount_set = mounts.iter().copied().collect::<HashSet<_>>();
    result.mount_count = mounts.len();
    result.mount_buckets_scanned = buckets_scanned;
    result.mount_bucket_extent = scan_extent.clone();
    if mounts.is_empty() {
        result.unreadable_count = unreadable;
        result.diagnostics = diagnostics;
        result.completed_checks = vec![format!(
            "Scanned {buckets_scanned} of {bucket_count} mount hash buckets ({scan_extent}); no validated mounts were recovered"
        )];
        result.status = if unreadable > 0 {
            "incomplete"
        } else {
            "not_found"
        };
        return result;
    }

    let mut prefixes = std::collections::HashMap::new();
    for mount in &mounts {
        if let Some(prefix) = mount_prefix(
            *mount,
            &read_virtual,
            layout,
            &mut prefixes,
            &mut HashSet::new(),
        ) {
            prefixes.insert(*mount, prefix);
        } else {
            unreadable += 1;
        }
    }
    let process_root_paths = linux_process_root_paths(tasks, layout, &read_virtual, &mut prefixes);
    for root in process_root_paths.values().flatten() {
        if mount_set.insert(root.mount_kernel_address) {
            mounts.push(root.mount_kernel_address);
        }
    }
    let process_root_mount_count = mounts.len().saturating_sub(hash_mount_count);
    result.mount_count = mounts.len();
    let mut superblock_namespaces = std::collections::HashMap::<u64, Vec<u64>>::new();
    if let (Some(superblock_offset), Some(namespace_offset)) =
        (layout.mount_superblock, layout.mount_namespace)
    {
        for mount in &mounts {
            let Some(mount_bytes) = read_virtual(*mount, layout.mount_size) else {
                continue;
            };
            let Some(superblock) =
                read_pointer(&mount_bytes, superblock_offset, layout.pointer_width)
                    .filter(|address| *address != 0)
            else {
                continue;
            };
            let Some(namespace) =
                read_pointer(&mount_bytes, namespace_offset, layout.pointer_width)
                    .filter(|address| *address != 0)
            else {
                continue;
            };
            insert_sorted_unique(
                superblock_namespaces.entry(superblock).or_default(),
                namespace,
            );
        }
    }
    let mut files = Vec::new();
    let mut file_identities = HashSet::new();
    let mut file_indices = std::collections::HashMap::new();
    let mut known_path_inode_addresses = HashSet::new();
    let mut visited_count = 0usize;
    let mut total_files = 0usize;
    let mut truncated = false;
    let mut seen_mount_views = HashSet::new();
    for mount in &mounts {
        if truncated {
            break;
        }
        let Some(mount_bytes) = read_virtual(*mount, layout.mount_size) else {
            unreadable += 1;
            continue;
        };
        let Some(root) =
            read_pointer(&mount_bytes, layout.mount_root, layout.pointer_width).filter(|p| *p != 0)
        else {
            unreadable += 1;
            continue;
        };
        let Some(prefix) = prefixes.get(mount).cloned() else {
            continue;
        };
        if !seen_mount_views.insert((root, prefix.clone())) {
            continue;
        }
        let mut queue = VecDeque::from([(root, prefix, 0usize)]);
        let mut mount_dentries = HashSet::new();
        while let Some((dentry_address, path, depth)) = queue.pop_front() {
            if !mount_dentries.insert(dentry_address) {
                continue;
            }
            visited_count += 1;
            if visited_count > MAX_DENTRIES {
                truncated = true;
                break;
            }
            let Some(dentry) = read_virtual(dentry_address, layout.dentry_size) else {
                unreadable += 1;
                continue;
            };
            let inode_address =
                read_pointer(&dentry, layout.dentry_inode, layout.pointer_width).unwrap_or(0);
            if inode_address != 0 {
                if let Some(inode) = read_virtual(inode_address, layout.inode_size) {
                    let inode_number = layout
                        .inode_number
                        .and_then(|offset| read_pointer(&inode, offset, layout.pointer_width));
                    let size_bytes = layout
                        .inode_file_size
                        .and_then(|offset| read_pointer(&inode, offset, 8));
                    let mode = layout.inode_mode.and_then(|offset| {
                        inode
                            .get(offset..offset + 2)
                            .and_then(|bytes| Some(u16::from_le_bytes(bytes.try_into().ok()?)))
                    });
                    if inode_number.is_none_or(|number| number > 100_000_000_000) {
                        unreadable += 1;
                    } else {
                        if path_filter.is_none_or(|filter| path == filter) {
                            known_path_inode_addresses.insert(inode_address);
                            let identity = (path.clone(), inode_address);
                            let mount_namespace = layout
                                .mount_namespace
                                .and_then(|offset| {
                                    read_pointer(&mount_bytes, offset, layout.pointer_width)
                                })
                                .filter(|address| *address != 0);
                            let process_namespaces =
                                mount_namespace.into_iter().collect::<Vec<_>>();
                            let (
                                process_path_views,
                                process_path_view_count,
                                process_path_views_truncated,
                            ) = process_path_views_for_file(
                                &path,
                                &process_namespaces,
                                &process_root_paths,
                            );
                            if file_identities.insert(identity.clone()) {
                                total_files += 1;
                                if files.len() < dentry_result_limit {
                                    files.push(LinuxCachedFile {
                                        path: Some(path.clone()),
                                        dentry_alias_names: Vec::new(),
                                        discovery_source: "dentry_tree",
                                        inode_kernel_address: inode_address,
                                        inode_number,
                                        size_bytes,
                                        mode,
                                        mount_kernel_address: *mount,
                                        mount_namespace_addresses: mount_namespace
                                            .into_iter()
                                            .collect(),
                                        namespace_process_ids: mount_namespace
                                            .and_then(|address| namespace_process_ids.get(&address))
                                            .cloned()
                                            .unwrap_or_default(),
                                        process_path_views,
                                        process_path_view_count,
                                        process_path_views_truncated,
                                        dentry_kernel_address: Some(dentry_address),
                                    });
                                    file_indices.insert(identity, files.len() - 1);
                                }
                            } else if let Some(index) = file_indices.get(&identity).copied()
                                && let Some(namespace) = mount_namespace
                            {
                                insert_sorted_unique(
                                    &mut files[index].mount_namespace_addresses,
                                    namespace,
                                );
                                if let Some(process_ids) = namespace_process_ids.get(&namespace) {
                                    for pid in process_ids {
                                        insert_sorted_unique(
                                            &mut files[index].namespace_process_ids,
                                            *pid,
                                        );
                                    }
                                }
                                let (views, _, truncated) = process_path_views_for_file(
                                    &path,
                                    &[namespace],
                                    &process_root_paths,
                                );
                                let file = &mut files[index];
                                merge_process_path_views(
                                    &mut file.process_path_views,
                                    &mut file.process_path_view_count,
                                    &mut file.process_path_views_truncated,
                                    views,
                                    truncated,
                                );
                            }
                        }
                    }
                } else {
                    unreadable += 1;
                }
            }
            if depth >= MAX_DEPTH {
                unreadable += 1;
                continue;
            }
            let children = match dentry_children(dentry_address, &dentry, &read_virtual, layout) {
                Ok(children) => children,
                Err(()) => {
                    unreadable += 1;
                    continue;
                }
            };
            let is_directory = layout
                .inode_mode
                .and_then(|offset| dentry_inode_mode(inode_address, offset, layout, &read_virtual))
                .is_some_and(|mode| mode & 0xf000 == 0x4000);
            if !is_directory {
                continue;
            }
            for child in children {
                let Some(child_bytes) = read_virtual(child, layout.dentry_size) else {
                    unreadable += 1;
                    continue;
                };
                if read_pointer(&child_bytes, layout.dentry_parent, layout.pointer_width)
                    != Some(dentry_address)
                {
                    unreadable += 1;
                    continue;
                }
                let Some(name) = dentry_name(&child_bytes, &read_virtual, layout) else {
                    unreadable += 1;
                    continue;
                };
                let child_path = if path == "/" {
                    format!("/{name}")
                } else {
                    format!("{}/{name}", path.trim_end_matches('/'))
                };
                if child_path.len() > MAX_PATH_BYTES {
                    unreadable += 1;
                    continue;
                }
                queue.push_back((child, child_path, depth + 1));
            }
        }
    }
    let mut visited_inode_count = 0usize;
    let mut pathless_inode_count = 0usize;
    if path_filter.is_none() {
        if let (
            Some(mount_superblock),
            Some(superblock_size),
            Some(superblock_inodes),
            Some(inode_superblock),
            Some(inode_sb_list),
        ) = (
            layout.mount_superblock,
            layout.superblock_size,
            layout.superblock_inodes,
            layout.inode_superblock,
            layout.inode_sb_list,
        ) {
            let mut visited_superblocks = HashSet::new();
            let mut inode_list_complete = true;
            for mount in &mounts {
                if truncated {
                    break;
                }
                let Some(mount_bytes) = read_virtual(*mount, layout.mount_size) else {
                    inode_list_complete = false;
                    unreadable += 1;
                    continue;
                };
                let Some(superblock) =
                    read_pointer(&mount_bytes, mount_superblock, layout.pointer_width)
                        .filter(|address| *address != 0)
                else {
                    inode_list_complete = false;
                    unreadable += 1;
                    continue;
                };
                if !visited_superblocks.insert(superblock) {
                    continue;
                }
                let Some(sb_bytes) = read_virtual(superblock, superblock_size) else {
                    inode_list_complete = false;
                    unreadable += 1;
                    continue;
                };
                let head = superblock.saturating_add(superblock_inodes as u64);
                let Some((mut node, tail)) = list_head_links(
                    superblock,
                    &sb_bytes,
                    superblock_inodes,
                    &read_virtual,
                    layout.pointer_width,
                    layout.list_next,
                    layout.list_prev,
                ) else {
                    inode_list_complete = false;
                    unreadable += 1;
                    continue;
                };
                let mut previous = head;
                let mut seen_nodes = HashSet::new();
                while node != head {
                    if visited_inode_count >= MAX_DENTRIES || !seen_nodes.insert(node) {
                        inode_list_complete = false;
                        truncated = visited_inode_count >= MAX_DENTRIES;
                        unreadable += 1;
                        break;
                    }
                    let Some(inode_address) = node.checked_sub(inode_sb_list as u64) else {
                        inode_list_complete = false;
                        unreadable += 1;
                        break;
                    };
                    let Some(link) = read_virtual(node, layout.pointer_width * 2) else {
                        inode_list_complete = false;
                        unreadable += 1;
                        break;
                    };
                    let Some(next) = read_pointer(&link, 0, layout.pointer_width) else {
                        inode_list_complete = false;
                        unreadable += 1;
                        break;
                    };
                    let Some(back) =
                        read_pointer(&link, layout.pointer_width, layout.pointer_width)
                    else {
                        inode_list_complete = false;
                        unreadable += 1;
                        break;
                    };
                    let next_back = next
                        .checked_add(layout.list_prev as u64)
                        .and_then(|address| read_virtual(address, layout.pointer_width))
                        .and_then(|bytes| read_pointer(&bytes, 0, layout.pointer_width));
                    let back_next = back
                        .checked_add(layout.list_next as u64)
                        .and_then(|address| read_virtual(address, layout.pointer_width))
                        .and_then(|bytes| read_pointer(&bytes, 0, layout.pointer_width));
                    if back != previous || next_back != Some(node) || back_next != Some(node) {
                        inode_list_complete = false;
                        unreadable += 1;
                        break;
                    }
                    let Some(inode) = read_virtual(inode_address, layout.inode_size) else {
                        inode_list_complete = false;
                        unreadable += 1;
                        break;
                    };
                    if read_pointer(&inode, inode_superblock, layout.pointer_width)
                        != Some(superblock)
                    {
                        inode_list_complete = false;
                        unreadable += 1;
                        break;
                    }
                    visited_inode_count += 1;
                    if !known_path_inode_addresses.contains(&inode_address) {
                        let inode_number = layout
                            .inode_number
                            .and_then(|offset| read_pointer(&inode, offset, layout.pointer_width));
                        if inode_number.is_some_and(|number| number <= 100_000_000_000) {
                            pathless_inode_count += 1;
                            total_files += 1;
                            if files.len() < result_limit
                                && pathless_inode_count <= pathless_result_limit
                            {
                                let aliases = match (
                                    layout.inode_dentry_aliases,
                                    layout.dentry_alias_node,
                                    layout.alias_hlist_next,
                                    layout.alias_hlist_prev,
                                    layout.alias_head_first,
                                ) {
                                    (Some(_), Some(_), Some(_), Some(_), Some(_)) => {
                                        match inode_dentry_alias_names(
                                            inode_address,
                                            &inode,
                                            layout,
                                            &read_virtual,
                                        ) {
                                            Some(names) => names,
                                            None => {
                                                unreadable += 1;
                                                Vec::new()
                                            }
                                        }
                                    }
                                    _ => Vec::new(),
                                };
                                let mount_namespace = layout
                                    .mount_namespace
                                    .and_then(|offset| {
                                        read_pointer(&mount_bytes, offset, layout.pointer_width)
                                    })
                                    .filter(|address| *address != 0);
                                let mount_namespaces = superblock_namespaces
                                    .get(&superblock)
                                    .cloned()
                                    .unwrap_or_else(|| mount_namespace.into_iter().collect());
                                let namespace_process_ids_for_inode = mount_namespaces
                                    .iter()
                                    .flat_map(|address| {
                                        namespace_process_ids
                                            .get(address)
                                            .into_iter()
                                            .flatten()
                                            .copied()
                                    })
                                    .collect::<std::collections::BTreeSet<_>>()
                                    .into_iter()
                                    .collect();
                                files.push(LinuxCachedFile {
                                    path: None,
                                    dentry_alias_names: aliases,
                                    discovery_source: "superblock_inode_list",
                                    inode_kernel_address: inode_address,
                                    inode_number,
                                    size_bytes: layout
                                        .inode_file_size
                                        .and_then(|offset| read_pointer(&inode, offset, 8)),
                                    mode: layout.inode_mode.and_then(|offset| {
                                        inode.get(offset..offset + 2).and_then(|bytes| {
                                            Some(u16::from_le_bytes(bytes.try_into().ok()?))
                                        })
                                    }),
                                    mount_kernel_address: *mount,
                                    mount_namespace_addresses: mount_namespaces,
                                    namespace_process_ids: namespace_process_ids_for_inode,
                                    process_path_views: Vec::new(),
                                    process_path_view_count: 0,
                                    process_path_views_truncated: false,
                                    dentry_kernel_address: None,
                                });
                            }
                        } else {
                            unreadable += 1;
                        }
                    }
                    previous = node;
                    node = next;
                }
                if previous != tail {
                    inode_list_complete = false;
                    unreadable += 1;
                }
            }
            if !inode_list_complete {
                diagnostics.push("one or more mounted superblock inode lists were partial".into());
            }
        } else {
            diagnostics.push(
                "exact profile lacks superblock/inode list fields; only dentry-linked paths were enumerated".into(),
            );
        }
    }
    files.sort_by(|a, b| {
        a.path
            .is_none()
            .cmp(&b.path.is_none())
            .then(a.path.cmp(&b.path))
            .then(a.inode_kernel_address.cmp(&b.inode_kernel_address))
    });
    result.visited_dentry_count = visited_count;
    result.visited_inode_count = visited_inode_count;
    result.pathless_inode_count = pathless_inode_count;
    result.files = files;
    result.total_file_count = total_files;
    result.unreadable_count = unreadable;
    result.truncated = truncated || total_files > result_limit;
    result.diagnostics = diagnostics;
    result.completed_checks = vec![
        format!("Validated {} mount objects across {buckets_scanned} of {bucket_count} candidate buckets ({bucket_extent}); {process_root_mount_count} additional process-root mounts were validated outside the hash table", result.mount_count),
        format!("Visited {visited_count} dentries rooted at mounted filesystems; recovered {} paths and {pathless_inode_count} additional pathless inodes", total_files.saturating_sub(pathless_inode_count)),
        format!("Validated {visited_inode_count} mounted-superblock inode-list entries; {pathless_inode_count} additional inodes have no resident dentry path"),
        "Returned inode kernel addresses for direct follow-up through linux-page-cache or linux-export-cached-file".into(),
    ];
    result.status = if result.unreadable_count > 0
        || result.truncated
        || !bucket_extent.starts_with("exact profile")
        || (path_filter.is_none() && !inode_lists_supported)
    {
        "incomplete"
    } else if result.total_file_count > 0 {
        "found"
    } else {
        "not_found"
    };
    result
}

fn inode_dentry_alias_names<F>(
    inode_address: u64,
    inode: &[u8],
    layout: &FindFileLayout,
    read_virtual: &F,
) -> Option<Vec<String>>
where
    F: Fn(u64, usize) -> Option<Vec<u8>>,
{
    let inode_aliases = layout.inode_dentry_aliases?;
    let dentry_alias = layout.dentry_alias_node?;
    let next_offset = layout.alias_hlist_next?;
    let prev_offset = layout.alias_hlist_prev?;
    let head_first = layout.alias_head_first?;
    let head = inode_address.checked_add(inode_aliases as u64)?;
    let mut node = read_pointer(inode, inode_aliases, layout.pointer_width)?;
    let mut expected_prev = head.checked_add(head_first as u64)?;
    let mut seen = HashSet::new();
    let mut names = Vec::new();
    while node != 0 {
        if !seen.insert(node) || seen.len() > MAX_DENTRIES {
            return None;
        }
        let dentry_address = node.checked_sub(dentry_alias as u64)?;
        let dentry = read_virtual(dentry_address, layout.dentry_size)?;
        if read_pointer(&dentry, layout.dentry_inode, layout.pointer_width)? != inode_address {
            return None;
        }
        let link = read_virtual(node, layout.pointer_width.checked_mul(2)?)?;
        let next = read_pointer(&link, next_offset, layout.pointer_width)?;
        let prev = read_pointer(&link, prev_offset, layout.pointer_width)?;
        if prev != expected_prev {
            return None;
        }
        if next != 0 {
            let next_prev_address = next.checked_add(prev_offset as u64)?;
            let next_prev = read_virtual(next_prev_address, layout.pointer_width)?;
            if read_pointer(&next_prev, 0, layout.pointer_width)? != node {
                return None;
            }
        }
        let name = dentry_name(&dentry, read_virtual, layout)?;
        if !name.is_empty() && !names.contains(&name) {
            names.push(name);
        }
        expected_prev = node.checked_add(next_offset as u64)?;
        node = next;
    }
    Some(names)
}

fn linux_mount_namespace_process_ids<F>(
    tasks: &LinuxProcessResult,
    layout: &FindFileLayout,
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
    for task in tasks
        .tasks
        .iter()
        .filter(|task| task.pid == task.tgid && task.pid != 0)
    {
        let Some(task_address) = task.kernel_virtual_address else {
            continue;
        };
        let Some(task_bytes) = read_virtual(task_address, task_size) else {
            continue;
        };
        let Some(nsproxy_address) =
            read_pointer(&task_bytes, task_nsproxy, layout.pointer_width).filter(|p| *p != 0)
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
        .filter(|p| *p != 0) else {
            continue;
        };
        insert_sorted_unique(result.entry(namespace).or_default(), task.pid);
    }
    result
}

fn linux_process_root_paths<F>(
    tasks: &LinuxProcessResult,
    layout: &FindFileLayout,
    read_virtual: &F,
    prefixes: &mut std::collections::HashMap<u64, String>,
) -> std::collections::HashMap<u64, Vec<LinuxProcessRootPath>>
where
    F: Fn(u64, usize) -> Option<Vec<u8>>,
{
    let mut grouped = std::collections::HashMap::<(u64, u64, String), Vec<u32>>::new();
    let (
        Some(task_size),
        Some(task_fs),
        Some(fs_size),
        Some(fs_root),
        Some(path_size),
        Some(path_mount),
        Some(path_dentry),
        Some(namespace_offset),
    ) = (
        layout.task_struct_size,
        layout.task_fs,
        layout.fs_struct_size,
        layout.fs_root_path,
        layout.path_size,
        layout.path_mount,
        layout.path_dentry,
        layout.mount_namespace,
    )
    else {
        return std::collections::HashMap::new();
    };
    let Some(path_end) = fs_root.checked_add(path_size) else {
        return std::collections::HashMap::new();
    };
    if path_end > fs_size {
        return std::collections::HashMap::new();
    }
    for task in tasks
        .tasks
        .iter()
        .filter(|task| task.pid == task.tgid && task.pid != 0)
    {
        let Some(task_address) = task.kernel_virtual_address else {
            continue;
        };
        let Some(task_bytes) = read_virtual(task_address, task_size) else {
            continue;
        };
        let Some(fs_address) =
            read_pointer(&task_bytes, task_fs, layout.pointer_width).filter(|p| *p != 0)
        else {
            continue;
        };
        let Some(fs_bytes) = read_virtual(fs_address, fs_size) else {
            continue;
        };
        let Some(root_path) = fs_bytes.get(fs_root..path_end) else {
            continue;
        };
        let Some(vfsmount_address) =
            read_pointer(root_path, path_mount, layout.pointer_width).filter(|p| *p != 0)
        else {
            continue;
        };
        let Some(root_dentry) =
            read_pointer(root_path, path_dentry, layout.pointer_width).filter(|p| *p != 0)
        else {
            continue;
        };
        let Some(mount_address) = vfsmount_address.checked_sub(layout.mount_vfsmount_offset as u64)
        else {
            continue;
        };
        let Some(mount_bytes) = read_virtual(mount_address, layout.mount_size) else {
            continue;
        };
        let Some(mount_parent) =
            read_pointer(&mount_bytes, layout.mount_parent, layout.pointer_width)
                .filter(|p| *p != 0)
        else {
            continue;
        };
        let Some(namespace) =
            read_pointer(&mount_bytes, namespace_offset, layout.pointer_width).filter(|p| *p != 0)
        else {
            continue;
        };
        let Some(mount_root) =
            read_pointer(&mount_bytes, layout.mount_root, layout.pointer_width).filter(|p| *p != 0)
        else {
            continue;
        };
        if mount_parent != mount_address && read_virtual(mount_parent, layout.mount_size).is_none()
        {
            continue;
        }
        let Some(mount_path) = mount_prefix(
            mount_address,
            read_virtual,
            layout,
            prefixes,
            &mut HashSet::new(),
        ) else {
            continue;
        };
        let Some(relative_root) =
            dentry_relative_path(root_dentry, mount_root, read_virtual, layout)
        else {
            continue;
        };
        let process_root_path = join_namespace_path(&mount_path, &relative_root);
        insert_sorted_unique(
            grouped
                .entry((namespace, mount_address, process_root_path))
                .or_default(),
            task.pid,
        );
    }

    let mut result = std::collections::HashMap::<u64, Vec<LinuxProcessRootPath>>::new();
    for ((namespace, mount_kernel_address, process_root_path), process_ids) in grouped {
        result
            .entry(namespace)
            .or_default()
            .push(LinuxProcessRootPath {
                mount_kernel_address,
                process_ids,
                process_root_path,
            });
    }
    for roots in result.values_mut() {
        roots.sort_by(|left, right| left.process_root_path.cmp(&right.process_root_path));
    }
    result
}

fn process_path_views_for_file(
    path: &str,
    namespaces: &[u64],
    process_roots: &std::collections::HashMap<u64, Vec<LinuxProcessRootPath>>,
) -> (Vec<LinuxProcessPathView>, usize, bool) {
    let mut views = Vec::new();
    let mut total = 0usize;
    for namespace in namespaces {
        let Some(roots) = process_roots.get(namespace) else {
            continue;
        };
        for root in roots {
            if root.process_root_path == "/" {
                continue;
            }
            total += 1;
            if views.len() >= MAX_PROCESS_PATH_VIEWS {
                continue;
            }
            let path_from_process_root =
                path_from_chroot_root(path, &root.process_root_path).map(str::to_string);
            let process_id_count = root.process_ids.len();
            views.push(LinuxProcessPathView {
                mount_namespace_address: *namespace,
                process_root_mount_address: root.mount_kernel_address,
                process_ids: root.process_ids.iter().copied().take(32).collect(),
                process_id_count,
                process_ids_truncated: process_id_count > 32,
                process_root_path: root.process_root_path.clone(),
                path_from_process_root,
            });
        }
    }
    let count = views.len();
    (views, count, total > MAX_PROCESS_PATH_VIEWS)
}

fn path_from_chroot_root<'a>(path: &'a str, root: &str) -> Option<&'a str> {
    let root = root.trim_end_matches('/');
    if path == root {
        return Some("/");
    }
    let relative = path.strip_prefix(root)?;
    relative.starts_with('/').then_some(relative)
}

fn join_namespace_path(mount_path: &str, relative_path: &str) -> String {
    if relative_path == "/" {
        return mount_path.to_string();
    }
    if mount_path == "/" {
        relative_path.to_string()
    } else {
        format!("{}{}", mount_path.trim_end_matches('/'), relative_path)
    }
}

fn merge_process_path_views(
    existing: &mut Vec<LinuxProcessPathView>,
    total_count: &mut usize,
    truncated: &mut bool,
    incoming: Vec<LinuxProcessPathView>,
    incoming_truncated: bool,
) {
    *truncated |= incoming_truncated;
    for mut view in incoming {
        if let Some(existing_view) = existing.iter_mut().find(|candidate| {
            candidate.mount_namespace_address == view.mount_namespace_address
                && candidate.process_root_mount_address == view.process_root_mount_address
                && candidate.process_root_path == view.process_root_path
        }) {
            for pid in view.process_ids.drain(..) {
                insert_sorted_unique(&mut existing_view.process_ids, pid);
            }
            existing_view.process_id_count =
                existing_view.process_id_count.max(view.process_id_count);
            existing_view.process_ids_truncated |= view.process_ids_truncated;
        } else {
            if existing.len() < MAX_PROCESS_PATH_VIEWS {
                existing.push(view);
                *total_count = existing.len();
            } else {
                *truncated = true;
            }
        }
    }
}

fn insert_sorted_unique<T: Ord>(values: &mut Vec<T>, value: T) {
    match values.binary_search(&value) {
        Ok(_) => {}
        Err(index) => values.insert(index, value),
    }
}

fn scan_mount_bucket<F>(
    table_base: u64,
    bucket: usize,
    read_virtual: &F,
    layout: &FindFileLayout,
) -> std::result::Result<Vec<u64>, String>
where
    F: Fn(u64, usize) -> Option<Vec<u8>>,
{
    let head_address = table_base
        .checked_add((bucket * layout.mount_hash_bucket_stride) as u64)
        .ok_or_else(|| format!("mount hash bucket {bucket} address overflowed"))?;
    let head = read_virtual(head_address, layout.pointer_width)
        .ok_or_else(|| format!("mount hash bucket {bucket} head is unreadable"))?;
    let mut node = if layout.mount_hash_is_hlist {
        read_pointer(&head, layout.mount_hash_head_first, layout.pointer_width)
    } else {
        read_pointer(&head, layout.list_next, layout.pointer_width)
    }
    .ok_or_else(|| format!("mount hash bucket {bucket} head link is unreadable"))?;
    let mut previous_node_next = head_address + layout.mount_hash_head_first as u64;
    let mut seen = HashSet::new();
    let mut mounts = Vec::new();
    while if layout.mount_hash_is_hlist {
        node != 0
    } else {
        node != head_address
    } {
        if node == 0 || !seen.insert(node) || seen.len() > MAX_MOUNTS {
            return Err(format!(
                "mount hash bucket {bucket} has a null, cyclic, or overlong chain at 0x{node:x}"
            ));
        }
        let mount_address = node.checked_sub(layout.mount_hash as u64).ok_or_else(|| {
            format!("mount hash bucket {bucket} container address underflowed at 0x{node:x}")
        })?;
        let mount_bytes = read_virtual(mount_address, layout.mount_size).ok_or_else(|| {
            format!("mount hash bucket {bucket} mount object is unreadable at 0x{mount_address:x}")
        })?;
        let next = read_pointer(
            &mount_bytes,
            layout.mount_hash + layout.mount_hash_next,
            layout.pointer_width,
        )
        .ok_or_else(|| {
            format!("mount hash bucket {bucket} next link is unreadable at 0x{node:x}")
        })?;
        let next_invalid = if layout.mount_hash_is_hlist {
            next != 0 && next % layout.pointer_width as u64 != 0
        } else {
            next == 0 || (next != head_address && next % layout.pointer_width as u64 != 0)
        };
        if next_invalid {
            return Err(format!(
                "mount hash bucket {bucket} has an invalid forward link at 0x{node:x}"
            ));
        }
        let link_backlink = layout.mount_hash_prev.and_then(|offset| {
            read_pointer(
                &mount_bytes,
                layout.mount_hash + offset,
                layout.pointer_width,
            )
        });
        if layout.mount_hash_is_hlist {
            let reciprocal = read_virtual(previous_node_next, layout.pointer_width)
                .and_then(|bytes| read_pointer(&bytes, 0, layout.pointer_width));
            if link_backlink != Some(previous_node_next) || reciprocal != Some(node) {
                return Err(format!(
                    "mount hash bucket {bucket} has a broken hlist backlink at 0x{node:x}"
                ));
            }
        } else {
            let backlink_address = next.checked_add(layout.list_prev as u64);
            let backlink = backlink_address
                .and_then(|address| read_virtual(address, layout.pointer_width))
                .and_then(|bytes| read_pointer(&bytes, 0, layout.pointer_width));
            if backlink != Some(node) {
                return Err(format!(
                    "mount hash bucket {bucket} has a broken list backlink at 0x{node:x}"
                ));
            }
        }
        let parent = read_pointer(&mount_bytes, layout.mount_parent, layout.pointer_width);
        let root = read_pointer(&mount_bytes, layout.mount_root, layout.pointer_width);
        if parent.is_none_or(|value| value == 0) || root.is_none_or(|value| value == 0) {
            return Err(format!(
                "mount hash bucket {bucket} object has no parent/root at 0x{mount_address:x}"
            ));
        }
        mounts.push(mount_address);
        previous_node_next = node + layout.mount_hash as u64 + layout.mount_hash_next as u64;
        node = next;
    }
    Ok(mounts)
}

fn scan_mount_table<F>(
    table_base: u64,
    bucket_count: usize,
    read_virtual: &F,
    layout: &FindFileLayout,
    bucket_extent: &str,
) -> (Vec<u64>, usize, usize, Vec<String>, String)
where
    F: Fn(u64, usize) -> Option<Vec<u8>>,
{
    let exact_bucket_count = bucket_extent.starts_with("exact profile");
    let mut mounts = Vec::new();
    let mut mount_set = HashSet::new();
    let mut unreadable = 0usize;
    let mut diagnostics = Vec::new();
    let mut invalid_bucket_run = 0usize;
    let mut buckets_scanned = 0usize;
    let mut scan_extent = bucket_extent.to_string();
    for bucket in 0..bucket_count {
        buckets_scanned += 1;
        match scan_mount_bucket(table_base, bucket, read_virtual, layout) {
            Ok(bucket_mounts) => {
                invalid_bucket_run = 0;
                for mount in bucket_mounts {
                    if mount_set.insert(mount) {
                        mounts.push(mount);
                    }
                }
            }
            Err(diagnostic) => {
                unreadable += 1;
                invalid_bucket_run += 1;
                if diagnostics.len() < 16 {
                    diagnostics.push(diagnostic);
                }
                if !exact_bucket_count && invalid_bucket_run >= 32 {
                    scan_extent = format!(
                        "fallback bound of {bucket_count} buckets; stopped after {invalid_bucket_run} consecutive invalid buckets, exact extent unavailable"
                    );
                    diagnostics.push(format!(
                        "stopped mount hash scan at bucket {bucket} after a sustained invalid region"
                    ));
                    break;
                }
            }
        }
    }
    (
        mounts,
        buckets_scanned,
        unreadable,
        diagnostics,
        scan_extent,
    )
}

fn list_head_links<F>(
    owner_address: u64,
    owner: &[u8],
    head_offset: usize,
    read_virtual: &F,
    pointer_width: usize,
    list_next: usize,
    list_prev: usize,
) -> Option<(u64, u64)>
where
    F: Fn(u64, usize) -> Option<Vec<u8>>,
{
    let head = owner_address.checked_add(head_offset as u64)?;
    let next = read_pointer(owner, head_offset + list_next, pointer_width)?;
    let previous = read_pointer(owner, head_offset + list_prev, pointer_width)?;
    let next_previous = next
        .checked_add(list_prev as u64)
        .and_then(|address| read_virtual(address, pointer_width))
        .and_then(|bytes| read_pointer(&bytes, 0, pointer_width));
    let previous_next = previous
        .checked_add(list_next as u64)
        .and_then(|address| read_virtual(address, pointer_width))
        .and_then(|bytes| read_pointer(&bytes, 0, pointer_width));
    (next != 0 && previous != 0 && next_previous == Some(head) && previous_next == Some(head))
        .then_some((next, previous))
}

fn mount_prefix<F>(
    mount: u64,
    read_virtual: &F,
    layout: &FindFileLayout,
    cached: &mut std::collections::HashMap<u64, String>,
    visiting: &mut HashSet<u64>,
) -> Option<String>
where
    F: Fn(u64, usize) -> Option<Vec<u8>>,
{
    if let Some(path) = cached.get(&mount) {
        return Some(path.clone());
    }
    if !visiting.insert(mount) || visiting.len() > MAX_MOUNTS {
        return None;
    }
    let bytes = read_virtual(mount, layout.mount_size)?;
    let parent = read_pointer(&bytes, layout.mount_parent, layout.pointer_width)?;
    let root = read_pointer(&bytes, layout.mount_root, layout.pointer_width)?;
    if parent == 0 || root == 0 {
        return None;
    }
    if parent == mount {
        visiting.remove(&mount);
        cached.insert(mount, "/".into());
        return Some("/".into());
    }
    let parent_path = mount_prefix(parent, read_virtual, layout, cached, visiting)?;
    let mountpoint = read_pointer(&bytes, layout.mount_mountpoint, layout.pointer_width)?;
    let parent_bytes = read_virtual(parent, layout.mount_size)?;
    let parent_root = read_pointer(&parent_bytes, layout.mount_root, layout.pointer_width)?;
    let relative = dentry_relative_path(mountpoint, parent_root, read_virtual, layout)?;
    visiting.remove(&mount);
    let path = if relative == "/" || relative.is_empty() {
        parent_path
    } else if parent_path == "/" {
        relative
    } else {
        format!("{}{}", parent_path.trim_end_matches('/'), relative)
    };
    cached.insert(mount, path.clone());
    Some(path)
}

fn dentry_relative_path<F>(
    mut dentry: u64,
    root: u64,
    read_virtual: &F,
    layout: &FindFileLayout,
) -> Option<String>
where
    F: Fn(u64, usize) -> Option<Vec<u8>>,
{
    let mut names = Vec::new();
    let mut seen = HashSet::new();
    while dentry != root && seen.insert(dentry) && seen.len() <= MAX_DEPTH {
        let bytes = read_virtual(dentry, layout.dentry_size)?;
        let name = dentry_name(&bytes, read_virtual, layout)?;
        if !name.is_empty() {
            names.push(name);
        }
        dentry = read_pointer(&bytes, layout.dentry_parent, layout.pointer_width)?;
        if dentry == 0 {
            return None;
        }
    }
    if dentry != root {
        return None;
    }
    names.reverse();
    Some(if names.is_empty() {
        "/".into()
    } else {
        format!("/{}", names.join("/"))
    })
}

fn dentry_name<F>(dentry: &[u8], read_virtual: &F, layout: &FindFileLayout) -> Option<String>
where
    F: Fn(u64, usize) -> Option<Vec<u8>>,
{
    let length = read_u32(dentry, layout.dentry_name_len)? as usize;
    if length > MAX_NAME_BYTES {
        return None;
    }
    if length == 0 {
        return Some(String::new());
    }
    let name_address = read_pointer(dentry, layout.dentry_name, layout.pointer_width)?;
    let bytes = read_virtual(name_address, length)?;
    if bytes.contains(&0) {
        return None;
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

fn dentry_children<F>(
    address: u64,
    dentry: &[u8],
    read_virtual: &F,
    layout: &FindFileLayout,
) -> std::result::Result<Vec<u64>, ()>
where
    F: Fn(u64, usize) -> Option<Vec<u8>>,
{
    let mut children = Vec::new();
    if let Some(child_offset) = layout.dentry_child {
        let Some(head) = address.checked_add(layout.dentry_subdirs as u64) else {
            return Err(());
        };
        let mut node = read_pointer(
            dentry,
            layout.dentry_subdirs + layout.list_next,
            layout.pointer_width,
        )
        .ok_or(())?;
        let mut previous = head;
        let mut seen = HashSet::new();
        while node != head {
            if node == 0 || !seen.insert(node) || seen.len() > MAX_DENTRIES {
                return Err(());
            }
            let Some(child_address) = node.checked_sub(child_offset as u64) else {
                return Err(());
            };
            let child_bytes = read_virtual(child_address, layout.dentry_size).ok_or(())?;
            let next = read_pointer(
                &child_bytes,
                child_offset + layout.list_next,
                layout.pointer_width,
            )
            .ok_or(())?;
            let backlink_address = next.checked_add(layout.list_prev as u64).ok_or(())?;
            let backlink = read_virtual(backlink_address, layout.pointer_width)
                .and_then(|bytes| read_pointer(&bytes, 0, layout.pointer_width));
            if backlink != Some(node) || previous == 0 {
                return Err(());
            }
            children.push(child_address);
            previous = node;
            node = next;
        }
    } else if let (Some(children_offset), Some(sib), Some(hnext)) =
        (layout.dentry_children, layout.dentry_sib, layout.hlist_next)
    {
        let mut node = read_pointer(dentry, children_offset, layout.pointer_width).ok_or(())?;
        let mut seen = HashSet::new();
        while node != 0 {
            if !seen.insert(node) || seen.len() > MAX_DENTRIES {
                return Err(());
            }
            let Some(child_address) = node.checked_sub(sib as u64) else {
                return Err(());
            };
            let child_bytes = read_virtual(child_address, layout.dentry_size).ok_or(())?;
            node = read_pointer(&child_bytes, sib + hnext, layout.pointer_width).ok_or(())?;
            children.push(child_address);
        }
    }
    Ok(children)
}

fn dentry_inode_mode<F>(
    inode_address: u64,
    mode_offset: usize,
    layout: &FindFileLayout,
    read_virtual: &F,
) -> Option<u16>
where
    F: Fn(u64, usize) -> Option<Vec<u8>>,
{
    if inode_address == 0 {
        return None;
    }
    let inode = read_virtual(inode_address, layout.inode_size)?;
    let bytes = inode.get(mode_offset..mode_offset.checked_add(2)?)?;
    Some(u16::from_le_bytes(bytes.try_into().ok()?))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::{
        FindFileLayout, LinuxProcessRootPath, inode_dentry_alias_names,
        linux_mount_namespace_process_ids, list_head_links, path_from_chroot_root,
        process_path_views_for_file, scan_mount_table,
    };
    use crate::linux_processes::{LinuxProcessResult, LinuxTask};

    #[test]
    fn translates_namespace_paths_beneath_process_chroot_roots() {
        assert_eq!(
            path_from_chroot_root("/srv/jail/etc/passwd", "/srv/jail"),
            Some("/etc/passwd")
        );
        assert_eq!(path_from_chroot_root("/srv/jail", "/srv/jail"), Some("/"));
        assert_eq!(
            path_from_chroot_root("/srv/jailhouse/file", "/srv/jail"),
            None
        );
        assert_eq!(path_from_chroot_root("/etc/passwd", "/srv/jail"), None);

        let roots = std::collections::HashMap::from([(
            0x1000,
            vec![LinuxProcessRootPath {
                mount_kernel_address: 0x2000,
                process_ids: vec![10, 11],
                process_root_path: "/srv/jail".into(),
            }],
        )]);
        let (views, count, truncated) =
            process_path_views_for_file("/srv/jail/etc/passwd", &[0x1000], &roots);
        assert_eq!(count, 1);
        assert!(!truncated);
        assert_eq!(views[0].process_ids, vec![10, 11]);
        assert_eq!(
            views[0].path_from_process_root.as_deref(),
            Some("/etc/passwd")
        );

        let (outside, _, _) = process_path_views_for_file("/etc/shadow", &[0x1000], &roots);
        assert_eq!(outside[0].path_from_process_root, None);
    }

    fn write_u64(memory: &mut [u8], address: usize, value: u64) {
        memory[address..address + 8].copy_from_slice(&value.to_le_bytes());
    }

    #[test]
    fn validates_empty_and_singleton_superblock_inode_heads() {
        let owner_address = 0x1000u64;
        let head_offset = 0x10usize;
        let head = owner_address + head_offset as u64;
        let mut memory = vec![0; 0x3000];
        write_u64(&mut memory, head as usize, head);
        write_u64(&mut memory, head as usize + 8, head);
        let read_virtual = |address: u64, length: usize| {
            memory
                .get(address as usize..address as usize + length)
                .map(|bytes| bytes.to_vec())
        };
        let owner = memory[owner_address as usize..owner_address as usize + 0x100].to_vec();
        assert_eq!(
            list_head_links(owner_address, &owner, head_offset, &read_virtual, 8, 0, 8),
            Some((head, head))
        );

        let inode_link = 0x2000u64;
        write_u64(&mut memory, head as usize, inode_link);
        write_u64(&mut memory, head as usize + 8, inode_link);
        write_u64(&mut memory, inode_link as usize, head);
        write_u64(&mut memory, inode_link as usize + 8, head);
        let read_virtual = |address: u64, length: usize| {
            memory
                .get(address as usize..address as usize + length)
                .map(|bytes| bytes.to_vec())
        };
        let owner = memory[owner_address as usize..owner_address as usize + 0x100].to_vec();
        assert_eq!(
            list_head_links(owner_address, &owner, head_offset, &read_virtual, 8, 0, 8),
            Some((inode_link, inode_link))
        );
    }

    #[test]
    fn rejects_superblock_inode_head_with_broken_reciprocal_links() {
        let owner_address = 0x1000u64;
        let head_offset = 0x10usize;
        let head = owner_address + head_offset as u64;
        let inode_link = 0x2000u64;
        let mut memory = vec![0; 0x3000];
        write_u64(&mut memory, head as usize, inode_link);
        write_u64(&mut memory, head as usize + 8, inode_link);
        write_u64(&mut memory, inode_link as usize, head);
        write_u64(&mut memory, inode_link as usize + 8, 0x2020);
        let read_virtual = |address: u64, length: usize| {
            memory
                .get(address as usize..address as usize + length)
                .map(|bytes| bytes.to_vec())
        };
        let owner = memory[owner_address as usize..owner_address as usize + 0x100].to_vec();
        assert_eq!(
            list_head_links(owner_address, &owner, head_offset, &read_virtual, 8, 0, 8),
            None
        );
    }

    fn alias_test_layout() -> FindFileLayout {
        FindFileLayout {
            pointer_width: 8,
            mount_size: 0,
            mount_vfsmount_offset: 0,
            mount_hash: 0,
            mount_hash_is_hlist: false,
            mount_hash_bucket_stride: 0,
            mount_hash_next: 0,
            mount_hash_prev: None,
            mount_hash_head_first: 0,
            mount_parent: 0,
            mount_mountpoint: 0,
            mount_root: 0,
            dentry_size: 192,
            dentry_parent: 24,
            dentry_inode: 48,
            dentry_name_len: 36,
            dentry_name: 40,
            dentry_subdirs: 0,
            dentry_child: None,
            dentry_children: None,
            dentry_sib: None,
            list_next: 0,
            list_prev: 8,
            hlist_next: Some(0),
            inode_size: 64,
            inode_number: None,
            inode_file_size: None,
            inode_mode: None,
            mount_superblock: None,
            superblock_size: None,
            superblock_inodes: None,
            inode_superblock: None,
            inode_sb_list: None,
            inode_dentry_aliases: Some(32),
            dentry_alias_node: Some(176),
            alias_hlist_next: Some(0),
            alias_hlist_prev: Some(8),
            alias_head_first: Some(0),
            mount_namespace: None,
            task_struct_size: None,
            task_nsproxy: None,
            nsproxy_size: None,
            nsproxy_mount_namespace: None,
            fs_struct_size: None,
            task_fs: None,
            fs_root_path: None,
            path_size: None,
            path_mount: None,
            path_dentry: None,
        }
    }

    #[test]
    fn retries_hlist_mount_table_when_profile_list_metadata_fails_validation() {
        let table = 0x1000u64;
        let mount = 0x2000u64;
        let root_dentry = 0x3000u64;
        let mut memory = vec![0; 0x4000];
        write_u64(&mut memory, table as usize, mount);
        write_u64(&mut memory, mount as usize, 0);
        write_u64(&mut memory, mount as usize + 8, table);
        write_u64(&mut memory, mount as usize + 16, mount);
        write_u64(&mut memory, mount as usize + 24, root_dentry);
        let read_virtual = |address: u64, length: usize| {
            memory
                .get(address as usize..address as usize + length)
                .map(|bytes| bytes.to_vec())
        };
        let mut layout = alias_test_layout();
        layout.mount_size = 64;
        layout.mount_hash_bucket_stride = 16;
        layout.mount_parent = 16;
        layout.mount_root = 24;
        layout.mount_hash_is_hlist = false;
        layout.mount_hash = 0;
        layout.mount_hash_next = 0;
        layout.mount_hash_prev = Some(8);
        let (mounts, _, unreadable, _, _) = scan_mount_table(
            table,
            1,
            &read_virtual,
            &layout,
            "exact profile m_hash_mask",
        );
        assert!(mounts.is_empty());
        assert_eq!(unreadable, 1);

        layout.mount_hash_is_hlist = true;
        layout.mount_hash_bucket_stride = layout.pointer_width;
        let (mounts, _, unreadable, _, _) = scan_mount_table(
            table,
            1,
            &read_virtual,
            &layout,
            "exact profile m_hash_mask",
        );
        assert_eq!(mounts, vec![mount]);
        assert_eq!(unreadable, 0);
    }

    #[test]
    fn recovers_name_from_inode_alias_after_validating_inode_and_hlist_links() {
        let inode_address = 0x1000u64;
        let dentry_address = 0x2000u64;
        let node = dentry_address + 176;
        let mut memory = vec![0; 0x4000];
        write_u64(&mut memory, inode_address as usize + 32, node);
        write_u64(&mut memory, dentry_address as usize + 48, inode_address);
        write_u64(&mut memory, dentry_address as usize + 40, 0x3000);
        memory[dentry_address as usize + 36..dentry_address as usize + 40]
            .copy_from_slice(&3u32.to_le_bytes());
        write_u64(&mut memory, node as usize + 8, inode_address + 32);
        memory[0x3000..0x3003].copy_from_slice(b"foo");
        let read_virtual = |address: u64, length: usize| {
            memory
                .get(address as usize..address as usize + length)
                .map(|bytes| bytes.to_vec())
        };
        let inode = memory[inode_address as usize..inode_address as usize + 64].to_vec();
        assert_eq!(
            inode_dentry_alias_names(inode_address, &inode, &alias_test_layout(), &read_virtual,),
            Some(vec!["foo".into()])
        );
    }

    #[test]
    fn rejects_inode_alias_with_wrong_dentry_inode_or_backlink() {
        let inode_address = 0x1000u64;
        let dentry_address = 0x2000u64;
        let node = dentry_address + 176;
        let mut memory = vec![0; 0x4000];
        write_u64(&mut memory, inode_address as usize + 32, node);
        write_u64(&mut memory, dentry_address as usize + 48, 0x1110);
        write_u64(&mut memory, node as usize + 8, inode_address + 40);
        let read_virtual = |address: u64, length: usize| {
            memory
                .get(address as usize..address as usize + length)
                .map(|bytes| bytes.to_vec())
        };
        let inode = memory[inode_address as usize..inode_address as usize + 64].to_vec();
        assert_eq!(
            inode_dentry_alias_names(inode_address, &inode, &alias_test_layout(), &read_virtual,),
            None
        );
        let mut bad_backlink = memory.clone();
        write_u64(
            &mut bad_backlink,
            dentry_address as usize + 48,
            inode_address,
        );
        let read_bad_backlink = |address: u64, length: usize| {
            bad_backlink
                .get(address as usize..address as usize + length)
                .map(|bytes| bytes.to_vec())
        };
        assert_eq!(
            inode_dentry_alias_names(
                inode_address,
                &inode,
                &alias_test_layout(),
                &read_bad_backlink,
            ),
            None
        );
    }

    #[test]
    fn groups_process_ids_by_validated_mount_namespace_pointer() {
        let mut memory = vec![0; 0x3000];
        write_u64(&mut memory, 0x1008, 0x2000);
        write_u64(&mut memory, 0x2008, 0x2800);
        let read_virtual = |address: u64, length: usize| {
            memory
                .get(address as usize..address as usize + length)
                .map(|bytes| bytes.to_vec())
        };
        let mut layout = alias_test_layout();
        layout.task_struct_size = Some(64);
        layout.task_nsproxy = Some(8);
        layout.nsproxy_size = Some(16);
        layout.nsproxy_mount_namespace = Some(8);
        let tasks = LinuxProcessResult {
            extractor: "linux_processes",
            status: "found",
            kernel_release: Some("test".into()),
            profile_source: None,
            tasks: vec![LinuxTask {
                file_offset: 0,
                physical_address: None,
                pid: 41,
                tgid: 41,
                flags: None,
                start_time_ns: None,
                exit_state: None,
                parent_pid: None,
                comm: "test".into(),
                credentials: None,
                credentials_status: "unsupported",
                validation: "test",
                real_parent_pointer: 0,
                task_links: [0; 2],
                kernel_virtual_address: Some(0x1000),
                active_list_member: Some(true),
                thread_group_member: None,
            }],
            process_groups: Vec::new(),
            active_list_status: "complete",
            active_list_count: Some(1),
            active_list_diagnostic: None,
            thread_list_status: "not_requested",
            thread_list_diagnostic: None,
            result_limit: 10,
            truncated: false,
            completed_checks: Vec::new(),
            limitations: Vec::new(),
        };
        assert_eq!(
            linux_mount_namespace_process_ids(&tasks, &layout, &read_virtual),
            [(0x2800, vec![41])].into_iter().collect()
        );
        layout.nsproxy_mount_namespace = None;
        assert!(linux_mount_namespace_process_ids(&tasks, &layout, &read_virtual).is_empty());
    }
}
