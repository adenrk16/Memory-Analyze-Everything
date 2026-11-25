use anyhow::Result;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::linux_process_memory::{
    dwarf_member_offset, dwarf_structure_size, isf_member_offset, isf_structure_size,
};
use crate::linux_processes::{LinuxProfile, isf_pointer_width, scan_linux_processes};
use crate::linux_slabinfo::{
    LinuxSlabInfoResult, read_kernel_range, scan_linux_slab_cache_objects,
};

const MAX_ENTRIES: usize = 100_000;
const MAX_NAME_BYTES: usize = 255;
const MAX_PATH_DEPTH: usize = 512;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxDentryCacheEntry {
    pub path: Option<String>,
    pub dentry_address: u64,
    pub inode_address: Option<u64>,
    pub inode_number: Option<u64>,
    pub mode: Option<u16>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub size_bytes: Option<u64>,
    pub atime: Option<i64>,
    pub mtime: Option<i64>,
    pub ctime: Option<i64>,
    pub allocation: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxDentryCacheResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub entry_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub entries: Vec<LinuxDentryCacheEntry>,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone)]
struct DentryLayout {
    pointer_width: usize,
    dentry_size: usize,
    parent: usize,
    inode: usize,
    name_length: usize,
    name_pointer: usize,
    iname: Option<usize>,
    inode_size: usize,
    inode_number: Option<usize>,
    mode: Option<usize>,
    uid: Option<usize>,
    gid: Option<usize>,
    size: Option<usize>,
    atime: Option<usize>,
    mtime: Option<usize>,
    ctime: Option<usize>,
}

pub fn scan_linux_dentry_cache(
    image: &MemoryImage,
    max_results: usize,
) -> Result<LinuxDentryCacheResult> {
    scan_linux_dentry_cache_with_options(image, max_results, false)
}

pub fn scan_linux_dentry_cache_with_options(
    image: &MemoryImage,
    max_results: usize,
    include_unallocated: bool,
) -> Result<LinuxDentryCacheResult> {
    let max_results = max_results.clamp(1, MAX_ENTRIES);
    let tasks = scan_linux_processes(image, 100_000)?;
    scan_linux_dentry_cache_with_tasks_and_options(image, &tasks, max_results, include_unallocated)
}

pub(crate) fn scan_linux_dentry_cache_with_tasks(
    image: &MemoryImage,
    tasks: &crate::linux_processes::LinuxProcessResult,
    max_results: usize,
) -> Result<LinuxDentryCacheResult> {
    scan_linux_dentry_cache_with_tasks_and_options(image, tasks, max_results, false)
}

pub(crate) fn scan_linux_dentry_cache_with_tasks_and_options(
    image: &MemoryImage,
    tasks: &crate::linux_processes::LinuxProcessResult,
    max_results: usize,
    include_unallocated: bool,
) -> Result<LinuxDentryCacheResult> {
    let max_results = max_results.clamp(1, MAX_ENTRIES);
    let mut slab =
        scan_linux_slab_cache_objects(image, tasks, "dentry", max_results, include_unallocated)?;
    if slab.profile.is_some()
        && slab.caches.is_empty()
        && slab.status == "not_found_after_completed_checks"
    {
        slab = scan_linux_slab_cache_objects(
            image,
            tasks,
            "dentry_cache",
            max_results,
            include_unallocated,
        )?;
    }
    extract_dentries(image, slab, max_results, include_unallocated)
}

fn extract_dentries(
    image: &MemoryImage,
    slab: LinuxSlabInfoResult,
    max_results: usize,
    include_unallocated: bool,
) -> Result<LinuxDentryCacheResult> {
    let Some(profile) = slab.profile.as_ref() else {
        return Ok(blocked_from_slab(slab, max_results));
    };
    let Some(layout) = parse_layout(profile) else {
        return Ok(blocked_from_slab(slab, max_results));
    };
    if slab.pointer_width != Some(layout.pointer_width) {
        return Ok(blocked_from_slab(slab, max_results));
    }
    let Some(root) = slab.kernel_root.or(slab.direct_map_base) else {
        return Ok(blocked_from_slab(slab, max_results));
    };
    let mut entries = Vec::new();
    let mut diagnostics = slab.diagnostics.clone();
    let Some(cache) = slab.caches.first() else {
        return Ok(LinuxDentryCacheResult {
            extractor: "linux_dentry_cache",
            status: slab.status,
            kernel_release: slab.kernel_release,
            profile_source: slab.profile_source,
            entry_count: 0,
            result_limit: max_results,
            truncated: slab.truncated,
            entries,
            diagnostics: slab.diagnostics,
            completed_checks: slab.completed_checks,
            limitations: vec!["Requires a legacy SLAB allocator with a kmem_cache named dentry; SLUB object enumeration is not implemented.".into()],
        });
    };
    let direct_map = slab.direct_map_base;
    let pointer_width = layout.pointer_width;
    let read_virtual = |address: u64, length: usize| {
        read_kernel_range(image, root, direct_map, address, length, pointer_width)
    };
    let mut truncated = slab.truncated;
    let mut seen_objects = std::collections::HashSet::new();
    let mut objects = Vec::new();
    for index in 0..cache.object_addresses.len().max(if include_unallocated {
        cache.unallocated_object_addresses.len()
    } else {
        0
    }) {
        if let Some(address) = cache.object_addresses.get(index) {
            objects.push((*address, "allocated in full or partial SLAB list"));
        }
        if include_unallocated {
            if let Some(address) = cache.unallocated_object_addresses.get(index) {
                objects.push((*address, "unallocated in partial or free SLAB list"));
            }
        }
    }
    for (address, allocation) in objects {
        if entries.len() >= max_results {
            truncated = true;
            break;
        }
        if !seen_objects.insert(address) {
            push_diagnostic(
                &mut diagnostics,
                format!("dentry cache repeated object address 0x{address:x}"),
            );
            continue;
        }
        let Some(bytes) = read_virtual(address, layout.dentry_size) else {
            push_diagnostic(
                &mut diagnostics,
                format!("dentry at 0x{address:x} is unreadable"),
            );
            continue;
        };
        let Some(name) = dentry_name(address, &bytes, &layout, &read_virtual) else {
            push_diagnostic(
                &mut diagnostics,
                format!("dentry at 0x{address:x} has an invalid name"),
            );
            continue;
        };
        let path = dentry_path(address, name, &layout, &read_virtual);
        if path.is_none() {
            push_diagnostic(
                &mut diagnostics,
                format!("dentry at 0x{address:x} has no complete parent path"),
            );
        }
        let inode_address = read_pointer(&bytes, layout.inode, pointer_width).filter(|p| *p != 0);
        let inode = inode_address.and_then(|inode| read_virtual(inode, layout.inode_size));
        if inode_address.is_some() && inode.is_none() {
            push_diagnostic(
                &mut diagnostics,
                format!("dentry at 0x{address:x} references an unreadable inode"),
            );
        }
        entries.push(LinuxDentryCacheEntry {
            path,
            dentry_address: address,
            inode_address,
            inode_number: inode.as_ref().and_then(|bytes| {
                layout
                    .inode_number
                    .and_then(|offset| read_pointer(bytes, offset, pointer_width))
            }),
            mode: inode
                .as_ref()
                .and_then(|bytes| layout.mode.and_then(|offset| read_u16(bytes, offset))),
            uid: inode
                .as_ref()
                .and_then(|bytes| layout.uid.and_then(|offset| read_u32(bytes, offset))),
            gid: inode
                .as_ref()
                .and_then(|bytes| layout.gid.and_then(|offset| read_u32(bytes, offset))),
            size_bytes: inode.as_ref().and_then(|bytes| {
                layout
                    .size
                    .and_then(|offset| read_i64(bytes, offset).map(|value| value.max(0) as u64))
            }),
            atime: inode.as_ref().and_then(|bytes| {
                layout
                    .atime
                    .and_then(|offset| read_signed_pointer(bytes, offset, pointer_width))
            }),
            mtime: inode.as_ref().and_then(|bytes| {
                layout
                    .mtime
                    .and_then(|offset| read_signed_pointer(bytes, offset, pointer_width))
            }),
            ctime: inode.as_ref().and_then(|bytes| {
                layout
                    .ctime
                    .and_then(|offset| read_signed_pointer(bytes, offset, pointer_width))
            }),
            allocation,
        });
    }
    let status = if truncated || !diagnostics.is_empty() || slab.status == "incomplete" {
        "incomplete"
    } else if entries.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    Ok(LinuxDentryCacheResult {
        extractor: "linux_dentry_cache",
        status,
        kernel_release: slab.kernel_release,
        profile_source: slab.profile_source,
        entry_count: entries.len(),
        result_limit: max_results,
        truncated,
        entries,
        diagnostics,
        completed_checks: vec![
            if include_unallocated {
                "enumerated allocated and SLAB-marked unallocated objects from legacy dentry cache lists".into()
            } else {
                "enumerated allocated objects from the legacy dentry kmem_cache full and partial slab lists".into()
            },
            "recovered dentry names, parent paths, and available inode metadata from exact profile layouts".into(),
        ],
        limitations: vec![
            "Only legacy SLAB objects are enumerated. SLUB, x86 image validation, and Volatility bodyfile formatting remain pending.".into(),
            "Path reconstruction stops at the dentry self-parent root; disconnected parent chains may yield partial paths.".into(),
        ],
    })
}

fn parse_layout(profile: &LinuxProfile) -> Option<DentryLayout> {
    let member = |structure: &str, field: &str| {
        profile
            .isf
            .as_ref()
            .and_then(|isf| isf_member_offset(isf, structure, field))
            .or_else(|| dwarf_member_offset(&profile.dwarf, structure, field))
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
        .and_then(isf_pointer_width)
        .or_else(|| dwarf_structure_size(&profile.dwarf, "list_head").map(|n| n / 2))?;
    let qstr = member("dentry", "d_name")?;
    let layout = DentryLayout {
        pointer_width,
        dentry_size: size("dentry")?,
        parent: member("dentry", "d_parent")?,
        inode: member("dentry", "d_inode").or_else(|| member("dentry", "d_inode_rcu"))?,
        name_length: qstr.checked_add(member("qstr", "len")?)?,
        name_pointer: qstr.checked_add(member("qstr", "name")?)?,
        iname: member("dentry", "d_iname"),
        inode_size: size("inode")?,
        inode_number: member("inode", "i_ino"),
        mode: member("inode", "i_mode"),
        uid: member("inode", "i_uid"),
        gid: member("inode", "i_gid"),
        size: member("inode", "i_size"),
        atime: member("inode", "i_atime"),
        mtime: member("inode", "i_mtime"),
        ctime: member("inode", "i_ctime"),
    };
    if !matches!(pointer_width, 4 | 8)
        || layout.dentry_size < pointer_width * 2
        || layout.inode_size == 0
    {
        return None;
    }
    for (offset, width, bound) in [
        (layout.parent, pointer_width, layout.dentry_size),
        (layout.inode, pointer_width, layout.dentry_size),
        (layout.name_length, 4, layout.dentry_size),
        (layout.name_pointer, pointer_width, layout.dentry_size),
    ] {
        if offset.checked_add(width)? > bound {
            return None;
        }
    }
    Some(layout)
}

fn dentry_name<F>(
    dentry_address: u64,
    bytes: &[u8],
    layout: &DentryLayout,
    read_virtual: &F,
) -> Option<String>
where
    F: Fn(u64, usize) -> Option<Vec<u8>>,
{
    let length = read_u32(bytes, layout.name_length)? as usize;
    if length == 0 {
        let parent = read_pointer(bytes, layout.parent, layout.pointer_width)?;
        return (parent == dentry_address).then(|| "/".into());
    }
    if length > MAX_NAME_BYTES {
        return None;
    }
    let name_pointer = read_pointer(bytes, layout.name_pointer, layout.pointer_width)?;
    let mut name = read_virtual(name_pointer, length);
    if name.is_none() {
        name = layout.iname.and_then(|offset| {
            bytes
                .get(offset..offset.checked_add(length)?)
                .map(|slice| slice.to_vec())
        });
    }
    let name = name?;
    if name.contains(&0) || name.contains(&b'/') {
        return None;
    }
    Some(String::from_utf8_lossy(&name).into_owned())
}

fn dentry_path<F>(
    start: u64,
    first_name: String,
    layout: &DentryLayout,
    read_virtual: &F,
) -> Option<String>
where
    F: Fn(u64, usize) -> Option<Vec<u8>>,
{
    if first_name == "/" {
        return Some("/".into());
    }
    let mut parts = vec![first_name];
    let mut current = start;
    let mut seen = std::collections::HashSet::new();
    let mut reached_root = false;
    for _ in 0..MAX_PATH_DEPTH {
        if !seen.insert(current) {
            return None;
        }
        let bytes = read_virtual(current, layout.dentry_size)?;
        let parent = read_pointer(&bytes, layout.parent, layout.pointer_width)?;
        if parent == current {
            reached_root = true;
            break;
        }
        let parent_bytes = read_virtual(parent, layout.dentry_size)?;
        let parent_name = dentry_name(parent, &parent_bytes, layout, read_virtual)?;
        if parent_name != "/" {
            parts.push(parent_name);
        }
        current = parent;
    }
    if !reached_root {
        return None;
    }
    parts.reverse();
    Some(format!("/{}", parts.join("/")))
}

fn blocked_from_slab(slab: LinuxSlabInfoResult, max_results: usize) -> LinuxDentryCacheResult {
    LinuxDentryCacheResult {
        extractor: "linux_dentry_cache",
        status: slab.status,
        kernel_release: slab.kernel_release,
        profile_source: slab.profile_source,
        entry_count: 0,
        result_limit: max_results,
        truncated: slab.truncated,
        entries: Vec::new(),
        diagnostics: slab.diagnostics,
        completed_checks: slab.completed_checks,
        limitations: slab.limitations,
    }
}

fn push_diagnostic(diagnostics: &mut Vec<String>, diagnostic: String) {
    const MAX_DIAGNOSTICS: usize = 100;
    if diagnostics.len() < MAX_DIAGNOSTICS {
        diagnostics.push(diagnostic);
    } else if diagnostics.len() == MAX_DIAGNOSTICS {
        diagnostics.push("additional dentry read diagnostics were omitted".into());
    }
}

fn read_pointer(bytes: &[u8], offset: usize, pointer_width: usize) -> Option<u64> {
    match pointer_width {
        4 => Some(u64::from(read_u32(bytes, offset)?)),
        8 => Some(u64::from_le_bytes(
            bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?,
        )),
        _ => None,
    }
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn read_i64(bytes: &[u8], offset: usize) -> Option<i64> {
    Some(i64::from_le_bytes(
        bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?,
    ))
}

fn read_signed_pointer(bytes: &[u8], offset: usize, pointer_width: usize) -> Option<i64> {
    match pointer_width {
        4 => Some(
            i32::from_le_bytes(bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?) as i64,
        ),
        8 => read_i64(bytes, offset),
        _ => None,
    }
}
