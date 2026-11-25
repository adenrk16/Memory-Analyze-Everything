use anyhow::Result;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::linux_process_memory::{
    dwarf_member_offset, dwarf_structure_size, isf_member_offset, isf_structure_size, read_pointer,
};
use crate::linux_processes::{
    LinuxProcessResult, LinuxProfile, isf_pointer_width, scan_linux_processes,
};
use crate::linux_slabinfo::{
    LinuxSlabInfoResult, read_kernel_range, scan_linux_slab_cache_objects,
};

const MAX_RESULTS: usize = 100_000;
const MAX_PATH_DEPTH: usize = 128;
const MAX_NAME_BYTES: usize = 4096;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxVmaCacheEntry {
    pub process: Option<String>,
    pub pid: Option<u32>,
    pub start: Option<u64>,
    pub end: Option<u64>,
    pub path: Option<String>,
    pub vma_address: u64,
    pub mm_address: Option<u64>,
    pub allocation: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxVmaCacheResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub entry_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub entries: Vec<LinuxVmaCacheEntry>,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone)]
struct Layout {
    pointer_width: usize,
    vma_size: usize,
    vm_start: usize,
    vm_end: usize,
    vm_mm: usize,
    vm_file: Option<usize>,
    mm_size: Option<usize>,
    mm_owner: Option<usize>,
    file_size: Option<usize>,
    file_path: Option<usize>,
    file_dentry: Option<usize>,
    path_dentry: Option<usize>,
    dentry_size: Option<usize>,
    dentry_parent: Option<usize>,
    dentry_name: Option<usize>,
    name_length: Option<usize>,
    name_pointer: Option<usize>,
}

pub fn scan_linux_vma_cache(
    image: &MemoryImage,
    max_results: usize,
    include_unallocated: bool,
) -> Result<LinuxVmaCacheResult> {
    let max_results = max_results.clamp(1, MAX_RESULTS);
    let tasks = scan_linux_processes(image, 100_000)?;
    scan_linux_vma_cache_with_tasks(image, &tasks, max_results, include_unallocated)
}

pub(crate) fn scan_linux_vma_cache_with_tasks(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    max_results: usize,
    include_unallocated: bool,
) -> Result<LinuxVmaCacheResult> {
    let max_results = max_results.clamp(1, MAX_RESULTS);
    let mut slab = scan_linux_slab_cache_objects(
        image,
        tasks,
        "vm_area_struct",
        max_results,
        include_unallocated,
    )?;
    if slab.profile.is_some()
        && slab.caches.is_empty()
        && slab.status == "not_found_after_completed_checks"
    {
        slab = scan_linux_slab_cache_objects(
            image,
            tasks,
            "vm_area",
            max_results,
            include_unallocated,
        )?;
    }
    extract_vmas(image, tasks, slab, max_results, include_unallocated)
}

fn extract_vmas(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    slab: LinuxSlabInfoResult,
    max_results: usize,
    include_unallocated: bool,
) -> Result<LinuxVmaCacheResult> {
    let Some(profile) = slab.profile.as_ref() else {
        return Ok(blocked(slab, max_results));
    };
    let Some(layout) = parse_layout(profile) else {
        return Ok(blocked(slab, max_results));
    };
    if slab.pointer_width != Some(layout.pointer_width) {
        return Ok(blocked(slab, max_results));
    }
    let Some(root) = slab.kernel_root.or(slab.direct_map_base) else {
        return Ok(blocked(slab, max_results));
    };
    let direct_map = slab.direct_map_base;
    let Some(cache) = slab.caches.first() else {
        return Ok(LinuxVmaCacheResult {
            extractor: "linux_vma_cache", status: slab.status, kernel_release: slab.kernel_release,
            profile_source: slab.profile_source, entry_count: 0, result_limit: max_results,
            truncated: slab.truncated, entries: Vec::new(), diagnostics: slab.diagnostics,
            completed_checks: slab.completed_checks,
            limitations: vec!["Requires the legacy SLAB kmem_cache named vm_area_struct; SLUB object enumeration is unsupported.".into()],
        });
    };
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
    let mut entries = Vec::new();
    let mut diagnostics = slab.diagnostics.clone();
    let mut truncated = slab.truncated;
    for (address, allocation) in objects {
        if entries.len() >= max_results {
            truncated = true;
            break;
        }
        let Some(bytes) = read_kernel_range(
            image,
            root,
            direct_map,
            address,
            layout.vma_size,
            layout.pointer_width,
        ) else {
            diagnostics.push(format!("VMA cache object 0x{address:x} is unreadable"));
            continue;
        };
        let mm_address =
            read_pointer(&bytes, layout.vm_mm, layout.pointer_width).filter(|ptr| *ptr != 0);
        let owner = mm_address.and_then(|mm| read_owner(image, mm, &layout, root, direct_map));
        let task = owner.and_then(|owner| {
            tasks
                .tasks
                .iter()
                .find(|task| task.kernel_virtual_address == Some(owner))
        });
        let (start, end) = (
            read_pointer(&bytes, layout.vm_start, layout.pointer_width),
            read_pointer(&bytes, layout.vm_end, layout.pointer_width),
        );
        if start.zip(end).is_some_and(|(start, end)| start >= end) {
            diagnostics.push(format!(
                "VMA cache object 0x{address:x} has an invalid range"
            ));
        }
        let path = read_vma_path(image, &bytes, &layout, root, direct_map);
        entries.push(LinuxVmaCacheEntry {
            process: task.map(|task| task.comm.clone()),
            pid: task.map(|task| task.pid),
            start,
            end,
            path,
            vma_address: address,
            mm_address,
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
    Ok(LinuxVmaCacheResult {
        extractor: "linux_vma_cache", status, kernel_release: slab.kernel_release,
        profile_source: slab.profile_source, entry_count: entries.len(), result_limit: max_results,
        truncated, entries, diagnostics,
        completed_checks: vec![if include_unallocated { "enumerated allocated and SLAB-marked unallocated vm_area_struct objects" } else { "enumerated allocated vm_area_struct objects from the legacy SLAB cache" }.into(), "recovered profile-available VMA ranges, process owners, and file paths".into()],
        limitations: vec!["Uses legacy SLAB only; SLUB, 32-bit image validation, and image comparison with Volatility remain pending.".into(), "Some stale or unallocated VMAs have no recoverable process owner or backing file.".into()],
    })
}

fn parse_layout(profile: &LinuxProfile) -> Option<Layout> {
    let width = profile
        .isf
        .as_ref()
        .and_then(isf_pointer_width)
        .or_else(|| dwarf_structure_size(&profile.dwarf, "list_head").map(|size| size / 2))?;
    let offset = |structure: &str, member: &str| {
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
    let embedded = offset("file", "f_path");
    let path_dentry = offset("path", "dentry");
    Some(Layout {
        pointer_width: width,
        vma_size: size("vm_area_struct")?,
        vm_start: offset("vm_area_struct", "vm_start")?,
        vm_end: offset("vm_area_struct", "vm_end")?,
        vm_mm: offset("vm_area_struct", "vm_mm")?,
        vm_file: offset("vm_area_struct", "vm_file"),
        mm_size: size("mm_struct"),
        mm_owner: offset("mm_struct", "owner"),
        file_size: size("file"),
        file_path: embedded,
        file_dentry: offset("file", "f_dentry"),
        path_dentry,
        dentry_size: size("dentry"),
        dentry_parent: offset("dentry", "d_parent"),
        dentry_name: offset("dentry", "d_name"),
        name_length: offset("qstr", "len"),
        name_pointer: offset("qstr", "name"),
    })
}

fn read_owner(
    image: &MemoryImage,
    mm: u64,
    layout: &Layout,
    root: u64,
    direct_map: Option<u64>,
) -> Option<u64> {
    let bytes = read_kernel_range(
        image,
        root,
        direct_map,
        mm,
        layout.mm_size?,
        layout.pointer_width,
    )?;
    read_pointer(&bytes, layout.mm_owner?, layout.pointer_width).filter(|ptr| *ptr != 0)
}

fn read_vma_path(
    image: &MemoryImage,
    vma: &[u8],
    layout: &Layout,
    root: u64,
    direct_map: Option<u64>,
) -> Option<String> {
    let file = read_pointer(vma, layout.vm_file?, layout.pointer_width).filter(|ptr| *ptr != 0)?;
    let file_bytes = read_kernel_range(
        image,
        root,
        direct_map,
        file,
        layout.file_size?,
        layout.pointer_width,
    )?;
    let dentry =
        if let (Some(path_offset), Some(dentry_offset)) = (layout.file_path, layout.path_dentry) {
            read_pointer(
                &file_bytes,
                path_offset.checked_add(dentry_offset)?,
                layout.pointer_width,
            )
        } else {
            read_pointer(&file_bytes, layout.file_dentry?, layout.pointer_width)
        }
        .filter(|ptr| *ptr != 0)?;
    read_dentry_path(image, dentry, layout, root, direct_map)
}

fn read_dentry_path(
    image: &MemoryImage,
    start: u64,
    layout: &Layout,
    root: u64,
    direct_map: Option<u64>,
) -> Option<String> {
    let mut current = start;
    let mut seen = std::collections::HashSet::new();
    let mut components = Vec::new();
    for _ in 0..MAX_PATH_DEPTH {
        if !seen.insert(current) {
            return None;
        }
        let bytes = read_kernel_range(
            image,
            root,
            direct_map,
            current,
            layout.dentry_size?,
            layout.pointer_width,
        )?;
        let parent = read_pointer(&bytes, layout.dentry_parent?, layout.pointer_width)?;
        if parent == current {
            components.reverse();
            return Some(format!("/{}", components.join("/")));
        }
        let name_offset = layout.dentry_name?;
        let length = read_u32(&bytes, name_offset.checked_add(layout.name_length?)?)? as usize;
        if length > MAX_NAME_BYTES {
            return None;
        }
        let name_ptr = read_pointer(
            &bytes,
            name_offset.checked_add(layout.name_pointer?)?,
            layout.pointer_width,
        )?;
        let name = read_kernel_range(
            image,
            root,
            direct_map,
            name_ptr,
            length,
            layout.pointer_width,
        )?;
        components.push(String::from_utf8_lossy(&name).into_owned());
        current = parent;
    }
    None
}

fn blocked(slab: LinuxSlabInfoResult, max_results: usize) -> LinuxVmaCacheResult {
    LinuxVmaCacheResult {
        extractor: "linux_vma_cache",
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

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}
