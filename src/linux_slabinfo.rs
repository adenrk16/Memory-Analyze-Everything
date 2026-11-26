use anyhow::Result;
use serde::Serialize;
use serde_json::Value;

use crate::image::MemoryImage;
use crate::linux_banner::extract_linux_banners;
use crate::linux_dmesg::{
    read_kernel_virtual_range, resolve_kernel_symbol_runtime, resolve_kernel_symbol_runtime_x86,
};
use crate::linux_process_memory::{
    dwarf_member_offset, dwarf_member_type, dwarf_structure_size, infer_direct_map_base,
    isf_member_offset, isf_structure_size,
};
use crate::linux_processes::{
    LinuxProcessResult, LinuxProfile, LinuxTask, die_identifier, isf_pointer_width,
    linux_symbol_address, parse_task_layout_from_profile, scan_linux_processes, type_reference,
    visit_linux_profiles_with,
};
use crate::x86_paging::read_virtual_range_x86_auto;

const MAX_CACHES: usize = 100_000;
const MAX_SLABS_PER_CACHE: usize = 1_000_000;
const MAX_SLAB_OBJECTS: usize = 1_000_000;
const MAX_NAME_BYTES: usize = 255;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxSlabCache {
    pub name: String,
    pub active_objects: u64,
    pub total_objects: u64,
    pub object_size: u64,
    pub objects_per_slab: u64,
    pub pages_per_slab: Option<u64>,
    pub active_slabs: u64,
    pub total_slabs: u64,
    pub address: u64,
    pub validation: &'static str,
    #[serde(skip)]
    pub(crate) object_addresses: Vec<u64>,
    #[serde(skip)]
    pub(crate) unallocated_object_addresses: Vec<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxSlabInfoResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub slab_implementation: Option<&'static str>,
    pub caches: Vec<LinuxSlabCache>,
    pub cache_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
    #[serde(skip)]
    pub(crate) profile: Option<LinuxProfile>,
    #[serde(skip)]
    pub(crate) kernel_root: Option<u64>,
    #[serde(skip)]
    pub(crate) direct_map_base: Option<u64>,
    #[serde(skip)]
    pub(crate) pointer_width: Option<usize>,
}

#[derive(Clone, PartialEq)]
struct Layout {
    pointer_width: usize,
    cache_size: usize,
    cache_next: usize,
    cache_prev: usize,
    cache_name: usize,
    cache_buffer_size: usize,
    cache_num: usize,
    cache_gfporder: usize,
    cache_nodelists: usize,
    nodelists_pointer: bool,
    list_size: usize,
    list_next: usize,
    list_prev: usize,
    kmem_list3_size: usize,
    full: usize,
    partial: usize,
    free: usize,
    slab_size: usize,
    slab_list: usize,
    slab_inuse: usize,
    slab_s_mem: Option<usize>,
    slab_free: Option<usize>,
}

#[derive(Default)]
struct ListCount {
    count: u64,
    inuse: u64,
    complete: bool,
}

#[derive(Default)]
struct SlabObjects {
    addresses: Vec<u64>,
    unallocated_addresses: Vec<u64>,
    complete: bool,
}

/// Read the legacy SLAB allocator cache inventory (the SLUB allocator is not
/// implemented by Volatility 2's linux_slabinfo plugin either).
pub fn scan_linux_slabinfo(image: &MemoryImage, max_results: usize) -> Result<LinuxSlabInfoResult> {
    let tasks = scan_linux_processes(image, 100_000)?;
    scan_linux_slabinfo_with_tasks(image, &tasks, max_results)
}

pub(crate) fn scan_linux_slabinfo_with_tasks(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    max_results: usize,
) -> Result<LinuxSlabInfoResult> {
    scan_linux_slabinfo_internal(image, tasks, max_results, None, false)
}

pub(crate) fn scan_linux_slab_cache_objects(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    cache_name: &str,
    max_results: usize,
    include_unallocated: bool,
) -> Result<LinuxSlabInfoResult> {
    scan_linux_slabinfo_internal(
        image,
        tasks,
        max_results,
        Some(cache_name),
        include_unallocated,
    )
}

fn scan_linux_slabinfo_internal(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    max_results: usize,
    object_cache: Option<&str>,
    include_unallocated: bool,
) -> Result<LinuxSlabInfoResult> {
    let max_results = max_results.clamp(1, MAX_CACHES);
    let banner_scan = extract_linux_banners(image, 100)?;
    let Some(banner) = banner_scan.banners.first() else {
        return Ok(blocked(
            None,
            None,
            max_results,
            "Linux kernel banner was not recovered.",
        ));
    };
    let release = banner
        .banner
        .split_whitespace()
        .nth(2)
        .unwrap_or_default()
        .to_string();
    if release.is_empty() {
        return Ok(blocked(
            None,
            None,
            max_results,
            "Linux banner does not contain a kernel release.",
        ));
    }
    let mut last = None;
    let mut attempts = 0usize;
    visit_linux_profiles_with(
        &release,
        &banner.banner,
        |profile| {
            Some((
                parse_layout(profile),
                linux_symbol_address(profile, "cache_chain"),
                linux_symbol_address(profile, "slab_caches").is_some(),
            ))
        },
        |profile, (layout, cache_chain_symbol, has_slab_caches)| {
            attempts += 1;
            if tasks.profile_source.as_deref() != Some(profile.source.as_str()) {
                return Ok(false);
            }
            let result = if cache_chain_symbol.is_some() {
                if let Some(layout) = layout.as_ref() {
                    scan_legacy_slab(
                        image,
                        &release,
                        &profile,
                        &tasks.tasks,
                        layout,
                        max_results,
                        object_cache,
                        include_unallocated,
                    )
                } else {
                    blocked(
                        Some(release.clone()),
                        Some(profile.source.clone()),
                        max_results,
                        "Matched profile has cache_chain but lacks required kmem_cache, kmem_list3, slab, or list_head layouts.",
                    )
                }
            } else if has_slab_caches {
                unsupported_result(
                    image,
                    &profile,
                    tasks,
                    max_results,
                    "Matched kernel profile uses the SLUB slab_caches global; Volatility 2 linux_slabinfo supports the older SLAB cache_chain path only.",
                )
            } else {
                unsupported_result(
                    image,
                    &profile,
                    tasks,
                    max_results,
                    "Matched profile has neither the legacy cache_chain nor a recognized slab_caches global.",
                )
            };
            last = Some(result);
            Ok(true)
        },
    )?;
    let Some(mut result) = last else {
        return Ok(blocked(
            Some(release),
            None,
            max_results,
            "No exact-release profile described the legacy kmem_cache/slab/list layouts and cache_chain symbol.",
        ));
    };
    if attempts > 1 {
        result
            .completed_checks
            .push(format!("checked {attempts} exact-release profiles"));
    }
    Ok(result)
}

fn parse_layout(profile: &LinuxProfile) -> Option<Layout> {
    let pointer_width = profile
        .isf
        .as_ref()
        .and_then(isf_pointer_width)
        .or_else(|| dwarf_structure_size(&profile.dwarf, "list_head").map(|size| size / 2))?;
    if !matches!(pointer_width, 4 | 8) {
        return None;
    }
    let member = |structure: &str, field: &str| -> Option<usize> {
        profile
            .isf
            .as_ref()
            .and_then(|isf| isf_member_offset(isf, structure, field))
            .or_else(|| dwarf_member_offset(&profile.dwarf, structure, field))
    };
    let size = |structure: &str| -> Option<usize> {
        profile
            .isf
            .as_ref()
            .and_then(|isf| isf_structure_size(isf, structure))
            .or_else(|| dwarf_structure_size(&profile.dwarf, structure))
    };
    let nodelists_pointer = profile
        .isf
        .as_ref()
        .and_then(|isf| isf.pointer("/user_types/kmem_cache/fields/nodelists/type/kind"))
        .and_then(Value::as_str)
        .map(|kind| kind == "pointer")
        .or_else(|| {
            dwarf_member_type(&profile.dwarf, "kmem_cache", "nodelists")
                .and_then(|type_id| dwarf_type_is_pointer(&profile.dwarf, type_id, 0))
        })?;
    let layout = Layout {
        pointer_width,
        cache_size: size("kmem_cache")?,
        cache_next: member("kmem_cache", "next")?,
        cache_prev: member("kmem_cache", "prev")?,
        cache_name: member("kmem_cache", "name")?,
        cache_buffer_size: member("kmem_cache", "buffer_size")?,
        cache_num: member("kmem_cache", "num")?,
        cache_gfporder: member("kmem_cache", "gfporder")?,
        cache_nodelists: member("kmem_cache", "nodelists")?,
        nodelists_pointer,
        list_size: size("list_head")?,
        list_next: member("list_head", "next")?,
        list_prev: member("list_head", "prev")?,
        kmem_list3_size: size("kmem_list3")?,
        full: member("kmem_list3", "slabs_full")?,
        partial: member("kmem_list3", "slabs_partial")?,
        free: member("kmem_list3", "slabs_free")?,
        slab_size: size("slab")?,
        slab_list: member("slab", "list")?,
        slab_inuse: member("slab", "inuse")?,
        slab_s_mem: member("slab", "s_mem"),
        slab_free: member("slab", "free"),
    };
    if layout.cache_next.checked_add(pointer_width)? > layout.cache_size
        || layout.cache_prev.checked_add(pointer_width)? > layout.cache_size
        || layout.cache_nodelists.checked_add(if nodelists_pointer {
            pointer_width
        } else {
            layout.kmem_list3_size
        })? > layout.cache_size
        || layout.list_size < pointer_width * 2
        || layout.kmem_list3_size < layout.free + layout.list_size
        || layout.slab_size < layout.slab_inuse + 4
        || layout.slab_free.is_some_and(|offset| {
            offset
                .checked_add(4)
                .is_none_or(|end| end > layout.slab_size)
        })
        || layout.slab_s_mem.is_some_and(|offset| {
            offset
                .checked_add(pointer_width)
                .is_none_or(|end| end > layout.slab_size)
        })
        || layout.slab_size < layout.slab_list + layout.list_size
    {
        return None;
    }
    Some(layout)
}

fn dwarf_type_is_pointer(dwarf: &str, type_id: usize, depth: usize) -> Option<bool> {
    if depth > 8 {
        return None;
    }
    let wanted = format!("0x{type_id:x}");
    let line = dwarf
        .lines()
        .find(|line| die_identifier(line) == Some(wanted.as_str()))?;
    if line.contains("DW_TAG_pointer_type") {
        return Some(true);
    }
    if line.contains("DW_TAG_array_type") {
        return type_reference(line, "DW_AT_type")
            .and_then(|next| dwarf_type_is_pointer(dwarf, next, depth + 1));
    }
    if line.contains("DW_TAG_structure_type")
        || line.contains("DW_TAG_union_type")
        || line.contains("DW_TAG_base_type")
        || line.contains("DW_TAG_enumeration_type")
    {
        return Some(false);
    }
    type_reference(line, "DW_AT_type")
        .and_then(|next| dwarf_type_is_pointer(dwarf, next, depth + 1))
}

fn scan_legacy_slab(
    image: &MemoryImage,
    release: &str,
    profile: &LinuxProfile,
    tasks: &[LinuxTask],
    layout: &Layout,
    max_results: usize,
    object_cache: Option<&str>,
    include_unallocated: bool,
) -> LinuxSlabInfoResult {
    let direct_map = infer_direct_map_base(tasks);
    let resolved = if layout.pointer_width == 4 {
        resolve_kernel_symbol_runtime_x86(image, profile, tasks, direct_map, "cache_chain")
    } else {
        resolve_kernel_symbol_runtime(image, profile, tasks, direct_map, "cache_chain")
    };
    let Some((root, cache_chain)) = resolved else {
        return blocked(
            Some(release.to_string()),
            Some(profile.source.clone()),
            max_results,
            "cache_chain could not be resolved through the supported kernel mapping.",
        );
    };
    let Some(cache_head) = read_kernel_range(
        image,
        root,
        direct_map,
        cache_chain,
        layout.list_size,
        layout.pointer_width,
    ) else {
        return blocked(
            Some(release.to_string()),
            Some(profile.source.clone()),
            max_results,
            "cache_chain list head is not readable.",
        );
    };
    let Some(mut cache_node) = read_pointer(&cache_head, layout.list_next, layout.pointer_width)
    else {
        return blocked(
            Some(release.to_string()),
            Some(profile.source.clone()),
            max_results,
            "cache_chain next pointer is truncated.",
        );
    };
    let Some(cache_tail) = read_pointer(&cache_head, layout.list_prev, layout.pointer_width) else {
        return blocked(
            Some(release.to_string()),
            Some(profile.source.clone()),
            max_results,
            "cache_chain previous pointer is truncated.",
        );
    };
    let mut previous_node = cache_chain;
    let sentinel = cache_chain;
    let mut seen = std::collections::HashSet::new();
    let mut caches = Vec::new();
    let mut diagnostics = Vec::new();
    let mut truncated = false;
    while cache_node != sentinel {
        if (object_cache.is_none() && caches.len() >= max_results) || seen.len() >= MAX_CACHES {
            truncated = true;
            diagnostics.push(if object_cache.is_some() {
                format!("cache_chain traversal reached the {MAX_CACHES} cache safety bound")
            } else {
                format!("cache result limit {max_results} reached")
            });
            break;
        }
        if !kernel_pointer(cache_node, layout.pointer_width) || !seen.insert(cache_node) {
            diagnostics.push(format!(
                "cache_chain contains invalid or repeated node 0x{cache_node:x}"
            ));
            break;
        }
        let Some(cache_address) = cache_node.checked_sub(layout.cache_next as u64) else {
            diagnostics.push("cache list node underflows its kmem_cache structure".into());
            break;
        };
        let Some(cache_bytes) = read_kernel_range(
            image,
            root,
            direct_map,
            cache_address,
            layout.cache_size,
            layout.pointer_width,
        ) else {
            diagnostics.push(format!("kmem_cache at 0x{cache_address:x} is unreadable"));
            break;
        };
        let Some(next_node) = read_pointer(&cache_bytes, layout.cache_next, layout.pointer_width)
        else {
            diagnostics.push(format!(
                "kmem_cache at 0x{cache_address:x} has a truncated next link"
            ));
            break;
        };
        let Some(prev_node) = read_pointer(&cache_bytes, layout.cache_prev, layout.pointer_width)
        else {
            diagnostics.push(format!(
                "kmem_cache at 0x{cache_address:x} has a truncated previous link"
            ));
            break;
        };
        if prev_node != previous_node {
            diagnostics.push(format!(
                "kmem_cache at 0x{cache_address:x} has an inconsistent previous link"
            ));
            break;
        }
        let name_pointer =
            read_pointer(&cache_bytes, layout.cache_name, layout.pointer_width).unwrap_or_default();
        let name = read_kernel_c_string(
            image,
            root,
            direct_map,
            name_pointer,
            MAX_NAME_BYTES,
            layout.pointer_width,
        )
        .unwrap_or_else(|| format!("<unreadable@0x{name_pointer:x}>"));
        if object_cache.is_some_and(|wanted| wanted != name) {
            previous_node = cache_node;
            cache_node = next_node;
            continue;
        }
        let buffer_size =
            u64::from(read_u32(&cache_bytes, layout.cache_buffer_size).unwrap_or_default());
        let objects_per_slab =
            u64::from(read_u32(&cache_bytes, layout.cache_num).unwrap_or_default());
        let gfporder = u64::from(read_u32(&cache_bytes, layout.cache_gfporder).unwrap_or_default());
        let nodelists_base = if layout.nodelists_pointer {
            read_pointer(&cache_bytes, layout.cache_nodelists, layout.pointer_width)
                .unwrap_or_default()
        } else {
            cache_address + layout.cache_nodelists as u64
        };
        if !kernel_pointer(nodelists_base, layout.pointer_width) {
            diagnostics.push(format!(
                "cache {name} has invalid nodelists pointer 0x{nodelists_base:x}"
            ));
            previous_node = cache_node;
            cache_node = next_node;
            continue;
        }
        let nodelist = if layout.nodelists_pointer {
            nodelists_base
        } else {
            nodelists_base
        };
        let full = count_slab_list(
            image,
            root,
            direct_map,
            nodelist + layout.full as u64,
            layout,
            false,
        );
        let partial = count_slab_list(
            image,
            root,
            direct_map,
            nodelist + layout.partial as u64,
            layout,
            true,
        );
        let free = count_slab_list(
            image,
            root,
            direct_map,
            nodelist + layout.free as u64,
            layout,
            false,
        );
        if !full.complete || !partial.complete || !free.complete {
            diagnostics.push(format!("cache {name} slab lists were incomplete"));
        }
        let mut object_addresses = Vec::new();
        let mut unallocated_object_addresses = Vec::new();
        if object_cache.is_some() {
            let object_limit = max_results.saturating_add(1).min(MAX_SLAB_OBJECTS);
            let mut full_objects = collect_slab_list_objects(
                image,
                root,
                direct_map,
                nodelist + layout.full as u64,
                layout,
                objects_per_slab,
                buffer_size,
                false,
                false,
                include_unallocated,
                object_limit,
            );
            let mut partial_objects = collect_slab_list_objects(
                image,
                root,
                direct_map,
                nodelist + layout.partial as u64,
                layout,
                objects_per_slab,
                buffer_size,
                true,
                false,
                include_unallocated,
                object_limit,
            );
            let mut free_objects = if include_unallocated {
                collect_slab_list_objects(
                    image,
                    root,
                    direct_map,
                    nodelist + layout.free as u64,
                    layout,
                    objects_per_slab,
                    buffer_size,
                    false,
                    true,
                    true,
                    object_limit,
                )
            } else {
                SlabObjects {
                    complete: true,
                    ..SlabObjects::default()
                }
            };
            if !full_objects.complete || !partial_objects.complete || !free_objects.complete {
                diagnostics.push(format!("cache {name} object enumeration was incomplete"));
            }
            object_addresses.append(&mut full_objects.addresses);
            object_addresses.append(&mut partial_objects.addresses);
            unallocated_object_addresses.append(&mut partial_objects.unallocated_addresses);
            unallocated_object_addresses.append(&mut free_objects.unallocated_addresses);
        }
        let total_slabs = full
            .count
            .saturating_add(partial.count)
            .saturating_add(free.count);
        let active_slabs = full.count.saturating_add(partial.count);
        let active_objects = full
            .count
            .saturating_mul(objects_per_slab)
            .saturating_add(partial.inuse);
        let total_objects = total_slabs.saturating_mul(objects_per_slab);
        caches.push(LinuxSlabCache {
            name,
            active_objects,
            total_objects,
            object_size: buffer_size,
            objects_per_slab,
            pages_per_slab: (gfporder < 64).then(|| 1u64 << gfporder),
            active_slabs,
            total_slabs,
            address: cache_address,
            validation: "linked kmem_cache with bounded SLAB lists",
            object_addresses,
            unallocated_object_addresses,
        });
        previous_node = cache_node;
        cache_node = next_node;
    }
    if previous_node != cache_tail && cache_node == sentinel {
        diagnostics.push("cache_chain tail pointer does not match the final visited cache".into());
    }
    let status = if !diagnostics.is_empty() || truncated {
        "incomplete"
    } else if caches.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    LinuxSlabInfoResult {
        extractor: "linux_slabinfo",
        status,
        kernel_release: Some(release.to_string()),
        profile_source: Some(profile.source.clone()),
        slab_implementation: Some("SLAB"),
        cache_count: caches.len(),
        caches,
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks: vec![
            "relocated cache_chain through the matched Linux profile and validated captured kernel page tables".into(),
            "walked linked kmem_cache records and counted full, partial, and free slab lists".into(),
            "computed active and total object counts using the Volatility 2 SLAB formulas".into(),
        ],
        limitations: vec![
            "Only the legacy SLAB cache_chain/kmem_list3 allocator is supported. SLUB's slab_caches path is detected but not decoded.",
            "The linux-slabinfo output reports cache summaries; object addresses are consumed internally by linux-dentry-cache rather than returned here. SLAB object recovery has not been image-compared with Volatility.",
        ]
        .into_iter()
        .map(str::to_string)
        .collect(),
        profile: Some(profile.clone()),
        kernel_root: Some(root),
        direct_map_base: direct_map,
        pointer_width: Some(layout.pointer_width),
    }
}

fn collect_slab_list_objects(
    image: &MemoryImage,
    root: u64,
    direct_map: Option<u64>,
    head: u64,
    layout: &Layout,
    objects_per_slab: u64,
    object_size: u64,
    partial: bool,
    all_unallocated: bool,
    include_unallocated: bool,
    max_objects: usize,
) -> SlabObjects {
    let mut result = SlabObjects::default();
    if max_objects == 0 {
        return result;
    }
    if objects_per_slab == 0 || objects_per_slab > MAX_SLAB_OBJECTS as u64 || object_size == 0 {
        return result;
    }
    let Some(head_bytes) = read_kernel_range(
        image,
        root,
        direct_map,
        head,
        layout.list_size,
        layout.pointer_width,
    ) else {
        return result;
    };
    let Some(mut node) = read_pointer(&head_bytes, layout.list_next, layout.pointer_width) else {
        return result;
    };
    let Some(tail) = read_pointer(&head_bytes, layout.list_prev, layout.pointer_width) else {
        return result;
    };
    let mut previous = head;
    let mut seen = std::collections::HashSet::new();
    let mut slab_count = 0usize;
    while node != head {
        let object_limit_reached = if all_unallocated {
            result.unallocated_addresses.len() >= max_objects
        } else if partial && include_unallocated {
            result.addresses.len() >= max_objects
                && result.unallocated_addresses.len() >= max_objects
        } else {
            result.addresses.len() >= max_objects
        };
        if !kernel_pointer(node, layout.pointer_width)
            || !seen.insert(node)
            || object_limit_reached
            || slab_count >= MAX_SLABS_PER_CACHE
        {
            return result;
        }
        slab_count += 1;
        let Some(slab_address) = node.checked_sub(layout.slab_list as u64) else {
            return result;
        };
        let Some(slab) = read_kernel_range(
            image,
            root,
            direct_map,
            slab_address,
            layout.slab_size,
            layout.pointer_width,
        ) else {
            return result;
        };
        let Some(next) = read_pointer(
            &slab,
            layout.slab_list + layout.list_next,
            layout.pointer_width,
        ) else {
            return result;
        };
        let Some(back) = read_pointer(
            &slab,
            layout.slab_list + layout.list_prev,
            layout.pointer_width,
        ) else {
            return result;
        };
        if back != previous {
            return result;
        }
        let Some(memory) = layout
            .slab_s_mem
            .and_then(|offset| read_pointer(&slab, offset, layout.pointer_width))
            .filter(|address| kernel_pointer(*address, layout.pointer_width))
        else {
            return result;
        };
        let mut free = vec![
            false;
            usize::try_from(objects_per_slab)
                .unwrap_or(usize::MAX)
                .min(MAX_SLAB_OBJECTS)
        ];
        if partial {
            let Some(mut free_index) = layout.slab_free.and_then(|offset| read_u32(&slab, offset))
            else {
                return result;
            };
            let mut free_seen = std::collections::HashSet::new();
            while free_index != u32::MAX {
                let index = free_index as usize;
                if index >= free.len() || !free_seen.insert(index) {
                    return result;
                }
                free[index] = true;
                let Some(bufctl_offset) = index
                    .checked_mul(4)
                    .and_then(|offset| layout.slab_size.checked_add(offset))
                else {
                    return result;
                };
                let Some(bufctl_address) = slab_address.checked_add(bufctl_offset as u64) else {
                    return result;
                };
                let Some(bufctl) = read_kernel_range(
                    image,
                    root,
                    direct_map,
                    bufctl_address,
                    4,
                    layout.pointer_width,
                ) else {
                    return result;
                };
                let Some(next_free) = read_u32(&bufctl, 0) else {
                    return result;
                };
                free_index = next_free;
            }
        }
        for index in 0..free.len() {
            let unallocated = all_unallocated || (partial && free[index]);
            if unallocated && !include_unallocated {
                continue;
            }
            if !all_unallocated && !partial && free[index] {
                continue;
            }
            let Some(address) =
                memory.checked_add((index as u64).checked_mul(object_size).unwrap_or(u64::MAX))
            else {
                return result;
            };
            if !kernel_pointer(address, layout.pointer_width) {
                return result;
            }
            if unallocated {
                if result.unallocated_addresses.len() < max_objects {
                    result.unallocated_addresses.push(address);
                }
            } else {
                if result.addresses.len() < max_objects {
                    result.addresses.push(address);
                }
            }
        }
        previous = node;
        node = next;
    }
    result.complete = previous == tail;
    result
}

fn count_slab_list(
    image: &MemoryImage,
    root: u64,
    direct_map: Option<u64>,
    head: u64,
    layout: &Layout,
    count_inuse: bool,
) -> ListCount {
    let mut result = ListCount::default();
    let Some(head_bytes) = read_kernel_range(
        image,
        root,
        direct_map,
        head,
        layout.list_size,
        layout.pointer_width,
    ) else {
        return result;
    };
    let Some(mut node) = read_pointer(&head_bytes, layout.list_next, layout.pointer_width) else {
        return result;
    };
    let Some(tail) = read_pointer(&head_bytes, layout.list_prev, layout.pointer_width) else {
        return result;
    };
    let sentinel = head;
    let mut previous = head;
    let mut seen = std::collections::HashSet::new();
    while node != sentinel {
        if !kernel_pointer(node, layout.pointer_width)
            || !seen.insert(node)
            || result.count >= MAX_SLABS_PER_CACHE as u64
        {
            return result;
        }
        let Some(slab_address) = node.checked_sub(layout.slab_list as u64) else {
            return result;
        };
        let Some(slab_bytes) = read_kernel_range(
            image,
            root,
            direct_map,
            slab_address,
            layout.slab_size,
            layout.pointer_width,
        ) else {
            return result;
        };
        let Some(next) = read_pointer(
            &slab_bytes,
            layout.slab_list + layout.list_next,
            layout.pointer_width,
        ) else {
            return result;
        };
        let Some(prev) = read_pointer(
            &slab_bytes,
            layout.slab_list + layout.list_prev,
            layout.pointer_width,
        ) else {
            return result;
        };
        if prev != previous {
            return result;
        }
        result.count += 1;
        if count_inuse {
            result.inuse = result.inuse.saturating_add(u64::from(
                read_u32(&slab_bytes, layout.slab_inuse).unwrap_or_default(),
            ));
        }
        previous = node;
        node = next;
    }
    result.complete = previous == tail;
    result
}

fn read_kernel_c_string(
    image: &MemoryImage,
    root: u64,
    direct_map: Option<u64>,
    address: u64,
    max_len: usize,
    pointer_width: usize,
) -> Option<String> {
    if !kernel_pointer(address, pointer_width) {
        return None;
    }
    let mut bytes = Vec::new();
    while bytes.len() < max_len {
        let current = address.checked_add(bytes.len() as u64)?;
        let page_remaining = 4096 - (current as usize & 4095);
        let count = page_remaining.min(max_len - bytes.len());
        let chunk = read_kernel_range(image, root, direct_map, current, count, pointer_width)?;
        let end = chunk
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(chunk.len());
        for value in &chunk[..end] {
            if !(value.is_ascii_graphic() || *value == b' ' || *value == b'_' || *value == b'-') {
                return None;
            }
        }
        bytes.extend_from_slice(&chunk[..end]);
        if end < chunk.len() {
            break;
        }
    }
    (!bytes.is_empty()).then(|| String::from_utf8_lossy(&bytes).into_owned())
}

fn unsupported_result(
    image: &MemoryImage,
    profile: &LinuxProfile,
    tasks: &LinuxProcessResult,
    max_results: usize,
    diagnostic: &str,
) -> LinuxSlabInfoResult {
    let pointer_width = profile
        .isf
        .as_ref()
        .and_then(isf_pointer_width)
        .or_else(|| parse_task_layout_from_profile(profile).map(|layout| layout.pointer_width));
    let direct_map_base = infer_direct_map_base(&tasks.tasks);
    let kernel_root = pointer_width
        .and_then(|width| match width {
            4 => resolve_kernel_symbol_runtime_x86(
                image,
                profile,
                &tasks.tasks,
                direct_map_base,
                "init_task",
            ),
            8 => resolve_kernel_symbol_runtime(
                image,
                profile,
                &tasks.tasks,
                direct_map_base,
                "init_task",
            ),
            _ => None,
        })
        .map(|(root, _)| root);
    LinuxSlabInfoResult {
        extractor: "linux_slabinfo", status: "unsupported", kernel_release: tasks.kernel_release.clone(),
        profile_source: Some(profile.source.clone()), slab_implementation: Some("SLUB or unknown"), caches: Vec::new(),
        cache_count: 0, result_limit: max_results, truncated: false,
        diagnostics: vec![diagnostic.into()], completed_checks: vec![
            "matched an exact-release Linux profile".into(),
            if kernel_root.is_some() { "resolved the kernel page-table root from the matched init_task symbol".into() } else { "could not resolve a kernel page-table root from init_task".into() },
        ],
        limitations: vec!["Only the legacy SLAB cache_chain/kmem_list3 allocator is currently decoded; SLUB support is pending.".into()],
        profile: Some(profile.clone()), kernel_root, direct_map_base, pointer_width,
    }
}

fn blocked(
    release: Option<String>,
    source: Option<String>,
    max_results: usize,
    diagnostic: &str,
) -> LinuxSlabInfoResult {
    LinuxSlabInfoResult {
        extractor: "linux_slabinfo", status: "blocked", kernel_release: release, profile_source: source,
        slab_implementation: None, caches: Vec::new(), cache_count: 0, result_limit: max_results,
        truncated: false, diagnostics: vec![diagnostic.into()], completed_checks: Vec::new(),
        limitations: vec!["Requires an exact-release Linux profile with the SLAB cache_chain and a validated x86_64 page-table or 32-bit direct-map mapping.".into()],
        profile: None, kernel_root: None, direct_map_base: None, pointer_width: None,
    }
}

pub(crate) fn read_kernel_range(
    image: &MemoryImage,
    root: u64,
    direct_map: Option<u64>,
    address: u64,
    length: usize,
    pointer_width: usize,
) -> Option<Vec<u8>> {
    if pointer_width == 8 {
        read_kernel_virtual_range(image, root, direct_map, address, length)
    } else {
        read_virtual_range_x86_auto(image, root, address, length).ok()
    }
}

fn kernel_pointer(address: u64, pointer_width: usize) -> bool {
    match pointer_width {
        4 => address >= 0x8000_0000 && address <= u32::MAX as u64 && address & 3 == 0,
        8 => address >= 0xffff_8000_0000_0000 && address < 0xffff_ffff_ffff_f000,
        _ => false,
    }
}

fn read_pointer(bytes: &[u8], offset: usize, pointer_width: usize) -> Option<u64> {
    match pointer_width {
        4 => Some(u64::from(read_u32(bytes, offset)?)),
        8 => read_u64(bytes, offset),
        _ => None,
    }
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
