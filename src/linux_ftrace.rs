use anyhow::Result;
use serde::Serialize;
use std::collections::{HashMap, HashSet};

use crate::image::MemoryImage;
use crate::linux_banner::extract_linux_banners;
use crate::linux_dmesg::{
    read_kernel_virtual_range, resolve_kernel_symbol_runtime, resolve_kernel_symbol_runtime_x86,
};
use crate::linux_kthreads::resolve_linux_module_symbol_names;
use crate::linux_modules::{LinuxModuleResult, scan_linux_modules};
use crate::linux_process_memory::{infer_direct_map_base, isf_member_offset, isf_structure_size};
use crate::linux_processes::{
    LinuxProcessResult, LinuxProfile, isf_pointer_width, linux_symbol_address,
    scan_linux_processes, visit_linux_profiles_with,
};
use crate::x86_paging::read_virtual_range_x86_auto;

const MAX_OPS: usize = 100_000;
const MAX_BUCKETS: usize = 1 << 20;
const MAX_ENTRIES_PER_BUCKET: usize = 65_536;
const MAX_HOOKS: usize = 1_000_000;
const MAX_FTRACE_SYMBOLS: usize = 100_000;
const MAX_FTRACE_NAME_BYTES: usize = 256;

#[derive(Clone, Debug)]
pub(crate) struct LinuxFtraceSymbol {
    pub address: u64,
    pub size: u64,
    pub module_name: String,
    pub name: String,
    pub symbol_type: char,
}

#[derive(Clone, Debug)]
pub(crate) struct LinuxFtraceSymbolScan {
    pub symbols: Vec<LinuxFtraceSymbol>,
    pub incomplete: bool,
    pub truncated: bool,
    pub supported_sources: usize,
}

#[derive(Clone, Copy)]
struct FtraceModuleSymbolLayout {
    pointer_width: usize,
    map_size: usize,
    map_list: usize,
    map_funcs: usize,
    map_module: usize,
    module_size: usize,
    module_name: usize,
    module_name_size: usize,
    func_size: usize,
    func_list: usize,
    func_name: usize,
    func_ip: usize,
    func_size_field: usize,
    list_head_size: usize,
    list_next: usize,
    list_prev: usize,
}

#[derive(Clone, Copy)]
struct FtraceTrampolineLayout {
    pointer_width: usize,
    ops_size: usize,
    ops_list: usize,
    trampoline: usize,
    trampoline_size: usize,
    list_head_size: usize,
    list_next: usize,
    list_prev: usize,
}

/// Enumerate the ftrace symbols Volatility exposes from module ftrace maps and
/// trampoline registrations. This is separate from active ftrace hook checks.
pub(crate) fn enumerate_linux_ftrace_symbols(
    image: &MemoryImage,
    root: u64,
    direct_map: Option<u64>,
    profile: &LinuxProfile,
    tasks: &[crate::linux_processes::LinuxTask],
    max_results: usize,
) -> Option<LinuxFtraceSymbolScan> {
    let mut result = LinuxFtraceSymbolScan {
        symbols: Vec::new(),
        incomplete: false,
        truncated: false,
        supported_sources: 0,
    };
    if let Some(layout) = parse_ftrace_module_symbol_layout(profile) {
        result.supported_sources += 1;
        let Some((resolved_root, head)) =
            resolve_kernel_symbol_runtime(image, profile, tasks, direct_map, "ftrace_mod_maps")
        else {
            result.incomplete = true;
            return Some(result);
        };
        if resolved_root != root {
            result.incomplete = true;
            return Some(result);
        }
        let (maps, complete, truncated) = walk_list_head(
            image,
            root,
            direct_map,
            head,
            layout.map_list,
            layout.map_size,
            layout.list_head_size,
            layout.list_next,
            layout.list_prev,
            layout.pointer_width,
            max_results.min(MAX_FTRACE_SYMBOLS),
        );
        result.incomplete |= !complete;
        result.truncated |= truncated;
        for map_address in maps {
            if result.symbols.len() >= max_results {
                result.truncated = true;
                break;
            }
            let Some(map) =
                read_kernel_virtual_range(image, root, direct_map, map_address, layout.map_size)
            else {
                result.incomplete = true;
                continue;
            };
            let Some(module_address) = read_word(&map, layout.map_module, layout.pointer_width)
                .filter(|value| is_kernel_pointer(*value, layout.pointer_width))
            else {
                result.incomplete = true;
                continue;
            };
            let Some(module) = read_kernel_range_for_arch(
                image,
                root,
                direct_map,
                layout.pointer_width,
                module_address,
                layout.module_size,
            ) else {
                result.incomplete = true;
                continue;
            };
            let Some(module_name) =
                read_fixed_array_name(&module, layout.module_name, layout.module_name_size)
            else {
                result.incomplete = true;
                continue;
            };
            let Some(funcs_head) = map_address.checked_add(layout.map_funcs as u64) else {
                result.incomplete = true;
                continue;
            };
            let (functions, complete, truncated) = walk_list_head(
                image,
                root,
                direct_map,
                funcs_head,
                layout.func_list,
                layout.func_size,
                layout.list_head_size,
                layout.list_next,
                layout.list_prev,
                layout.pointer_width,
                max_results.saturating_sub(result.symbols.len()),
            );
            result.incomplete |= !complete;
            result.truncated |= truncated;
            for function_address in functions {
                if result.symbols.len() >= max_results {
                    result.truncated = true;
                    break;
                }
                let Some(function) = read_kernel_virtual_range(
                    image,
                    root,
                    direct_map,
                    function_address,
                    layout.func_size,
                ) else {
                    result.incomplete = true;
                    continue;
                };
                let Some(name_pointer) =
                    read_word(&function, layout.func_name, layout.pointer_width)
                        .filter(|value| is_kernel_pointer(*value, layout.pointer_width))
                else {
                    result.incomplete = true;
                    continue;
                };
                let Some(name) = read_kernel_name(
                    image,
                    root,
                    direct_map,
                    layout.pointer_width,
                    name_pointer,
                    MAX_FTRACE_NAME_BYTES,
                ) else {
                    result.incomplete = true;
                    continue;
                };
                let Some(address) = read_word(&function, layout.func_ip, layout.pointer_width)
                else {
                    result.incomplete = true;
                    continue;
                };
                let Some(size) = read_word(&function, layout.func_size_field, layout.pointer_width)
                else {
                    result.incomplete = true;
                    continue;
                };
                if !is_kernel_pointer(address, layout.pointer_width) || size > 1024 * 1024 * 1024 {
                    result.incomplete = true;
                    continue;
                }
                result.symbols.push(LinuxFtraceSymbol {
                    address,
                    size,
                    module_name: module_name.clone(),
                    name,
                    symbol_type: 'T',
                });
            }
        }
    }
    if let Some(layout) = parse_ftrace_trampoline_symbol_layout(profile) {
        result.supported_sources += 1;
        let Some((resolved_root, head)) = resolve_kernel_symbol_runtime(
            image,
            profile,
            tasks,
            direct_map,
            "ftrace_ops_trampoline_list",
        ) else {
            result.incomplete = true;
            return Some(result);
        };
        if resolved_root != root {
            result.incomplete = true;
            return Some(result);
        }
        let (operations, complete, truncated) = walk_list_head(
            image,
            root,
            direct_map,
            head,
            layout.ops_list,
            layout.ops_size,
            layout.list_head_size,
            layout.list_next,
            layout.list_prev,
            layout.pointer_width,
            max_results.saturating_sub(result.symbols.len()),
        );
        result.incomplete |= !complete;
        result.truncated |= truncated;
        for operation_address in operations {
            if result.symbols.len() >= max_results {
                result.truncated = true;
                break;
            }
            let Some(operation) = read_kernel_virtual_range(
                image,
                root,
                direct_map,
                operation_address,
                layout.ops_size,
            ) else {
                result.incomplete = true;
                continue;
            };
            let Some(address) = read_word(&operation, layout.trampoline, layout.pointer_width)
            else {
                result.incomplete = true;
                continue;
            };
            let Some(size) = read_word(&operation, layout.trampoline_size, layout.pointer_width)
            else {
                result.incomplete = true;
                continue;
            };
            if !is_kernel_pointer(address, layout.pointer_width) || size > 1024 * 1024 * 1024 {
                result.incomplete = true;
                continue;
            }
            result.symbols.push(LinuxFtraceSymbol {
                address,
                size,
                module_name: "__builtin__ftrace".into(),
                name: "ftrace_trampoline".into(),
                symbol_type: 't',
            });
        }
    }
    if result.supported_sources == 0 {
        None
    } else {
        result.symbols.sort_by(|left, right| {
            left.address
                .cmp(&right.address)
                .then_with(|| left.name.cmp(&right.name))
                .then_with(|| left.module_name.cmp(&right.module_name))
        });
        result.symbols.dedup_by(|left, right| {
            left.address == right.address
                && left.name == right.name
                && left.module_name == right.module_name
        });
        Some(result)
    }
}

fn parse_ftrace_module_symbol_layout(profile: &LinuxProfile) -> Option<FtraceModuleSymbolLayout> {
    let isf = profile.isf.as_ref()?;
    let pointer_width = isf_pointer_width(isf)?;
    if pointer_width != 8 || linux_symbol_address(profile, "ftrace_mod_maps").is_none() {
        return None;
    }
    let member = |ty: &str, field: &str| isf_member_offset(isf, ty, field);
    let size = |ty: &str| isf_structure_size(isf, ty);
    let module_name = member("module", "name")?;
    let module_name_size = isf
        .pointer("/user_types/module/fields/name/type/count")
        .and_then(serde_json::Value::as_u64)
        .and_then(|value| usize::try_from(value).ok())?;
    let layout = FtraceModuleSymbolLayout {
        pointer_width,
        map_size: size("ftrace_mod_map")?,
        map_list: member("ftrace_mod_map", "list")?,
        map_funcs: member("ftrace_mod_map", "funcs")?,
        map_module: member("ftrace_mod_map", "mod")?,
        module_size: size("module")?,
        module_name,
        module_name_size,
        func_size: size("ftrace_mod_func")?,
        func_list: member("ftrace_mod_func", "list")?,
        func_name: member("ftrace_mod_func", "name")?,
        func_ip: member("ftrace_mod_func", "ip")?,
        func_size_field: member("ftrace_mod_func", "size")?,
        list_head_size: size("list_head")?,
        list_next: member("list_head", "next")?,
        list_prev: member("list_head", "prev")?,
    };
    if !(pointer_width..=1024 * 1024).contains(&layout.map_size)
        || !(pointer_width..=1024 * 1024).contains(&layout.module_size)
        || !(pointer_width..=1024 * 1024).contains(&layout.func_size)
        || !(pointer_width..=4096).contains(&layout.list_head_size)
        || !(1..=MAX_FTRACE_NAME_BYTES).contains(&layout.module_name_size)
        || layout.map_list.checked_add(layout.list_head_size)? > layout.map_size
        || layout.map_funcs.checked_add(layout.list_head_size)? > layout.map_size
        || layout.map_module.checked_add(pointer_width)? > layout.map_size
        || layout.module_name.checked_add(layout.module_name_size)? > layout.module_size
        || layout.func_list.checked_add(layout.list_head_size)? > layout.func_size
        || layout.func_name.checked_add(pointer_width)? > layout.func_size
        || layout.func_ip.checked_add(pointer_width)? > layout.func_size
        || layout.func_size_field.checked_add(pointer_width)? > layout.func_size
        || layout.list_next.checked_add(pointer_width)? > layout.list_head_size
        || layout.list_prev.checked_add(pointer_width)? > layout.list_head_size
    {
        return None;
    }
    Some(layout)
}

fn parse_ftrace_trampoline_symbol_layout(profile: &LinuxProfile) -> Option<FtraceTrampolineLayout> {
    let isf = profile.isf.as_ref()?;
    let pointer_width = isf_pointer_width(isf)?;
    if pointer_width != 8 || linux_symbol_address(profile, "ftrace_ops_trampoline_list").is_none() {
        return None;
    }
    let member = |ty: &str, field: &str| isf_member_offset(isf, ty, field);
    let size = |ty: &str| isf_structure_size(isf, ty);
    let layout = FtraceTrampolineLayout {
        pointer_width,
        ops_size: size("ftrace_ops")?,
        ops_list: member("ftrace_ops", "list")?,
        trampoline: member("ftrace_ops", "trampoline")?,
        trampoline_size: member("ftrace_ops", "trampoline_size")?,
        list_head_size: size("list_head")?,
        list_next: member("list_head", "next")?,
        list_prev: member("list_head", "prev")?,
    };
    if !(pointer_width..=1024 * 1024).contains(&layout.ops_size)
        || !(pointer_width..=4096).contains(&layout.list_head_size)
        || layout.ops_list.checked_add(layout.list_head_size)? > layout.ops_size
        || layout.trampoline.checked_add(pointer_width)? > layout.ops_size
        || layout.trampoline_size.checked_add(pointer_width)? > layout.ops_size
        || layout.list_next.checked_add(pointer_width)? > layout.list_head_size
        || layout.list_prev.checked_add(pointer_width)? > layout.list_head_size
    {
        return None;
    }
    Some(layout)
}

fn walk_list_head(
    image: &MemoryImage,
    root: u64,
    direct_map: Option<u64>,
    head_address: u64,
    list_member: usize,
    object_size: usize,
    list_head_size: usize,
    next_offset: usize,
    previous_offset: usize,
    pointer_width: usize,
    max_objects: usize,
) -> (Vec<u64>, bool, bool) {
    let mut objects = Vec::new();
    let Some(head) = read_kernel_range_for_arch(
        image,
        root,
        direct_map,
        pointer_width,
        head_address,
        list_head_size,
    ) else {
        return (objects, false, false);
    };
    let sentinel = head_address;
    let (Some(mut current), Some(tail)) = (
        read_word(&head, next_offset, pointer_width),
        read_word(&head, previous_offset, pointer_width),
    ) else {
        return (objects, false, false);
    };
    if !is_kernel_pointer(current, pointer_width) || !is_kernel_pointer(tail, pointer_width) {
        return (objects, false, false);
    }
    if current == sentinel && tail == sentinel {
        return (objects, true, false);
    }
    let mut previous = sentinel;
    let mut visited = HashSet::new();
    while current != sentinel {
        if objects.len() >= max_objects || visited.len() >= MAX_FTRACE_SYMBOLS {
            return (objects, false, true);
        }
        if !is_kernel_pointer(current, pointer_width) || !visited.insert(current) {
            return (objects, false, false);
        }
        let Some(node) = read_kernel_range_for_arch(
            image,
            root,
            direct_map,
            pointer_width,
            current,
            list_head_size,
        ) else {
            return (objects, false, false);
        };
        let (Some(next), Some(back)) = (
            read_word(&node, next_offset, pointer_width),
            read_word(&node, previous_offset, pointer_width),
        ) else {
            return (objects, false, false);
        };
        if back != previous || !is_kernel_pointer(next, pointer_width) {
            return (objects, false, false);
        }
        let Some(next_node) = read_kernel_range_for_arch(
            image,
            root,
            direct_map,
            pointer_width,
            next,
            list_head_size,
        ) else {
            return (objects, false, false);
        };
        if read_word(&next_node, previous_offset, pointer_width) != Some(current) {
            return (objects, false, false);
        }
        let Some(object_address) = current.checked_sub(list_member as u64) else {
            return (objects, false, false);
        };
        if read_kernel_range_for_arch(
            image,
            root,
            direct_map,
            pointer_width,
            object_address,
            object_size,
        )
        .is_none()
        {
            return (objects, false, false);
        }
        objects.push(object_address);
        previous = current;
        current = next;
    }
    (objects, previous == tail, false)
}

fn read_fixed_array_name(bytes: &[u8], offset: usize, length: usize) -> Option<String> {
    let field = bytes.get(offset..offset.checked_add(length)?)?;
    let end = field
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(field.len());
    let name = &field[..end];
    (!name.is_empty() && name.iter().all(u8::is_ascii_graphic))
        .then(|| String::from_utf8_lossy(name).into_owned())
}

fn read_kernel_name(
    image: &MemoryImage,
    root: u64,
    direct_map: Option<u64>,
    pointer_width: usize,
    address: u64,
    max_bytes: usize,
) -> Option<String> {
    let mut bytes = Vec::with_capacity(max_bytes.min(128));
    while bytes.len() < max_bytes {
        let current = address.checked_add(bytes.len() as u64)?;
        let page_remaining = 4096 - (current as usize & 0xfff);
        let length = (max_bytes - bytes.len()).min(page_remaining);
        let chunk =
            read_kernel_range_for_arch(image, root, direct_map, pointer_width, current, length)?;
        if let Some(end) = chunk.iter().position(|byte| *byte == 0) {
            bytes.extend_from_slice(&chunk[..end]);
            return (!bytes.is_empty() && bytes.iter().all(u8::is_ascii_graphic))
                .then(|| String::from_utf8_lossy(&bytes).into_owned());
        }
        if chunk.iter().any(|byte| !byte.is_ascii_graphic()) {
            return None;
        }
        bytes.extend_from_slice(&chunk);
    }
    None
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxFtraceOperation {
    pub address: u64,
    pub callback_address: u64,
    pub callback_symbol: Option<String>,
    pub callback_symbol_source: Option<&'static str>,
    pub module_name: Option<String>,
    pub module_address: Option<u64>,
    pub flags: u64,
    pub flag_names: Vec<String>,
    pub hooked_addresses: Vec<u64>,
    pub hooked_symbols: Vec<String>,
    pub filter_status: &'static str,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxFtraceResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub architecture: Option<&'static str>,
    pub operation_count: usize,
    pub hook_count: usize,
    pub module_symbol_count: usize,
    pub module_symbol_status: &'static str,
    pub operations: Vec<LinuxFtraceOperation>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct FtraceLayout {
    pointer_width: usize,
    ops_size: usize,
    ops_next: usize,
    ops_func: usize,
    ops_flags: usize,
    ops_filter_hash: Option<usize>,
    ops_func_hash: Option<usize>,
    func_hash_filter: Option<usize>,
    hash_size: usize,
    hash_buckets: usize,
    hash_size_bits: usize,
    bucket_first: usize,
    node_size: usize,
    node_next: usize,
    entry_size: usize,
    entry_node: usize,
    entry_ip: usize,
}

/// Walk Linux ftrace operations and their function-filter hash tables.
pub fn scan_linux_ftrace(image: &MemoryImage, max_results: usize) -> Result<LinuxFtraceResult> {
    let tasks = scan_linux_processes(image, 100_000)?;
    scan_linux_ftrace_with_tasks(image, &tasks, max_results)
}

pub(crate) fn scan_linux_ftrace_with_tasks(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    max_results: usize,
) -> Result<LinuxFtraceResult> {
    let max_results = max_results.clamp(1, MAX_HOOKS);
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
    let mut selected = None;
    let mut modules = None;
    visit_linux_profiles_with(release, &banner.banner, parse_layout, |profile, layout| {
        if tasks
            .profile_source
            .as_deref()
            .is_some_and(|source| source != profile.source)
        {
            return Ok(false);
        }
        if modules.is_none() {
            modules = Some(scan_linux_modules(image, 100_000)?);
        }
        let result = scan_profile(
            image,
            tasks,
            modules.as_ref().expect("module scan initialized"),
            &profile,
            layout,
            max_results,
        );
        let retry = result.status == "unsupported";
        selected = Some(result);
        Ok(!retry)
    })?;
    Ok(selected.unwrap_or_else(|| empty(
        tasks,
        max_results,
        "unsupported",
        "no exact-compatible x86 or x86_64 ISF describes the active ftrace operations and filter hashes",
    )))
}

fn parse_layout(profile: &LinuxProfile) -> Option<FtraceLayout> {
    let isf = profile.isf.as_ref()?;
    let pointer_width = isf_pointer_width(isf)?;
    if !matches!(pointer_width, 4 | 8)
        || linux_symbol_address(profile, "ftrace_ops_list").is_none()
        || linux_symbol_address(profile, "ftrace_list_end").is_none()
    {
        return None;
    }
    let member = |ty: &str, field: &str| isf_member_offset(isf, ty, field);
    let size = |ty: &str| isf_structure_size(isf, ty);
    let (ops_filter_hash, ops_func_hash, func_hash_filter) =
        if let Some(func_hash) = member("ftrace_ops", "func_hash") {
            (
                None,
                Some(func_hash),
                Some(member("ftrace_ops_hash", "filter_hash")?),
            )
        } else {
            (Some(member("ftrace_ops", "filter_hash")?), None, None)
        };
    let layout = FtraceLayout {
        pointer_width,
        ops_size: size("ftrace_ops")?,
        ops_next: member("ftrace_ops", "next")?,
        ops_func: member("ftrace_ops", "func")?,
        ops_flags: member("ftrace_ops", "flags")?,
        ops_filter_hash,
        ops_func_hash,
        func_hash_filter,
        hash_size: size("ftrace_hash")?,
        hash_buckets: member("ftrace_hash", "buckets")?,
        hash_size_bits: member("ftrace_hash", "size_bits")?,
        bucket_first: member("hlist_head", "first")?,
        node_size: size("hlist_node")?,
        node_next: member("hlist_node", "next")?,
        entry_size: size("ftrace_func_entry")?,
        entry_node: member("ftrace_func_entry", "hlist")?,
        entry_ip: member("ftrace_func_entry", "ip")?,
    };
    if !(pointer_width..=4096).contains(&layout.ops_size)
        || !(pointer_width..=4096).contains(&layout.hash_size)
        || !(pointer_width..=256).contains(&layout.node_size)
        || !(pointer_width..=1024).contains(&layout.entry_size)
        || layout.ops_next.checked_add(pointer_width)? > layout.ops_size
        || layout.ops_func.checked_add(pointer_width)? > layout.ops_size
        || layout.ops_flags.checked_add(4)? > layout.ops_size
        || layout.ops_filter_hash.is_some_and(|offset| {
            offset
                .checked_add(pointer_width)
                .is_none_or(|end| end > layout.ops_size)
        })
        || layout.ops_func_hash.is_some_and(|offset| {
            offset
                .checked_add(pointer_width)
                .is_none_or(|end| end > layout.ops_size)
        })
        || layout.func_hash_filter.is_some_and(|offset| {
            offset
                .checked_add(pointer_width)
                .is_none_or(|end| end > isf_structure_size(isf, "ftrace_ops_hash").unwrap_or(0))
        })
        || layout.hash_buckets.checked_add(pointer_width)? > layout.hash_size
        || layout.hash_size_bits.checked_add(4)? > layout.hash_size
        || layout.bucket_first.checked_add(pointer_width)? > pointer_width
        || layout.node_next.checked_add(pointer_width)? > layout.node_size
        || layout.entry_node.checked_add(layout.node_size)? > layout.entry_size
        || layout.entry_ip.checked_add(pointer_width)? > layout.entry_size
    {
        return None;
    }
    Some(layout)
}

fn scan_profile(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    modules: &LinuxModuleResult,
    profile: &LinuxProfile,
    layout: FtraceLayout,
    result_limit: usize,
) -> LinuxFtraceResult {
    let direct_map = infer_direct_map_base(&tasks.tasks);
    let resolved = if layout.pointer_width == 4 {
        resolve_kernel_symbol_runtime_x86(
            image,
            profile,
            &tasks.tasks,
            direct_map,
            "ftrace_ops_list",
        )
    } else {
        resolve_kernel_symbol_runtime(image, profile, &tasks.tasks, direct_map, "ftrace_ops_list")
    };
    let Some((root, list_address)) = resolved else {
        return unsupported(
            tasks,
            profile,
            layout.pointer_width,
            result_limit,
            "ftrace_ops_list could not be relocated through validated kernel mappings",
        );
    };
    let Some(symbol_list) = linux_symbol_address(profile, "ftrace_ops_list") else {
        return unsupported(
            tasks,
            profile,
            layout.pointer_width,
            result_limit,
            "ftrace_ops_list symbol is unavailable",
        );
    };
    let Some(symbol_end) = linux_symbol_address(profile, "ftrace_list_end") else {
        return unsupported(
            tasks,
            profile,
            layout.pointer_width,
            result_limit,
            "ftrace_list_end symbol is unavailable",
        );
    };
    let Some(slide) = signed_delta(list_address, symbol_list) else {
        return unsupported(
            tasks,
            profile,
            layout.pointer_width,
            result_limit,
            "ftrace symbol relocation could not be calculated",
        );
    };
    let Some(list_end) = apply_delta(symbol_end, slide) else {
        return unsupported(
            tasks,
            profile,
            layout.pointer_width,
            result_limit,
            "ftrace_list_end runtime address overflowed",
        );
    };
    let Some(list_bytes) = read_kernel_range_for_arch(
        image,
        root,
        direct_map,
        layout.pointer_width,
        list_address,
        layout.pointer_width,
    ) else {
        return unsupported(
            tasks,
            profile,
            layout.pointer_width,
            result_limit,
            "ftrace_ops_list pointer is unreadable",
        );
    };
    let Some(mut current) = read_word(&list_bytes, 0, layout.pointer_width) else {
        return unsupported(
            tasks,
            profile,
            layout.pointer_width,
            result_limit,
            "ftrace_ops_list pointer could not be decoded",
        );
    };
    if !is_kernel_pointer(current, layout.pointer_width) && current != list_end {
        return unsupported(
            tasks,
            profile,
            layout.pointer_width,
            result_limit,
            "ftrace_ops_list does not point to a canonical ftrace_ops object",
        );
    }
    let core_names = collect_core_symbols(profile, slide);
    let mut visited = HashSet::new();
    let mut operations = Vec::new();
    let mut diagnostics = Vec::new();
    let modules_compatible = modules.profile_source.as_deref() == Some(profile.source.as_str());
    if !modules_compatible {
        diagnostics.push(format!(
            "module profile {:?} differs from ftrace profile {}",
            modules.profile_source, profile.source
        ));
    }
    let mut truncated = modules.truncated;
    let mut hook_count = 0usize;
    let mut list_complete = false;
    while current != list_end {
        if operations.len() >= MAX_OPS || !visited.insert(current) {
            diagnostics
                .push("ftrace_ops_list is cyclic or reached the 100,000-operation bound".into());
            truncated = true;
            break;
        }
        let Some(bytes) = read_kernel_range_for_arch(
            image,
            root,
            direct_map,
            layout.pointer_width,
            current,
            layout.ops_size,
        ) else {
            diagnostics.push(format!("ftrace_ops object 0x{current:x} is unreadable"));
            break;
        };
        let Some(next) = read_word(&bytes, layout.ops_next, layout.pointer_width) else {
            diagnostics.push(format!(
                "ftrace_ops object 0x{current:x} has an unreadable next pointer"
            ));
            break;
        };
        let Some(callback) = read_word(&bytes, layout.ops_func, layout.pointer_width) else {
            diagnostics.push(format!(
                "ftrace_ops object 0x{current:x} has an unreadable callback"
            ));
            break;
        };
        let Some(flags) = read_u32(&bytes, layout.ops_flags) else {
            diagnostics.push(format!(
                "ftrace_ops object 0x{current:x} has unreadable flags"
            ));
            break;
        };
        let mut operation = LinuxFtraceOperation {
            address: current,
            callback_address: callback,
            callback_symbol: core_names.get(&callback).cloned(),
            callback_symbol_source: core_names
                .contains_key(&callback)
                .then_some("core_profile_symbol"),
            module_name: None,
            module_address: None,
            flags: u64::from(flags),
            flag_names: decode_flags(flags),
            hooked_addresses: Vec::new(),
            hooked_symbols: Vec::new(),
            filter_status: "unavailable",
            diagnostic: None,
        };
        let matching_modules = if modules_compatible {
            modules
                .modules
                .iter()
                .filter(|module| {
                    module.validation == "structure_validated"
                        && module.active_list_member.is_some()
                })
                .filter_map(|module| {
                    let base = module.core_base?;
                    let end = base.checked_add(module.core_size?)?;
                    (callback >= base && callback < end).then(|| (module.name.clone(), base))
                })
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        if let [(name, base)] = matching_modules.as_slice() {
            operation.module_name = Some(name.clone());
            operation.module_address = Some(*base);
        }
        if callback != 0 && !is_kernel_pointer(callback, layout.pointer_width) {
            operation.diagnostic = Some("callback is not a canonical kernel address".into());
        }
        read_filter_hash(
            image,
            root,
            direct_map,
            current,
            &bytes,
            layout,
            &core_names,
            result_limit.saturating_sub(hook_count),
            &mut operation,
        );
        hook_count = hook_count.saturating_add(operation.hooked_addresses.len());
        operations.push(operation);
        if next == current || (!is_kernel_pointer(next, layout.pointer_width) && next != list_end) {
            diagnostics.push(format!(
                "ftrace_ops object 0x{current:x} has an invalid next link"
            ));
            break;
        }
        current = next;
        if current == list_end {
            list_complete = true;
        }
    }
    if !list_complete && current == list_end {
        list_complete = true;
    }
    if !list_complete {
        diagnostics.push("ftrace_ops_list traversal did not reach ftrace_list_end".into());
    }
    let mut module_symbol_count = 0usize;
    let mut module_symbol_status = "not_attempted";
    if modules_compatible {
        let mut symbol_addresses = operations
            .iter()
            .filter(|operation| operation.module_name.is_some())
            .filter(|operation| operation.callback_symbol.is_none())
            .map(|operation| operation.callback_address)
            .collect::<Vec<_>>();
        symbol_addresses.extend(
            operations
                .iter()
                .flat_map(|operation| operation.hooked_addresses.iter().copied())
                .filter(|address| !core_names.contains_key(address)),
        );
        symbol_addresses.sort_unstable();
        symbol_addresses.dedup();
        if !symbol_addresses.is_empty() && layout.pointer_width == 4 {
            module_symbol_status = "unsupported_architecture";
        } else if !symbol_addresses.is_empty() {
            if let Some(direct_map) = direct_map {
                if let Some(symbols) = resolve_linux_module_symbol_names(
                    image,
                    root,
                    direct_map,
                    profile,
                    modules,
                    &symbol_addresses,
                ) {
                    module_symbol_status = "attempted";
                    for operation in &mut operations {
                        if let Some(symbol) = symbols.get(&operation.callback_address) {
                            operation.callback_symbol = Some(symbol.clone());
                            operation.callback_symbol_source = Some("module_kallsyms");
                            module_symbol_count = module_symbol_count.saturating_add(1);
                        }
                        for address in &operation.hooked_addresses {
                            if let Some(symbol) = symbols.get(address) {
                                operation.hooked_symbols.push(symbol.clone());
                                module_symbol_count = module_symbol_count.saturating_add(1);
                            }
                        }
                        operation.hooked_symbols.sort();
                        operation.hooked_symbols.dedup();
                    }
                } else {
                    module_symbol_status = "unsupported_layout";
                }
            } else {
                module_symbol_status = "unavailable_mapping";
            }
        }
    } else {
        module_symbol_status = "profile_mismatch";
    }
    if hook_count >= result_limit {
        truncated = true;
    }
    let status = if truncated
        || !diagnostics.is_empty()
        || operations.iter().any(|op| op.filter_status == "incomplete")
        || modules.status != "found"
    {
        "incomplete"
    } else if operations.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    LinuxFtraceResult {
        extractor: "linux_ftrace",
        status,
        kernel_release: tasks.kernel_release.clone(),
        profile_source: Some(profile.source.clone()),
        architecture: Some(if layout.pointer_width == 4 { "x86" } else { "x86_64" }),
        operation_count: operations.len(),
        hook_count,
        module_symbol_count,
        module_symbol_status,
        operations,
        result_limit,
        truncated,
        diagnostics,
        completed_checks: vec![
            "walked ftrace_ops_list to the profile-resolved ftrace_list_end sentinel".into(),
            "decoded ftrace callback pointers and flags from the matched kernel ISF".into(),
            "walked each operation's function-filter hash and resolved exact core-symbol hook addresses".into(),
            format!("module kallsyms resolution status is {module_symbol_status}; resolved {module_symbol_count} callback or hook symbols"),
        ],
        limitations: vec![
            "Only function-filtered ftrace hooks are listed; unfiltered operations have no hooked-address rows.".into(),
            "Exact callback and filtered-hook module symbols are resolved when matching module kallsyms are readable; non-exact core function addresses remain unresolved.".into(),
            "Supports profile-described x86 and x86_64 layouts; exact module kallsyms name resolution is currently x86_64-only, and image comparison with Volatility is pending. An unrecognized callback is a review lead, not proof of malicious hooking.".into(),
        ],
    }
}

#[allow(clippy::too_many_arguments)]
fn read_filter_hash(
    image: &MemoryImage,
    root: u64,
    direct_map: Option<u64>,
    _ops_address: u64,
    ops: &[u8],
    layout: FtraceLayout,
    core_names: &HashMap<u64, String>,
    remaining_limit: usize,
    operation: &mut LinuxFtraceOperation,
) {
    let hash_pointer = if let (Some(func_hash_offset), Some(filter_hash_offset)) =
        (layout.ops_func_hash, layout.func_hash_filter)
    {
        let Some(func_hash_address) = read_word(ops, func_hash_offset, layout.pointer_width) else {
            operation.filter_status = "incomplete";
            operation.diagnostic = Some("ftrace_ops_hash pointer is unreadable".into());
            return;
        };
        if func_hash_address == 0 {
            0
        } else {
            let Some(field_address) = func_hash_address.checked_add(filter_hash_offset as u64)
            else {
                operation.filter_status = "incomplete";
                operation.diagnostic = Some("filter_hash address overflowed".into());
                return;
            };
            let Some(bytes) = read_kernel_range_for_arch(
                image,
                root,
                direct_map,
                layout.pointer_width,
                field_address,
                layout.pointer_width,
            ) else {
                operation.filter_status = "incomplete";
                operation.diagnostic = Some("filter_hash pointer is unreadable".into());
                return;
            };
            let Some(pointer) = read_word(&bytes, 0, layout.pointer_width) else {
                operation.filter_status = "incomplete";
                operation.diagnostic = Some("filter_hash pointer could not be decoded".into());
                return;
            };
            pointer
        }
    } else if let Some(offset) = layout.ops_filter_hash {
        let Some(pointer) = read_word(ops, offset, layout.pointer_width) else {
            operation.filter_status = "incomplete";
            operation.diagnostic = Some("filter hash pointer is unreadable".into());
            return;
        };
        pointer
    } else {
        operation.filter_status = "incomplete";
        operation.diagnostic = Some("ftrace filter hash field is absent".into());
        return;
    };
    if hash_pointer == 0 {
        operation.filter_status = "empty";
        return;
    }
    let Some(hash) = read_kernel_range_for_arch(
        image,
        root,
        direct_map,
        layout.pointer_width,
        hash_pointer,
        layout.hash_size,
    ) else {
        operation.filter_status = "incomplete";
        operation.diagnostic = Some("filter hash object is unreadable".into());
        return;
    };
    let Some(buckets) = read_word(&hash, layout.hash_buckets, layout.pointer_width) else {
        operation.filter_status = "incomplete";
        operation.diagnostic = Some("filter hash buckets pointer is unreadable".into());
        return;
    };
    let Some(size_bits) = read_u32(&hash, layout.hash_size_bits) else {
        operation.filter_status = "incomplete";
        operation.diagnostic = Some("filter hash size_bits is unreadable".into());
        return;
    };
    if size_bits > 20 {
        operation.filter_status = "incomplete";
        operation.diagnostic = Some(format!("filter hash size_bits {size_bits} exceeds bound"));
        return;
    }
    let bucket_count = 1usize << size_bits;
    if bucket_count > MAX_BUCKETS
        || (buckets != 0 && !is_kernel_pointer(buckets, layout.pointer_width))
    {
        operation.filter_status = "incomplete";
        operation.diagnostic = Some("filter hash bucket range is invalid".into());
        return;
    }
    if buckets == 0 {
        operation.filter_status = "empty";
        return;
    }
    let Some(bucket_table_size) = bucket_count.checked_mul(layout.pointer_width) else {
        operation.filter_status = "incomplete";
        operation.diagnostic = Some("filter hash bucket byte size overflowed".into());
        return;
    };
    let Some(bucket_table) = read_kernel_range_for_arch(
        image,
        root,
        direct_map,
        layout.pointer_width,
        buckets,
        bucket_table_size,
    ) else {
        operation.filter_status = "incomplete";
        operation.diagnostic = Some("filter hash bucket table is unreadable".into());
        return;
    };
    let mut visited_nodes = HashSet::new();
    let mut complete = true;
    'buckets: for bucket_index in 0..bucket_count {
        let Some(mut node) = read_word(
            &bucket_table,
            bucket_index * layout.pointer_width + layout.bucket_first,
            layout.pointer_width,
        ) else {
            complete = false;
            break;
        };
        let mut count = 0usize;
        while node != 0 {
            if count >= MAX_ENTRIES_PER_BUCKET
                || !is_kernel_pointer(node, layout.pointer_width)
                || !visited_nodes.insert(node)
            {
                complete = false;
                break 'buckets;
            }
            count += 1;
            let Some(node_bytes) = read_kernel_range_for_arch(
                image,
                root,
                direct_map,
                layout.pointer_width,
                node,
                layout.node_size,
            ) else {
                complete = false;
                break 'buckets;
            };
            let Some(next) = read_word(&node_bytes, layout.node_next, layout.pointer_width) else {
                complete = false;
                break 'buckets;
            };
            let Some(entry_address) = node.checked_sub(layout.entry_node as u64) else {
                complete = false;
                break 'buckets;
            };
            let Some(entry) = read_kernel_range_for_arch(
                image,
                root,
                direct_map,
                layout.pointer_width,
                entry_address,
                layout.entry_size,
            ) else {
                complete = false;
                break 'buckets;
            };
            let Some(ip) = read_word(&entry, layout.entry_ip, layout.pointer_width) else {
                complete = false;
                break 'buckets;
            };
            if ip != 0 {
                if operation.hooked_addresses.len() >= remaining_limit {
                    complete = false;
                    break 'buckets;
                }
                operation.hooked_addresses.push(ip);
                if let Some(name) = core_names.get(&ip) {
                    operation.hooked_symbols.push(name.clone());
                }
            }
            if next != 0 && !is_kernel_pointer(next, layout.pointer_width) {
                complete = false;
                break 'buckets;
            }
            node = next;
        }
    }
    operation.hooked_addresses.sort_unstable();
    operation.hooked_addresses.dedup();
    operation.hooked_symbols.sort();
    operation.hooked_symbols.dedup();
    operation.filter_status = if complete { "complete" } else { "incomplete" };
    if !complete && operation.diagnostic.is_none() {
        operation.diagnostic = Some(
            "filter hash walk stopped at an unreadable, cyclic, invalid, or bounded entry".into(),
        );
    }
}

fn collect_core_symbols(profile: &LinuxProfile, slide: i64) -> HashMap<u64, String> {
    let mut symbols = HashMap::new();
    if let Some(system_map) = &profile.system_map {
        for line in system_map.lines() {
            let mut fields = line.split_whitespace();
            let (Some(address), Some(_kind), Some(name)) =
                (fields.next(), fields.next(), fields.next())
            else {
                continue;
            };
            let Ok(address) = u64::from_str_radix(address, 16) else {
                continue;
            };
            if let Some(runtime) = apply_delta(address, slide) {
                symbols.entry(runtime).or_insert_with(|| name.into());
            }
        }
    }
    if let Some(entries) = profile
        .isf
        .as_ref()
        .and_then(|isf| isf.get("symbols"))
        .and_then(serde_json::Value::as_object)
    {
        for (name, symbol) in entries {
            let Some(address) = symbol.get("address").and_then(serde_json::Value::as_u64) else {
                continue;
            };
            if let Some(runtime) = apply_delta(address, slide) {
                symbols.entry(runtime).or_insert_with(|| name.clone());
            }
        }
    }
    symbols
}

fn decode_flags(flags: u32) -> Vec<String> {
    const NAMES: [(&str, u32); 19] = [
        ("ENABLED", 1 << 0),
        ("DYNAMIC", 1 << 1),
        ("SAVE_REGS", 1 << 2),
        ("SAVE_REGS_IF_SUPPORTED", 1 << 3),
        ("RECURSION", 1 << 4),
        ("STUB", 1 << 5),
        ("INITIALIZED", 1 << 6),
        ("DELETED", 1 << 7),
        ("ADDING", 1 << 8),
        ("REMOVING", 1 << 9),
        ("MODIFYING", 1 << 10),
        ("ALLOC_TRAMP", 1 << 11),
        ("IPMODIFY", 1 << 12),
        ("PID", 1 << 13),
        ("RCU", 1 << 14),
        ("TRACE_ARRAY", 1 << 15),
        ("PERMANENT", 1 << 16),
        ("DIRECT", 1 << 17),
        ("SUBOP", 1 << 18),
    ];
    NAMES
        .into_iter()
        .filter_map(|(name, bit)| (flags & bit != 0).then(|| name.to_string()))
        .collect()
}

fn read_word(bytes: &[u8], offset: usize, width: usize) -> Option<u64> {
    match width {
        4 => Some(u64::from(u32::from_le_bytes(
            bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
        ))),
        8 => Some(u64::from_le_bytes(
            bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?,
        )),
        _ => None,
    }
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn is_kernel_pointer(value: u64, pointer_width: usize) -> bool {
    match pointer_width {
        4 => (0x8000_0000..=u32::MAX as u64).contains(&value),
        8 => value >= 0xffff_8000_0000_0000,
        _ => false,
    }
}

fn read_kernel_range_for_arch(
    image: &MemoryImage,
    root: u64,
    direct_map: Option<u64>,
    pointer_width: usize,
    address: u64,
    length: usize,
) -> Option<Vec<u8>> {
    if pointer_width == 4 {
        read_virtual_range_x86_auto(image, root, address, length).ok()
    } else {
        read_kernel_virtual_range(image, root, direct_map, address, length)
    }
}

fn signed_delta(left: u64, right: u64) -> Option<i64> {
    if left >= right {
        i64::try_from(left.checked_sub(right)?).ok()
    } else {
        i64::try_from(right.checked_sub(left)?).ok()?.checked_neg()
    }
}

fn apply_delta(address: u64, delta: i64) -> Option<u64> {
    if delta >= 0 {
        address.checked_add(delta as u64)
    } else {
        address.checked_sub(delta.unsigned_abs())
    }
}

fn unsupported(
    tasks: &LinuxProcessResult,
    profile: &LinuxProfile,
    pointer_width: usize,
    limit: usize,
    reason: &str,
) -> LinuxFtraceResult {
    LinuxFtraceResult {
        extractor: "linux_ftrace", status: "unsupported", kernel_release: tasks.kernel_release.clone(),
        profile_source: Some(profile.source.clone()), architecture: Some(if pointer_width == 4 { "x86" } else { "x86_64" }), operation_count: 0,
        hook_count: 0, module_symbol_count: 0, module_symbol_status: "not_attempted",
        operations: Vec::new(), result_limit: limit, truncated: false,
        diagnostics: vec![reason.into()], completed_checks: Vec::new(),
        limitations: vec!["Ftrace operations are not reported unless the matched profile describes the active list and filter hashes.".into()],
    }
}

fn empty(
    tasks: &LinuxProcessResult,
    limit: usize,
    status: &'static str,
    reason: &str,
) -> LinuxFtraceResult {
    LinuxFtraceResult {
        extractor: "linux_ftrace",
        status,
        kernel_release: tasks.kernel_release.clone(),
        profile_source: tasks.profile_source.clone(),
        architecture: None,
        operation_count: 0,
        hook_count: 0,
        module_symbol_count: 0,
        module_symbol_status: "not_attempted",
        operations: Vec::new(),
        result_limit: limit,
        truncated: false,
        diagnostics: vec![reason.into()],
        completed_checks: Vec::new(),
        limitations: vec![
            "A missing profile or kernel mapping does not establish that ftrace is unused.".into(),
        ],
    }
}
