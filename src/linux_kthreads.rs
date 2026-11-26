use anyhow::Result;
use serde::Serialize;
use std::collections::{HashMap, HashSet};

use crate::image::MemoryImage;
use crate::linux_banner::extract_linux_banners;
use crate::linux_dmesg::{
    read_kernel_virtual_range, resolve_kernel_symbol_runtime, resolve_kernel_symbol_runtime_x86,
};
use crate::linux_modules::{LinuxModuleResult, scan_linux_modules};
use crate::linux_process_memory::{
    dwarf_member_offset, dwarf_structure_size, isf_member_offset, isf_structure_size, read_pointer,
};
use crate::linux_processes::{
    LinuxProcessResult, LinuxProfile, is_kernel_pointer, linux_symbol_address,
    parse_task_layout_from_profile, scan_linux_processes, visit_linux_profiles_with,
};
use crate::x86_paging::read_virtual_range_x86_auto;

const MAX_KTHREAD_NAME_BYTES: usize = 256;
const MAX_KTHREADS: usize = 100_000;
const MAX_MODULE_SYMBOLS: usize = 4096;
const MAX_ENUMERATED_MODULE_SYMBOLS: usize = 100_000;
const MAX_MODULE_SYMBOL_BYTES_TOTAL: usize = 256 * 1024 * 1024;
const MAX_MODULE_SYMBOL_NAME_BYTES: usize = 4096;
const MAX_MODULE_SYMBOL_NAMES_BYTES_TOTAL: usize = 256 * 1024 * 1024;
const MAX_MODULE_EXPORT_SYMBOLS: usize = 100_000;
const MAX_MODULE_EXPORT_BYTES_TOTAL: usize = 256 * 1024 * 1024;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxKernelThread {
    pub tid: u32,
    pub name: String,
    pub active_list_member: Option<bool>,
    pub task_physical_address: Option<u64>,
    pub handler_address: Option<u64>,
    pub handler_module: Option<String>,
    pub handler_module_base: Option<u64>,
    pub handler_symbol: Option<String>,
    pub handler_resolution: &'static str,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxKthreadsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub active_list_status: &'static str,
    pub active_list_count: Option<usize>,
    pub threads: Vec<LinuxKernelThread>,
    pub total_thread_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct KthreadLayout {
    pointer_width: usize,
    task_size: usize,
    task_mm: usize,
    task_kthread_pointer: usize,
    task_kthread_pointer_member: &'static str,
    kthread_size: usize,
    kthread_threadfn: usize,
    kthread_full_name: Option<usize>,
    module_symbols: Option<ModuleSymbolLayout>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ModuleSymbolLayout {
    module_size: usize,
    module_kallsyms: usize,
    mod_kallsyms_size: usize,
    symtab: usize,
    num_symtab: usize,
    strtab: usize,
    elf_symbol_size: usize,
    elf_symbol_name: usize,
    elf_symbol_value: usize,
    elf_symbol_size_offset: usize,
    elf_symbol_info: Option<usize>,
    kallsyms_typetab: Option<usize>,
    module_exports: Option<usize>,
    module_export_count: Option<usize>,
    kernel_symbol_size: Option<usize>,
    kernel_symbol_name: Option<usize>,
    kernel_symbol_value: Option<usize>,
    kernel_symbol_name_offset: Option<usize>,
    kernel_symbol_value_offset: Option<usize>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct X86ModuleExportLayout {
    exports: usize,
    count: usize,
    symbol_size: usize,
    symbol_name: Option<usize>,
    symbol_value: Option<usize>,
    symbol_name_offset: Option<usize>,
    symbol_value_offset: Option<usize>,
}

#[derive(Clone, Debug)]
pub(crate) struct LinuxModuleKallsymsSymbol {
    pub address: u64,
    pub size: u64,
    pub symbol_type: Option<char>,
    pub exported: Option<bool>,
    pub module_name: String,
    pub name: String,
}

#[derive(Clone, Debug)]
pub(crate) struct LinuxModuleKallsymsScan {
    pub symbols: Vec<LinuxModuleKallsymsSymbol>,
    pub scanned_module_count: usize,
    pub incomplete: bool,
    pub truncated: bool,
}

/// Enumerate task candidates whose `task_struct.mm` is null and recover the
/// Volatility `linux.kthreads` handler and symbol fields when the exact profile
/// exposes `struct kthread.threadfn` and module kallsyms layouts.
pub fn scan_linux_kthreads(image: &MemoryImage, max_results: usize) -> Result<LinuxKthreadsResult> {
    let process_scan = scan_linux_processes(image, MAX_KTHREADS)?;
    let modules = scan_linux_modules(image, MAX_KTHREADS)?;
    scan_linux_kthreads_with_context(image, &process_scan, &modules, max_results)
}

pub(crate) fn scan_linux_kthreads_with_context(
    image: &MemoryImage,
    process_scan: &LinuxProcessResult,
    modules: &LinuxModuleResult,
    max_results: usize,
) -> Result<LinuxKthreadsResult> {
    let max_results = max_results.clamp(1, MAX_KTHREADS);
    let Some(release) = process_scan.kernel_release.clone() else {
        return Ok(empty_result(
            process_scan.status,
            None,
            process_scan.profile_source.clone(),
            process_scan,
            max_results,
            "Linux kernel release is unavailable",
        ));
    };
    let banners = extract_linux_banners(image, 100)?;
    let Some(banner) = banners
        .banners
        .iter()
        .find(|banner| banner.banner.split_whitespace().nth(2) == Some(release.as_str()))
    else {
        return Ok(empty_result(
            "incomplete",
            Some(release),
            process_scan.profile_source.clone(),
            process_scan,
            max_results,
            "Linux kernel banner is unavailable for exact-profile matching",
        ));
    };
    let mut result = None;
    visit_linux_profiles_with(&release, &banner.banner, parse_layout, |profile, layout| {
        if process_scan
            .profile_source
            .as_deref()
            .is_some_and(|source| source != profile.source)
        {
            return Ok(false);
        }
        let candidate = scan_with_profile(
            image,
            process_scan,
            modules,
            &profile,
            &layout,
            &release,
            max_results,
        );
        result = Some(candidate);
        Ok(false)
    })?;
    Ok(result.unwrap_or_else(|| {
        empty_result(
            "unsupported",
            Some(release),
            process_scan.profile_source.clone(),
            process_scan,
            max_results,
            "no exact-release ISF or DWARF profile exposes task_struct.mm and kthread.threadfn layouts",
        )
    }))
}

fn profile_symbols(profile: &LinuxProfile, slide: i64) -> HashMap<u64, String> {
    let mut symbols = HashMap::new();
    if let Some(isf_symbols) = profile
        .isf
        .as_ref()
        .and_then(|isf| isf.get("symbols"))
        .and_then(serde_json::Value::as_object)
    {
        for (name, symbol) in isf_symbols {
            if let Some(runtime) = symbol
                .get("address")
                .and_then(serde_json::Value::as_u64)
                .and_then(|address| apply_delta(address, slide))
            {
                symbols.entry(runtime).or_insert_with(|| name.clone());
            }
        }
    }
    if let Some(system_map) = &profile.system_map {
        for line in system_map.lines() {
            let mut fields = line.split_whitespace();
            let (Some(address), Some(_kind), Some(name)) =
                (fields.next(), fields.next(), fields.next())
            else {
                continue;
            };
            if let Ok(address) = u64::from_str_radix(address, 16)
                && let Some(runtime) = apply_delta(address, slide)
            {
                symbols.entry(runtime).or_insert_with(|| name.to_string());
            }
        }
    }
    symbols
}

fn resolve_handler(
    thread: &mut LinuxKernelThread,
    handler: u64,
    core_symbols: &HashMap<u64, String>,
    modules: &LinuxModuleResult,
    module_ranges_compatible: bool,
) {
    if let Some(symbol) = core_symbols.get(&handler) {
        thread.handler_module = Some("vmlinux".into());
        thread.handler_symbol = Some(symbol.clone());
        thread.handler_module_base = None;
        thread.handler_resolution = "exact_core_symbol";
        return;
    }
    if !module_ranges_compatible {
        thread.handler_resolution = "unresolved_profile_mismatch";
        return;
    }
    let matching_modules = modules
        .modules
        .iter()
        .filter(|module| module.validation == "structure_validated")
        .filter_map(|module| {
            let base = module.core_base?;
            let size = module.core_size?;
            let end = base.checked_add(size)?;
            (base <= handler && handler < end).then_some((module.name.clone(), base))
        })
        .collect::<HashSet<_>>();
    match matching_modules.len() {
        1 => {
            if let Some((name, base)) = matching_modules.iter().next() {
                thread.handler_module = Some(name.clone());
                thread.handler_module_base = Some(*base);
            }
            thread.handler_resolution = "module_core_range";
        }
        0 => thread.handler_resolution = "unresolved",
        _ => thread.handler_resolution = "ambiguous_module_range",
    }
}

fn resolve_module_symbols(
    image: &MemoryImage,
    root: u64,
    direct_map: Option<u64>,
    layout: &ModuleSymbolLayout,
    modules: &LinuxModuleResult,
    threads: &mut [LinuxKernelThread],
) -> (usize, bool) {
    let Some(direct_map) = direct_map else {
        return (0, true);
    };
    let mut requested_by_base = HashMap::<u64, HashSet<u64>>::new();
    for thread in threads
        .iter()
        .filter(|thread| thread.handler_resolution == "module_core_range")
    {
        if let (Some(base), Some(address)) = (thread.handler_module_base, thread.handler_address) {
            requested_by_base.entry(base).or_default().insert(address);
        }
    }
    if requested_by_base.is_empty() {
        return (0, false);
    }
    let mut visited_bases = HashSet::new();
    for module in modules.modules.iter().filter(|module| {
        module.validation == "structure_validated"
            && module
                .core_base
                .is_some_and(|base| requested_by_base.contains_key(&base))
    }) {
        let Some(base) = module.core_base else {
            continue;
        };
        if !visited_bases.insert(base) {
            continue;
        }
        let Some(physical) = module.physical_address else {
            continue;
        };
        let Ok(module_bytes) = image.read_page_frame_range(physical, layout.module_size) else {
            continue;
        };
        let Some(kallsyms_address) = read_pointer(&module_bytes, layout.module_kallsyms, 8)
            .filter(|address| is_kernel_pointer(*address, 8))
        else {
            continue;
        };
        let Some(kallsyms) = read_kernel_virtual_range(
            image,
            root,
            Some(direct_map),
            kallsyms_address,
            layout.mod_kallsyms_size,
        ) else {
            continue;
        };
        let Some(symtab) = read_pointer(&kallsyms, layout.symtab, 8)
            .filter(|address| is_kernel_pointer(*address, 8))
        else {
            continue;
        };
        let Some(strtab) = read_pointer(&kallsyms, layout.strtab, 8)
            .filter(|address| is_kernel_pointer(*address, 8))
        else {
            continue;
        };
        let Some(reported_symbol_count) =
            read_u32(&kallsyms, layout.num_symtab).map(|n| n as usize)
        else {
            continue;
        };
        if reported_symbol_count == 0 || reported_symbol_count > 1_000_000 {
            continue;
        }
        let symbol_count = reported_symbol_count.min(MAX_MODULE_SYMBOLS);
        let Some(symbol_bytes_len) = symbol_count.checked_mul(layout.elf_symbol_size) else {
            continue;
        };
        let Some(symbol_bytes) =
            read_kernel_virtual_range(image, root, Some(direct_map), symtab, symbol_bytes_len)
        else {
            continue;
        };
        let requested = &requested_by_base[&base];
        let mut requested_addresses = requested.iter().copied().collect::<Vec<_>>();
        requested_addresses.sort_unstable();
        let typetab = layout
            .kallsyms_typetab
            .and_then(|offset| read_pointer(&kallsyms, offset, 8))
            .filter(|address| is_kernel_pointer(*address, 8))
            .and_then(|address| {
                read_kernel_virtual_range(image, root, Some(direct_map), address, symbol_count)
            });
        let mut symbol_matches = HashMap::<u64, Vec<(u64, u64, String, bool)>>::new();
        for symbol_index in 0..symbol_count {
            let offset = symbol_index * layout.elf_symbol_size;
            let Some(name_offset) = read_u32(&symbol_bytes, offset + layout.elf_symbol_name) else {
                break;
            };
            let Some(value) = read_pointer(&symbol_bytes, offset + layout.elf_symbol_value, 8)
            else {
                break;
            };
            let Some(size) = read_pointer(&symbol_bytes, offset + layout.elf_symbol_size_offset, 8)
            else {
                break;
            };
            let symbol_info = layout
                .elf_symbol_info
                .and_then(|info| symbol_bytes.get(offset + info).copied());
            let symbol_type = typetab
                .as_ref()
                .and_then(|types| types.get(symbol_index))
                .copied()
                .map(char::from);
            let is_function = symbol_type
                .map(|kind| matches!(kind, 't' | 'T'))
                .or_else(|| symbol_info.map(|info| info & 0x0f == 2))
                .unwrap_or(false);
            let exact_match = requested.contains(&value);
            let interior_matches = if !exact_match && is_function && size > 0 {
                value
                    .checked_add(size)
                    .map(|end| {
                        let first = requested_addresses.partition_point(|address| *address < value);
                        let last = requested_addresses.partition_point(|address| *address < end);
                        requested_addresses[first..last].to_vec()
                    })
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            if (!exact_match && interior_matches.is_empty()) || name_offset > 16 * 1024 * 1024 {
                continue;
            }
            let Some(name_address) = strtab.checked_add(name_offset as u64) else {
                continue;
            };
            if let Some(name) = read_kernel_c_string(image, root, direct_map, name_address, 256)
                && !name.is_empty()
            {
                if exact_match {
                    symbol_matches.entry(value).or_default().push((
                        value,
                        size,
                        name.clone(),
                        true,
                    ));
                }
                for address in interior_matches {
                    symbol_matches.entry(address).or_default().push((
                        value,
                        size,
                        name.clone(),
                        false,
                    ));
                }
            }
        }
        for thread in threads.iter_mut().filter(|thread| {
            thread.handler_module_base == Some(base)
                && thread
                    .handler_address
                    .is_some_and(|address| symbol_matches.contains_key(&address))
        }) {
            if let Some(address) = thread.handler_address
                && let Some(matches) = symbol_matches.get(&address)
            {
                if let Some((_, _, name, _)) = matches.iter().find(|entry| entry.3) {
                    thread.handler_symbol = Some(name.clone());
                    thread.handler_resolution = "exact_module_symbol";
                } else if let Some(nearest_start) = matches.iter().map(|entry| entry.0).max() {
                    let mut names = matches
                        .iter()
                        .filter(|entry| entry.0 == nearest_start)
                        .map(|entry| entry.2.clone())
                        .collect::<Vec<_>>();
                    names.sort_unstable();
                    names.dedup();
                    if names.len() == 1 {
                        thread.handler_symbol = names.into_iter().next();
                        thread.handler_resolution = "module_function_interior";
                    }
                }
            }
        }
    }
    let resolved_thread_count = threads
        .iter()
        .filter(|thread| {
            matches!(
                thread.handler_resolution,
                "exact_module_symbol" | "module_function_interior"
            )
        })
        .count();
    (resolved_thread_count, false)
}

/// Resolve exact exported module symbols for selected kernel virtual addresses.
/// Returns `None` when the profile cannot describe module kallsyms.
pub(crate) fn resolve_linux_module_symbol_names(
    image: &MemoryImage,
    root: u64,
    direct_map: u64,
    profile: &LinuxProfile,
    modules: &LinuxModuleResult,
    addresses: &[u64],
) -> Option<HashMap<u64, String>> {
    if parse_task_layout_from_profile(profile)?.pointer_width == 4 {
        return resolve_linux_module_symbol_names_x86(image, root, profile, modules, addresses);
    }
    let layout = parse_module_symbol_layout(profile)?;
    let mut threads = Vec::new();
    for address in addresses.iter().copied().collect::<HashSet<_>>() {
        let matching = modules
            .modules
            .iter()
            .filter(|module| module.validation == "structure_validated")
            .filter_map(|module| {
                let base = module.core_base?;
                let size = module.core_size?;
                let end = base.checked_add(size)?;
                (base <= address && address < end).then_some((module, base))
            })
            .collect::<Vec<_>>();
        if matching.len() != 1 {
            continue;
        }
        let (module, base) = matching[0];
        threads.push(LinuxKernelThread {
            tid: 0,
            name: String::new(),
            active_list_member: Some(true),
            task_physical_address: None,
            handler_address: Some(address),
            handler_module: Some(module.name.clone()),
            handler_module_base: Some(base),
            handler_symbol: None,
            handler_resolution: "module_core_range",
            diagnostic: None,
        });
    }
    resolve_module_symbols(
        image,
        root,
        Some(direct_map),
        &layout,
        modules,
        &mut threads,
    );
    Some(
        threads
            .into_iter()
            .filter_map(|thread| Some((thread.handler_address?, thread.handler_symbol?)))
            .collect(),
    )
}

fn resolve_linux_module_symbol_names_x86(
    image: &MemoryImage,
    root: u64,
    profile: &LinuxProfile,
    modules: &LinuxModuleResult,
    addresses: &[u64],
) -> Option<HashMap<u64, String>> {
    let member = |structure: &str, field: &str| profile_member_offset(profile, structure, field);
    let size = |structure: &str| profile_structure_size(profile, structure);
    let symbol_type = "Elf32_Sym";
    let module_size = size("module")?;
    let module_kallsyms = member("module", "kallsyms")?;
    let kallsyms_size = size("mod_kallsyms")?;
    let symtab_offset = member("mod_kallsyms", "symtab")?;
    let strtab_offset = member("mod_kallsyms", "strtab")?;
    let count_offset = member("mod_kallsyms", "num_symtab")?;
    let symbol_size = size(symbol_type)?;
    let symbol_name = member(symbol_type, "st_name")?;
    let symbol_value = member(symbol_type, "st_value")?;
    let symbol_len = member(symbol_type, "st_size")?;
    let symbol_info = member(symbol_type, "st_info");
    if module_size == 0
        || module_size > 1024 * 1024
        || kallsyms_size == 0
        || kallsyms_size > 4096
        || symbol_size != 16
        || module_kallsyms.checked_add(4)? > module_size
        || symtab_offset.checked_add(4)? > kallsyms_size
        || strtab_offset.checked_add(4)? > kallsyms_size
        || count_offset.checked_add(4)? > kallsyms_size
        || symbol_name.checked_add(4)? > symbol_size
        || symbol_value.checked_add(4)? > symbol_size
        || symbol_len.checked_add(4)? > symbol_size
        || symbol_info
            .is_some_and(|offset| offset.checked_add(1).is_none_or(|end| end > symbol_size))
    {
        return None;
    }

    let mut requests_by_base = HashMap::<u64, Vec<u64>>::new();
    for address in addresses.iter().copied().collect::<HashSet<_>>() {
        let matches = modules
            .modules
            .iter()
            .filter(|module| module.validation == "structure_validated")
            .filter_map(|module| {
                let base = module.core_base?;
                let end = base.checked_add(module.core_size?)?;
                (base <= address && address < end).then_some((module, base))
            })
            .collect::<Vec<_>>();
        if matches.len() == 1 {
            requests_by_base
                .entry(matches[0].1)
                .or_default()
                .push(address);
        }
    }

    let mut resolved = HashMap::new();
    for module in modules.modules.iter().filter(|module| {
        module.validation == "structure_validated"
            && module
                .core_base
                .is_some_and(|base| requests_by_base.contains_key(&base))
    }) {
        let Some(base) = module.core_base else {
            continue;
        };
        let Some(physical) = module.physical_address else {
            continue;
        };
        let Ok(module_bytes) = image.read_page_frame_range(physical, module_size) else {
            continue;
        };
        let Some(kallsyms_address) = read_pointer(&module_bytes, module_kallsyms, 4)
            .filter(|address| is_kernel_pointer(*address, 4))
        else {
            continue;
        };
        let Ok(kallsyms) =
            read_virtual_range_x86_auto(image, root, kallsyms_address, kallsyms_size)
        else {
            continue;
        };
        let Some(symtab) = read_pointer(&kallsyms, symtab_offset, 4)
            .filter(|address| is_kernel_pointer(*address, 4))
        else {
            continue;
        };
        let Some(strtab) = read_pointer(&kallsyms, strtab_offset, 4)
            .filter(|address| is_kernel_pointer(*address, 4))
        else {
            continue;
        };
        let Some(count) = read_u32(&kallsyms, count_offset).map(|count| count as usize) else {
            continue;
        };
        if count == 0 || count > 1_000_000 {
            continue;
        }
        let scan_count = count.min(MAX_MODULE_SYMBOLS);
        let Some(symbol_bytes_len) = scan_count.checked_mul(symbol_size) else {
            continue;
        };
        let Ok(symbol_bytes) = read_virtual_range_x86_auto(image, root, symtab, symbol_bytes_len)
        else {
            continue;
        };
        let requested = &requests_by_base[&base];
        for index in 0..scan_count {
            let offset = index * symbol_size;
            let Some(name_offset) = read_u32(&symbol_bytes, offset + symbol_name) else {
                break;
            };
            if name_offset == 0 || name_offset > 16 * 1024 * 1024 {
                continue;
            }
            let (Some(address), Some(size)) = (
                read_u32(&symbol_bytes, offset + symbol_value),
                read_u32(&symbol_bytes, offset + symbol_len),
            ) else {
                break;
            };
            let address = address as u64;
            let size = size as u64;
            let is_function = symbol_info
                .and_then(|field| symbol_bytes.get(offset + field).copied())
                .is_some_and(|info| info & 0x0f == 2);
            let covered = requested.iter().copied().filter(|target| {
                *target == address
                    || (is_function
                        && size > 0
                        && address <= *target
                        && *target < address.saturating_add(size))
            });
            let mut covered = covered.collect::<Vec<_>>();
            if covered.is_empty() {
                continue;
            }
            let Some(name_address) = strtab.checked_add(name_offset as u64) else {
                continue;
            };
            let Some(name) = read_kernel_c_string_for_arch(image, root, None, 4, name_address, 256)
            else {
                continue;
            };
            for target in covered.drain(..) {
                resolved.entry(target).or_insert_with(|| name.clone());
            }
        }
    }
    Some(resolved)
}

/// Enumerate bounded kallsyms entries from validated active module structures.
/// `None` means the matched profile does not describe the module ELF symbol table.
pub(crate) fn enumerate_linux_module_symbols(
    image: &MemoryImage,
    root: u64,
    direct_map: u64,
    profile: &LinuxProfile,
    modules: &LinuxModuleResult,
    max_results: usize,
) -> Option<LinuxModuleKallsymsScan> {
    if parse_task_layout_from_profile(profile)?.pointer_width == 4 {
        return enumerate_linux_module_symbols_x86(image, root, profile, modules, max_results);
    }
    let layout = parse_module_symbol_layout(profile)?;
    let mut result = LinuxModuleKallsymsScan {
        symbols: Vec::new(),
        scanned_module_count: 0,
        incomplete: modules.profile_source.as_deref() != Some(profile.source.as_str())
            || modules.status != "found"
            || modules.active_list_status != "complete"
            || modules.truncated,
        truncated: false,
    };
    if modules.profile_source.as_deref() != Some(profile.source.as_str()) {
        return Some(result);
    }
    let mut bytes_read = 0usize;
    let mut name_bytes_read = 0usize;
    let mut export_bytes_read = 0usize;
    for module in modules.modules.iter().filter(|module| {
        matches!(
            module.validation,
            "structure_validated" | "partial_refcount_unavailable"
        ) && module.active_list_member == Some(true)
    }) {
        if result.symbols.len() >= max_results {
            result.truncated = true;
            break;
        }
        let Some(physical) = module.physical_address else {
            result.incomplete = true;
            continue;
        };
        let Ok(module_bytes) = image.read_page_frame_range(physical, layout.module_size) else {
            result.incomplete = true;
            continue;
        };
        let Some(kallsyms_address) = read_pointer(&module_bytes, layout.module_kallsyms, 8)
            .filter(|address| is_kernel_pointer(*address, 8))
        else {
            result.incomplete = true;
            continue;
        };
        let Some(kallsyms) = read_kernel_virtual_range(
            image,
            root,
            Some(direct_map),
            kallsyms_address,
            layout.mod_kallsyms_size,
        ) else {
            result.incomplete = true;
            continue;
        };
        let Some(symtab) = read_pointer(&kallsyms, layout.symtab, 8)
            .filter(|address| is_kernel_pointer(*address, 8))
        else {
            result.incomplete = true;
            continue;
        };
        let Some(strtab) = read_pointer(&kallsyms, layout.strtab, 8)
            .filter(|address| is_kernel_pointer(*address, 8))
        else {
            result.incomplete = true;
            continue;
        };
        let Some(reported_count) =
            read_u32(&kallsyms, layout.num_symtab).map(|value| value as usize)
        else {
            result.incomplete = true;
            continue;
        };
        if reported_count == 0 || reported_count > 1_000_000 {
            result.incomplete = true;
            continue;
        }
        let typetab = if let Some(offset) = layout.kallsyms_typetab {
            read_pointer(&kallsyms, offset, 8)
                .filter(|address| is_kernel_pointer(*address, 8))
                .and_then(|address| {
                    read_kernel_virtual_range(
                        image,
                        root,
                        Some(direct_map),
                        address,
                        reported_count,
                    )
                })
        } else {
            None
        };
        if layout.kallsyms_typetab.is_some() && typetab.is_none() {
            result.incomplete = true;
        }
        let export_layout_supported = layout.module_exports.is_some()
            && layout.module_export_count.is_some()
            && layout.kernel_symbol_size.is_some()
            && (layout.kernel_symbol_name.is_some() || layout.kernel_symbol_name_offset.is_some())
            && (layout.kernel_symbol_value.is_some()
                || layout.kernel_symbol_value_offset.is_some());
        let exported_symbols = if export_layout_supported {
            match read_module_export_symbols(
                image,
                root,
                direct_map,
                &module_bytes,
                &layout,
                &mut export_bytes_read,
            ) {
                Some(exports) => Some(exports),
                None => {
                    result.incomplete = true;
                    None
                }
            }
        } else {
            None
        };
        let remaining = max_results.saturating_sub(result.symbols.len());
        let count = reported_count
            .min(MAX_ENUMERATED_MODULE_SYMBOLS)
            .min(remaining);
        let Some(symbol_bytes_len) = count.checked_mul(layout.elf_symbol_size) else {
            result.incomplete = true;
            continue;
        };
        if bytes_read.saturating_add(symbol_bytes_len) > MAX_MODULE_SYMBOL_BYTES_TOTAL {
            result.truncated = true;
            break;
        }
        let Some(symbol_bytes) =
            read_kernel_virtual_range(image, root, Some(direct_map), symtab, symbol_bytes_len)
        else {
            result.incomplete = true;
            continue;
        };
        result.scanned_module_count += 1;
        bytes_read += symbol_bytes_len;
        for index in 0..count {
            let offset = index * layout.elf_symbol_size;
            let Some(name_offset) = read_u32(&symbol_bytes, offset + layout.elf_symbol_name) else {
                result.incomplete = true;
                break;
            };
            if name_offset == 0 || name_offset > 16 * 1024 * 1024 {
                continue;
            }
            let Some(address) = read_pointer(&symbol_bytes, offset + layout.elf_symbol_value, 8)
            else {
                result.incomplete = true;
                break;
            };
            let Some(size) = read_pointer(&symbol_bytes, offset + layout.elf_symbol_size_offset, 8)
            else {
                result.incomplete = true;
                break;
            };
            let symbol_type = if let Some(typetab) = &typetab {
                typetab
                    .get(index)
                    .copied()
                    .and_then(|byte| byte.is_ascii_graphic().then_some(char::from(byte)))
            } else if layout.kallsyms_typetab.is_none() {
                layout
                    .elf_symbol_info
                    .and_then(|info| symbol_bytes.get(offset + info).copied())
                    .and_then(|byte| byte.is_ascii_graphic().then_some(char::from(byte)))
            } else {
                None
            };
            let Some(name_address) = strtab.checked_add(name_offset as u64) else {
                result.incomplete = true;
                continue;
            };
            let Some(name) = read_module_symbol_name(
                image,
                root,
                direct_map,
                name_address,
                MAX_MODULE_SYMBOL_NAME_BYTES,
            ) else {
                result.incomplete = true;
                continue;
            };
            if name_bytes_read.saturating_add(name.len()) > MAX_MODULE_SYMBOL_NAMES_BYTES_TOTAL {
                result.truncated = true;
                break;
            }
            name_bytes_read += name.len();
            let exported = exported_symbols
                .as_ref()
                .map(|exports| exports.contains(&(name.clone(), address)));
            let symbol_type = symbol_type.map(|kind| match exported {
                Some(true) => kind.to_ascii_uppercase(),
                Some(false) => kind.to_ascii_lowercase(),
                None => kind,
            });
            result.symbols.push(LinuxModuleKallsymsSymbol {
                address,
                size,
                symbol_type,
                exported,
                module_name: module.name.clone(),
                name,
            });
            if result.symbols.len() >= max_results {
                result.truncated = true;
                break;
            }
        }
        if count < reported_count {
            result.truncated = true;
            break;
        }
    }
    Some(result)
}

fn enumerate_linux_module_symbols_x86(
    image: &MemoryImage,
    root: u64,
    profile: &LinuxProfile,
    modules: &LinuxModuleResult,
    max_results: usize,
) -> Option<LinuxModuleKallsymsScan> {
    let member = |structure: &str, field: &str| profile_member_offset(profile, structure, field);
    let size = |structure: &str| profile_structure_size(profile, structure);
    let module_size = size("module")?;
    let module_kallsyms = member("module", "kallsyms")?;
    let kallsyms_size = size("mod_kallsyms")?;
    let symtab_offset = member("mod_kallsyms", "symtab")?;
    let strtab_offset = member("mod_kallsyms", "strtab")?;
    let count_offset = member("mod_kallsyms", "num_symtab")?;
    let symbol_size = size("Elf32_Sym")?;
    let symbol_name = member("Elf32_Sym", "st_name")?;
    let symbol_value = member("Elf32_Sym", "st_value")?;
    let symbol_len = member("Elf32_Sym", "st_size")?;
    let typetab_offset = member("mod_kallsyms", "typetab");
    let export_layout = size("kernel_symbol")
        .and_then(|symbol_size| {
            Some(X86ModuleExportLayout {
                exports: member("module", "syms")?,
                count: member("module", "num_syms")?,
                symbol_size,
                symbol_name: member("kernel_symbol", "name"),
                symbol_value: member("kernel_symbol", "value"),
                symbol_name_offset: member("kernel_symbol", "name_offset"),
                symbol_value_offset: member("kernel_symbol", "value_offset"),
            })
        })
        .filter(|layout| {
            layout.symbol_size > 0
                && layout.symbol_size <= 4096
                && layout
                    .exports
                    .checked_add(4)
                    .is_some_and(|end| end <= module_size)
                && layout
                    .count
                    .checked_add(4)
                    .is_some_and(|end| end <= module_size)
                && (layout.symbol_name.is_some() || layout.symbol_name_offset.is_some())
                && (layout.symbol_value.is_some() || layout.symbol_value_offset.is_some())
                && layout.symbol_name.is_none_or(|offset| {
                    offset
                        .checked_add(4)
                        .is_some_and(|end| end <= layout.symbol_size)
                })
                && layout.symbol_value.is_none_or(|offset| {
                    offset
                        .checked_add(4)
                        .is_some_and(|end| end <= layout.symbol_size)
                })
                && layout.symbol_name_offset.is_none_or(|offset| {
                    offset
                        .checked_add(4)
                        .is_some_and(|end| end <= layout.symbol_size)
                })
                && layout.symbol_value_offset.is_none_or(|offset| {
                    offset
                        .checked_add(4)
                        .is_some_and(|end| end <= layout.symbol_size)
                })
        });
    if module_size == 0
        || module_size > 1024 * 1024
        || kallsyms_size == 0
        || kallsyms_size > 4096
        || symbol_size != 16
        || module_kallsyms.checked_add(4)? > module_size
        || symtab_offset.checked_add(4)? > kallsyms_size
        || strtab_offset.checked_add(4)? > kallsyms_size
        || count_offset.checked_add(4)? > kallsyms_size
        || symbol_name.checked_add(4)? > symbol_size
        || symbol_value.checked_add(4)? > symbol_size
        || symbol_len.checked_add(4)? > symbol_size
        || typetab_offset
            .is_some_and(|offset| offset.checked_add(4).is_none_or(|end| end > kallsyms_size))
    {
        return None;
    }

    let mut result = LinuxModuleKallsymsScan {
        symbols: Vec::new(),
        scanned_module_count: 0,
        incomplete: modules.profile_source.as_deref() != Some(profile.source.as_str())
            || modules.status != "found"
            || modules.active_list_status != "complete"
            || modules.truncated,
        truncated: false,
    };
    if modules.profile_source.as_deref() != Some(profile.source.as_str()) {
        return Some(result);
    }
    let mut symbol_bytes_read = 0usize;
    let mut name_bytes_read = 0usize;
    let mut export_bytes_read = 0usize;
    for module in modules.modules.iter().filter(|module| {
        matches!(
            module.validation,
            "structure_validated" | "partial_refcount_unavailable"
        ) && module.active_list_member == Some(true)
    }) {
        if result.symbols.len() >= max_results {
            result.truncated = true;
            break;
        }
        let Some(physical) = module.physical_address else {
            result.incomplete = true;
            continue;
        };
        let Ok(module_bytes) = image.read_page_frame_range(physical, module_size) else {
            result.incomplete = true;
            continue;
        };
        let Some(kallsyms_address) = read_pointer(&module_bytes, module_kallsyms, 4)
            .filter(|address| is_kernel_pointer(*address, 4))
        else {
            result.incomplete = true;
            continue;
        };
        let Ok(kallsyms) =
            read_virtual_range_x86_auto(image, root, kallsyms_address, kallsyms_size)
        else {
            result.incomplete = true;
            continue;
        };
        let Some(symtab) = read_pointer(&kallsyms, symtab_offset, 4)
            .filter(|address| is_kernel_pointer(*address, 4))
        else {
            result.incomplete = true;
            continue;
        };
        let Some(strtab) = read_pointer(&kallsyms, strtab_offset, 4)
            .filter(|address| is_kernel_pointer(*address, 4))
        else {
            result.incomplete = true;
            continue;
        };
        let Some(reported_count) = read_u32(&kallsyms, count_offset).map(|count| count as usize)
        else {
            result.incomplete = true;
            continue;
        };
        if reported_count == 0 || reported_count > 1_000_000 {
            result.incomplete = true;
            continue;
        }
        let remaining = max_results.saturating_sub(result.symbols.len());
        let count = reported_count
            .min(MAX_ENUMERATED_MODULE_SYMBOLS)
            .min(remaining);
        let Some(bytes_length) = count.checked_mul(symbol_size) else {
            result.incomplete = true;
            continue;
        };
        if symbol_bytes_read
            .saturating_add(bytes_length)
            .saturating_add(count)
            > MAX_MODULE_SYMBOL_BYTES_TOTAL
        {
            result.truncated = true;
            break;
        }
        let Ok(symbol_bytes) = read_virtual_range_x86_auto(image, root, symtab, bytes_length)
        else {
            result.incomplete = true;
            continue;
        };
        let typetab = typetab_offset
            .and_then(|offset| read_pointer(&kallsyms, offset, 4))
            .filter(|address| is_kernel_pointer(*address, 4))
            .and_then(|address| read_virtual_range_x86_auto(image, root, address, count).ok());
        if typetab_offset.is_some() && typetab.is_none() {
            result.incomplete = true;
        }
        let exported_symbols = if let Some(layout) = export_layout {
            match read_module_export_symbols_x86(
                image,
                root,
                &module_bytes,
                layout,
                &mut export_bytes_read,
            ) {
                Some(exports) => Some(exports),
                None => {
                    result.incomplete = true;
                    None
                }
            }
        } else {
            None
        };
        result.scanned_module_count += 1;
        symbol_bytes_read += bytes_length + if typetab.is_some() { count } else { 0 };
        for index in 0..count {
            let offset = index * symbol_size;
            let Some(name_offset) = read_u32(&symbol_bytes, offset + symbol_name) else {
                result.incomplete = true;
                break;
            };
            if name_offset == 0 || name_offset > 16 * 1024 * 1024 {
                continue;
            }
            let (Some(address), Some(size)) = (
                read_u32(&symbol_bytes, offset + symbol_value),
                read_u32(&symbol_bytes, offset + symbol_len),
            ) else {
                result.incomplete = true;
                break;
            };
            let symbol_type = typetab
                .as_ref()
                .and_then(|types| types.get(index))
                .copied()
                .and_then(|byte| byte.is_ascii_graphic().then_some(char::from(byte)));
            let Some(name_address) = strtab.checked_add(name_offset as u64) else {
                result.incomplete = true;
                continue;
            };
            let Some(name) = read_kernel_c_string_for_arch(
                image,
                root,
                None,
                4,
                name_address,
                MAX_MODULE_SYMBOL_NAME_BYTES,
            ) else {
                result.incomplete = true;
                continue;
            };
            let exported = exported_symbols
                .as_ref()
                .map(|exports| exports.contains(&(name.clone(), address as u64)));
            let symbol_type = symbol_type.map(|kind| match exported {
                Some(true) => kind.to_ascii_uppercase(),
                Some(false) => kind.to_ascii_lowercase(),
                None => kind,
            });
            if name_bytes_read.saturating_add(name.len()) > MAX_MODULE_SYMBOL_NAMES_BYTES_TOTAL {
                result.truncated = true;
                break;
            }
            name_bytes_read += name.len();
            result.symbols.push(LinuxModuleKallsymsSymbol {
                address: address as u64,
                size: size as u64,
                symbol_type,
                exported,
                module_name: module.name.clone(),
                name,
            });
            if result.symbols.len() == max_results {
                result.truncated = reported_count > index + 1;
                break;
            }
        }
    }
    Some(result)
}

fn read_module_export_symbols(
    image: &MemoryImage,
    root: u64,
    direct_map: u64,
    module_bytes: &[u8],
    layout: &ModuleSymbolLayout,
    bytes_read: &mut usize,
) -> Option<HashSet<(String, u64)>> {
    let exports_offset = layout.module_exports?;
    let export_count_offset = layout.module_export_count?;
    let export_size = layout.kernel_symbol_size?;
    let export_count = read_u32(module_bytes, export_count_offset)? as usize;
    if export_count == 0 {
        return Some(HashSet::new());
    }
    if export_count > MAX_MODULE_EXPORT_SYMBOLS {
        return None;
    }
    let exports_address = read_pointer(module_bytes, exports_offset, 8)?;
    if !is_kernel_pointer(exports_address, 8) {
        return None;
    }
    let byte_length = export_count.checked_mul(export_size)?;
    if bytes_read.saturating_add(byte_length) > MAX_MODULE_EXPORT_BYTES_TOTAL {
        return None;
    }
    let bytes =
        read_kernel_virtual_range(image, root, Some(direct_map), exports_address, byte_length)?;
    *bytes_read += byte_length;
    let mut exports = HashSet::new();
    for index in 0..export_count {
        let offset = index.checked_mul(export_size)?;
        let entry_address = exports_address.checked_add(offset as u64)?;
        let name_address = if let Some(name_offset) = layout.kernel_symbol_name_offset {
            let relative = read_i32(&bytes, offset.checked_add(name_offset)?)?;
            entry_address.checked_add_signed(i64::from(relative))?
        } else {
            read_pointer(&bytes, offset.checked_add(layout.kernel_symbol_name?)?, 8)?
        };
        let value = if let Some(value_offset) = layout.kernel_symbol_value_offset {
            let relative = read_i32(&bytes, offset.checked_add(value_offset)?)?;
            entry_address.checked_add_signed(i64::from(relative))?
        } else {
            read_pointer(&bytes, offset.checked_add(layout.kernel_symbol_value?)?, 8)?
        };
        if !is_kernel_pointer(name_address, 8) || !is_kernel_pointer(value, 8) {
            return None;
        }
        let name = read_kernel_c_string(image, root, direct_map, name_address, 256)?;
        exports.insert((name, value));
    }
    Some(exports)
}

fn read_module_export_symbols_x86(
    image: &MemoryImage,
    root: u64,
    module_bytes: &[u8],
    layout: X86ModuleExportLayout,
    bytes_read: &mut usize,
) -> Option<HashSet<(String, u64)>> {
    let export_count = read_u32(module_bytes, layout.count)? as usize;
    if export_count == 0 {
        return Some(HashSet::new());
    }
    if export_count > MAX_MODULE_EXPORT_SYMBOLS {
        return None;
    }
    let exports_address = read_pointer(module_bytes, layout.exports, 4)?;
    if !is_kernel_pointer(exports_address, 4) {
        return None;
    }
    let byte_length = export_count.checked_mul(layout.symbol_size)?;
    if bytes_read.saturating_add(byte_length) > MAX_MODULE_EXPORT_BYTES_TOTAL {
        return None;
    }
    let bytes = read_virtual_range_x86_auto(image, root, exports_address, byte_length).ok()?;
    *bytes_read += byte_length;
    let mut exports = HashSet::new();
    for index in 0..export_count {
        let offset = index.checked_mul(layout.symbol_size)?;
        let entry_address = exports_address.checked_add(offset as u64)?;
        let name_address = if let Some(name_offset) = layout.symbol_name_offset {
            let relative = read_i32(&bytes, offset.checked_add(name_offset)?)?;
            entry_address.checked_add_signed(i64::from(relative))?
        } else {
            read_pointer(&bytes, offset.checked_add(layout.symbol_name?)?, 4)?
        };
        let value = if let Some(value_offset) = layout.symbol_value_offset {
            let relative = read_i32(&bytes, offset.checked_add(value_offset)?)?;
            entry_address.checked_add_signed(i64::from(relative))?
        } else {
            read_pointer(&bytes, offset.checked_add(layout.symbol_value?)?, 4)?
        };
        if !is_kernel_pointer(name_address, 4) || !is_kernel_pointer(value, 4) {
            return None;
        }
        let name = read_kernel_c_string_for_arch(image, root, None, 4, name_address, 256)?;
        exports.insert((name, value));
    }
    Some(exports)
}

fn read_module_symbol_name(
    image: &MemoryImage,
    root: u64,
    direct_map: u64,
    address: u64,
    limit: usize,
) -> Option<String> {
    let mut bytes = Vec::with_capacity(limit.min(256));
    while bytes.len() < limit {
        let current = address.checked_add(bytes.len() as u64)?;
        let page_remaining = 4096 - (current as usize & 0xfff);
        let length = (limit - bytes.len()).min(page_remaining);
        let chunk = read_kernel_virtual_range(image, root, Some(direct_map), current, length)?;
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

fn read_kernel_c_string(
    image: &MemoryImage,
    root: u64,
    direct_map: u64,
    address: u64,
    limit: usize,
) -> Option<String> {
    read_kernel_c_string_for_arch(image, root, Some(direct_map), 8, address, limit)
}

fn read_kernel_c_string_for_arch(
    image: &MemoryImage,
    root: u64,
    direct_map: Option<u64>,
    pointer_width: usize,
    address: u64,
    limit: usize,
) -> Option<String> {
    if !is_kernel_pointer(address, pointer_width) {
        return None;
    }
    let mut value = Vec::with_capacity(limit.min(256));
    while value.len() < limit {
        let current = address.checked_add(value.len() as u64)?;
        let page_remaining = 4096 - (current as usize & 0xfff);
        let chunk_length = (limit - value.len()).min(page_remaining);
        let chunk = read_kernel_range_for_arch(
            image,
            root,
            direct_map,
            pointer_width,
            current,
            chunk_length,
        )?;
        if let Some(end) = chunk.iter().position(|byte| *byte == 0) {
            value.extend_from_slice(&chunk[..end]);
            return value
                .iter()
                .all(|byte| byte.is_ascii_graphic() || *byte == b'_')
                .then(|| String::from_utf8_lossy(&value).into_owned());
        }
        if chunk
            .iter()
            .any(|byte| !byte.is_ascii_graphic() && *byte != b'_')
        {
            return None;
        }
        value.extend_from_slice(&chunk);
    }
    None
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn read_i32(bytes: &[u8], offset: usize) -> Option<i32> {
    Some(i32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn profile_member_offset(profile: &LinuxProfile, structure: &str, member: &str) -> Option<usize> {
    profile
        .isf
        .as_ref()
        .and_then(|isf| isf_member_offset(isf, structure, member))
        .or_else(|| dwarf_member_offset(&profile.dwarf, structure, member))
}

fn profile_structure_size(profile: &LinuxProfile, structure: &str) -> Option<usize> {
    profile
        .isf
        .as_ref()
        .and_then(|isf| isf_structure_size(isf, structure))
        .or_else(|| dwarf_structure_size(&profile.dwarf, structure))
}

fn parse_layout(profile: &LinuxProfile) -> Option<KthreadLayout> {
    let task = parse_task_layout_from_profile(profile)?;
    let pointer_width = task.pointer_width;
    if !matches!(pointer_width, 4 | 8) {
        return None;
    }
    let task_size = task.size;
    let task_mm = profile_member_offset(profile, "task_struct", "mm")?;
    let (task_kthread_pointer_member, task_kthread_pointer) =
        if let Some(offset) = profile_member_offset(profile, "task_struct", "worker_private") {
            ("worker_private", offset)
        } else {
            (
                "set_child_tid",
                profile_member_offset(profile, "task_struct", "set_child_tid")?,
            )
        };
    let kthread_size = profile_structure_size(profile, "kthread")?;
    let kthread_threadfn = profile_member_offset(profile, "kthread", "threadfn")?;
    let kthread_full_name = profile_member_offset(profile, "kthread", "full_name");
    let module_symbols = (pointer_width == 8)
        .then(|| parse_module_symbol_layout(profile))
        .flatten();
    if task_mm.checked_add(pointer_width)? > task_size
        || task_kthread_pointer.checked_add(pointer_width)? > task_size
        || kthread_threadfn.checked_add(pointer_width)? > kthread_size
        || kthread_full_name.is_some_and(|offset| {
            offset
                .checked_add(pointer_width)
                .is_none_or(|end| end > kthread_size)
        })
    {
        return None;
    }
    Some(KthreadLayout {
        pointer_width,
        task_size,
        task_mm,
        task_kthread_pointer,
        task_kthread_pointer_member,
        kthread_size,
        kthread_threadfn,
        kthread_full_name,
        module_symbols,
    })
}

fn parse_module_symbol_layout(profile: &LinuxProfile) -> Option<ModuleSymbolLayout> {
    let member = |structure: &str, field: &str| profile_member_offset(profile, structure, field);
    let size = |structure: &str| profile_structure_size(profile, structure);
    let layout = ModuleSymbolLayout {
        module_size: size("module")?,
        module_kallsyms: member("module", "kallsyms")?,
        mod_kallsyms_size: size("mod_kallsyms")?,
        symtab: member("mod_kallsyms", "symtab")?,
        num_symtab: member("mod_kallsyms", "num_symtab")?,
        strtab: member("mod_kallsyms", "strtab")?,
        elf_symbol_size: size("Elf64_Sym")?,
        elf_symbol_name: member("Elf64_Sym", "st_name")?,
        elf_symbol_value: member("Elf64_Sym", "st_value")?,
        elf_symbol_size_offset: member("Elf64_Sym", "st_size")?,
        elf_symbol_info: member("Elf64_Sym", "st_info"),
        kallsyms_typetab: member("mod_kallsyms", "typetab"),
        module_exports: member("module", "syms"),
        module_export_count: member("module", "num_syms"),
        kernel_symbol_size: size("kernel_symbol"),
        kernel_symbol_name: member("kernel_symbol", "name"),
        kernel_symbol_value: member("kernel_symbol", "value"),
        kernel_symbol_name_offset: member("kernel_symbol", "name_offset"),
        kernel_symbol_value_offset: member("kernel_symbol", "value_offset"),
    };
    if layout.module_size == 0
        || layout.module_size > 1024 * 1024
        || layout.mod_kallsyms_size == 0
        || layout.mod_kallsyms_size > 4096
        || layout.elf_symbol_size != 24
        || [
            layout.module_kallsyms,
            layout.symtab,
            layout.num_symtab,
            layout.strtab,
        ]
        .into_iter()
        .any(|offset| offset > 4096)
        || layout
            .module_kallsyms
            .checked_add(8)
            .is_none_or(|end| end > layout.module_size)
        || layout
            .symtab
            .checked_add(8)
            .is_none_or(|end| end > layout.mod_kallsyms_size)
        || layout
            .strtab
            .checked_add(8)
            .is_none_or(|end| end > layout.mod_kallsyms_size)
        || layout
            .num_symtab
            .checked_add(4)
            .is_none_or(|end| end > layout.mod_kallsyms_size)
        || layout
            .elf_symbol_name
            .checked_add(4)
            .is_none_or(|end| end > layout.elf_symbol_size)
        || layout
            .elf_symbol_value
            .checked_add(8)
            .is_none_or(|end| end > layout.elf_symbol_size)
        || layout
            .elf_symbol_size_offset
            .checked_add(8)
            .is_none_or(|end| end > layout.elf_symbol_size)
        || layout.elf_symbol_info.is_some_and(|offset| {
            offset
                .checked_add(1)
                .is_none_or(|end| end > layout.elf_symbol_size)
        })
        || layout.kallsyms_typetab.is_some_and(|offset| {
            offset
                .checked_add(8)
                .is_none_or(|end| end > layout.mod_kallsyms_size)
        })
        || layout.module_exports.is_some_and(|offset| {
            offset
                .checked_add(8)
                .is_none_or(|end| end > layout.module_size)
        })
        || layout.module_export_count.is_some_and(|offset| {
            offset
                .checked_add(4)
                .is_none_or(|end| end > layout.module_size)
        })
        || layout
            .kernel_symbol_size
            .is_some_and(|size| size == 0 || size > 4096)
        || layout.kernel_symbol_name.is_some_and(|offset| {
            offset
                .checked_add(8)
                .is_none_or(|end| end > layout.kernel_symbol_size.unwrap_or(0))
        })
        || layout.kernel_symbol_value.is_some_and(|offset| {
            offset
                .checked_add(8)
                .is_none_or(|end| end > layout.kernel_symbol_size.unwrap_or(0))
        })
        || layout.kernel_symbol_name_offset.is_some_and(|offset| {
            offset
                .checked_add(4)
                .is_none_or(|end| end > layout.kernel_symbol_size.unwrap_or(0))
        })
        || layout.kernel_symbol_value_offset.is_some_and(|offset| {
            offset
                .checked_add(4)
                .is_none_or(|end| end > layout.kernel_symbol_size.unwrap_or(0))
        })
    {
        return None;
    }
    Some(layout)
}

fn scan_with_profile(
    image: &MemoryImage,
    process_scan: &LinuxProcessResult,
    modules: &LinuxModuleResult,
    profile: &LinuxProfile,
    layout: &KthreadLayout,
    release: &str,
    max_results: usize,
) -> LinuxKthreadsResult {
    let direct_map = process_scan.tasks.iter().find_map(|task| {
        task.kernel_virtual_address?
            .checked_sub(task.physical_address?)
    });
    let resolved = if layout.pointer_width == 4 {
        resolve_kernel_symbol_runtime_x86(
            image,
            profile,
            &process_scan.tasks,
            direct_map,
            "init_task",
        )
    } else {
        resolve_kernel_symbol_runtime(image, profile, &process_scan.tasks, direct_map, "init_task")
    };
    let Some((root, init_task_runtime)) = resolved else {
        return empty_result(
            "incomplete",
            Some(release.to_string()),
            Some(profile.source.clone()),
            process_scan,
            max_results,
            "kernel page-table and relocation validation failed",
        );
    };
    let Some(init_task_symbol) = linux_symbol_address(profile, "init_task") else {
        return empty_result(
            "unsupported",
            Some(release.to_string()),
            Some(profile.source.clone()),
            process_scan,
            max_results,
            "profile init_task symbol address is unavailable for symbol relocation",
        );
    };
    let Some(slide) = signed_delta(init_task_runtime, init_task_symbol) else {
        return empty_result(
            "unsupported",
            Some(release.to_string()),
            Some(profile.source.clone()),
            process_scan,
            max_results,
            "kernel symbol relocation produced an unsupported negative slide",
        );
    };
    let core_symbols = profile_symbols(profile, slide);
    let mut threads = Vec::new();
    let mut seen = HashSet::new();
    let mut unreadable = 0usize;
    let mut non_active_candidates = 0usize;
    let mut truncated = false;
    for task in &process_scan.tasks {
        let Some(physical_address) = task.physical_address else {
            continue;
        };
        let Ok(task_bytes) = image.read_page_frame_range(physical_address, layout.task_size) else {
            unreadable += 1;
            continue;
        };
        let Some(mm) = read_pointer(&task_bytes, layout.task_mm, layout.pointer_width) else {
            unreadable += 1;
            continue;
        };
        if mm != 0 || !seen.insert((task.pid, physical_address)) {
            continue;
        }
        if task.active_list_member != Some(true) {
            non_active_candidates += 1;
        }
        if threads.len() == max_results {
            truncated = true;
            break;
        }
        let mut thread = LinuxKernelThread {
            tid: task.pid,
            name: task.comm.clone(),
            active_list_member: task.active_list_member,
            task_physical_address: Some(physical_address),
            handler_address: None,
            handler_module: None,
            handler_module_base: None,
            handler_symbol: None,
            handler_resolution: "unresolved",
            diagnostic: None,
        };
        let Some(kthread_pointer) = read_pointer(
            &task_bytes,
            layout.task_kthread_pointer,
            layout.pointer_width,
        )
        .filter(|pointer| *pointer != 0) else {
            thread.diagnostic = Some(format!(
                "task_struct.{} is null or unreadable",
                layout.task_kthread_pointer_member
            ));
            unreadable += 1;
            threads.push(thread);
            continue;
        };
        let Some(kthread_bytes) = read_kernel_range_for_arch(
            image,
            root,
            direct_map,
            layout.pointer_width,
            kthread_pointer,
            layout.kthread_size,
        ) else {
            thread.diagnostic =
                Some("kthread object is not readable through captured kernel page tables".into());
            unreadable += 1;
            threads.push(thread);
            continue;
        };
        thread.handler_address = read_pointer(
            &kthread_bytes,
            layout.kthread_threadfn,
            layout.pointer_width,
        )
        .filter(|address| *address != 0);
        if thread.handler_address.is_none() {
            thread.diagnostic = Some("kthread.threadfn is null or unreadable".into());
            unreadable += 1;
        } else if let Some(handler) = thread.handler_address {
            let module_ranges_compatible =
                modules.profile_source.as_deref() == Some(profile.source.as_str());
            resolve_handler(
                &mut thread,
                handler,
                &core_symbols,
                modules,
                module_ranges_compatible,
            );
        }
        if let Some(name_offset) = layout.kthread_full_name
            && let Some(name_pointer) =
                read_pointer(&kthread_bytes, name_offset, layout.pointer_width)
            && name_pointer != 0
            && let Some(name) = read_kernel_range_for_arch(
                image,
                root,
                direct_map,
                layout.pointer_width,
                name_pointer,
                MAX_KTHREAD_NAME_BYTES,
            )
            .and_then(|bytes| {
                let end = bytes
                    .iter()
                    .position(|byte| *byte == 0)
                    .unwrap_or(bytes.len());
                std::str::from_utf8(&bytes[..end]).ok().map(str::to_string)
            })
            .filter(|name| !name.is_empty())
        {
            thread.name = name;
        }
        threads.push(thread);
    }
    let module_profile_mismatch =
        modules.profile_source.as_deref() != Some(profile.source.as_str());
    let (mut module_symbols_resolved, mut module_symbols_unavailable) = if module_profile_mismatch {
        (0, false)
    } else {
        match layout.module_symbols.as_ref() {
            Some(symbol_layout) => resolve_module_symbols(
                image,
                root,
                direct_map,
                symbol_layout,
                modules,
                &mut threads,
            ),
            None => (0, layout.pointer_width == 8),
        }
    };
    if layout.pointer_width == 4 && !module_profile_mismatch {
        let addresses = threads
            .iter()
            .filter(|thread| thread.handler_resolution == "module_core_range")
            .filter_map(|thread| thread.handler_address)
            .collect::<Vec<_>>();
        if !addresses.is_empty() {
            if let Some(direct_map) = direct_map {
                if let Some(symbols) = resolve_linux_module_symbol_names(
                    image, root, direct_map, profile, modules, &addresses,
                ) {
                    for thread in &mut threads {
                        if let Some(address) = thread.handler_address
                            && thread.handler_resolution == "module_core_range"
                            && let Some(symbol) = symbols.get(&address)
                        {
                            thread.handler_symbol = Some(symbol.clone());
                            thread.handler_resolution = "module_symbol";
                            module_symbols_resolved += 1;
                        }
                    }
                } else {
                    module_symbols_unavailable = true;
                }
            } else {
                module_symbols_unavailable = true;
            }
        }
    }
    let unresolved_handlers = threads
        .iter()
        .filter(|thread| {
            !matches!(
                thread.handler_resolution,
                "exact_core_symbol"
                    | "exact_module_symbol"
                    | "module_function_interior"
                    | "module_symbol"
                    | "module_core_range"
            )
        })
        .count();
    let mut limitations = vec![
        "Core symbols are matched by exact address. Module handlers are matched exactly or within profile-described nonzero ELF function sizes; module ranges are attributed by validated module core ranges, and symbol scans are bounded to 4,096 entries per module.".to_string(),
        "The x86 and x86_64 exact-profile paths have not yet been image-compared with Volatility.".to_string(),
    ];
    if layout.pointer_width == 4 {
        limitations.push(
            "x86 module ELF kallsyms names require profile-described Elf32_Sym fields.".into(),
        );
    }
    if unresolved_handlers > 0 {
        limitations.push(format!(
            "{unresolved_handlers} handler addresses did not match an exact core symbol or a validated module range."
        ));
    }
    if module_profile_mismatch {
        limitations.push("Module range and symbol attribution was skipped because the module scanner did not use the same profile source.".into());
    }
    if module_symbols_unavailable {
        limitations.push("Module symbol names could not be attempted because the required profile layout or validated address mapping was unavailable.".into());
    }
    let module_range_handler_count = threads
        .iter()
        .filter(|thread| thread.handler_resolution == "module_core_range")
        .count();
    if module_range_handler_count > 0 {
        limitations.push(format!(
            "Module symbol names were resolved exactly or by containing function range for {module_symbols_resolved} handlers; {module_range_handler_count} module-range handlers remain without a resolved symbol name."
        ));
    }
    if modules.status != "complete" || modules.truncated {
        limitations.push("Module-range names come from an incomplete or truncated structure scan and remain candidate attributions; stale or freed module structures may be present.".into());
    }
    if process_scan.active_list_status != "complete" {
        limitations.push("Active-list membership is incomplete; rows include candidates outside the validated active task list.".into());
    }
    if non_active_candidates > 0 {
        limitations.push(format!(
            "{non_active_candidates} kernel-thread candidates were not confirmed as active-list members."
        ));
    }
    if process_scan.truncated {
        limitations.push(
            "The task scan was truncated; additional kernel-thread candidates may be absent."
                .into(),
        );
    }
    if unreadable > 0 {
        limitations.push(format!(
            "{unreadable} kernel-thread candidate records had unreadable task or kthread data."
        ));
    }
    if truncated {
        limitations.push("Kernel-thread results reached the configured output bound.".into());
    }
    let status = if unreadable > 0
        || truncated
        || non_active_candidates > 0
        || process_scan.truncated
        || process_scan.active_list_status != "complete"
        || (layout.pointer_width == 4 && module_range_handler_count > 0)
    {
        "partial"
    } else {
        "complete"
    };
    let total_thread_count = threads.len();
    let mut completed_checks = vec![
        "task_struct.mm was checked using the exact-release ISF or DWARF profile".into(),
        "kthread.threadfn was read through the captured kernel page tables when available".into(),
        "handler addresses were checked against relocated core symbols and validated module core ranges".into(),
    ];
    if module_symbols_resolved > 0 {
        completed_checks.push(
            "module symbol names were matched by exact relocated address or containing ELF function range when architecture-matched module kallsyms were readable".into(),
        );
    }
    LinuxKthreadsResult {
        extractor: "linux_kthreads",
        status,
        kernel_release: Some(release.into()),
        profile_source: Some(profile.source.clone()),
        active_list_status: process_scan.active_list_status,
        active_list_count: process_scan.active_list_count,
        threads,
        total_thread_count,
        result_limit: max_results,
        truncated,
        completed_checks,
        limitations,
    }
}

fn empty_result(
    status: &'static str,
    release: Option<String>,
    source: Option<String>,
    process_scan: &LinuxProcessResult,
    result_limit: usize,
    diagnostic: &str,
) -> LinuxKthreadsResult {
    LinuxKthreadsResult {
        extractor: "linux_kthreads",
        status,
        kernel_release: release,
        profile_source: source,
        active_list_status: process_scan.active_list_status,
        active_list_count: process_scan.active_list_count,
        threads: Vec::new(),
        total_thread_count: 0,
        result_limit,
        truncated: false,
        completed_checks: Vec::new(),
        limitations: vec![diagnostic.to_string()],
    }
}
