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
    LinuxProcessResult, LinuxProfile, is_kernel_pointer, isf_pointer_width, linux_symbol_address,
    scan_linux_processes, visit_linux_profiles_with,
};
use crate::x86_paging::read_virtual_range_x86_auto;

const MAX_NETWORK_NAMESPACES: usize = 65_536;
const MAX_HOOKS_PER_CHAIN: usize = 4_096;
const MAX_RETURNED_HOOKS: usize = 100_000;
const IPV4_HOOKS: [&str; 5] = [
    "PRE_ROUTING",
    "LOCAL_IN",
    "FORWARD",
    "LOCAL_OUT",
    "POST_ROUTING",
];
const IPV6_HOOKS: [&str; 5] = IPV4_HOOKS;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxNetfilterHook {
    pub network_namespace_id: u32,
    pub protocol: &'static str,
    pub hook: &'static str,
    pub priority: i32,
    pub handler_address: u64,
    pub module: Option<String>,
    pub module_base: Option<u64>,
    pub symbol: Option<String>,
    pub resolution: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxNetfilterResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub network_namespace_count: usize,
    pub hook_count: usize,
    pub unresolved_handler_count: usize,
    pub hooks: Vec<LinuxNetfilterHook>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostic: Option<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct NetfilterLayout {
    pointer_width: usize,
    net_size: usize,
    net_list: usize,
    net_namespace_id: usize,
    hooks_ipv4: usize,
    hooks_ipv6: usize,
    entries_size: usize,
    entries_count: usize,
    entries_hooks: usize,
    hook_entry_size: usize,
    hook_ops_size: usize,
    hook_ops_handler: usize,
    hook_ops_priority: usize,
}

pub fn scan_linux_netfilter(
    image: &MemoryImage,
    max_results: usize,
) -> Result<LinuxNetfilterResult> {
    let tasks = scan_linux_processes(image, 100_000)?;
    let modules = scan_linux_modules(image, 100_000)?;
    scan_linux_netfilter_with_context(image, &tasks, &modules, max_results)
}

pub(crate) fn scan_linux_netfilter_with_context(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    modules: &LinuxModuleResult,
    max_results: usize,
) -> Result<LinuxNetfilterResult> {
    let max_results = max_results.clamp(1, MAX_RETURNED_HOOKS);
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
    let mut result = None;
    visit_linux_profiles_with(
        release,
        &banner.banner,
        parse_netfilter_layout,
        |profile, layout| {
            if tasks
                .profile_source
                .as_deref()
                .is_some_and(|source| source != profile.source)
            {
                return Ok(false);
            }
            result = Some(scan_with_profile(
                image,
                tasks,
                modules,
                &profile,
                layout,
                max_results,
            ));
            Ok(true)
        },
    )?;
    Ok(result.unwrap_or_else(|| unsupported(tasks, max_results, "no exact-compatible profile describes modern per-network-namespace IPv4/IPv6 netfilter hook arrays")))
}

fn parse_netfilter_layout(profile: &LinuxProfile) -> Option<NetfilterLayout> {
    let isf = profile.isf.as_ref();
    let pointer_width = isf.and_then(isf_pointer_width).or_else(|| {
        crate::linux_processes::parse_task_layout_from_profile(profile)
            .map(|layout| layout.pointer_width)
    })?;
    if !matches!(pointer_width, 4 | 8)
        || linux_symbol_address(profile, "net_namespace_list").is_none()
    {
        return None;
    }
    let member = |structure: &str, field: &str| {
        isf.and_then(|isf| isf_member_offset(isf, structure, field))
            .or_else(|| dwarf_member_offset(&profile.dwarf, structure, field))
    };
    let size = |structure: &str| {
        isf.and_then(|isf| isf_structure_size(isf, structure))
            .or_else(|| dwarf_structure_size(&profile.dwarf, structure))
    };
    let layout = NetfilterLayout {
        pointer_width,
        net_size: size("net")?,
        net_list: member("net", "list")?,
        net_namespace_id: member("net", "inum")?,
        hooks_ipv4: member("net", "hooks_ipv4")?,
        hooks_ipv6: member("net", "hooks_ipv6")?,
        entries_size: size("nf_hook_entries")?,
        entries_count: member("nf_hook_entries", "num_hook_entries")?,
        entries_hooks: member("nf_hook_entries", "hooks")?,
        hook_entry_size: size("nf_hook_entry")?,
        hook_ops_size: size("nf_hook_ops")?,
        hook_ops_handler: member("nf_hook_ops", "hook")?,
        hook_ops_priority: member("nf_hook_ops", "priority")?,
    };
    if layout.net_size == 0
        || layout.net_size > 1024 * 1024
        || layout.entries_size == 0
        || layout.entries_size > 4096
        || layout.hook_entry_size == 0
        || layout.hook_entry_size > 4096
        || layout.hook_ops_size == 0
        || layout.hook_ops_size > 4096
        || layout
            .net_list
            .checked_add(pointer_width * 2)
            .is_none_or(|end| end > layout.net_size)
        || layout
            .net_namespace_id
            .checked_add(4)
            .is_none_or(|end| end > layout.net_size)
        || layout
            .hooks_ipv4
            .checked_add(5 * pointer_width)
            .is_none_or(|end| end > layout.net_size)
        || layout
            .hooks_ipv6
            .checked_add(5 * pointer_width)
            .is_none_or(|end| end > layout.net_size)
        || layout
            .entries_count
            .checked_add(2)
            .is_none_or(|end| end > layout.entries_size)
        || layout.entries_hooks > layout.entries_size
        || layout
            .hook_ops_handler
            .checked_add(pointer_width)
            .is_none_or(|end| end > layout.hook_ops_size)
        || layout
            .hook_ops_priority
            .checked_add(4)
            .is_none_or(|end| end > layout.hook_ops_size)
    {
        return None;
    }
    Some(layout)
}

fn scan_with_profile(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    modules: &LinuxModuleResult,
    profile: &LinuxProfile,
    layout: NetfilterLayout,
    result_limit: usize,
) -> LinuxNetfilterResult {
    let Some(direct_map) = tasks.tasks.iter().find_map(|task| {
        task.kernel_virtual_address?
            .checked_sub(task.physical_address?)
    }) else {
        return unsupported(
            tasks,
            result_limit,
            "kernel direct-map base could not be inferred",
        );
    };
    let resolved = if layout.pointer_width == 4 {
        resolve_kernel_symbol_runtime_x86(
            image,
            profile,
            &tasks.tasks,
            Some(direct_map),
            "net_namespace_list",
        )
    } else {
        resolve_kernel_symbol_runtime(
            image,
            profile,
            &tasks.tasks,
            Some(direct_map),
            "net_namespace_list",
        )
    };
    let Some((root, list_head)) = resolved else {
        return unsupported(
            tasks,
            result_limit,
            "net_namespace_list could not be relocated through validated kernel page tables",
        );
    };
    let Some(head_bytes) = read_kernel_range_for_arch(
        image,
        root,
        Some(direct_map),
        layout.pointer_width,
        list_head,
        layout.pointer_width * 2,
    ) else {
        return unsupported(tasks, result_limit, "net_namespace_list head is unreadable");
    };
    let Some(mut current) = read_pointer(&head_bytes, 0, layout.pointer_width) else {
        return unsupported(tasks, result_limit, "net_namespace_list.next is unreadable");
    };
    let Some(head_previous) = read_pointer(&head_bytes, layout.pointer_width, layout.pointer_width)
    else {
        return unsupported(tasks, result_limit, "net_namespace_list.prev is unreadable");
    };
    if !is_kernel_pointer(current, layout.pointer_width)
        || !is_kernel_pointer(head_previous, layout.pointer_width)
    {
        return unsupported(
            tasks,
            result_limit,
            "net_namespace_list contains implausible pointers",
        );
    }
    let slide = linux_symbol_address(profile, "net_namespace_list")
        .and_then(|static_address| signed_delta(list_head, static_address));
    let core_symbols = slide
        .map(|slide| profile_symbols(profile, slide))
        .unwrap_or_default();
    let module_ranges_compatible =
        modules.profile_source.as_deref() == Some(profile.source.as_str());
    let mut visited = HashSet::new();
    let mut namespaces = 0usize;
    let mut hooks = Vec::new();
    let mut total_hooks = 0usize;
    let mut unresolved_handler_count = 0usize;
    let mut truncated = false;
    let mut diagnostics = Vec::new();
    let mut expected_previous = list_head;
    while current != list_head {
        if namespaces >= MAX_NETWORK_NAMESPACES {
            diagnostics.push("network namespace list exceeded its traversal limit".into());
            break;
        }
        if !is_kernel_pointer(current, layout.pointer_width) || !visited.insert(current) {
            diagnostics.push(format!(
                "network namespace list contains an invalid or repeated entry at 0x{current:x}"
            ));
            break;
        }
        let Some(net_address) = current.checked_sub(layout.net_list as u64) else {
            diagnostics.push("net.list container address underflowed".into());
            break;
        };
        let Some(net) = read_kernel_range_for_arch(
            image,
            root,
            Some(direct_map),
            layout.pointer_width,
            net_address,
            layout.net_size,
        ) else {
            diagnostics.push(format!(
                "network namespace net object at 0x{net_address:x} is unreadable"
            ));
            break;
        };
        let Some(namespace_id) = read_u32(&net, layout.net_namespace_id) else {
            diagnostics.push(format!(
                "network namespace ID at 0x{net_address:x} is unreadable"
            ));
            break;
        };
        let mut net_complete = true;
        for (protocol, hook_names, hooks_offset) in [
            ("IPV4", &IPV4_HOOKS[..], layout.hooks_ipv4),
            ("IPV6", &IPV6_HOOKS[..], layout.hooks_ipv6),
        ] {
            for (hook_index, hook_name) in hook_names.iter().enumerate() {
                let Some(pointer_offset) = hook_index
                    .checked_mul(layout.pointer_width)
                    .and_then(|delta| hooks_offset.checked_add(delta))
                else {
                    diagnostics.push(format!(
                        "{protocol} {hook_name} hook-array offset overflowed"
                    ));
                    continue;
                };
                let Some(entries_address) =
                    read_pointer(&net, pointer_offset, layout.pointer_width)
                else {
                    diagnostics.push(format!("{protocol} {hook_name} hook-array pointer is unreadable in namespace {namespace_id}"));
                    net_complete = false;
                    continue;
                };
                if entries_address == 0 {
                    continue;
                }
                if !is_kernel_pointer(entries_address, layout.pointer_width) {
                    diagnostics.push(format!("{protocol} {hook_name} has implausible nf_hook_entries pointer 0x{entries_address:x}"));
                    net_complete = false;
                    continue;
                }
                let Some(entries_header) = read_kernel_range_for_arch(
                    image,
                    root,
                    Some(direct_map),
                    layout.pointer_width,
                    entries_address,
                    layout.entries_size,
                ) else {
                    diagnostics.push(format!("{protocol} {hook_name} nf_hook_entries at 0x{entries_address:x} is unreadable"));
                    net_complete = false;
                    continue;
                };
                let Some(count) =
                    read_u16(&entries_header, layout.entries_count).map(|n| n as usize)
                else {
                    diagnostics.push(format!("{protocol} {hook_name} entry count is unreadable"));
                    net_complete = false;
                    continue;
                };
                if count == 0 {
                    continue;
                }
                if count > MAX_HOOKS_PER_CHAIN {
                    diagnostics.push(format!(
                        "{protocol} {hook_name} hook count {count} exceeds the safety bound"
                    ));
                    net_complete = false;
                    continue;
                }
                let Some(orig_ops_delta) = count
                    .checked_mul(layout.hook_entry_size)
                    .and_then(|size| layout.entries_hooks.checked_add(size))
                else {
                    diagnostics.push(format!(
                        "{protocol} {hook_name} original hook array offset overflowed"
                    ));
                    net_complete = false;
                    continue;
                };
                let Some(orig_ops_address) = entries_address.checked_add(orig_ops_delta as u64)
                else {
                    diagnostics.push(format!(
                        "{protocol} {hook_name} original hook array address overflowed"
                    ));
                    net_complete = false;
                    continue;
                };
                let Some(pointer_array_size) = count.checked_mul(layout.pointer_width) else {
                    diagnostics.push(format!(
                        "{protocol} {hook_name} original hook array size overflowed"
                    ));
                    net_complete = false;
                    continue;
                };
                let Some(orig_ops) = read_kernel_range_for_arch(
                    image,
                    root,
                    Some(direct_map),
                    layout.pointer_width,
                    orig_ops_address,
                    pointer_array_size,
                ) else {
                    diagnostics.push(format!("{protocol} {hook_name} original hook array at 0x{orig_ops_address:x} is unreadable"));
                    net_complete = false;
                    continue;
                };
                for hook_slot in 0..count {
                    if total_hooks >= MAX_RETURNED_HOOKS {
                        truncated = true;
                        break;
                    }
                    let Some(ops_address) = read_pointer(
                        &orig_ops,
                        hook_slot * layout.pointer_width,
                        layout.pointer_width,
                    ) else {
                        diagnostics.push(format!(
                            "{protocol} {hook_name} hook pointer {hook_slot} is unreadable"
                        ));
                        net_complete = false;
                        continue;
                    };
                    if ops_address == 0 {
                        continue;
                    }
                    if !is_kernel_pointer(ops_address, layout.pointer_width) {
                        diagnostics.push(format!(
                            "{protocol} {hook_name} hook pointer {hook_slot} is implausible"
                        ));
                        net_complete = false;
                        continue;
                    }
                    let Some(ops) = read_kernel_range_for_arch(
                        image,
                        root,
                        Some(direct_map),
                        layout.pointer_width,
                        ops_address,
                        layout.hook_ops_size,
                    ) else {
                        diagnostics.push(format!(
                            "{protocol} {hook_name} nf_hook_ops at 0x{ops_address:x} is unreadable"
                        ));
                        net_complete = false;
                        continue;
                    };
                    let Some(handler_address) =
                        read_pointer(&ops, layout.hook_ops_handler, layout.pointer_width)
                    else {
                        diagnostics.push(format!(
                            "{protocol} {hook_name} handler pointer is unreadable"
                        ));
                        net_complete = false;
                        continue;
                    };
                    let Some(priority) = read_i32(&ops, layout.hook_ops_priority) else {
                        diagnostics.push(format!("{protocol} {hook_name} priority is unreadable"));
                        net_complete = false;
                        continue;
                    };
                    if handler_address == 0
                        || !is_kernel_pointer(handler_address, layout.pointer_width)
                    {
                        diagnostics.push(format!("{protocol} {hook_name} has null or implausible handler 0x{handler_address:x}"));
                        net_complete = false;
                        continue;
                    }
                    let (module, module_base, symbol, resolution) = resolve_handler(
                        handler_address,
                        &core_symbols,
                        modules,
                        module_ranges_compatible,
                    );
                    if resolution == "unresolved" || resolution == "ambiguous_module_range" {
                        unresolved_handler_count += 1;
                    }
                    if hooks.len() < result_limit {
                        hooks.push(LinuxNetfilterHook {
                            network_namespace_id: namespace_id,
                            protocol,
                            hook: hook_name,
                            priority,
                            handler_address,
                            module,
                            module_base,
                            symbol,
                            resolution,
                        });
                    }
                    total_hooks += 1;
                }
                if truncated {
                    break;
                }
            }
            if truncated {
                break;
            }
        }
        namespaces += 1;
        let Some(links) = read_kernel_range_for_arch(
            image,
            root,
            Some(direct_map),
            layout.pointer_width,
            current,
            layout.pointer_width * 2,
        ) else {
            diagnostics.push(format!(
                "net.list links for namespace {namespace_id} are unreadable"
            ));
            break;
        };
        let Some(next) = read_pointer(&links, 0, layout.pointer_width) else {
            diagnostics.push("net.list.next is unreadable".into());
            break;
        };
        let Some(previous) = read_pointer(&links, layout.pointer_width, layout.pointer_width)
        else {
            diagnostics.push("net.list.prev is unreadable".into());
            break;
        };
        if previous != expected_previous {
            diagnostics.push(format!("net.list.prev at 0x{current:x} points to 0x{previous:x}, expected 0x{expected_previous:x}"));
            break;
        }
        if !net_complete && diagnostics.is_empty() {
            diagnostics.push(format!(
                "one or more hook chains were incomplete in namespace {namespace_id}"
            ));
        }
        expected_previous = current;
        current = next;
        if truncated {
            break;
        }
    }
    if total_hooks > result_limit {
        truncated = true;
    }
    let complete = diagnostics.is_empty()
        && current == list_head
        && expected_previous == head_previous
        && !truncated;
    let status = if !complete {
        "incomplete"
    } else if unresolved_handler_count > 0 {
        "partial"
    } else if hooks.is_empty() {
        "not_found"
    } else {
        "complete"
    };
    let mut limitations = vec![
        "Currently scans IPv4 and IPv6 netns_nf hook arrays used by modern kernels (Volatility's 4.16+ layout). Older global/list layouts, ARP, bridge, DECnet, and per-device NETDEV hooks are unsupported.".into(),
        "Exact core symbols are resolved; module attribution uses validated core ranges, but module symbol names and function-interior resolution are not implemented here.".into(),
        "An unresolved handler is an investigative candidate, not by itself proof that a hook is malicious.".into(),
        "Image comparison with Volatility is pending.".into(),
    ];
    if !module_ranges_compatible {
        limitations.push("Module handler attribution was skipped because the module scanner did not use the same profile source.".into());
    }
    if total_hooks > result_limit {
        limitations.push(format!(
            "Hook output reached the configured limit of {result_limit}."
        ));
    }
    LinuxNetfilterResult {
        extractor: "linux_netfilter",
        status,
        kernel_release: tasks.kernel_release.clone(),
        profile_source: Some(profile.source.clone()),
        network_namespace_count: namespaces,
        hook_count: total_hooks,
        unresolved_handler_count,
        hooks,
        result_limit,
        truncated,
        diagnostic: (!diagnostics.is_empty()).then(|| diagnostics.join("; ")),
        completed_checks: vec![
            format!("relocated net_namespace_list at 0x{list_head:x}"),
            format!(
                "walked {namespaces} network namespaces and inspected {total_hooks} IPv4/IPv6 hook registrations"
            ),
            "validated network-namespace list links and bounded nf_hook_entries/orig_ops arrays"
                .into(),
        ],
        limitations,
    }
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
            if let Some(address) = symbol
                .get("address")
                .and_then(serde_json::Value::as_u64)
                .and_then(|address| apply_delta(address, slide))
            {
                symbols.entry(address).or_insert_with(|| name.clone());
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

fn resolve_handler(
    address: u64,
    core_symbols: &HashMap<u64, String>,
    modules: &LinuxModuleResult,
    module_ranges_compatible: bool,
) -> (Option<String>, Option<u64>, Option<String>, &'static str) {
    if let Some(symbol) = core_symbols.get(&address) {
        return (
            Some("vmlinux".into()),
            None,
            Some(symbol.clone()),
            "exact_core_symbol",
        );
    }
    if !module_ranges_compatible {
        return (None, None, None, "unresolved");
    }
    let matches = modules
        .modules
        .iter()
        .filter(|module| module.validation == "structure_validated")
        .filter_map(|module| {
            let base = module.core_base?;
            let end = base.checked_add(module.core_size?)?;
            (base <= address && address < end).then_some((module.name.clone(), base))
        })
        .collect::<HashSet<_>>();
    if matches.len() == 1 {
        let (name, base) = matches.into_iter().next().unwrap();
        (Some(name), Some(base), None, "module_core_range")
    } else if matches.is_empty() {
        (None, None, None, "unresolved")
    } else {
        (None, None, None, "ambiguous_module_range")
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

fn read_i32(bytes: &[u8], offset: usize) -> Option<i32> {
    Some(i32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn empty(
    tasks: &LinuxProcessResult,
    result_limit: usize,
    status: &'static str,
    diagnostic: &str,
) -> LinuxNetfilterResult {
    LinuxNetfilterResult {
        extractor: "linux_netfilter", status, kernel_release: tasks.kernel_release.clone(), profile_source: tasks.profile_source.clone(),
        network_namespace_count: 0, hook_count: 0, unresolved_handler_count: 0, hooks: Vec::new(), result_limit, truncated: false,
        diagnostic: Some(diagnostic.into()), completed_checks: Vec::new(), limitations: vec!["No netfilter conclusion is made unless a supported profile and captured kernel mappings are available.".into()],
    }
}

fn unsupported(
    tasks: &LinuxProcessResult,
    result_limit: usize,
    diagnostic: &str,
) -> LinuxNetfilterResult {
    empty(tasks, result_limit, "unsupported", diagnostic)
}
