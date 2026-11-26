use anyhow::Result;
use serde::Serialize;
use std::collections::HashSet;

use crate::image::MemoryImage;
use crate::linux_banner::extract_linux_banners;
use crate::linux_dmesg::{
    read_kernel_virtual_range, resolve_kernel_symbol_runtime, resolve_kernel_symbol_runtime_x86,
};
use crate::linux_modules::{LinuxModuleResult, scan_linux_modules};
use crate::linux_process_memory::{
    dwarf_member_offset, infer_direct_map_base, isf_member_offset, read_pointer,
};
use crate::linux_processes::{
    LinuxProcessResult, LinuxProfile, is_kernel_pointer, isf_pointer_width, linux_symbol_address,
    scan_linux_processes, visit_linux_profiles_with,
};
use crate::x86_paging::read_virtual_range_x86_auto;

const MAX_KSET_NODES: usize = 65_536;
const MAX_MODULE_NAMES: usize = 100_000;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxCheckModulesResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub active_list_status: &'static str,
    pub active_module_count: Option<usize>,
    pub sysfs_list_status: &'static str,
    pub sysfs_module_count: usize,
    pub sysfs_module_names: Vec<String>,
    pub unreadable_name_count: usize,
    pub unlisted_sysfs_modules: Vec<String>,
    pub candidate_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostic: Option<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct KsetLayout {
    pointer_width: usize,
    kset_list: usize,
    kobject_entry: usize,
    kobject_name: usize,
    kobject_reference_count: usize,
    module_kobject_kobj: usize,
    module_kobject_mod: usize,
}

pub fn scan_linux_check_modules(
    image: &MemoryImage,
    max_results: usize,
) -> Result<LinuxCheckModulesResult> {
    let max_results = max_results.clamp(1, MAX_MODULE_NAMES);
    let processes = scan_linux_processes(image, 100_000)?;
    let modules = scan_linux_modules(image, 100_000)?;
    scan_linux_check_modules_with_context(image, &processes, &modules, max_results)
}

pub(crate) fn scan_linux_check_modules_with_context(
    image: &MemoryImage,
    processes: &LinuxProcessResult,
    modules: &LinuxModuleResult,
    max_results: usize,
) -> Result<LinuxCheckModulesResult> {
    let max_results = max_results.clamp(1, MAX_MODULE_NAMES);
    let Some(release) = processes.kernel_release.as_deref() else {
        return Ok(blocked(
            processes,
            modules,
            max_results,
            "Linux kernel release is unavailable",
        ));
    };
    let Some(banner) = extract_linux_banners(image, 100)?
        .banners
        .into_iter()
        .find(|banner| banner.banner.split_whitespace().nth(2) == Some(release))
    else {
        return Ok(blocked(
            processes,
            modules,
            max_results,
            "Linux banner is unavailable for exact-profile matching",
        ));
    };
    let mut result = None;
    visit_linux_profiles_with(
        release,
        &banner.banner,
        parse_kset_layout,
        |profile, layout| {
            if processes
                .profile_source
                .as_deref()
                .is_some_and(|source| source != profile.source)
            {
                return Ok(false);
            }
            result = Some(scan_with_profile(
                image,
                processes,
                modules,
                &profile,
                layout,
                max_results,
            ));
            Ok(true)
        },
    )?;
    Ok(result.unwrap_or_else(|| {
        unsupported(
            processes,
            modules,
            max_results,
            "no exact-compatible profile provides module_kset, kset, kobject, and module_kobject layouts",
        )
    }))
}

fn parse_kset_layout(profile: &LinuxProfile) -> Option<KsetLayout> {
    let isf = profile.isf.as_ref();
    let pointer_width = isf.and_then(isf_pointer_width).or_else(|| {
        crate::linux_processes::parse_task_layout_from_profile(profile).map(|l| l.pointer_width)
    })?;
    if !matches!(pointer_width, 4 | 8) || linux_symbol_address(profile, "module_kset").is_none() {
        return None;
    }
    let member = |structure: &str, field: &str| {
        isf.and_then(|isf| isf_member_offset(isf, structure, field))
            .or_else(|| dwarf_member_offset(&profile.dwarf, structure, field))
    };
    let layout = KsetLayout {
        pointer_width,
        kset_list: member("kset", "list")?,
        kobject_entry: member("kobject", "entry")?,
        kobject_name: member("kobject", "name")?,
        kobject_reference_count: member("kobject", "counter")?,
        module_kobject_kobj: member("module_kobject", "kobj")?,
        module_kobject_mod: member("module_kobject", "mod")?,
    };
    if [
        layout.kset_list,
        layout.kobject_entry,
        layout.kobject_name,
        layout.kobject_reference_count,
        layout.module_kobject_kobj,
        layout.module_kobject_mod,
    ]
    .into_iter()
    .any(|offset| offset > 4096)
        || layout
            .module_kobject_kobj
            .checked_add(layout.kobject_name)
            .and_then(|offset| offset.checked_add(pointer_width))
            .is_none()
        || layout
            .module_kobject_mod
            .checked_add(pointer_width)
            .is_none()
        || layout.kobject_reference_count.checked_add(4).is_none()
    {
        return None;
    }
    Some(layout)
}

fn scan_with_profile(
    image: &MemoryImage,
    processes: &LinuxProcessResult,
    modules: &LinuxModuleResult,
    profile: &LinuxProfile,
    layout: KsetLayout,
    result_limit: usize,
) -> LinuxCheckModulesResult {
    if modules.active_list_status != "complete" || modules.truncated {
        return incomplete(
            processes,
            modules,
            profile,
            result_limit,
            "the active modules list is not complete, so sysfs/module-list differences cannot be trusted",
            "unsupported",
            0,
            Vec::new(),
        );
    }
    let Some(direct_map) = infer_direct_map_base(&processes.tasks) else {
        return unsupported(
            processes,
            modules,
            result_limit,
            "kernel direct-map base could not be inferred",
        );
    };
    let resolved = if layout.pointer_width == 4 {
        resolve_kernel_symbol_runtime_x86(
            image,
            profile,
            &processes.tasks,
            Some(direct_map),
            "module_kset",
        )
    } else {
        resolve_kernel_symbol_runtime(
            image,
            profile,
            &processes.tasks,
            Some(direct_map),
            "module_kset",
        )
    };
    let Some((root, symbol_runtime)) = resolved else {
        return unsupported(
            processes,
            modules,
            result_limit,
            "module_kset could not be relocated through validated kernel page tables",
        );
    };
    let Some(head_address) = symbol_runtime.checked_add(layout.kset_list as u64) else {
        return unsupported(
            processes,
            modules,
            result_limit,
            "module_kset.list address overflowed",
        );
    };
    let Some(head_bytes) = read_kernel_range_for_arch(
        image,
        root,
        Some(direct_map),
        layout.pointer_width,
        head_address,
        layout.pointer_width * 2,
    ) else {
        return unsupported(
            processes,
            modules,
            result_limit,
            "module_kset.list is unreadable",
        );
    };
    let Some(mut current) = read_pointer(&head_bytes, 0, layout.pointer_width) else {
        return unsupported(
            processes,
            modules,
            result_limit,
            "module_kset.list.next is unreadable",
        );
    };
    let Some(head_previous) = read_pointer(&head_bytes, layout.pointer_width, layout.pointer_width)
    else {
        return unsupported(
            processes,
            modules,
            result_limit,
            "module_kset.list.prev is unreadable",
        );
    };
    if !is_kernel_pointer(current, layout.pointer_width)
        || !is_kernel_pointer(head_previous, layout.pointer_width)
    {
        return unsupported(
            processes,
            modules,
            result_limit,
            "module_kset list head contains implausible pointers",
        );
    }
    let mut visited = HashSet::new();
    let mut sysfs_names = HashSet::new();
    let mut diagnostic = None;
    let mut unreadable_name_count = 0usize;
    let mut expected_previous = head_address;
    while current != head_address {
        if visited.len() >= MAX_KSET_NODES {
            diagnostic = Some("module_kset exceeded its traversal limit".to_string());
            break;
        }
        if !is_kernel_pointer(current, layout.pointer_width) || !visited.insert(current) {
            diagnostic = Some(format!(
                "module_kset contains an invalid or repeated entry at 0x{current:x}"
            ));
            break;
        }
        let Some(kobject_address) = current.checked_sub(layout.kobject_entry as u64) else {
            diagnostic = Some("kobject.entry address underflowed".into());
            break;
        };
        if !is_kernel_pointer(kobject_address, layout.pointer_width) {
            diagnostic = Some(format!(
                "kobject container address 0x{kobject_address:x} is implausible"
            ));
            break;
        }
        let Some(module_kobject_address) =
            kobject_address.checked_sub(layout.module_kobject_kobj as u64)
        else {
            diagnostic = Some("module_kobject.kobj address underflowed".into());
            break;
        };
        if !is_kernel_pointer(module_kobject_address, layout.pointer_width) {
            diagnostic = Some(format!(
                "module_kobject container address 0x{module_kobject_address:x} is implausible"
            ));
            break;
        }
        let Some(module_pointer_end) = layout.module_kobject_mod.checked_add(layout.pointer_width)
        else {
            diagnostic = Some("module_kobject field bounds overflowed".into());
            break;
        };
        let Some(reference_count_end) = layout
            .module_kobject_kobj
            .checked_add(layout.kobject_reference_count)
            .and_then(|offset| offset.checked_add(4))
        else {
            diagnostic = Some("kobject reference-count field bounds overflowed".into());
            break;
        };
        let Some(name_pointer_end) = layout
            .module_kobject_kobj
            .checked_add(layout.kobject_name)
            .and_then(|offset| offset.checked_add(layout.pointer_width))
        else {
            diagnostic = Some("kobject name field bounds overflowed".into());
            break;
        };
        let object_size = module_pointer_end
            .max(reference_count_end)
            .max(name_pointer_end);
        let Some(object) = read_kernel_range_for_arch(
            image,
            root,
            Some(direct_map),
            layout.pointer_width,
            module_kobject_address,
            object_size,
        ) else {
            diagnostic = Some(format!(
                "module_kobject at 0x{module_kobject_address:x} is unreadable"
            ));
            break;
        };
        let Some(module_pointer) =
            read_pointer(&object, layout.module_kobject_mod, layout.pointer_width)
        else {
            diagnostic = Some("module_kobject.mod is unreadable".into());
            break;
        };
        if !is_kernel_pointer(module_pointer, layout.pointer_width) {
            diagnostic = Some(format!(
                "module_kobject.mod has implausible pointer 0x{module_pointer:x}"
            ));
            break;
        }
        let Some(reference_count_bytes) = object.get(
            layout.module_kobject_kobj + layout.kobject_reference_count
                ..layout.module_kobject_kobj + layout.kobject_reference_count + 4,
        ) else {
            diagnostic = Some("kobject reference count is unreadable".into());
            break;
        };
        let reference_count = i32::from_le_bytes([
            reference_count_bytes[0],
            reference_count_bytes[1],
            reference_count_bytes[2],
            reference_count_bytes[3],
        ]);
        let Some(name_pointer) = read_pointer(
            &object,
            layout.module_kobject_kobj + layout.kobject_name,
            layout.pointer_width,
        ) else {
            diagnostic = Some("kobject.name is unreadable".into());
            break;
        };
        if reference_count > 2 && name_pointer != 0 {
            if is_kernel_pointer(name_pointer, layout.pointer_width) {
                if let Some(name) = read_kernel_c_string(
                    image,
                    root,
                    Some(direct_map),
                    layout.pointer_width,
                    name_pointer,
                    128,
                ) {
                    if !name.is_empty() {
                        sysfs_names.insert(name);
                    } else {
                        unreadable_name_count += 1;
                    }
                } else {
                    unreadable_name_count += 1;
                }
            } else {
                unreadable_name_count += 1;
            }
        }
        let Some(next_bytes) = read_kernel_range_for_arch(
            image,
            root,
            Some(direct_map),
            layout.pointer_width,
            current,
            layout.pointer_width * 2,
        ) else {
            diagnostic = Some(format!("module_kset entry 0x{current:x} is unreadable"));
            break;
        };
        let Some(next) = read_pointer(&next_bytes, 0, layout.pointer_width) else {
            diagnostic = Some("kobject.entry.next is unreadable".into());
            break;
        };
        let Some(previous) = read_pointer(&next_bytes, layout.pointer_width, layout.pointer_width)
        else {
            diagnostic = Some("kobject.entry.prev is unreadable".into());
            break;
        };
        if previous != expected_previous {
            diagnostic = Some(format!(
                "kobject.entry.prev at 0x{current:x} points to 0x{previous:x}, expected 0x{expected_previous:x}"
            ));
            break;
        }
        expected_previous = current;
        current = next;
    }
    let active_names = modules
        .modules
        .iter()
        .filter(|module| module.active_list_member == Some(true))
        .map(|module| module.name.clone())
        .collect::<HashSet<_>>();
    let mut candidates = sysfs_names
        .difference(&active_names)
        .cloned()
        .collect::<Vec<_>>();
    candidates.sort();
    let mut sysfs_module_names = sysfs_names.iter().cloned().collect::<Vec<_>>();
    sysfs_module_names.sort();
    let candidate_count = candidates.len();
    let truncated = candidate_count > result_limit;
    candidates.truncate(result_limit);
    let complete = diagnostic.is_none()
        && current == head_address
        && expected_previous == head_previous
        && unreadable_name_count == 0;
    if diagnostic.is_none() && unreadable_name_count > 0 {
        diagnostic = Some(format!(
            "{unreadable_name_count} module kobject names were unreadable"
        ));
    }
    let status = if !complete {
        "incomplete"
    } else if truncated {
        "partial"
    } else if candidate_count == 0 {
        "not_found"
    } else {
        "partial"
    };
    let mut limitations = vec![
        "The sysfs comparison uses module names and the Volatility kobject reference-count threshold (>2); it does not yet retain module-object fields in the result.".into(),
        "Image comparison with Volatility is pending.".into(),
    ];
    if truncated {
        limitations.push(format!("The result limit {result_limit} was reached."));
    }
    if modules
        .modules
        .iter()
        .any(|module| module.active_list_member.is_none())
    {
        limitations.push("Some scanned module candidates have unknown active-list membership; the comparison uses only validated active-list entries.".into());
    }
    LinuxCheckModulesResult {
        extractor: "linux_check_modules",
        status,
        kernel_release: processes.kernel_release.clone(),
        profile_source: Some(profile.source.clone()),
        active_list_status: modules.active_list_status,
        active_module_count: modules.active_list_count,
        sysfs_list_status: if complete { "complete" } else { "incomplete" },
        sysfs_module_count: sysfs_names.len(),
        sysfs_module_names,
        unreadable_name_count,
        unlisted_sysfs_modules: candidates,
        candidate_count,
        result_limit,
        truncated,
        diagnostic,
        completed_checks: vec![
            format!("relocated module_kset at 0x{symbol_runtime:x}"),
            format!("walked {} unique sysfs module kobjects", visited.len()),
            "retained module kobjects whose exact-profile reference count is greater than two"
                .into(),
            format!(
                "compared sysfs names with {} validated active-list modules",
                active_names.len()
            ),
        ],
        limitations,
    }
}

fn read_kernel_c_string(
    image: &MemoryImage,
    root: u64,
    direct_map: Option<u64>,
    pointer_width: usize,
    address: u64,
    limit: usize,
) -> Option<String> {
    let mut value = Vec::with_capacity(limit.min(128));
    while value.len() < limit {
        let current = address.checked_add(value.len() as u64)?;
        let page_remaining = 4096 - (current as usize & 0xfff);
        let chunk_len = (limit - value.len()).min(page_remaining);
        let chunk =
            read_kernel_range_for_arch(image, root, direct_map, pointer_width, current, chunk_len)?;
        if let Some(end) = chunk.iter().position(|byte| *byte == 0) {
            value.extend_from_slice(&chunk[..end]);
            return value
                .iter()
                .all(|byte| byte.is_ascii_graphic() || *byte == b' ')
                .then(|| String::from_utf8_lossy(&value).into_owned());
        }
        if chunk
            .iter()
            .any(|byte| !byte.is_ascii_graphic() && *byte != b' ')
        {
            return None;
        }
        value.extend_from_slice(&chunk);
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

fn blocked(
    processes: &LinuxProcessResult,
    modules: &LinuxModuleResult,
    limit: usize,
    diagnostic: &str,
) -> LinuxCheckModulesResult {
    result_base(
        processes,
        modules,
        limit,
        "blocked",
        "not_checked",
        diagnostic,
    )
}

fn unsupported(
    processes: &LinuxProcessResult,
    modules: &LinuxModuleResult,
    limit: usize,
    diagnostic: &str,
) -> LinuxCheckModulesResult {
    result_base(
        processes,
        modules,
        limit,
        "unsupported",
        "not_checked",
        diagnostic,
    )
}

fn incomplete(
    processes: &LinuxProcessResult,
    modules: &LinuxModuleResult,
    profile: &LinuxProfile,
    limit: usize,
    diagnostic: &str,
    list_status: &'static str,
    sysfs_count: usize,
    candidates: Vec<String>,
) -> LinuxCheckModulesResult {
    let count = candidates.len();
    LinuxCheckModulesResult {
        extractor: "linux_check_modules", status: "incomplete", kernel_release: processes.kernel_release.clone(),
        profile_source: Some(profile.source.clone()), active_list_status: modules.active_list_status,
        active_module_count: modules.active_list_count, sysfs_list_status: list_status, sysfs_module_count: sysfs_count,
        sysfs_module_names: Vec::new(),
        unreadable_name_count: 0,
        unlisted_sysfs_modules: candidates, candidate_count: count, result_limit: limit, truncated: false,
        diagnostic: Some(diagnostic.into()), completed_checks: Vec::new(), limitations: vec!["No module-list comparison is reported unless both list sources are sufficiently validated.".into()],
    }
}

fn result_base(
    processes: &LinuxProcessResult,
    modules: &LinuxModuleResult,
    limit: usize,
    status: &'static str,
    sysfs_status: &'static str,
    diagnostic: &str,
) -> LinuxCheckModulesResult {
    LinuxCheckModulesResult {
        extractor: "linux_check_modules", status, kernel_release: processes.kernel_release.clone(),
        profile_source: processes.profile_source.clone(), active_list_status: modules.active_list_status,
        active_module_count: modules.active_list_count, sysfs_list_status: sysfs_status, sysfs_module_count: 0,
        sysfs_module_names: Vec::new(),
        unreadable_name_count: 0,
        unlisted_sysfs_modules: Vec::new(), candidate_count: 0, result_limit: limit, truncated: false,
        diagnostic: Some(diagnostic.into()), completed_checks: Vec::new(), limitations: vec!["Linux sysfs module comparison requires a compatible x86 or x86_64 kernel profile and validated virtual-memory mappings.".into()],
    }
}
