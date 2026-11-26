use anyhow::Result;
use serde::Serialize;
use std::collections::{HashMap, HashSet};

use crate::image::MemoryImage;
use crate::linux_banner::extract_linux_banners;
use crate::linux_dmesg::{
    read_kernel_virtual_range, resolve_kernel_symbol_runtime, resolve_kernel_symbol_runtime_x86,
};
use crate::linux_kthreads::resolve_linux_module_symbol_names;
use crate::linux_modules::scan_linux_modules;
use crate::linux_process_memory::{
    dwarf_member_offset, dwarf_structure_size, infer_direct_map_base, isf_member_offset,
    isf_structure_size,
};
use crate::linux_processes::{
    LinuxProcessResult, LinuxProfile, is_kernel_pointer, isf_pointer_width, linux_symbol_address,
    scan_linux_processes, visit_linux_profiles_with,
};
use crate::x86_paging::read_virtual_range_x86_auto;

const MAX_NOTIFIER_NODES: usize = 65_536;
const MAX_RETURNED_NOTIFIERS: usize = 100_000;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxKeyboardNotifier {
    pub notifier_address: u64,
    pub callback_address: u64,
    pub callback_symbol: Option<String>,
    pub callback_symbol_source: Option<&'static str>,
    pub handler_module: Option<String>,
    pub module_offset: Option<u64>,
    pub resolution: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxKeyboardNotifiersResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub architecture: Option<&'static str>,
    pub list_runtime_address: Option<u64>,
    pub list_head: Option<u64>,
    pub notifiers: Vec<LinuxKeyboardNotifier>,
    pub notifier_count: usize,
    pub unresolved_callback_count: usize,
    pub module_attributed_callback_count: usize,
    pub module_symbol_callback_count: usize,
    pub module_scan_status: &'static str,
    pub module_symbol_status: &'static str,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostic: Option<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct KeyboardNotifierLayout {
    pointer_width: usize,
    atomic_head_size: usize,
    atomic_head_pointer: usize,
    notifier_size: usize,
    notifier_next: usize,
    notifier_call: usize,
}

pub fn scan_linux_keyboard_notifiers(
    image: &MemoryImage,
    max_results: usize,
) -> Result<LinuxKeyboardNotifiersResult> {
    let tasks = scan_linux_processes(image, 100_000)?;
    scan_linux_keyboard_notifiers_with_tasks(image, &tasks, max_results)
}

pub(crate) fn scan_linux_keyboard_notifiers_with_tasks(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    max_results: usize,
) -> Result<LinuxKeyboardNotifiersResult> {
    let max_results = max_results.clamp(1, MAX_RETURNED_NOTIFIERS);
    let Some(release) = tasks.kernel_release.as_deref() else {
        return Ok(blocked(
            tasks,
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
            tasks,
            max_results,
            "Linux kernel banner is unavailable for exact-profile matching",
        ));
    };
    let mut result = None;
    visit_linux_profiles_with(
        release,
        &banner.banner,
        parse_keyboard_notifier_layout,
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
                &profile,
                layout,
                max_results,
            )?);
            Ok(true)
        },
    )?;
    Ok(result.unwrap_or_else(|| {
        blocked(
            tasks,
            max_results,
            "no exact-compatible profile exposes keyboard_notifier_list and notifier_block layouts",
        )
    }))
}

fn blocked(
    tasks: &LinuxProcessResult,
    result_limit: usize,
    diagnostic: &'static str,
) -> LinuxKeyboardNotifiersResult {
    LinuxKeyboardNotifiersResult {
        extractor: "linux_keyboard_notifiers",
        status: "blocked",
        kernel_release: tasks.kernel_release.clone(),
        profile_source: tasks.profile_source.clone(),
        architecture: None,
        list_runtime_address: None,
        list_head: None,
        notifiers: Vec::new(),
        notifier_count: 0,
        unresolved_callback_count: 0,
        module_attributed_callback_count: 0,
        module_symbol_callback_count: 0,
        module_scan_status: "not_attempted",
        module_symbol_status: "not_attempted",
        result_limit,
        truncated: false,
        diagnostic: Some(diagnostic.into()),
        completed_checks: Vec::new(),
        limitations: vec!["The callback chain cannot be checked without compatible notifier structures and symbol metadata.".into()],
    }
}

fn parse_keyboard_notifier_layout(profile: &LinuxProfile) -> Option<KeyboardNotifierLayout> {
    let pointer_width = profile
        .isf
        .as_ref()
        .and_then(isf_pointer_width)
        .or_else(|| {
            crate::linux_processes::parse_task_layout_from_profile(profile)
                .map(|task| task.pointer_width)
        })?;
    if !matches!(pointer_width, 4 | 8) {
        return None;
    }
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
    let layout = KeyboardNotifierLayout {
        pointer_width,
        atomic_head_size: size("atomic_notifier_head")?,
        atomic_head_pointer: member("atomic_notifier_head", "head")?,
        notifier_size: size("notifier_block")?,
        notifier_next: member("notifier_block", "next")?,
        notifier_call: member("notifier_block", "notifier_call")?,
    };
    if !(pointer_width..=4096).contains(&layout.atomic_head_size)
        || !(pointer_width * 3..=4096).contains(&layout.notifier_size)
        || layout
            .atomic_head_pointer
            .checked_add(pointer_width)
            .is_none_or(|end| end > layout.atomic_head_size)
        || [layout.notifier_next, layout.notifier_call]
            .into_iter()
            .any(|offset| {
                offset
                    .checked_add(pointer_width)
                    .is_none_or(|end| end > layout.notifier_size)
            })
        || linux_symbol_address(profile, "keyboard_notifier_list").is_none()
    {
        return None;
    }
    Some(layout)
}

fn scan_with_profile(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    profile: &LinuxProfile,
    layout: KeyboardNotifierLayout,
    result_limit: usize,
) -> Result<LinuxKeyboardNotifiersResult> {
    let Some(direct_map) = infer_direct_map_base(&tasks.tasks) else {
        return Ok(unsupported(
            tasks,
            profile,
            layout.pointer_width,
            result_limit,
            "kernel direct-map base could not be inferred",
        ));
    };
    let resolved = if layout.pointer_width == 4 {
        resolve_kernel_symbol_runtime_x86(
            image,
            profile,
            &tasks.tasks,
            Some(direct_map),
            "keyboard_notifier_list",
        )
    } else {
        resolve_kernel_symbol_runtime(
            image,
            profile,
            &tasks.tasks,
            Some(direct_map),
            "keyboard_notifier_list",
        )
    };
    let Some((root, runtime_address)) = resolved else {
        return Ok(unsupported(
            tasks,
            profile,
            layout.pointer_width,
            result_limit,
            "keyboard_notifier_list could not be relocated through validated kernel page tables",
        ));
    };
    let Some(head_bytes) = read_kernel_range_for_arch(
        image,
        root,
        Some(direct_map),
        layout.pointer_width,
        runtime_address,
        layout.atomic_head_size,
    ) else {
        return Ok(unsupported(
            tasks,
            profile,
            layout.pointer_width,
            result_limit,
            "atomic notifier head is unreadable",
        ));
    };
    let Some(mut current) = read_pointer(
        &head_bytes,
        layout.atomic_head_pointer,
        layout.pointer_width,
    ) else {
        return Ok(unsupported(
            tasks,
            profile,
            layout.pointer_width,
            result_limit,
            "atomic_notifier_head.head is unreadable",
        ));
    };
    let slide = linux_symbol_address(profile, "keyboard_notifier_list")
        .and_then(|address| signed_delta(runtime_address, address));
    let core_symbols = profile_symbols(profile, slide);
    let mut notifiers = Vec::new();
    let mut visited = HashSet::new();
    let mut diagnostic = None;
    let mut unresolved_callback_count = 0usize;
    let mut total = 0usize;
    while current != 0 {
        if total == MAX_NOTIFIER_NODES {
            diagnostic = Some("keyboard notifier chain exceeded its node limit".into());
            break;
        }
        if !is_kernel_pointer(current, layout.pointer_width) || !visited.insert(current) {
            diagnostic = Some(if visited.contains(&current) {
                format!("keyboard notifier chain loops at 0x{current:x}")
            } else {
                format!("keyboard notifier pointer 0x{current:x} is invalid")
            });
            break;
        }
        let Some(bytes) = read_kernel_range_for_arch(
            image,
            root,
            Some(direct_map),
            layout.pointer_width,
            current,
            layout.notifier_size,
        ) else {
            diagnostic = Some(format!("notifier_block at 0x{current:x} is unreadable"));
            break;
        };
        let Some(next) = read_pointer(&bytes, layout.notifier_next, layout.pointer_width) else {
            diagnostic = Some(format!(
                "notifier_block.next at 0x{current:x} is unreadable"
            ));
            break;
        };
        let Some(callback) = read_pointer(&bytes, layout.notifier_call, layout.pointer_width)
        else {
            diagnostic = Some(format!(
                "notifier_block.notifier_call at 0x{current:x} is unreadable"
            ));
            break;
        };
        let callback_symbol = (callback != 0)
            .then(|| core_symbols.get(&callback).cloned())
            .flatten();
        let resolution = if callback == 0 {
            "unused"
        } else if callback_symbol.is_some() {
            "kernel_symbol"
        } else {
            unresolved_callback_count += 1;
            "unresolved_core_symbol"
        };
        if notifiers.len() < result_limit {
            notifiers.push(LinuxKeyboardNotifier {
                notifier_address: current,
                callback_address: callback,
                callback_symbol,
                callback_symbol_source: (callback != 0)
                    .then_some("core_profile_symbol")
                    .filter(|_| core_symbols.contains_key(&callback)),
                handler_module: None,
                module_offset: None,
                resolution,
            });
        }
        total += 1;
        current = next;
    }
    let truncated = total > notifiers.len();
    let mut module_attributed_callback_count = 0usize;
    let mut module_symbol_callback_count = 0usize;
    let mut module_scan_status = "not_needed";
    let mut module_symbol_status = "not_attempted";
    if unresolved_callback_count > 0 {
        match scan_linux_modules(image, 100_000) {
            Ok(modules) if modules.profile_source.as_deref() == Some(profile.source.as_str()) => {
                module_scan_status = if modules.status == "found"
                    && modules.active_list_status == "complete"
                    && !modules.truncated
                {
                    "complete"
                } else {
                    "incomplete"
                };
                for notifier in &mut notifiers {
                    if notifier.callback_address == 0 || notifier.callback_symbol.is_some() {
                        continue;
                    }
                    let matching_modules = modules
                        .modules
                        .iter()
                        .filter(|module| {
                            module.validation == "structure_validated"
                                && module.active_list_member.is_some()
                        })
                        .filter_map(|module| {
                            let base = module.core_base?;
                            let end = base.checked_add(module.core_size?)?;
                            (notifier.callback_address >= base && notifier.callback_address < end)
                                .then(|| (module.name.clone(), base))
                        })
                        .collect::<Vec<_>>();
                    if let [(name, base)] = matching_modules.as_slice() {
                        notifier.handler_module = Some(name.clone());
                        notifier.module_offset = notifier.callback_address.checked_sub(*base);
                        notifier.resolution = "module_core_range";
                        module_attributed_callback_count += 1;
                    }
                }
                let module_addresses = notifiers
                    .iter()
                    .filter(|notifier| notifier.handler_module.is_some())
                    .map(|notifier| notifier.callback_address)
                    .collect::<Vec<_>>();
                if !module_addresses.is_empty() {
                    if layout.pointer_width == 4 {
                        module_symbol_status = "unsupported_architecture";
                    } else if let Some(symbols) = resolve_linux_module_symbol_names(
                        image,
                        root,
                        direct_map,
                        profile,
                        &modules,
                        &module_addresses,
                    ) {
                        module_symbol_status = "attempted";
                        for notifier in &mut notifiers {
                            if let Some(symbol) = symbols.get(&notifier.callback_address) {
                                notifier.callback_symbol = Some(symbol.clone());
                                notifier.callback_symbol_source = Some("module_kallsyms");
                                notifier.resolution = "module_symbol";
                                unresolved_callback_count =
                                    unresolved_callback_count.saturating_sub(1);
                                module_symbol_callback_count += 1;
                            }
                        }
                    } else {
                        module_symbol_status = "unsupported_layout";
                    }
                }
                if module_scan_status != "complete" && diagnostic.is_none() {
                    diagnostic = modules
                        .active_list_diagnostic
                        .clone()
                        .or_else(|| Some("Linux module attribution scan was incomplete".into()));
                }
            }
            Ok(modules) => {
                module_scan_status = "incompatible_profile";
                if diagnostic.is_none() {
                    diagnostic = Some(format!(
                        "module scan profile {:?} differs from notifier profile {}",
                        modules.profile_source, profile.source
                    ));
                }
            }
            Err(error) => {
                module_scan_status = "unavailable";
                if diagnostic.is_none() {
                    diagnostic = Some(format!("module attribution scan failed: {error:#}"));
                }
            }
        }
    }
    let status = if diagnostic.is_some() {
        "incomplete"
    } else if truncated {
        "partial"
    } else if total == 0 {
        "not_found"
    } else {
        "partial"
    };
    let mut limitations = vec![
        "Callback symbols use exact core profile or module kallsyms addresses. Function interior addresses remain unresolved; unresolved does not by itself prove hooking.".into(),
        "Volatility module lookup and image comparison are pending.".into(),
    ];
    if layout.pointer_width == 4 {
        limitations.push(
            "Module core ranges are attributed on x86, but module kallsyms name resolution is currently x86_64-only.".into(),
        );
    }
    if truncated {
        limitations.push(format!("The result limit {result_limit} was reached."));
    }
    Ok(LinuxKeyboardNotifiersResult {
        extractor: "linux_keyboard_notifiers",
        status,
        kernel_release: tasks.kernel_release.clone(),
        profile_source: Some(profile.source.clone()),
        architecture: Some(if layout.pointer_width == 4 {
            "x86"
        } else {
            "x86_64"
        }),
        list_runtime_address: Some(runtime_address),
        list_head: Some(
            read_pointer(
                &head_bytes,
                layout.atomic_head_pointer,
                layout.pointer_width,
            )
            .unwrap_or_default(),
        ),
        notifier_count: total,
        unresolved_callback_count,
        module_attributed_callback_count,
        module_symbol_callback_count,
        module_scan_status,
        module_symbol_status,
        result_limit,
        truncated,
        diagnostic,
        notifiers,
        completed_checks: vec![
            format!("relocated keyboard_notifier_list at 0x{runtime_address:x}"),
            "walked the atomic notifier chain with pointer validation and cycle detection".into(),
            "matched callback addresses against exact core kernel symbol addresses".into(),
            format!(
                "module range scan status is {module_scan_status}; attributed {module_attributed_callback_count} callbacks"
            ),
            format!(
                "module kallsyms status is {module_symbol_status}; resolved {module_symbol_callback_count} callbacks"
            ),
        ],
        limitations,
    })
}

fn unsupported(
    tasks: &LinuxProcessResult,
    profile: &LinuxProfile,
    pointer_width: usize,
    result_limit: usize,
    diagnostic: &'static str,
) -> LinuxKeyboardNotifiersResult {
    LinuxKeyboardNotifiersResult {
        extractor: "linux_keyboard_notifiers",
        status: "unsupported",
        kernel_release: tasks.kernel_release.clone(),
        profile_source: Some(profile.source.clone()),
        architecture: Some(if pointer_width == 4 { "x86" } else { "x86_64" }),
        list_runtime_address: None,
        list_head: None,
        notifiers: Vec::new(),
        notifier_count: 0,
        unresolved_callback_count: 0,
        module_attributed_callback_count: 0,
        module_symbol_callback_count: 0,
        module_scan_status: "not_attempted",
        module_symbol_status: "not_attempted",
        result_limit,
        truncated: false,
        diagnostic: Some(diagnostic.into()),
        completed_checks: Vec::new(),
        limitations: vec!["The notifier list is not considered checked unless its global symbol and kernel mapping are validated.".into()],
    }
}

fn profile_symbols(profile: &LinuxProfile, slide: Option<i64>) -> HashMap<u64, String> {
    let mut symbols = HashMap::new();
    let Some(slide) = slide else {
        return symbols;
    };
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
            let Some(runtime) = apply_delta(address, slide) else {
                continue;
            };
            symbols.entry(runtime).or_insert_with(|| name.to_string());
        }
    }
    if let Some(isf_symbols) = profile
        .isf
        .as_ref()
        .and_then(|isf| isf.get("symbols"))
        .and_then(serde_json::Value::as_object)
    {
        for (name, symbol) in isf_symbols {
            let Some(address) = symbol.get("address").and_then(serde_json::Value::as_u64) else {
                continue;
            };
            let Some(runtime) = apply_delta(address, slide) else {
                continue;
            };
            symbols.entry(runtime).or_insert_with(|| name.clone());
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

fn read_pointer(bytes: &[u8], offset: usize, width: usize) -> Option<u64> {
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
