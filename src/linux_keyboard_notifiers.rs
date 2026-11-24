use anyhow::Result;
use serde::Serialize;
use std::collections::{HashMap, HashSet};

use crate::image::MemoryImage;
use crate::linux_banner::extract_linux_banners;
use crate::linux_dmesg::{read_kernel_virtual_range, resolve_kernel_symbol_runtime};
use crate::linux_process_memory::{
    dwarf_member_offset, dwarf_structure_size, infer_direct_map_base, isf_member_offset,
    isf_structure_size,
};
use crate::linux_processes::{
    LinuxProcessResult, LinuxProfile, is_kernel_pointer, isf_pointer_width, linux_symbol_address,
    scan_linux_processes, visit_linux_profiles_with,
};

const MAX_NOTIFIER_NODES: usize = 65_536;
const MAX_RETURNED_NOTIFIERS: usize = 100_000;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxKeyboardNotifier {
    pub notifier_address: u64,
    pub callback_address: u64,
    pub callback_symbol: Option<String>,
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
            ));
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
    if pointer_width != 8 {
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
) -> LinuxKeyboardNotifiersResult {
    let Some(direct_map) = infer_direct_map_base(&tasks.tasks) else {
        return unsupported(
            tasks,
            profile,
            result_limit,
            "kernel direct-map base could not be inferred",
        );
    };
    let Some((root, runtime_address)) = resolve_kernel_symbol_runtime(
        image,
        profile,
        &tasks.tasks,
        Some(direct_map),
        "keyboard_notifier_list",
    ) else {
        return unsupported(
            tasks,
            profile,
            result_limit,
            "keyboard_notifier_list could not be relocated through validated kernel page tables",
        );
    };
    let Some(head_bytes) = read_kernel_virtual_range(
        image,
        root,
        Some(direct_map),
        runtime_address,
        layout.atomic_head_size,
    ) else {
        return unsupported(
            tasks,
            profile,
            result_limit,
            "atomic notifier head is unreadable",
        );
    };
    let Some(mut current) = read_pointer(
        &head_bytes,
        layout.atomic_head_pointer,
        layout.pointer_width,
    ) else {
        return unsupported(
            tasks,
            profile,
            result_limit,
            "atomic_notifier_head.head is unreadable",
        );
    };
    let core_symbols = profile_symbols(
        profile,
        runtime_address.checked_sub(
            linux_symbol_address(profile, "keyboard_notifier_list").unwrap_or(runtime_address),
        ),
    );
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
        let Some(bytes) =
            read_kernel_virtual_range(image, root, Some(direct_map), current, layout.notifier_size)
        else {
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
                resolution,
            });
        }
        total += 1;
        current = next;
    }
    let truncated = total > notifiers.len();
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
        "Callback symbol resolution uses exact core kernel symbols. Module callbacks and function interior addresses remain unresolved; unresolved does not by itself prove hooking.".into(),
        "Volatility module lookup and image comparison are pending.".into(),
    ];
    if truncated {
        limitations.push(format!("The result limit {result_limit} was reached."));
    }
    LinuxKeyboardNotifiersResult {
        extractor: "linux_keyboard_notifiers",
        status,
        kernel_release: tasks.kernel_release.clone(),
        profile_source: Some(profile.source.clone()),
        architecture: Some("x86_64"),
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
        result_limit,
        truncated,
        diagnostic,
        notifiers,
        completed_checks: vec![
            format!("relocated keyboard_notifier_list at 0x{runtime_address:x}"),
            "walked the atomic notifier chain with pointer validation and cycle detection".into(),
            "matched callback addresses against exact core kernel symbol addresses".into(),
        ],
        limitations,
    }
}

fn unsupported(
    tasks: &LinuxProcessResult,
    profile: &LinuxProfile,
    result_limit: usize,
    diagnostic: &'static str,
) -> LinuxKeyboardNotifiersResult {
    LinuxKeyboardNotifiersResult {
        extractor: "linux_keyboard_notifiers",
        status: "unsupported",
        kernel_release: tasks.kernel_release.clone(),
        profile_source: Some(profile.source.clone()),
        architecture: Some("x86_64"),
        list_runtime_address: None,
        list_head: None,
        notifiers: Vec::new(),
        notifier_count: 0,
        unresolved_callback_count: 0,
        result_limit,
        truncated: false,
        diagnostic: Some(diagnostic.into()),
        completed_checks: Vec::new(),
        limitations: vec!["The notifier list is not considered checked unless its global symbol and kernel mapping are validated.".into()],
    }
}

fn profile_symbols(profile: &LinuxProfile, slide: Option<u64>) -> HashMap<u64, String> {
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
            let Some(runtime) = address.checked_add(slide) else {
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
            let Some(runtime) = address.checked_add(slide) else {
                continue;
            };
            symbols.entry(runtime).or_insert_with(|| name.clone());
        }
    }
    symbols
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
