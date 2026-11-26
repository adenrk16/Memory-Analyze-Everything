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
use crate::linux_process_memory::{
    infer_direct_map_base, isf_member_offset, isf_member_type_name, isf_structure_size,
    read_pointer,
};
use crate::linux_processes::{
    LinuxProcessResult, LinuxProfile, isf_pointer_width, linux_symbol_address,
    scan_linux_processes, visit_linux_profiles_with,
};
use crate::x86_paging::read_virtual_range_x86_auto;

const MAX_DRIVERS: usize = 4096;
const MAX_TTYS_PER_DRIVER: usize = 4096;
const MAX_TTYS: usize = 100_000;
const MAX_NAME_BYTES: usize = 256;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxTtyCallback {
    pub driver_name: Option<String>,
    pub tty_name: Option<String>,
    pub driver_kernel_address: u64,
    pub tty_kernel_address: u64,
    pub callback_address: u64,
    pub symbol: Option<String>,
    pub module: Option<String>,
    pub resolution: &'static str,
    pub outside_known_ranges: Option<bool>,
    pub status: &'static str,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxCheckTtyResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub architecture: Option<&'static str>,
    pub driver_count: usize,
    pub tty_count: usize,
    pub callback_count: usize,
    pub review_candidate_count: usize,
    pub module_list_status: Option<&'static str>,
    pub result_limit: usize,
    pub truncated: bool,
    pub callbacks: Vec<LinuxTtyCallback>,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TtyLayout {
    pointer_width: usize,
    list_head_size: usize,
    list_next: usize,
    driver_size: usize,
    driver_list: usize,
    driver_name: usize,
    driver_num: usize,
    driver_ttys: usize,
    tty_size: usize,
    tty_name: usize,
    tty_name_len: usize,
    tty_ldisc: usize,
    ldisc_is_pointer: bool,
    ldisc_size: usize,
    ldisc_ops: usize,
    ops_size: usize,
    ops_receive_buf: usize,
}

pub fn scan_linux_check_tty(
    image: &MemoryImage,
    max_results: usize,
) -> Result<LinuxCheckTtyResult> {
    let tasks = scan_linux_processes(image, 100_000)?;
    let modules = scan_linux_modules(image, 100_000)?;
    scan_linux_check_tty_with_context(image, &tasks, &modules, max_results)
}

pub(crate) fn scan_linux_check_tty_with_context(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    modules: &LinuxModuleResult,
    max_results: usize,
) -> Result<LinuxCheckTtyResult> {
    let max_results = max_results.clamp(1, MAX_TTYS);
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
    visit_linux_profiles_with(release, &banner.banner, parse_layout, |profile, layout| {
        if tasks
            .profile_source
            .as_deref()
            .is_some_and(|source| source != profile.source)
        {
            return Ok(false);
        }
        let result = scan_profile(image, tasks, modules, &profile, layout, max_results);
        let retry = result.status == "unsupported";
        selected = Some(result);
        Ok(!retry)
    })?;
    Ok(selected.unwrap_or_else(|| {
        empty(
            tasks,
            max_results,
            "unsupported",
            "no exact profile exposes tty_drivers and line-discipline callback layouts",
        )
    }))
}

fn parse_layout(profile: &LinuxProfile) -> Option<TtyLayout> {
    let isf = profile.isf.as_ref()?;
    let pointer_width = isf_pointer_width(isf)?;
    if !matches!(pointer_width, 4 | 8) || linux_symbol_address(profile, "tty_drivers").is_none() {
        return None;
    }
    let member = |structure: &str, field: &str| isf_member_offset(isf, structure, field);
    let size = |structure: &str| isf_structure_size(isf, structure);
    let name_len = isf
        .pointer("/user_types/tty_struct/fields/name/type/count")
        .and_then(serde_json::Value::as_u64)
        .and_then(|count| usize::try_from(count).ok())?
        .clamp(1, MAX_NAME_BYTES);
    let ldisc_type = isf_member_type_name(isf, "tty_struct", "ldisc")?;
    let ldisc_field_type = isf
        .pointer("/user_types/tty_struct/fields/ldisc/type/kind")
        .and_then(serde_json::Value::as_str)?;
    let ldisc_is_pointer = ldisc_field_type == "pointer";
    let layout = TtyLayout {
        pointer_width,
        list_head_size: size("list_head")?,
        list_next: member("list_head", "next")?,
        driver_size: size("tty_driver")?,
        driver_list: member("tty_driver", "tty_drivers")?,
        driver_name: member("tty_driver", "name")?,
        driver_num: member("tty_driver", "num")?,
        driver_ttys: member("tty_driver", "ttys")?,
        tty_size: size("tty_struct")?,
        tty_name: member("tty_struct", "name")?,
        tty_name_len: name_len,
        tty_ldisc: member("tty_struct", "ldisc")?,
        ldisc_is_pointer,
        ldisc_size: size(&ldisc_type)?,
        ldisc_ops: member(&ldisc_type, "ops")?,
        ops_size: size("tty_ldisc_ops")?,
        ops_receive_buf: member("tty_ldisc_ops", "receive_buf")?,
    };
    if layout.list_next.checked_add(pointer_width)? > layout.list_head_size
        || layout.driver_list.checked_add(layout.list_head_size)? > layout.driver_size
        || layout.driver_name.checked_add(pointer_width)? > layout.driver_size
        || layout.driver_num.checked_add(4)? > layout.driver_size
        || layout.driver_ttys.checked_add(pointer_width)? > layout.driver_size
        || layout.tty_name.checked_add(layout.tty_name_len)? > layout.tty_size
        || layout.tty_ldisc.checked_add(if ldisc_is_pointer {
            pointer_width
        } else {
            layout.ldisc_size
        })? > layout.tty_size
        || layout.ldisc_ops.checked_add(pointer_width)? > layout.ldisc_size
        || layout.ops_receive_buf.checked_add(pointer_width)? > layout.ops_size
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
    layout: TtyLayout,
    result_limit: usize,
) -> LinuxCheckTtyResult {
    let Some(direct_map) = infer_direct_map_base(&tasks.tasks) else {
        return unsupported(
            tasks,
            profile,
            modules,
            layout.pointer_width,
            result_limit,
            "kernel direct-map base could not be inferred",
        );
    };
    let Some(tty_symbol) = linux_symbol_address(profile, "tty_drivers") else {
        return unsupported(
            tasks,
            profile,
            modules,
            layout.pointer_width,
            result_limit,
            "tty_drivers symbol is unavailable",
        );
    };
    let resolved = if layout.pointer_width == 4 {
        resolve_kernel_symbol_runtime_x86(
            image,
            profile,
            &tasks.tasks,
            Some(direct_map),
            "tty_drivers",
        )
    } else {
        resolve_kernel_symbol_runtime(
            image,
            profile,
            &tasks.tasks,
            Some(direct_map),
            "tty_drivers",
        )
    };
    let Some((root, tty_head)) = resolved else {
        return unsupported(
            tasks,
            profile,
            modules,
            layout.pointer_width,
            result_limit,
            "tty_drivers could not be relocated through validated kernel page tables",
        );
    };
    let Some(slide) = signed_delta(tty_head, tty_symbol) else {
        return unsupported(
            tasks,
            profile,
            modules,
            layout.pointer_width,
            result_limit,
            "kernel symbol relocation cannot be represented as a signed 64-bit value",
        );
    };
    let core_symbols = profile_symbols(profile, slide);
    let modules_compatible = modules.profile_source.as_deref() == Some(profile.source.as_str());
    let module_list_complete =
        modules_compatible && modules.active_list_status == "complete" && !modules.truncated;
    let module_list_status = modules_compatible.then_some(modules.active_list_status);
    let mut diagnostics = Vec::new();
    if !modules_compatible {
        diagnostics
            .push("module ranges were not used because the module scan profile differs".into());
    } else if !module_list_complete {
        diagnostics.push("module list is incomplete; out-of-range callbacks cannot be classified as review candidates".into());
    }
    let head_bytes = read_kernel_range_for_arch(
        image,
        root,
        Some(direct_map),
        layout.pointer_width,
        tty_head,
        layout.list_head_size,
    );
    let Some(head_bytes) = head_bytes else {
        return unsupported(
            tasks,
            profile,
            modules,
            layout.pointer_width,
            result_limit,
            "tty_drivers list head is unreadable",
        );
    };
    let Some(mut node) = read_pointer(&head_bytes, layout.list_next, layout.pointer_width) else {
        return unsupported(
            tasks,
            profile,
            modules,
            layout.pointer_width,
            result_limit,
            "tty_drivers list head pointer is malformed",
        );
    };
    let mut seen_drivers = HashSet::new();
    let mut callbacks = Vec::new();
    let mut driver_count = 0usize;
    let mut truncated = false;
    while node != tty_head && node != 0 {
        if driver_count >= MAX_DRIVERS || callbacks.len() >= result_limit {
            truncated = true;
            break;
        }
        if !seen_drivers.insert(node) {
            diagnostics
                .push("tty_drivers list contains a cycle before returning to its head".into());
            break;
        }
        let Some(driver_address) = node.checked_sub(layout.driver_list as u64) else {
            diagnostics.push("tty_driver container address underflowed".into());
            break;
        };
        let Some(driver) = read_kernel_range_for_arch(
            image,
            root,
            Some(direct_map),
            layout.pointer_width,
            driver_address,
            layout.driver_size,
        ) else {
            diagnostics.push(format!("tty_driver 0x{driver_address:x} is unreadable"));
            break;
        };
        let Some(driver_next) = read_kernel_range_for_arch(
            image,
            root,
            Some(direct_map),
            layout.pointer_width,
            node,
            layout.list_head_size,
        )
        .and_then(|bytes| read_pointer(&bytes, layout.list_next, layout.pointer_width)) else {
            diagnostics.push(format!(
                "tty_driver list node 0x{node:x} has no readable next pointer"
            ));
            break;
        };
        let driver_name = read_pointer(&driver, layout.driver_name, layout.pointer_width)
            .filter(|address| *address != 0)
            .and_then(|address| {
                read_kernel_range_for_arch(
                    image,
                    root,
                    Some(direct_map),
                    layout.pointer_width,
                    address,
                    MAX_NAME_BYTES,
                )
            })
            .map(|bytes| decode_c_string(&bytes));
        let num = read_u32(&driver, layout.driver_num).unwrap_or(0) as usize;
        let ttys = read_pointer(&driver, layout.driver_ttys, layout.pointer_width).unwrap_or(0);
        driver_count += 1;
        if num > MAX_TTYS_PER_DRIVER {
            diagnostics.push(format!(
                "tty_driver {} reports {num} slots, above the {MAX_TTYS_PER_DRIVER} cap",
                driver_name.as_deref().unwrap_or("unknown")
            ));
        }
        let num = num.min(MAX_TTYS_PER_DRIVER);
        if ttys == 0 && num > 0 {
            diagnostics.push(format!(
                "tty_driver {} has a null ttys array",
                driver_name.as_deref().unwrap_or("unknown")
            ));
        } else {
            for index in 0..num {
                if callbacks.len() >= result_limit {
                    truncated = true;
                    break;
                }
                let Some(slot) = ttys.checked_add((index * layout.pointer_width) as u64) else {
                    diagnostics.push("tty array slot address overflowed".into());
                    break;
                };
                let Some(tty_address) = read_kernel_range_for_arch(
                    image,
                    root,
                    Some(direct_map),
                    layout.pointer_width,
                    slot,
                    layout.pointer_width,
                )
                .and_then(|bytes| read_pointer(&bytes, 0, layout.pointer_width)) else {
                    diagnostics.push(format!(
                        "tty_driver {} slot {index} is unreadable",
                        driver_name.as_deref().unwrap_or("unknown")
                    ));
                    continue;
                };
                if tty_address == 0 {
                    continue;
                }
                if let Some(callback) = inspect_tty(
                    image,
                    root,
                    direct_map,
                    layout.pointer_width,
                    driver_address,
                    driver_name.clone(),
                    tty_address,
                    &core_symbols,
                    modules,
                    modules_compatible,
                    module_list_complete,
                    layout,
                ) {
                    callbacks.push(callback);
                } else {
                    diagnostics.push(format!("tty 0x{tty_address:x} could not be inspected"));
                }
            }
        }
        node = driver_next;
    }
    if node == 0 {
        diagnostics.push("tty_drivers list terminated at a null pointer".into());
    } else if node != tty_head && driver_count >= MAX_DRIVERS {
        truncated = true;
    }
    let unresolved_module_addresses = callbacks
        .iter()
        .filter(|callback| callback.module.is_some() && callback.symbol.is_none())
        .map(|callback| callback.callback_address)
        .collect::<Vec<_>>();
    if modules_compatible && !unresolved_module_addresses.is_empty() && layout.pointer_width == 8 {
        if let Some(symbols) = resolve_linux_module_symbol_names(
            image,
            root,
            direct_map,
            profile,
            modules,
            &unresolved_module_addresses,
        ) {
            for callback in &mut callbacks {
                if let Some(symbol) = symbols.get(&callback.callback_address) {
                    callback.symbol = Some(symbol.clone());
                    callback.resolution = "exact_module_symbol";
                }
            }
        } else {
            diagnostics.push(
                "module symbol names were unavailable because this profile does not describe module kallsyms"
                    .into(),
            );
        }
    }
    let review_candidate_count = callbacks
        .iter()
        .filter(|callback| callback.outside_known_ranges == Some(true))
        .count();
    let has_incomplete_rows = callbacks.iter().any(|callback| callback.status != "found");
    let module_symbols_omitted =
        layout.pointer_width == 4 && callbacks.iter().any(|callback| callback.module.is_some());
    let status = if truncated || !diagnostics.is_empty() || has_incomplete_rows {
        "incomplete"
    } else if module_symbols_omitted {
        "partial"
    } else {
        "complete"
    };
    let mut completed_checks = vec![
        "matched exact-profile tty_driver, tty_struct, and line-discipline layouts".into(),
        "walked tty_drivers and inspected configured tty slots".into(),
        "compared callbacks with exact core symbols and validated module ranges where available"
            .into(),
    ];
    if layout.pointer_width == 8 {
        completed_checks.push(
            "resolved exact module kallsyms names where the profile and captured symbol tables permit".into(),
        );
    }
    LinuxCheckTtyResult {
        extractor: "linux_check_tty",
        status,
        kernel_release: tasks.kernel_release.clone(),
        profile_source: Some(profile.source.clone()),
        architecture: Some(if layout.pointer_width == 4 { "x86" } else { "x86_64" }),
        driver_count,
        tty_count: callbacks.len(),
        callback_count: callbacks.len(),
        review_candidate_count,
        module_list_status,
        result_limit,
        truncated,
        callbacks,
        diagnostics,
        completed_checks,
        limitations: vec![
            "Supports x86 and x86_64 ISFs with an embedded tty_drivers list and profile-described line-discipline operations.".into(),
            "Only active tty driver slots with a non-null tty_struct are reported; callbacks are not proof of malicious hooking.".into(),
            "Core symbol matches are exact-address matches. Module range checks require a matching complete module-list scan.".into(),
            "Module symbol lookup is x86_64-only, exact-address-only, and bounded to 4,096 symbols per module.".into(),
            "Image comparison with Volatility remains pending.".into(),
        ],
    }
}

#[allow(clippy::too_many_arguments)]
fn inspect_tty(
    image: &MemoryImage,
    root: u64,
    direct_map: u64,
    pointer_width: usize,
    driver_address: u64,
    driver_name: Option<String>,
    tty_address: u64,
    core_symbols: &HashMap<u64, String>,
    modules: &LinuxModuleResult,
    modules_compatible: bool,
    module_list_complete: bool,
    layout: TtyLayout,
) -> Option<LinuxTtyCallback> {
    let tty = read_kernel_range_for_arch(
        image,
        root,
        Some(direct_map),
        pointer_width,
        tty_address,
        layout.tty_size,
    )?;
    let tty_name = tty
        .get(layout.tty_name..layout.tty_name + layout.tty_name_len)
        .map(decode_c_string);
    let ldisc_address = if layout.ldisc_is_pointer {
        read_pointer(&tty, layout.tty_ldisc, layout.pointer_width)?
    } else {
        tty_address.checked_add(layout.tty_ldisc as u64)?
    };
    if ldisc_address == 0 {
        return Some(unavailable_callback(
            driver_address,
            tty_address,
            driver_name,
            tty_name,
            "tty line discipline is null",
        ));
    }
    let ldisc = if layout.ldisc_is_pointer {
        read_kernel_range_for_arch(
            image,
            root,
            Some(direct_map),
            pointer_width,
            ldisc_address,
            layout.ldisc_size,
        )?
    } else {
        tty.get(layout.tty_ldisc..layout.tty_ldisc + layout.ldisc_size)?
            .to_vec()
    };
    let ops_address = read_pointer(&ldisc, layout.ldisc_ops, layout.pointer_width)?;
    if ops_address == 0 {
        return Some(unavailable_callback(
            driver_address,
            tty_address,
            driver_name,
            tty_name,
            "line-discipline ops pointer is null",
        ));
    }
    let ops = read_kernel_range_for_arch(
        image,
        root,
        Some(direct_map),
        pointer_width,
        ops_address,
        layout.ops_size,
    )?;
    let callback_address = read_pointer(&ops, layout.ops_receive_buf, layout.pointer_width)?;
    if callback_address == 0 {
        return Some(unavailable_callback(
            driver_address,
            tty_address,
            driver_name,
            tty_name,
            "receive_buf callback is null",
        ));
    }
    let mut row = LinuxTtyCallback {
        driver_name,
        tty_name,
        driver_kernel_address: driver_address,
        tty_kernel_address: tty_address,
        callback_address,
        symbol: None,
        module: None,
        resolution: "unresolved",
        outside_known_ranges: None,
        status: "found",
        diagnostic: None,
    };
    if let Some(symbol) = core_symbols.get(&callback_address) {
        row.symbol = Some(symbol.clone());
        row.resolution = "exact_core_symbol";
        row.outside_known_ranges = Some(false);
    } else if modules_compatible {
        let matching = modules
            .modules
            .iter()
            .filter(|module| module.active_list_member == Some(true))
            .filter_map(|module| Some((module, module.core_base?, module.core_size?)))
            .filter(|(_, base, size)| {
                callback_address >= *base && callback_address < base.saturating_add(*size)
            })
            .collect::<Vec<_>>();
        if matching.len() == 1 {
            let module = matching[0].0;
            row.module = Some(module.name.clone());
            row.resolution = "module_core_range";
            row.outside_known_ranges = Some(false);
        } else if matching.len() > 1 {
            row.resolution = "ambiguous_module_range";
            row.diagnostic = Some("callback falls in overlapping module core ranges".into());
        } else if module_list_complete {
            row.resolution = "outside_known_ranges";
            row.outside_known_ranges = Some(true);
        } else {
            row.resolution = "unclassified_incomplete_module_coverage";
        }
    } else {
        row.resolution = "unclassified_module_profile_unavailable";
    }
    Some(row)
}

fn profile_symbols(profile: &LinuxProfile, slide: i64) -> HashMap<u64, String> {
    let mut symbols = HashMap::new();
    if let Some(values) = profile
        .isf
        .as_ref()
        .and_then(|isf| isf.get("symbols"))
        .and_then(serde_json::Value::as_object)
    {
        for (name, value) in values {
            if let Some(address) = value
                .get("address")
                .and_then(serde_json::Value::as_u64)
                .and_then(|address| apply_delta(address, slide))
            {
                symbols.entry(address).or_insert_with(|| name.clone());
            }
        }
    }
    for line in profile.system_map.as_deref().unwrap_or_default().lines() {
        let mut fields = line.split_whitespace();
        let (Some(address), Some(_kind), Some(name)) =
            (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        if let Ok(address) = u64::from_str_radix(address.trim_start_matches("0x"), 16)
            && let Some(runtime) = apply_delta(address, slide)
        {
            symbols.entry(runtime).or_insert_with(|| name.to_string());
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

fn unavailable_callback(
    driver_address: u64,
    tty_address: u64,
    driver_name: Option<String>,
    tty_name: Option<String>,
    diagnostic: &str,
) -> LinuxTtyCallback {
    LinuxTtyCallback {
        driver_name,
        tty_name,
        driver_kernel_address: driver_address,
        tty_kernel_address: tty_address,
        callback_address: 0,
        symbol: None,
        module: None,
        resolution: "unavailable",
        outside_known_ranges: None,
        status: "incomplete",
        diagnostic: Some(diagnostic.into()),
    }
}

fn unsupported(
    tasks: &LinuxProcessResult,
    profile: &LinuxProfile,
    modules: &LinuxModuleResult,
    pointer_width: usize,
    result_limit: usize,
    diagnostic: &str,
) -> LinuxCheckTtyResult {
    let mut result = empty(tasks, result_limit, "unsupported", diagnostic);
    result.profile_source = Some(profile.source.clone());
    result.architecture = Some(if pointer_width == 4 { "x86" } else { "x86_64" });
    result.module_list_status = Some(modules.active_list_status);
    result
}

fn empty(
    tasks: &LinuxProcessResult,
    result_limit: usize,
    status: &'static str,
    diagnostic: &str,
) -> LinuxCheckTtyResult {
    LinuxCheckTtyResult {
        extractor: "linux_check_tty",
        status,
        kernel_release: tasks.kernel_release.clone(),
        profile_source: tasks.profile_source.clone(),
        architecture: None,
        driver_count: 0,
        tty_count: 0,
        callback_count: 0,
        review_candidate_count: 0,
        module_list_status: None,
        result_limit,
        truncated: false,
        callbacks: Vec::new(),
        diagnostics: vec![diagnostic.into()],
        completed_checks: Vec::new(),
        limitations: vec![diagnostic.into()],
    }
}

fn signed_delta(left: u64, right: u64) -> Option<i64> {
    i64::try_from(i128::from(left) - i128::from(right)).ok()
}

fn apply_delta(address: u64, delta: i64) -> Option<u64> {
    u64::try_from(i128::from(address) + i128::from(delta)).ok()
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn decode_c_string(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).trim().to_string()
}
