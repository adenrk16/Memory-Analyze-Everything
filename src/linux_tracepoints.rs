use anyhow::Result;
use serde::Serialize;
use std::collections::HashSet;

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

const MAX_TRACEPOINTS: usize = 1_000_000;
const MAX_PROBES_PER_TRACEPOINT: usize = 4096;
const MAX_PROBES: usize = 250_000;
const MAX_NAME_BYTES: usize = 512;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxTracepointProbe {
    pub tracepoint_name: String,
    pub tracepoint_address: u64,
    pub probe_address: u64,
    pub probe_symbol: Option<String>,
    pub probe_symbol_source: Option<&'static str>,
    pub probe_priority: Option<i32>,
    pub module_name: Option<String>,
    pub module_address: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxTracepointsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub architecture: Option<&'static str>,
    pub tracepoint_count: usize,
    pub probe_count: usize,
    pub module_symbol_count: usize,
    pub module_symbol_status: &'static str,
    pub probes: Vec<LinuxTracepointProbe>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct TracepointLayout {
    pointer_width: usize,
    tracepoint_size: usize,
    name: usize,
    funcs: usize,
    tracepoint_func_size: usize,
    func: usize,
    prio: Option<usize>,
}

/// Enumerate Linux tracepoint probes from the profile-described linker section.
pub fn scan_linux_tracepoints(
    image: &MemoryImage,
    max_results: usize,
) -> Result<LinuxTracepointsResult> {
    let tasks = scan_linux_processes(image, 100_000)?;
    scan_linux_tracepoints_with_tasks(image, &tasks, max_results)
}

pub(crate) fn scan_linux_tracepoints_with_tasks(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    max_results: usize,
) -> Result<LinuxTracepointsResult> {
    let max_results = max_results.clamp(1, MAX_PROBES);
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
            "Linux kernel banner is unavailable for exact-profile matching",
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
    Ok(selected.unwrap_or_else(|| {
        empty(
            tasks,
            max_results,
            "unsupported",
            "no exact-compatible x86 or x86_64 profile describes tracepoint and tracepoint_func",
        )
    }))
}

fn parse_layout(profile: &LinuxProfile) -> Option<TracepointLayout> {
    let isf = profile.isf.as_ref()?;
    let pointer_width = isf_pointer_width(isf)?;
    if !matches!(pointer_width, 4 | 8)
        || linux_symbol_address(profile, "__start___tracepoints_ptrs").is_none()
        || linux_symbol_address(profile, "__stop___tracepoints_ptrs").is_none()
    {
        return None;
    }
    let tracepoint_size = isf_structure_size(isf, "tracepoint")?;
    let tracepoint_func_size = isf_structure_size(isf, "tracepoint_func")?;
    let layout = TracepointLayout {
        pointer_width,
        tracepoint_size,
        name: isf_member_offset(isf, "tracepoint", "name")?,
        funcs: isf_member_offset(isf, "tracepoint", "funcs")?,
        tracepoint_func_size,
        func: isf_member_offset(isf, "tracepoint_func", "func")?,
        prio: isf_member_offset(isf, "tracepoint_func", "prio"),
    };
    if !(pointer_width..=4096).contains(&layout.tracepoint_size)
        || !(pointer_width..=4096).contains(&layout.tracepoint_func_size)
        || layout.name.checked_add(pointer_width)? > layout.tracepoint_size
        || layout.func.checked_add(pointer_width)? > layout.tracepoint_func_size
        || layout.prio.is_some_and(|offset| {
            offset
                .checked_add(4)
                .is_none_or(|end| end > layout.tracepoint_func_size)
        })
        || layout.funcs.checked_add(pointer_width)? > layout.tracepoint_size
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
    layout: TracepointLayout,
    result_limit: usize,
) -> LinuxTracepointsResult {
    let direct_map = infer_direct_map_base(&tasks.tasks);
    let resolved = if layout.pointer_width == 4 {
        resolve_kernel_symbol_runtime_x86(
            image,
            profile,
            &tasks.tasks,
            direct_map,
            "__start___tracepoints_ptrs",
        )
    } else {
        resolve_kernel_symbol_runtime(
            image,
            profile,
            &tasks.tasks,
            direct_map,
            "__start___tracepoints_ptrs",
        )
    };
    let Some((root, start)) = resolved else {
        return unsupported(
            tasks,
            profile,
            layout.pointer_width,
            result_limit,
            "tracepoint section start could not be relocated through validated kernel mappings",
        );
    };
    let Some(start_symbol) = linux_symbol_address(profile, "__start___tracepoints_ptrs") else {
        return unsupported(
            tasks,
            profile,
            layout.pointer_width,
            result_limit,
            "tracepoint section start symbol is unavailable",
        );
    };
    let Some(stop_symbol) = linux_symbol_address(profile, "__stop___tracepoints_ptrs") else {
        return unsupported(
            tasks,
            profile,
            layout.pointer_width,
            result_limit,
            "tracepoint section end symbol is unavailable",
        );
    };
    let Some(slide) = signed_delta(start, start_symbol) else {
        return unsupported(
            tasks,
            profile,
            layout.pointer_width,
            result_limit,
            "tracepoint section relocation could not be calculated",
        );
    };
    let Some(stop) = apply_delta(stop_symbol, slide) else {
        return unsupported(
            tasks,
            profile,
            layout.pointer_width,
            result_limit,
            "tracepoint section end address overflowed",
        );
    };
    let Some(section_size) = stop
        .checked_sub(start)
        .and_then(|size| usize::try_from(size).ok())
    else {
        return unsupported(
            tasks,
            profile,
            layout.pointer_width,
            result_limit,
            "tracepoint section bounds are reversed or exceed host limits",
        );
    };
    // Volatility identifies PREL32 sections from the ISF's symbol type. The ISF
    // symbol JSON preserves that type; do not guess based on byte contents.
    let Some(slot_width) = tracepoint_slot_width(profile, layout.pointer_width) else {
        return unsupported(
            tasks,
            profile,
            layout.pointer_width,
            result_limit,
            "ISF does not identify whether tracepoint section slots use pointers or PREL32 offsets",
        );
    };
    if section_size == 0
        || !section_size.is_multiple_of(slot_width)
        || section_size / slot_width > MAX_TRACEPOINTS
    {
        return unsupported(
            tasks,
            profile,
            layout.pointer_width,
            result_limit,
            "tracepoint section size is empty, misaligned, or exceeds the one-million-entry bound",
        );
    }
    let Some(bytes) = read_kernel_range_for_arch(
        image,
        root,
        direct_map,
        layout.pointer_width,
        start,
        section_size,
    ) else {
        return unsupported(
            tasks,
            profile,
            layout.pointer_width,
            result_limit,
            "tracepoint section bytes are not fully readable",
        );
    };
    let mut probes = Vec::new();
    let mut diagnostics = Vec::new();
    let modules_compatible = modules.profile_source.as_deref() == Some(profile.source.as_str());
    if !modules_compatible {
        diagnostics.push(format!(
            "module profile {:?} differs from tracepoint profile {}",
            modules.profile_source, profile.source
        ));
    }
    let mut tracepoints_seen = HashSet::new();
    let tracepoint_count = section_size / slot_width;
    let mut truncated = modules.truncated || tracepoint_count > MAX_TRACEPOINTS;
    'tracepoints: for index in 0..tracepoint_count {
        let slot_address = start.saturating_add((index * slot_width) as u64);
        let Some(raw) = read_word(&bytes, index * slot_width, slot_width) else {
            continue;
        };
        let tracepoint_address = if slot_width == 4 {
            let relative = raw as u32 as i32 as i64;
            slot_address.checked_add_signed(relative)
        } else {
            Some(raw)
        };
        let Some(tracepoint_address) =
            tracepoint_address.filter(|address| is_kernel_pointer(*address, layout.pointer_width))
        else {
            diagnostics.push(format!(
                "tracepoint slot {index} contains an invalid address"
            ));
            continue;
        };
        if !tracepoints_seen.insert(tracepoint_address) {
            diagnostics.push(format!(
                "tracepoint slot {index} repeats address 0x{tracepoint_address:x}"
            ));
            continue;
        }
        let Some(tracepoint) = read_kernel_range_for_arch(
            image,
            root,
            direct_map,
            layout.pointer_width,
            tracepoint_address,
            layout.tracepoint_size,
        ) else {
            diagnostics.push(format!("tracepoint 0x{tracepoint_address:x} is unreadable"));
            continue;
        };
        let Some(name_pointer) = read_word(&tracepoint, layout.name, layout.pointer_width)
            .filter(|value| is_kernel_pointer(*value, layout.pointer_width))
        else {
            diagnostics.push(format!(
                "tracepoint 0x{tracepoint_address:x} has no valid name pointer"
            ));
            continue;
        };
        let Some(name) =
            read_kernel_c_string(image, root, direct_map, layout.pointer_width, name_pointer)
        else {
            diagnostics.push(format!(
                "tracepoint 0x{tracepoint_address:x} name is unreadable"
            ));
            continue;
        };
        let Some(funcs) = read_word(&tracepoint, layout.funcs, layout.pointer_width)
            .filter(|value| *value == 0 || is_kernel_pointer(*value, layout.pointer_width))
        else {
            diagnostics.push(format!("tracepoint {name} has an invalid funcs pointer"));
            continue;
        };
        if funcs == 0 {
            continue;
        }
        let mut found_terminator = false;
        for func_index in 0..MAX_PROBES_PER_TRACEPOINT {
            if probes.len() >= result_limit {
                truncated = true;
                break 'tracepoints;
            }
            let Some(address) =
                funcs.checked_add((func_index * layout.tracepoint_func_size) as u64)
            else {
                diagnostics.push(format!("tracepoint {name} probe array address overflowed"));
                break;
            };
            let Some(func) = read_kernel_range_for_arch(
                image,
                root,
                direct_map,
                layout.pointer_width,
                address,
                layout.tracepoint_func_size,
            ) else {
                diagnostics.push(format!(
                    "tracepoint {name} probe array is unreadable at entry {func_index}"
                ));
                break;
            };
            let Some(callback) = read_word(&func, layout.func, layout.pointer_width) else {
                diagnostics.push(format!("tracepoint {name} probe callback is unreadable"));
                break;
            };
            if callback == 0 {
                found_terminator = true;
                break;
            }
            if !is_kernel_pointer(callback, layout.pointer_width) {
                diagnostics.push(format!(
                    "tracepoint {name} probe {func_index} has a noncanonical callback"
                ));
                continue;
            }
            let probe_priority = layout.prio.and_then(|offset| read_i32(&func, offset));
            let matching_modules = if modules_compatible {
                modules
                    .modules
                    .iter()
                    .filter(|module| {
                        module.validation == "structure_validated"
                            && module.active_list_member.is_some()
                    })
                    .filter_map(|module| {
                        let start = module.core_base?;
                        let end = start.checked_add(module.core_size?)?;
                        (callback >= start && callback < end).then(|| (module.name.clone(), start))
                    })
                    .collect::<Vec<_>>()
            } else {
                Vec::new()
            };
            let owner = match matching_modules.as_slice() {
                [(name, address)] => Some((name.clone(), *address)),
                _ => None,
            };
            probes.push(LinuxTracepointProbe {
                tracepoint_name: name.clone(),
                tracepoint_address,
                probe_address: callback,
                probe_symbol: None,
                probe_symbol_source: None,
                probe_priority,
                module_name: owner.as_ref().map(|(name, _)| name.clone()),
                module_address: owner.map(|(_, address)| address),
            });
        }
        if !found_terminator {
            diagnostics.push(format!("tracepoint {name} did not terminate within {MAX_PROBES_PER_TRACEPOINT} probe entries"));
            truncated = true;
        }
    }
    let mut module_symbol_count = 0usize;
    let mut module_symbol_status = "not_attempted";
    let probe_addresses = probes
        .iter()
        .filter(|probe| probe.module_name.is_some())
        .map(|probe| probe.probe_address)
        .collect::<Vec<_>>();
    if !probe_addresses.is_empty() && layout.pointer_width == 4 {
        module_symbol_status = "unsupported_architecture";
    } else if !probe_addresses.is_empty() {
        if modules_compatible {
            if let Some(direct_map) = direct_map {
                if let Some(symbols) = resolve_linux_module_symbol_names(
                    image,
                    root,
                    direct_map,
                    profile,
                    modules,
                    &probe_addresses,
                ) {
                    module_symbol_status = "attempted";
                    for probe in &mut probes {
                        if let Some(symbol) = symbols.get(&probe.probe_address) {
                            probe.probe_symbol = Some(symbol.clone());
                            probe.probe_symbol_source = Some("module_kallsyms");
                            module_symbol_count = module_symbol_count.saturating_add(1);
                        }
                    }
                } else {
                    module_symbol_status = "unsupported_layout";
                }
            } else {
                module_symbol_status = "unavailable_mapping";
            }
        } else {
            module_symbol_status = "profile_mismatch";
        }
    }
    let status = if truncated || !diagnostics.is_empty() || modules.status != "found" {
        "incomplete"
    } else if probes.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    LinuxTracepointsResult {
        extractor: "linux_tracepoints",
        status,
        kernel_release: tasks.kernel_release.clone(),
        profile_source: Some(profile.source.clone()),
        architecture: Some(if layout.pointer_width == 4 { "x86" } else { "x86_64" }),
        tracepoint_count,
        probe_count: probes.len(),
        module_symbol_count,
        module_symbol_status,
        probes,
        result_limit,
        truncated,
        diagnostics,
        completed_checks: vec![
            "matched an exact kernel ISF profile and relocated the tracepoint linker section through validated kernel mappings".into(),
            "decoded native pointer or PREL32 tracepoint slots, names, and attached probe callbacks".into(),
            "compared callback addresses with recovered module core ranges".into(),
            format!("module kallsyms resolution status is {module_symbol_status}; resolved {module_symbol_count} probe symbols"),
        ],
        limitations: vec![
            "Exact callback names are resolved from matching module kallsyms when readable; callbacks outside recovered module core ranges have no module attribution.".into(),
            "Supports x86 and x86_64 kernels with ISF-described tracepoint and tracepoint_func structures; exact module kallsyms name resolution is x86_64-only, and image comparison is pending.".into(),
            "Probe arrays are bounded at 4,096 entries each and the total result is bounded by max_results.".into(),
        ],
    }
}

fn tracepoint_slot_width(profile: &LinuxProfile, pointer_width: usize) -> Option<usize> {
    let isf = profile.isf.as_ref()?;
    let symbol_type = isf.pointer("/symbols/__start___tracepoints_ptrs/type")?;
    let mut current = symbol_type;
    for _ in 0..8 {
        match current.get("kind")?.as_str()? {
            "array" => current = current.get("subtype")?,
            "pointer" => return Some(pointer_width),
            "base" => {
                let name = current.get("name")?.as_str()?;
                let width = isf.pointer(&format!("/base_types/{name}/size"))?.as_u64()? as usize;
                return (name == "int" && width == 4).then_some(4);
            }
            _ => return None,
        }
    }
    None
}

fn read_kernel_c_string(
    image: &MemoryImage,
    root: u64,
    direct_map: Option<u64>,
    pointer_width: usize,
    address: u64,
) -> Option<String> {
    let mut bytes = Vec::with_capacity(MAX_NAME_BYTES);
    while bytes.len() < MAX_NAME_BYTES {
        let current = address.checked_add(bytes.len() as u64)?;
        let page_remaining = 4096 - (current as usize % 4096);
        let amount = page_remaining.min(MAX_NAME_BYTES - bytes.len());
        let chunk =
            read_kernel_range_for_arch(image, root, direct_map, pointer_width, current, amount)?;
        if let Some(end) = chunk.iter().position(|byte| *byte == 0) {
            bytes.extend_from_slice(&chunk[..end]);
            break;
        }
        bytes.extend_from_slice(&chunk);
    }
    if bytes.is_empty() {
        return None;
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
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

fn read_i32(bytes: &[u8], offset: usize) -> Option<i32> {
    Some(i32::from_le_bytes(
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
) -> LinuxTracepointsResult {
    LinuxTracepointsResult {
        extractor: "linux_tracepoints",
        status: "unsupported",
        kernel_release: tasks.kernel_release.clone(),
        profile_source: Some(profile.source.clone()),
        architecture: Some(if pointer_width == 4 { "x86" } else { "x86_64" }),
        tracepoint_count: 0,
        probe_count: 0,
        module_symbol_count: 0,
        module_symbol_status: "not_attempted",
        probes: Vec::new(),
        result_limit: limit,
        truncated: false,
        diagnostics: vec![reason.into()],
        completed_checks: Vec::new(),
        limitations: vec!["Tracepoint callbacks are not reported unless their section and structure layouts are validated.".into()],
    }
}

fn empty(
    tasks: &LinuxProcessResult,
    limit: usize,
    status: &'static str,
    reason: &str,
) -> LinuxTracepointsResult {
    LinuxTracepointsResult {
        extractor: "linux_tracepoints",
        status,
        kernel_release: tasks.kernel_release.clone(),
        profile_source: tasks.profile_source.clone(),
        architecture: None,
        tracepoint_count: 0,
        probe_count: 0,
        module_symbol_count: 0,
        module_symbol_status: "not_attempted",
        probes: Vec::new(),
        result_limit: limit,
        truncated: false,
        diagnostics: vec![reason.into()],
        completed_checks: Vec::new(),
        limitations: vec!["A missing profile or kernel mapping does not establish that no tracepoint probes are attached.".into()],
    }
}
