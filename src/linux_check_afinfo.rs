use anyhow::Result;
use serde::Serialize;
use std::collections::HashMap;

use crate::image::MemoryImage;
use crate::linux_banner::extract_linux_banners;
use crate::linux_dmesg::{
    read_kernel_virtual_range, resolve_kernel_symbol_runtime, resolve_kernel_symbol_runtime_x86,
};
use crate::linux_kthreads::resolve_linux_module_symbol_names;
use crate::linux_modules::scan_linux_modules;
use crate::linux_process_memory::{infer_direct_map_base, isf_structure_size};
use crate::linux_processes::{
    LinuxProcessResult, LinuxProfile, isf_pointer_width, linux_symbol_address,
    scan_linux_processes, visit_linux_profiles_with,
};
use crate::x86_paging::read_virtual_range_x86_auto;

const SEQUENCE_OPS_GLOBALS: [&str; 10] = [
    "raw_seq_ops",
    "udp_seq_ops",
    "arp_seq_ops",
    "unix_seq_ops",
    "udp6_seq_ops",
    "raw6_seq_ops",
    "tcp_seq_ops",
    "tcp4_seq_ops",
    "tcp6_seq_ops",
    "packet_seq_ops",
];

#[derive(Clone, Debug, Serialize)]
pub struct LinuxAfInfoFinding {
    pub operations_symbol: String,
    pub member: String,
    pub handler_address: u64,
    pub resolution: &'static str,
    pub kernel_symbol: Option<String>,
    pub module_name: Option<String>,
    pub module_offset: Option<u64>,
    pub module_symbol: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxAfInfoOperations {
    pub symbol: String,
    pub runtime_address: u64,
    pub status: &'static str,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxCheckAfInfoResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub architecture: Option<&'static str>,
    pub operations: Vec<LinuxAfInfoOperations>,
    pub findings: Vec<LinuxAfInfoFinding>,
    pub operations_checked: usize,
    pub finding_count: usize,
    pub unresolved_handler_count: usize,
    pub module_attributed_handler_count: usize,
    pub module_symbol_handler_count: usize,
    pub module_scan_status: &'static str,
    pub module_symbol_status: &'static str,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct AfInfoLayout {
    pointer_width: usize,
    seq_operations_size: usize,
    members: Vec<(String, usize)>,
}

pub fn scan_linux_check_afinfo(image: &MemoryImage) -> Result<LinuxCheckAfInfoResult> {
    let tasks = scan_linux_processes(image, 100_000)?;
    scan_linux_check_afinfo_with_tasks(image, &tasks)
}

pub(crate) fn scan_linux_check_afinfo_with_tasks(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
) -> Result<LinuxCheckAfInfoResult> {
    let Some(release) = tasks.kernel_release.as_deref() else {
        return Ok(blocked(tasks, "Linux kernel release is unavailable"));
    };
    let Some(banner) = extract_linux_banners(image, 100)?
        .banners
        .into_iter()
        .find(|banner| banner.banner.split_whitespace().nth(2) == Some(release))
    else {
        return Ok(blocked(
            tasks,
            "Linux kernel banner is unavailable for exact-profile matching",
        ));
    };
    let mut result = None;
    visit_linux_profiles_with(
        release,
        &banner.banner,
        parse_afinfo_layout,
        |profile, layout| {
            if tasks
                .profile_source
                .as_deref()
                .is_some_and(|source| source != profile.source)
            {
                return Ok(false);
            }
            result = Some(scan_with_profile(image, tasks, &profile, &layout)?);
            Ok(true)
        },
    )?;
    Ok(result.unwrap_or_else(|| {
        blocked(
            tasks,
            "no exact-compatible ISF exposes the modern seq_operations layout",
        )
    }))
}

fn blocked(tasks: &LinuxProcessResult, diagnostic: &'static str) -> LinuxCheckAfInfoResult {
    LinuxCheckAfInfoResult {
        extractor: "linux_check_afinfo",
        status: "blocked",
        kernel_release: tasks.kernel_release.clone(),
        profile_source: tasks.profile_source.clone(),
        architecture: None,
        operations: Vec::new(),
        findings: Vec::new(),
        operations_checked: 0,
        finding_count: 0,
        unresolved_handler_count: 0,
        module_attributed_handler_count: 0,
        module_symbol_handler_count: 0,
        module_scan_status: "not_attempted",
        module_symbol_status: "not_attempted",
        completed_checks: vec![diagnostic.into()],
        limitations: vec![
            "Network operation pointers are not checked when profile types are unavailable.".into(),
        ],
    }
}

fn parse_afinfo_layout(profile: &LinuxProfile) -> Option<AfInfoLayout> {
    let isf = profile.isf.as_ref()?;
    let pointer_width = isf_pointer_width(isf)?;
    if !matches!(pointer_width, 4 | 8) {
        return None;
    }
    let seq_operations_size = isf_structure_size(isf, "seq_operations")?;
    if !(pointer_width * 4..=1024).contains(&seq_operations_size) {
        return None;
    }
    let fields = isf
        .pointer("/user_types/seq_operations/fields")?
        .as_object()?;
    let mut members = Vec::new();
    for (member, field) in fields {
        if member.starts_with("__UNIQUE_ID_rh_kabi_hide") {
            continue;
        }
        let field_type = field.get("type")?;
        if field_type.get("kind")?.as_str()? != "pointer" {
            continue;
        }
        let Some(offset) = field
            .get("offset")
            .and_then(serde_json::Value::as_u64)
            .and_then(|offset| usize::try_from(offset).ok())
        else {
            continue;
        };
        if offset
            .checked_add(pointer_width)
            .is_some_and(|end| end <= seq_operations_size)
        {
            members.push((member.clone(), offset));
        }
    }
    if members.is_empty() {
        return None;
    }
    Some(AfInfoLayout {
        pointer_width,
        seq_operations_size,
        members,
    })
}

fn scan_with_profile(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    profile: &LinuxProfile,
    layout: &AfInfoLayout,
) -> Result<LinuxCheckAfInfoResult> {
    let Some(direct_map) = infer_direct_map_base(&tasks.tasks) else {
        return Ok(unsupported(
            tasks,
            profile,
            layout.pointer_width,
            "kernel direct-map base could not be inferred",
        ));
    };
    let anchor = SEQUENCE_OPS_GLOBALS
        .iter()
        .find_map(|symbol| linux_symbol_address(profile, symbol).map(|address| (*symbol, address)));
    let Some((anchor_name, anchor_address)) = anchor else {
        return Ok(unsupported(
            tasks,
            profile,
            layout.pointer_width,
            "no modern seq_operations global symbols are available",
        ));
    };
    let resolved = if layout.pointer_width == 4 {
        resolve_kernel_symbol_runtime_x86(
            image,
            profile,
            &tasks.tasks,
            Some(direct_map),
            anchor_name,
        )
    } else {
        resolve_kernel_symbol_runtime(image, profile, &tasks.tasks, Some(direct_map), anchor_name)
    };
    let Some((root, anchor_runtime)) = resolved else {
        return Ok(unsupported(
            tasks,
            profile,
            layout.pointer_width,
            "seq_operations global could not be relocated through validated kernel page tables",
        ));
    };
    let Some(slide) = signed_delta(anchor_runtime, anchor_address) else {
        return Ok(unsupported(
            tasks,
            profile,
            layout.pointer_width,
            "seq_operations global relocation could not be calculated",
        ));
    };
    let core_symbols = profile_symbols(profile, slide);
    let mut operations = Vec::new();
    let mut findings = Vec::new();
    let mut unresolved = 0usize;
    for symbol in SEQUENCE_OPS_GLOBALS {
        let Some(symbol_address) = linux_symbol_address(profile, symbol) else {
            continue;
        };
        let Some(runtime_address) = apply_delta(symbol_address, slide) else {
            operations.push(LinuxAfInfoOperations {
                symbol: symbol.to_string(),
                runtime_address: 0,
                status: "incomplete",
                diagnostic: Some("runtime symbol address overflowed".into()),
            });
            continue;
        };
        let Some(bytes) = read_kernel_range_for_arch(
            image,
            root,
            Some(direct_map),
            layout.pointer_width,
            runtime_address,
            layout.seq_operations_size,
        ) else {
            operations.push(LinuxAfInfoOperations {
                symbol: symbol.to_string(),
                runtime_address,
                status: "incomplete",
                diagnostic: Some("seq_operations bytes are unreadable".into()),
            });
            continue;
        };
        operations.push(LinuxAfInfoOperations {
            symbol: symbol.to_string(),
            runtime_address,
            status: "complete",
            diagnostic: None,
        });
        for (member, offset) in &layout.members {
            let Some(handler) = read_pointer(&bytes, *offset, layout.pointer_width) else {
                continue;
            };
            if handler == 0 {
                continue;
            }
            if let Some(kernel_symbol) = core_symbols.get(&handler) {
                let _ = kernel_symbol;
                continue;
            }
            unresolved += 1;
            findings.push(LinuxAfInfoFinding {
                operations_symbol: symbol.to_string(),
                member: member.clone(),
                handler_address: handler,
                resolution: "not_an_exact_core_kernel_symbol",
                kernel_symbol: None,
                module_name: None,
                module_offset: None,
                module_symbol: None,
            });
        }
    }
    let mut module_attributed_handler_count = 0usize;
    let mut module_symbol_handler_count = 0usize;
    let mut module_scan_status = "not_needed";
    let mut module_symbol_status = "not_attempted";
    if unresolved > 0 {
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
                for finding in &mut findings {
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
                            (finding.handler_address >= base && finding.handler_address < end)
                                .then(|| (module.name.clone(), base))
                        })
                        .collect::<Vec<_>>();
                    if let [(name, base)] = matching_modules.as_slice() {
                        finding.module_name = Some(name.clone());
                        finding.module_offset = finding.handler_address.checked_sub(*base);
                        finding.resolution = "module_core_range";
                        module_attributed_handler_count += 1;
                    }
                }
                let module_addresses = findings
                    .iter()
                    .filter(|finding| finding.module_name.is_some())
                    .map(|finding| finding.handler_address)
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
                        for finding in &mut findings {
                            if let Some(symbol) = symbols.get(&finding.handler_address) {
                                finding.module_symbol = Some(symbol.clone());
                                finding.resolution = "module_symbol";
                                unresolved = unresolved.saturating_sub(1);
                                module_symbol_handler_count += 1;
                            }
                        }
                    } else {
                        module_symbol_status = "unsupported_layout";
                    }
                }
            }
            Ok(_) => module_scan_status = "incompatible_profile",
            Err(_) => module_scan_status = "unavailable",
        }
    }
    let operations_checked = operations
        .iter()
        .filter(|item| item.status == "complete")
        .count();
    let mut completed_checks = vec![
        "relocated the available modern TCP/UDP/raw/ARP/UNIX/packet seq_operations globals".into(),
        "checked initialized seq_operations members against exact core kernel symbol addresses"
            .into(),
    ];
    if module_scan_status != "not_needed" {
        completed_checks.push(format!(
            "module core-range scan status is {module_scan_status}; attributed {module_attributed_handler_count} handlers"
        ));
    }
    if module_symbol_status != "not_attempted" {
        completed_checks.push(format!(
            "module kallsyms status is {module_symbol_status}; resolved {module_symbol_handler_count} handlers"
        ));
    }
    let mut limitations = vec![
        "This path handles modern >=4.18 seq_operations globals on x86 and x86_64. Pre-4.18 afinfo/file_operations layouts are not yet supported.".into(),
        "Exact core symbols and exact module kallsyms names are resolved when available; non-exact core function addresses may remain unresolved. An unresolved pointer does not by itself prove hooking.".into(),
        "Image comparison with Volatility is pending.".into(),
    ];
    if layout.pointer_width == 4 {
        limitations.push(
            "Module core ranges are attributed on x86, but module kallsyms name resolution is currently x86_64-only.".into(),
        );
    }
    if matches!(
        module_scan_status,
        "incomplete" | "incompatible_profile" | "unavailable"
    ) {
        limitations.push(format!(
            "Module attribution status is {module_scan_status}; module ranges may be unavailable or incomplete."
        ));
    }
    if module_symbol_status == "unsupported_layout" {
        limitations.push("The matched profile does not describe the module kallsyms layout needed to resolve handler names.".into());
    }
    Ok(LinuxCheckAfInfoResult {
        extractor: "linux_check_afinfo",
        status: if operations_checked == operations.len() && operations_checked > 0 {
            "partial"
        } else {
            "incomplete"
        },
        kernel_release: tasks.kernel_release.clone(),
        profile_source: Some(profile.source.clone()),
        architecture: Some(if layout.pointer_width == 4 {
            "x86"
        } else {
            "x86_64"
        }),
        operations,
        finding_count: findings.len(),
        findings,
        operations_checked,
        unresolved_handler_count: unresolved,
        module_attributed_handler_count,
        module_symbol_handler_count,
        module_scan_status,
        module_symbol_status,
        completed_checks,
        limitations,
    })
}

fn unsupported(
    tasks: &LinuxProcessResult,
    profile: &LinuxProfile,
    pointer_width: usize,
    diagnostic: &'static str,
) -> LinuxCheckAfInfoResult {
    LinuxCheckAfInfoResult {
        extractor: "linux_check_afinfo",
        status: "unsupported",
        kernel_release: tasks.kernel_release.clone(),
        profile_source: Some(profile.source.clone()),
        architecture: Some(if pointer_width == 4 { "x86" } else { "x86_64" }),
        operations: Vec::new(),
        findings: Vec::new(),
        operations_checked: 0,
        finding_count: 0,
        unresolved_handler_count: 0,
        module_attributed_handler_count: 0,
        module_symbol_handler_count: 0,
        module_scan_status: "not_attempted",
        module_symbol_status: "not_attempted",
        completed_checks: vec![diagnostic.into()],
        limitations: vec!["Network operation pointers are not reported checked unless kernel page-table reads succeed.".into()],
    }
}

fn profile_symbols(profile: &LinuxProfile, slide: i64) -> HashMap<u64, String> {
    let mut symbols = HashMap::new();
    if let Some(symbols_isf) = profile
        .isf
        .as_ref()
        .and_then(|isf| isf.get("symbols"))
        .and_then(serde_json::Value::as_object)
    {
        for (name, symbol) in symbols_isf {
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
