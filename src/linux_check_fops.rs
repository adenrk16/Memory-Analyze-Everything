use anyhow::Result;
use serde::Serialize;
use std::collections::HashSet;

use crate::image::MemoryImage;
use crate::linux_banner::extract_linux_banners;
use crate::linux_dmesg::{
    read_kernel_virtual_range, resolve_kernel_symbol_runtime, resolve_kernel_symbol_runtime_x86,
};
use crate::linux_file_descriptors::{LinuxFileDescriptorResult, scan_linux_file_descriptors};
use crate::linux_find_file::{LinuxFindFileResult, scan_linux_find_files};
use crate::linux_kthreads::resolve_linux_module_symbol_names;
use crate::linux_modules::{LinuxModuleResult, scan_linux_modules};
use crate::linux_process_memory::{
    dwarf_member_offset, dwarf_structure_size, infer_direct_map_base, isf_member_offset,
    isf_structure_size, read_pointer,
};
use crate::linux_processes::{
    LinuxProcessResult, LinuxProfile, is_kernel_pointer, isf_pointer_width, scan_linux_processes,
    visit_linux_profiles_with,
};
use crate::x86_paging::read_virtual_range_x86_auto;

const MAX_FOPS_TARGETS: usize = 100_000;
const MAX_FOPS_MEMBERS: usize = 128;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxFileOperationFinding {
    pub object: String,
    pub operations_address: u64,
    pub member: String,
    pub handler_address: u64,
    pub module: Option<String>,
    pub module_offset: Option<u64>,
    pub module_symbol: Option<String>,
    pub resolution: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxFileOperationPointer {
    pub object: String,
    pub member: String,
    pub handler_address: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxCheckFopsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub checked_open_files: usize,
    pub checked_cached_inodes: usize,
    pub operations_tables_checked: usize,
    pub function_pointers_checked: usize,
    pub handler_pointers: Vec<LinuxFileOperationPointer>,
    pub handler_pointer_count: usize,
    pub handler_pointers_truncated: bool,
    pub finding_count: usize,
    pub module_symbol_count: usize,
    pub module_symbol_status: &'static str,
    pub findings: Vec<LinuxFileOperationFinding>,
    pub inode_filter: Option<u64>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct FopsLayout {
    pointer_width: usize,
    file_size: usize,
    file_fops: usize,
    inode_size: usize,
    inode_fops: usize,
    fops_size: usize,
    members: Vec<(String, usize)>,
}

pub fn scan_linux_check_fops(
    image: &MemoryImage,
    inode_filter: Option<u64>,
    max_results: usize,
) -> Result<LinuxCheckFopsResult> {
    let tasks = scan_linux_processes(image, MAX_FOPS_TARGETS)?;
    let modules = scan_linux_modules(image, MAX_FOPS_TARGETS)?;
    let descriptors = scan_linux_file_descriptors(image, &tasks, None, MAX_FOPS_TARGETS)?;
    let cached_files = if inode_filter.is_none() {
        Some(scan_linux_find_files(
            image,
            &tasks,
            MAX_FOPS_TARGETS,
            None,
        )?)
    } else {
        None
    };
    scan_linux_check_fops_with_context(
        image,
        &tasks,
        &modules,
        &descriptors,
        cached_files.as_ref(),
        inode_filter,
        max_results,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn scan_linux_check_fops_with_context(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    modules: &LinuxModuleResult,
    descriptors: &LinuxFileDescriptorResult,
    cached_files: Option<&LinuxFindFileResult>,
    inode_filter: Option<u64>,
    max_results: usize,
) -> Result<LinuxCheckFopsResult> {
    let max_results = max_results.clamp(1, MAX_FOPS_TARGETS);
    let Some(release) = tasks.kernel_release.as_deref() else {
        return Ok(blocked(
            tasks,
            inode_filter,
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
            inode_filter,
            max_results,
            "Linux banner is unavailable for exact-profile matching",
        ));
    };
    let mut result = None;
    visit_linux_profiles_with(
        release,
        &banner.banner,
        parse_fops_layout,
        |profile, layout| {
            if tasks.profile_source.as_deref() != Some(profile.source.as_str()) {
                return Ok(false);
            }
            result = Some(scan_with_profile(
                image,
                tasks,
                modules,
                descriptors,
                cached_files,
                inode_filter,
                max_results,
                &profile,
                &layout,
            ));
            Ok(true)
        },
    )?;
    Ok(result.unwrap_or_else(|| {
        unsupported(
            tasks,
            inode_filter,
            max_results,
            "the selected profile does not describe file_operations and its pointer members",
        )
    }))
}

fn parse_fops_layout(profile: &LinuxProfile) -> Option<FopsLayout> {
    let isf = profile.isf.as_ref()?;
    let pointer_width = isf_pointer_width(isf)?;
    if !matches!(pointer_width, 4 | 8) {
        return None;
    }
    let member = |structure: &str, field: &str| {
        isf_member_offset(isf, structure, field)
            .or_else(|| dwarf_member_offset(&profile.dwarf, structure, field))
    };
    let size = |structure: &str| {
        isf_structure_size(isf, structure)
            .or_else(|| dwarf_structure_size(&profile.dwarf, structure))
    };
    let fields = isf
        .get("user_types")?
        .get("file_operations")?
        .get("fields")?
        .as_object()?;
    let mut members = fields
        .iter()
        .filter_map(|(name, field)| {
            if name == "owner" || field.get("type")?.get("kind")?.as_str()? != "pointer" {
                return None;
            }
            let offset = usize::try_from(field.get("offset")?.as_u64()?).ok()?;
            Some((name.clone(), offset))
        })
        .collect::<Vec<_>>();
    members.sort_by_key(|(_, offset)| *offset);
    let layout = FopsLayout {
        pointer_width,
        file_size: size("file")?,
        file_fops: member("file", "f_op")?,
        inode_size: size("inode")?,
        inode_fops: member("inode", "i_fop")?,
        fops_size: size("file_operations")?,
        members,
    };
    if layout.file_size == 0
        || layout.inode_size == 0
        || layout.fops_size == 0
        || layout
            .file_fops
            .checked_add(pointer_width)
            .is_none_or(|end| end > layout.file_size)
        || layout
            .inode_fops
            .checked_add(pointer_width)
            .is_none_or(|end| end > layout.inode_size)
        || layout.members.is_empty()
        || layout.members.len() > MAX_FOPS_MEMBERS
        || layout.members.iter().any(|(_, offset)| {
            offset
                .checked_add(pointer_width)
                .is_none_or(|end| end > layout.fops_size)
        })
    {
        return None;
    }
    Some(layout)
}

fn scan_with_profile(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    modules: &LinuxModuleResult,
    descriptors: &LinuxFileDescriptorResult,
    cached_files: Option<&LinuxFindFileResult>,
    inode_filter: Option<u64>,
    result_limit: usize,
    profile: &LinuxProfile,
    layout: &FopsLayout,
) -> LinuxCheckFopsResult {
    let mut diagnostics = Vec::new();
    if descriptors.status != "complete"
        && descriptors.status != "found"
        && descriptors.status != "not_found"
    {
        diagnostics.push(format!(
            "open-file descriptor scan status is {}",
            descriptors.status
        ));
    }
    if let Some(cache) = cached_files
        && cache.status != "found"
        && cache.status != "not_found"
    {
        diagnostics.extend(cache.diagnostics.iter().cloned());
        if cache.diagnostics.is_empty() {
            diagnostics.push(format!("mounted inode scan status is {}", cache.status));
        }
    }
    let Some(direct_map) = infer_direct_map_base(&tasks.tasks) else {
        return unsupported(
            tasks,
            inode_filter,
            result_limit,
            "kernel direct-map base could not be inferred",
        );
    };
    let resolve_text = |symbol| {
        if layout.pointer_width == 4 {
            resolve_kernel_symbol_runtime_x86(
                image,
                profile,
                &tasks.tasks,
                Some(direct_map),
                symbol,
            )
        } else {
            resolve_kernel_symbol_runtime(image, profile, &tasks.tasks, Some(direct_map), symbol)
        }
    };
    let Some((root, text_start)) = resolve_text("_text") else {
        return unsupported(
            tasks,
            inode_filter,
            result_limit,
            "kernel _text symbol could not be relocated through validated page tables",
        );
    };
    let Some((end_root, text_end)) = resolve_text("_etext") else {
        return unsupported(
            tasks,
            inode_filter,
            result_limit,
            "kernel _etext symbol could not be relocated through validated page tables",
        );
    };
    if end_root != root {
        return unsupported(
            tasks,
            inode_filter,
            result_limit,
            "kernel text symbols resolved through different page-table roots",
        );
    }
    if text_end <= text_start {
        return unsupported(
            tasks,
            inode_filter,
            result_limit,
            "relocated kernel text range is invalid",
        );
    }
    let module_ranges_compatible =
        modules.profile_source.as_deref() == Some(profile.source.as_str());
    if !module_ranges_compatible {
        diagnostics.push(
            "module range checks are unavailable because the module scan used a different profile"
                .into(),
        );
    }

    let descriptor_profile_matches =
        descriptors.profile_source.as_deref() == Some(profile.source.as_str());
    if !descriptor_profile_matches {
        diagnostics.push(
            "open-file descriptor rows were skipped because their profile source differs from the selected file_operations profile".into(),
        );
    }
    let cache_profile_matches = cached_files
        .is_some_and(|cache| cache.profile_source.as_deref() == Some(profile.source.as_str()));
    if cached_files.is_some() && !cache_profile_matches {
        diagnostics.push(
            "mounted inode rows were skipped because their profile source differs from the selected file_operations profile".into(),
        );
    }
    let mut targets = Vec::<(String, u64, Option<u64>)>::new();
    let mut checked_open_files = 0usize;
    let mut open_file_targets = 0usize;
    if descriptor_profile_matches {
        for process in &descriptors.processes {
            for descriptor in &process.descriptors {
                checked_open_files += 1;
                if let Some(operations) = descriptor.file_operations {
                    open_file_targets += 1;
                    targets.push((
                        format!(
                            "pid={} fd={} path={}",
                            process.pid,
                            descriptor.fd,
                            descriptor.path.as_deref().unwrap_or("<unknown>")
                        ),
                        operations,
                        None,
                    ));
                }
            }
        }
    }
    if checked_open_files > 0 && open_file_targets == 0 {
        diagnostics.push(
            "open file rows were recovered, but none exposed a usable file_operations pointer"
                .into(),
        );
    }
    let mut checked_cached_inodes = 0usize;
    if let Some(inode) = inode_filter {
        checked_cached_inodes = 1;
        targets.push((format!("inode 0x{inode:x}"), 0, Some(inode)));
    } else if let Some(cache) = cached_files.filter(|_| cache_profile_matches) {
        for file in &cache.files {
            checked_cached_inodes += 1;
            targets.push((
                format!(
                    "inode 0x{:x} path={}",
                    file.inode_kernel_address,
                    file.path.as_deref().unwrap_or("<pathless>")
                ),
                0,
                Some(file.inode_kernel_address),
            ));
        }
    }
    let mut seen_operations = HashSet::new();
    let mut operations_tables_checked = 0usize;
    let mut function_pointers_checked = 0usize;
    let mut handler_pointer_count = 0usize;
    let mut handler_pointers = Vec::new();
    let mut handler_pointers_truncated = false;
    let mut finding_count = 0usize;
    let mut findings = Vec::new();
    let mut truncated = targets.len() > MAX_FOPS_TARGETS;
    targets.truncate(MAX_FOPS_TARGETS);
    for (object, mut operations, inode_address) in targets {
        if let Some(inode) = inode_address {
            let Some(address) = inode.checked_add(layout.inode_fops as u64) else {
                diagnostics.push(format!("{object}: inode.i_fop address overflowed"));
                continue;
            };
            let Some(pointer) = read_kernel_range_for_arch(
                image,
                root,
                Some(direct_map),
                layout.pointer_width,
                address,
                layout.pointer_width,
            )
            .and_then(|bytes| read_pointer(&bytes, 0, layout.pointer_width)) else {
                diagnostics.push(format!("{object}: inode.i_fop is unreadable"));
                continue;
            };
            operations = pointer;
        }
        if operations == 0 || !is_kernel_pointer(operations, layout.pointer_width) {
            diagnostics.push(format!(
                "{object}: file_operations pointer is null or implausible"
            ));
            continue;
        }
        if !seen_operations.insert(operations) {
            continue;
        }
        operations_tables_checked += 1;
        let Some(bytes) = read_kernel_range_for_arch(
            image,
            root,
            Some(direct_map),
            layout.pointer_width,
            operations,
            layout.fops_size,
        ) else {
            diagnostics.push(format!(
                "{object}: file_operations at 0x{operations:x} is unreadable"
            ));
            continue;
        };
        for (member, offset) in &layout.members {
            let Some(handler) = read_pointer(&bytes, *offset, layout.pointer_width) else {
                diagnostics.push(format!("{object}: file_operations.{member} is unreadable"));
                continue;
            };
            function_pointers_checked += 1;
            if handler == 0 {
                continue;
            }
            handler_pointer_count += 1;
            if handler_pointers.len() < result_limit {
                handler_pointers.push(LinuxFileOperationPointer {
                    object: object.clone(),
                    member: member.clone(),
                    handler_address: handler,
                });
            } else {
                handler_pointers_truncated = true;
            }
            let (module, module_offset, resolution) = classify_handler(
                handler,
                text_start,
                text_end,
                modules,
                module_ranges_compatible,
            );
            if resolution == "core_kernel_text" {
                continue;
            }
            finding_count += 1;
            if findings.len() < result_limit {
                findings.push(LinuxFileOperationFinding {
                    object: object.clone(),
                    operations_address: operations,
                    member: member.clone(),
                    handler_address: handler,
                    module,
                    module_offset,
                    module_symbol: None,
                    resolution,
                });
            } else {
                truncated = true;
                break;
            }
        }
        if truncated && findings.len() >= result_limit {
            break;
        }
    }
    let mut module_symbol_count = 0usize;
    let mut module_symbol_status = "not_attempted";
    let module_addresses = findings
        .iter()
        .filter(|finding| finding.resolution == "module_core_range")
        .map(|finding| finding.handler_address)
        .collect::<Vec<_>>();
    if !module_addresses.is_empty() && layout.pointer_width == 4 {
        module_symbol_status = "unsupported_architecture";
    } else if !module_addresses.is_empty() {
        if module_ranges_compatible {
            if let Some(symbols) = resolve_linux_module_symbol_names(
                image,
                root,
                direct_map,
                profile,
                modules,
                &module_addresses,
            ) {
                module_symbol_status = "attempted";
                for finding in &mut findings {
                    if let Some(symbol) = symbols.get(&finding.handler_address) {
                        finding.module_symbol = Some(symbol.clone());
                        finding.resolution = "module_symbol";
                        module_symbol_count += 1;
                    }
                }
            } else {
                module_symbol_status = "unsupported_layout";
            }
        } else {
            module_symbol_status = "profile_mismatch";
        }
    }
    if handler_pointers_truncated {
        diagnostics.push(format!(
            "file_operations handler candidate list reached the {result_limit}-row limit"
        ));
    }
    let status = if !diagnostics.is_empty() || truncated || handler_pointers_truncated {
        "incomplete"
    } else if finding_count == 0 {
        "not_found"
    } else {
        "found"
    };
    let mut limitations = vec![
        "Checks file_operations tables referenced by recovered open descriptors and mounted inodes. procfs/proc-net entry walks, proc_mnt root checks, and Volatility's kernel slab file-cache walk are not implemented.".into(),
        "A handler outside kernel text and validated module core ranges is a candidate for review, not proof of malicious hooking.".into(),
        "Exact module kallsyms names are resolved on x86_64 when the matching profile and memory expose them; function-interior attribution and image comparison with Volatility remain pending.".into(),
    ];
    if !module_ranges_compatible {
        limitations.push("Handlers outside core kernel text could not be fully classified because the module profile did not match.".into());
    }
    if module_symbol_status == "unsupported_architecture" {
        limitations.push("Module core ranges are checked on x86, but module kallsyms name resolution is currently x86_64-only.".into());
    }
    if truncated {
        limitations.push(format!(
            "The result or target limit of {result_limit} was reached."
        ));
    }
    LinuxCheckFopsResult {
        extractor: "linux_check_fops",
        status,
        kernel_release: tasks.kernel_release.clone(),
        profile_source: Some(profile.source.clone()),
        checked_open_files,
        checked_cached_inodes,
        operations_tables_checked,
        function_pointers_checked,
        handler_pointers,
        handler_pointer_count,
        handler_pointers_truncated,
        finding_count,
        module_symbol_count,
        module_symbol_status,
        findings,
        inode_filter,
        result_limit,
        truncated,
        diagnostics,
        completed_checks: vec![
            format!(
                "checked {operations_tables_checked} unique file_operations tables and {function_pointers_checked} function pointers"
            ),
            format!("relocated core kernel text range 0x{text_start:x}-0x{text_end:x}"),
            format!("found {finding_count} handler candidates outside validated code ranges"),
            format!(
                "module kallsyms status is {module_symbol_status}; resolved {module_symbol_count} handlers"
            ),
        ],
        limitations,
    }
}

fn classify_handler(
    address: u64,
    text_start: u64,
    text_end: u64,
    modules: &LinuxModuleResult,
    module_ranges_compatible: bool,
) -> (Option<String>, Option<u64>, &'static str) {
    if (text_start..text_end).contains(&address) {
        return (Some("vmlinux".into()), None, "core_kernel_text");
    }
    if !module_ranges_compatible {
        return (None, None, "module_ranges_unavailable");
    }
    let matching = modules
        .modules
        .iter()
        .filter(|module| {
            module.validation == "structure_validated" && module.active_list_member.is_some()
        })
        .filter_map(|module| {
            let base = module.core_base?;
            let end = base.checked_add(module.core_size?)?;
            (base <= address && address < end).then_some((module.name.clone(), base))
        })
        .collect::<HashSet<_>>();
    if matching.len() == 1 {
        let (name, base) = matching.into_iter().next().expect("one matching module");
        (Some(name), address.checked_sub(base), "module_core_range")
    } else if matching.is_empty() {
        (None, None, "outside_known_code_ranges")
    } else {
        (None, None, "ambiguous_module_range")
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

fn blocked(
    tasks: &LinuxProcessResult,
    inode_filter: Option<u64>,
    result_limit: usize,
    diagnostic: &str,
) -> LinuxCheckFopsResult {
    empty(tasks, inode_filter, result_limit, "blocked", diagnostic)
}

fn unsupported(
    tasks: &LinuxProcessResult,
    inode_filter: Option<u64>,
    result_limit: usize,
    diagnostic: &str,
) -> LinuxCheckFopsResult {
    empty(tasks, inode_filter, result_limit, "unsupported", diagnostic)
}

fn empty(
    tasks: &LinuxProcessResult,
    inode_filter: Option<u64>,
    result_limit: usize,
    status: &'static str,
    diagnostic: &str,
) -> LinuxCheckFopsResult {
    LinuxCheckFopsResult {
        extractor: "linux_check_fops",
        status,
        kernel_release: tasks.kernel_release.clone(),
        profile_source: tasks.profile_source.clone(),
        checked_open_files: 0,
        checked_cached_inodes: 0,
        operations_tables_checked: 0,
        function_pointers_checked: 0,
        handler_pointers: Vec::new(),
        handler_pointer_count: 0,
        handler_pointers_truncated: false,
        finding_count: 0,
        module_symbol_count: 0,
        module_symbol_status: "not_attempted",
        findings: Vec::new(),
        inode_filter,
        result_limit,
        truncated: false,
        diagnostics: vec![diagnostic.into()],
        completed_checks: Vec::new(),
        limitations: vec!["No file_operations conclusion is made unless exact profile structures and kernel mappings are available.".into()],
    }
}
