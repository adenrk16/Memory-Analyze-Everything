use anyhow::Result;
use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind};
use serde::Serialize;
use std::collections::BTreeMap;

use crate::image::MemoryImage;
use crate::linux_banner::extract_linux_banners;
use crate::linux_check_afinfo::scan_linux_check_afinfo_with_tasks;
use crate::linux_check_fops::scan_linux_check_fops_with_context;
use crate::linux_check_syscall::scan_linux_check_syscall_with_tasks;
use crate::linux_dmesg::read_kernel_virtual_range;
use crate::linux_file_descriptors::scan_linux_file_descriptors;
use crate::linux_find_file::scan_linux_find_files;
use crate::linux_kallsyms::{LinuxKallsymsResult, scan_linux_kallsyms_with_tasks};
use crate::linux_modules::{LinuxModuleResult, scan_linux_modules};
use crate::linux_process_memory::{
    dwarf_member_offset, dwarf_structure_size, isf_member_offset, isf_structure_size, read_pointer,
};
use crate::linux_processes::{
    LinuxProcessResult, LinuxProfile, is_kernel_pointer, isf_pointer_width, scan_linux_processes,
    visit_linux_profiles_with,
};

const MAX_MODULES: usize = 100_000;
const MAX_SYMBOLS: usize = 2_000_000;
const MAX_FUNCTION_ATTEMPTS: usize = 500_000;
const MAX_FINDINGS: usize = 100_000;
const PROLOGUE_BYTES: usize = 16;
const MAX_PROC_ENTRIES: usize = 100_000;
const MAX_PROC_OPS: usize = 128;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxInlineKernelFinding {
    pub symbol: String,
    pub sources: Vec<String>,
    pub function_address: u64,
    pub hook_type: String,
    pub target_address: u64,
    pub target_module: Option<String>,
    pub preview_hex: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxCheckInlineKernelResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub kernel_text_range: Option<[u64; 2]>,
    pub module_count: usize,
    pub functions_checked: usize,
    pub unreadable_function_count: usize,
    pub finding_count: usize,
    pub findings: Vec<LinuxInlineKernelFinding>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Debug)]
struct CodeRange {
    start: u64,
    end: u64,
    module: Option<String>,
}

pub fn scan_linux_check_inline_kernel(
    image: &MemoryImage,
    max_results: usize,
) -> Result<LinuxCheckInlineKernelResult> {
    let max_results = max_results.clamp(1, MAX_FINDINGS);
    let tasks = scan_linux_processes(image, MAX_MODULES)?;
    let kallsyms = scan_linux_kallsyms_with_tasks(image, &tasks, MAX_SYMBOLS)?;
    let modules = scan_linux_modules(image, MAX_MODULES)?;
    let descriptors = scan_linux_file_descriptors(image, &tasks, None, MAX_PROC_ENTRIES)?;
    let cached_files = scan_linux_find_files(image, &tasks, MAX_PROC_ENTRIES, None)?;
    let fops = scan_linux_check_fops_with_context(
        image,
        &tasks,
        &modules,
        &descriptors,
        Some(&cached_files),
        None,
        MAX_PROC_ENTRIES,
    )?;
    scan_inline_with_context(image, &tasks, &kallsyms, &modules, &fops, max_results)
}

fn scan_inline_with_context(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    kallsyms: &LinuxKallsymsResult,
    modules: &LinuxModuleResult,
    fops: &crate::linux_check_fops::LinuxCheckFopsResult,
    max_results: usize,
) -> Result<LinuxCheckInlineKernelResult> {
    let empty = |status, diagnostic: &str| LinuxCheckInlineKernelResult {
        extractor: "linux_check_inline_kernel",
        status,
        kernel_release: tasks.kernel_release.clone(),
        profile_source: tasks.profile_source.clone(),
        kernel_text_range: None,
        module_count: modules.modules.len(),
        functions_checked: 0,
        unreadable_function_count: 0,
        finding_count: 0,
        findings: Vec::new(),
        result_limit: max_results,
        truncated: false,
        diagnostics: vec![diagnostic.into()],
        completed_checks: Vec::new(),
        limitations: limitations(),
    };
    if kallsyms.status == "blocked" || kallsyms.status == "unsupported" {
        return Ok(empty("blocked", "core kallsyms could not be recovered"));
    }
    let Some(root) = modules.kernel_page_table_root else {
        return Ok(empty(
            "incomplete",
            "validated kernel page-table root is unavailable",
        ));
    };
    let direct_map = modules.direct_map_base;
    let symbol_address = |name: &str| {
        kallsyms
            .symbols
            .iter()
            .find(|symbol| symbol.name.as_deref() == Some(name))
            .map(|symbol| symbol.address)
    };
    let Some(text_start) = symbol_address("_text").or_else(|| symbol_address("_stext")) else {
        return Ok(empty(
            "incomplete",
            "kernel text start symbol is unavailable",
        ));
    };
    let Some(text_end) = symbol_address("_etext") else {
        return Ok(empty("incomplete", "kernel _etext symbol is unavailable"));
    };
    if text_end <= text_start {
        return Ok(empty(
            "incomplete",
            "kernel text symbol bounds are inconsistent",
        ));
    }
    let mut code_ranges = vec![CodeRange {
        start: text_start,
        end: text_end,
        module: None,
    }];
    for module in &modules.modules {
        if module.section_status != "complete" {
            continue;
        }
        for section in module
            .sections
            .iter()
            .filter(|section| section.name == ".text")
        {
            let next_section = module
                .sections
                .iter()
                .filter(|candidate| candidate.virtual_address > section.virtual_address)
                .map(|candidate| candidate.virtual_address)
                .min();
            let section_end = next_section.or_else(|| {
                module
                    .core_base
                    .zip(module.core_size)
                    .and_then(|(base, size)| base.checked_add(size))
            });
            if let Some(end) = section_end.filter(|end| *end > section.virtual_address) {
                code_ranges.push(CodeRange {
                    start: section.virtual_address,
                    end,
                    module: Some(module.name.clone()),
                });
            }
        }
    }
    let mut function_symbols = kallsyms
        .symbols
        .iter()
        .filter(|symbol| {
            matches!(symbol.symbol_type, Some('t' | 'T'))
                && symbol.address >= text_start
                && symbol.address < text_end
                && symbol
                    .size
                    .is_some_and(|size| size > 0 && size <= 64 * 1024)
        })
        .collect::<Vec<_>>();
    function_symbols.sort_by_key(|symbol| symbol.address);
    let mut candidates: BTreeMap<u64, Vec<String>> = BTreeMap::new();
    for symbol in function_symbols {
        candidates.entry(symbol.address).or_default().push(format!(
            "core-symbol:{}",
            symbol.name.as_deref().unwrap_or("<unnamed>")
        ));
    }

    let afinfo = scan_linux_check_afinfo_with_tasks(image, tasks)?;
    for finding in &afinfo.findings {
        candidates
            .entry(finding.handler_address)
            .or_default()
            .push(format!(
                "seq_operations:{}:{}",
                finding.operations_symbol, finding.member
            ));
    }
    let syscall = scan_linux_check_syscall_with_tasks(image, tasks)?;
    for table in &syscall.tables {
        for handler in &table.handlers {
            if handler.handler_address != 0 {
                candidates
                    .entry(handler.handler_address)
                    .or_default()
                    .push(format!("syscall:{}[{}]", handler.table_name, handler.index));
            }
        }
    }
    for handler in &fops.handler_pointers {
        if !is_kernel_virtual_address(handler.handler_address) {
            continue;
        }
        candidates
            .entry(handler.handler_address)
            .or_default()
            .push(format!(
                "file_operations:{}:{}",
                handler.object, handler.member
            ));
    }
    let proc_root = symbol_address("proc_root");
    let proc_scan = if let Some(proc_root) = proc_root {
        scan_proc_root_handlers(image, tasks, root, direct_map, proc_root)?
    } else {
        ProcRootScan {
            candidates: BTreeMap::new(),
            entries_checked: 0,
            operations_checked: 0,
            diagnostics: vec![
                "proc_root symbol is unavailable; procfs handlers were not checked".into(),
            ],
        }
    };
    for (address, sources) in &proc_scan.candidates {
        candidates
            .entry(*address)
            .or_default()
            .extend(sources.iter().cloned());
    }
    let mut findings = Vec::new();
    let mut diagnostics = fops.diagnostics.clone();
    diagnostics.extend(proc_scan.diagnostics.iter().cloned());
    let mut unreadable = 0usize;
    let mut checked = 0usize;
    let mut attempted = 0usize;
    let mut truncated = false;
    for (address, mut sources) in candidates {
        if attempted >= MAX_FUNCTION_ATTEMPTS {
            truncated = true;
            break;
        }
        if findings.len() >= max_results {
            truncated = true;
            break;
        }
        attempted += 1;
        let Some(bytes) =
            read_kernel_virtual_range(image, root, direct_map, address, PROLOGUE_BYTES)
        else {
            unreadable += 1;
            continue;
        };
        checked += 1;
        if let Some((hook_type, target)) = detect_redirect(&bytes, address, &code_ranges) {
            let target_module = code_ranges
                .iter()
                .find(|range| target >= range.start && target < range.end)
                .and_then(|range| range.module.clone());
            sources.sort();
            sources.dedup();
            findings.push(LinuxInlineKernelFinding {
                symbol: sources.join(","),
                sources,
                function_address: address,
                hook_type,
                target_address: target,
                target_module,
                preview_hex: bytes.iter().map(|byte| format!("{byte:02x}")).collect(),
            });
        }
    }
    if unreadable > 0 {
        diagnostics.push(format!(
            "{unreadable} candidate address prologue(s) were unreadable"
        ));
    }
    if kallsyms.status != "partial" || kallsyms.truncated {
        diagnostics.push(format!(
            "core kallsyms coverage is {}{}",
            kallsyms.status,
            if kallsyms.truncated {
                " and truncated"
            } else {
                ""
            }
        ));
    }
    let module_ranges_incomplete = modules.modules.iter().any(|module| {
        module.section_status != "complete"
            || !module
                .sections
                .iter()
                .any(|section| section.name == ".text")
    });
    if !matches!(modules.status, "found" | "not_found_after_completed_checks")
        || modules.active_list_status != "complete"
        || module_ranges_incomplete
    {
        diagnostics.push(format!(
            "module executable ranges may be incomplete (module scan {}; active list {}; missing section coverage={module_ranges_incomplete})",
            modules.status,
            modules.active_list_status,
        ));
    }
    if truncated {
        diagnostics.push("candidate or finding scan reached its configured bound".into());
    }
    for (name, status) in [
        ("seq_operations", afinfo.status),
        ("syscall table", syscall.status),
        ("file_operations", fops.status),
    ] {
        if matches!(status, "blocked" | "unsupported" | "incomplete") {
            diagnostics.push(format!(
                "{name} pointer candidates may be incomplete (scan status {status})"
            ));
        }
    }
    let status = if truncated || unreadable > 0 || !diagnostics.is_empty() {
        "incomplete"
    } else if findings.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    Ok(LinuxCheckInlineKernelResult {
        extractor: "linux_check_inline_kernel",
        status,
        kernel_release: tasks.kernel_release.clone(),
        profile_source: tasks.profile_source.clone(),
        kernel_text_range: Some([text_start, text_end]),
        module_count: modules.modules.len(),
        functions_checked: checked,
        unreadable_function_count: unreadable,
        finding_count: findings.len(),
        findings,
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks: vec![
            format!("decoded up to four instructions from {checked} unique core-symbol and recovered handler addresses"),
            format!("included {} modern network seq_operations handlers, {} syscall table handler entries, and {} file_operations handler pointers as candidates", afinfo.finding_count, syscall.syscall_count, fops.handler_pointer_count),
            format!("walked {} proc_root directory entries and checked {} procfs operations tables", proc_scan.entries_checked, proc_scan.operations_checked),
            "checked direct JMP/CALL destinations, MOV-immediate to same-register JMP, and PUSH-immediate/RET redirects against core and profile-described module .text ranges".into(),
        ],
        limitations: limitations(),
    })
}

fn detect_redirect(bytes: &[u8], address: u64, known_code: &[CodeRange]) -> Option<(String, u64)> {
    let mut decoder = Decoder::with_ip(64, bytes, address, DecoderOptions::NONE);
    let mut previous: Option<Instruction> = None;
    let mut instructions = 0usize;
    while decoder.can_decode() && instructions < 4 {
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            break;
        }
        instructions += 1;
        if instruction.flow_control() == FlowControl::UnconditionalBranch
            && matches!(
                instruction.op0_kind(),
                OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
            )
        {
            let target = instruction.near_branch_target();
            if !is_known_code(target, known_code) {
                return Some(("JMP".into(), target));
            }
        }
        if instruction.flow_control() == FlowControl::Call
            && matches!(
                instruction.op0_kind(),
                OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
            )
        {
            let target = instruction.near_branch_target();
            if !is_known_code(target, known_code) {
                return Some(("CALL".into(), target));
            }
        }
        if instruction.mnemonic() == Mnemonic::Jmp
            && instruction.op0_kind() == OpKind::Register
            && let Some(previous_instruction) = previous
            && previous_instruction.mnemonic() == Mnemonic::Mov
            && previous_instruction.op0_kind() == OpKind::Register
            && previous_instruction.op_register(0) == instruction.op_register(0)
            && is_immediate(previous_instruction.op1_kind())
        {
            let target = previous_instruction.immediate(1);
            if !is_known_code(target, known_code) {
                return Some(("MOV/JMP".into(), target));
            }
        }
        if instruction.mnemonic() == Mnemonic::Ret
            && let Some(previous_instruction) = previous
            && previous_instruction.mnemonic() == Mnemonic::Push
            && is_immediate(previous_instruction.op0_kind())
        {
            let target = previous_instruction.immediate(0);
            if !is_known_code(target, known_code) {
                return Some(("PUSH/RET".into(), target));
            }
        }
        previous = Some(instruction);
    }
    None
}

fn is_immediate(kind: OpKind) -> bool {
    matches!(
        kind,
        OpKind::Immediate8
            | OpKind::Immediate8_2nd
            | OpKind::Immediate16
            | OpKind::Immediate32
            | OpKind::Immediate64
            | OpKind::Immediate8to16
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate32to64
    )
}

fn is_kernel_virtual_address(address: u64) -> bool {
    address >= 0xff00_0000_0000_0000
}

fn is_known_code(address: u64, ranges: &[CodeRange]) -> bool {
    ranges
        .iter()
        .any(|range| address >= range.start && address < range.end)
}

fn limitations() -> Vec<String> {
    vec![
        "In addition to core kallsyms, this checks modern network seq_operations, syscall tables, file_operations referenced by open files/mounted inodes, and proc_root procfs operations. The proc_mnt mount, proc-net-specific protocol collections, and protocol-wide file_operations remain incomplete.".into(),
        "Only x86_64 direct branches and common MOV/JMP or PUSH/RET redirect forms are decoded. Indirect memory branches, alternative instruction sites, and other architectures remain unsupported.".into(),
        "Module executable ranges require profile-described .text section data. Any target outside known text is a lead, not proof of malicious patching; image comparison remains pending.".into(),
    ]
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ProcRootLayout {
    pointer_width: usize,
    entry_size: usize,
    entry_name: usize,
    entry_subdir: usize,
    entry_next: usize,
    entry_operations: usize,
    operations_size: usize,
    operation_members: Vec<(String, usize)>,
}

struct ProcRootScan {
    candidates: BTreeMap<u64, Vec<String>>,
    entries_checked: usize,
    operations_checked: usize,
    diagnostics: Vec<String>,
}

fn scan_proc_root_handlers(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    kernel_root: u64,
    direct_map: Option<u64>,
    proc_root: u64,
) -> Result<ProcRootScan> {
    let Some(release) = tasks.kernel_release.as_deref() else {
        return Ok(empty_proc_root_scan("Linux kernel release is unavailable"));
    };
    let Some(expected_profile) = tasks.profile_source.as_deref() else {
        return Ok(empty_proc_root_scan("Linux profile source is unavailable"));
    };
    let banner = extract_linux_banners(image, 100)?
        .banners
        .into_iter()
        .find(|banner| banner.banner.split_whitespace().nth(2) == Some(release));
    let Some(banner) = banner else {
        return Ok(empty_proc_root_scan(
            "Linux kernel banner is unavailable for procfs profile matching",
        ));
    };
    let mut result = None;
    visit_linux_profiles_with(
        release,
        &banner.banner,
        parse_proc_root_layout,
        |profile, layout| {
            if profile.source != expected_profile {
                return Ok(false);
            }
            result = Some(walk_proc_root(
                image,
                kernel_root,
                direct_map,
                proc_root,
                layout,
            ));
            Ok(true)
        },
    )?;
    Ok(result.unwrap_or_else(|| {
        empty_proc_root_scan(
            "the task-scan profile does not describe proc_dir_entry and its operation table",
        )
    }))
}

fn empty_proc_root_scan(diagnostic: &str) -> ProcRootScan {
    ProcRootScan {
        candidates: BTreeMap::new(),
        entries_checked: 0,
        operations_checked: 0,
        diagnostics: vec![diagnostic.into()],
    }
}

fn parse_proc_root_layout(profile: &LinuxProfile) -> Option<ProcRootLayout> {
    let isf = profile.isf.as_ref()?;
    let pointer_width = isf_pointer_width(isf)?;
    if pointer_width != 8 {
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
    let proc_fields = isf
        .get("user_types")?
        .get("proc_dir_entry")?
        .get("fields")?
        .as_object()?;
    let (entry_operations, operations_type) = if let Some(field) = proc_fields.get("proc_ops") {
        (
            member("proc_dir_entry", "proc_ops")?,
            field.get("type")?.get("subtype")?.get("name")?.as_str()?,
        )
    } else if let Some(field) = proc_fields.get("proc_fops") {
        (
            member("proc_dir_entry", "proc_fops")?,
            field.get("type")?.get("subtype")?.get("name")?.as_str()?,
        )
    } else {
        return None;
    };
    let operation_fields = isf
        .get("user_types")?
        .get(operations_type)?
        .get("fields")?
        .as_object()?;
    let mut operation_members = operation_fields
        .iter()
        .filter_map(|(name, field)| {
            if name == "owner" || field.get("type")?.get("kind")?.as_str()? != "pointer" {
                return None;
            }
            let offset = usize::try_from(field.get("offset")?.as_u64()?).ok()?;
            Some((name.clone(), offset))
        })
        .collect::<Vec<_>>();
    operation_members.sort_by_key(|(_, offset)| *offset);
    let layout = ProcRootLayout {
        pointer_width,
        entry_size: size("proc_dir_entry")?,
        entry_name: member("proc_dir_entry", "name")?,
        entry_subdir: member("proc_dir_entry", "subdir")?,
        entry_next: member("proc_dir_entry", "next")?,
        entry_operations,
        operations_size: size(operations_type)?,
        operation_members,
    };
    if layout.entry_size == 0
        || layout.entry_size > 64 * 1024
        || layout.operations_size == 0
        || layout.operations_size > 64 * 1024
        || layout.operation_members.is_empty()
        || layout.operation_members.len() > MAX_PROC_OPS
        || [
            layout.entry_name,
            layout.entry_subdir,
            layout.entry_next,
            layout.entry_operations,
        ]
        .iter()
        .any(|offset| {
            offset
                .checked_add(pointer_width)
                .is_none_or(|end| end > layout.entry_size)
        })
        || layout.operation_members.iter().any(|(_, offset)| {
            offset
                .checked_add(pointer_width)
                .is_none_or(|end| end > layout.operations_size)
        })
    {
        return None;
    }
    Some(layout)
}

fn walk_proc_root(
    image: &MemoryImage,
    kernel_root: u64,
    direct_map: Option<u64>,
    proc_root: u64,
    layout: ProcRootLayout,
) -> ProcRootScan {
    let mut result = ProcRootScan {
        candidates: BTreeMap::new(),
        entries_checked: 0,
        operations_checked: 0,
        diagnostics: Vec::new(),
    };
    if !is_kernel_pointer(proc_root, layout.pointer_width) {
        result
            .diagnostics
            .push("proc_root is not a canonical kernel pointer".into());
        return result;
    }
    let mut pending = vec![(proc_root, String::new(), 0usize)];
    let mut seen_entries = std::collections::HashSet::new();
    let mut handler_pointers_seen = 0usize;
    while let Some((first, parent_path, depth)) = pending.pop() {
        if depth > 128 {
            result
                .diagnostics
                .push("proc_root subdirectory depth exceeded 128 entries".into());
            continue;
        }
        let mut entry_address = first;
        while entry_address != 0 {
            if result.entries_checked >= MAX_PROC_ENTRIES {
                result
                    .diagnostics
                    .push("proc_root traversal reached its 100,000-entry safety bound".into());
                return result;
            }
            if !is_kernel_pointer(entry_address, layout.pointer_width)
                || !seen_entries.insert(entry_address)
            {
                result.diagnostics.push(format!(
                    "proc_dir_entry at 0x{entry_address:x} is invalid, cyclic, or multiply linked"
                ));
                break;
            }
            let Some(entry) = read_kernel_virtual_range(
                image,
                kernel_root,
                direct_map,
                entry_address,
                layout.entry_size,
            ) else {
                result.diagnostics.push(format!(
                    "proc_dir_entry at 0x{entry_address:x} is unreadable"
                ));
                break;
            };
            result.entries_checked += 1;
            let Some(name_pointer) = read_pointer(&entry, layout.entry_name, layout.pointer_width)
            else {
                result.diagnostics.push(format!(
                    "proc_dir_entry 0x{entry_address:x} has no readable name pointer"
                ));
                break;
            };
            let name = if name_pointer == 0 {
                String::new()
            } else if is_kernel_virtual_address(name_pointer) {
                let page_remaining = (0x1000 - (name_pointer & 0xfff)) as usize;
                let name_length = page_remaining.min(256);
                if let Some(name_bytes) = read_kernel_virtual_range(
                    image,
                    kernel_root,
                    direct_map,
                    name_pointer,
                    name_length,
                ) {
                    if let Some(end) = name_bytes.iter().position(|byte| *byte == 0) {
                        String::from_utf8_lossy(&name_bytes[..end]).into_owned()
                    } else {
                        result.diagnostics.push(format!(
                            "proc_dir_entry name at 0x{name_pointer:x} lacks a bounded terminator"
                        ));
                        String::new()
                    }
                } else {
                    result.diagnostics.push(format!(
                        "proc_dir_entry name at 0x{name_pointer:x} is unreadable"
                    ));
                    String::new()
                }
            } else {
                result.diagnostics.push(format!(
                    "proc_dir_entry name at 0x{name_pointer:x} is unreadable"
                ));
                String::new()
            };
            let path = if parent_path.is_empty() {
                format!("/{name}")
            } else if name.is_empty() {
                parent_path.clone()
            } else {
                format!("{parent_path}/{name}")
            };
            if let Some(operations_pointer) =
                read_pointer(&entry, layout.entry_operations, layout.pointer_width)
            {
                if operations_pointer != 0 {
                    if !is_kernel_pointer(operations_pointer, layout.pointer_width) {
                        result.diagnostics.push(format!(
                            "procfs operations pointer for {path} is not a canonical kernel pointer"
                        ));
                    } else if let Some(operations) = read_kernel_virtual_range(
                        image,
                        kernel_root,
                        direct_map,
                        operations_pointer,
                        layout.operations_size,
                    ) {
                        result.operations_checked += 1;
                        for (member, offset) in &layout.operation_members {
                            if let Some(handler) =
                                read_pointer(&operations, *offset, layout.pointer_width)
                                && is_kernel_virtual_address(handler)
                            {
                                if handler_pointers_seen >= MAX_FUNCTION_ATTEMPTS {
                                    result.diagnostics.push(format!(
                                        "procfs handler scan reached its {MAX_FUNCTION_ATTEMPTS}-pointer safety bound"
                                    ));
                                    return result;
                                }
                                handler_pointers_seen += 1;
                                result
                                    .candidates
                                    .entry(handler)
                                    .or_default()
                                    .push(format!("procfs:{path}:{member}"));
                            }
                        }
                    } else {
                        result.diagnostics.push(format!(
                            "procfs operations table for {path} at 0x{operations_pointer:x} is unreadable"
                        ));
                    }
                }
            }
            if let Some(child) = read_pointer(&entry, layout.entry_subdir, layout.pointer_width)
                && child != 0
            {
                pending.push((child, path.clone(), depth + 1));
            }
            let Some(next) = read_pointer(&entry, layout.entry_next, layout.pointer_width) else {
                result.diagnostics.push(format!(
                    "proc_dir_entry next pointer is unreadable at 0x{entry_address:x}"
                ));
                break;
            };
            entry_address = next;
        }
    }
    if result.entries_checked == 0 {
        result
            .diagnostics
            .push("proc_root traversal recovered no directory entries".into());
    }
    result
}
