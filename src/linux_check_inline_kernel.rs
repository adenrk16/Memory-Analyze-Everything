use anyhow::Result;
use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind};
use serde::Serialize;
use std::collections::HashSet;

use crate::image::MemoryImage;
use crate::linux_dmesg::read_kernel_virtual_range;
use crate::linux_kallsyms::{LinuxKallsymsResult, scan_linux_kallsyms_with_tasks};
use crate::linux_modules::{LinuxModuleResult, scan_linux_modules};
use crate::linux_processes::{LinuxProcessResult, scan_linux_processes};

const MAX_MODULES: usize = 100_000;
const MAX_SYMBOLS: usize = 2_000_000;
const MAX_FUNCTION_ATTEMPTS: usize = 500_000;
const MAX_FINDINGS: usize = 100_000;
const PROLOGUE_BYTES: usize = 16;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxInlineKernelFinding {
    pub symbol: String,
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
    scan_inline_with_context(image, &tasks, &kallsyms, &modules, max_results)
}

fn scan_inline_with_context(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    kallsyms: &LinuxKallsymsResult,
    modules: &LinuxModuleResult,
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
            .find(|symbol| symbol.name == name)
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
    let mut seen = HashSet::new();
    function_symbols.retain(|symbol| seen.insert(symbol.address));
    let mut findings = Vec::new();
    let mut diagnostics = Vec::new();
    let mut unreadable = 0usize;
    let mut checked = 0usize;
    let mut attempted = 0usize;
    let mut truncated = false;
    for symbol in function_symbols {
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
            read_kernel_virtual_range(image, root, direct_map, symbol.address, PROLOGUE_BYTES)
        else {
            unreadable += 1;
            continue;
        };
        checked += 1;
        if let Some((hook_type, target)) = detect_redirect(&bytes, symbol.address, &code_ranges) {
            let target_module = code_ranges
                .iter()
                .find(|range| target >= range.start && target < range.end)
                .and_then(|range| range.module.clone());
            findings.push(LinuxInlineKernelFinding {
                symbol: symbol.name.clone(),
                function_address: symbol.address,
                hook_type,
                target_address: target,
                target_module,
                preview_hex: bytes.iter().map(|byte| format!("{byte:02x}")).collect(),
            });
        }
    }
    if unreadable > 0 {
        diagnostics.push(format!(
            "{unreadable} kernel function prologue(s) were unreadable"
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
        diagnostics.push("function or finding scan reached its configured bound".into());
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
            format!("decoded up to four instructions from {checked} bounded core-kernel function prologues"),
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

fn is_known_code(address: u64, ranges: &[CodeRange]) -> bool {
    ranges
        .iter()
        .any(|range| address >= range.start && address < range.end)
}

fn limitations() -> Vec<String> {
    vec![
        "This implements the Volatility plugin's known-function prologue checks over core kallsyms; file_operations, procfs, protocol tables, and afinfo pointer collections are not included.".into(),
        "Only x86_64 direct branches and common MOV/JMP or PUSH/RET redirect forms are decoded. Indirect memory branches, alternative instruction sites, and other architectures remain unsupported.".into(),
        "Module executable ranges require profile-described .text section data. Any target outside known text is a lead, not proof of malicious patching; image comparison remains pending.".into(),
    ]
}
