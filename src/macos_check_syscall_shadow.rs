use anyhow::{Context, Result};
use iced_x86::{Decoder, DecoderOptions, Formatter, IntelFormatter, Mnemonic, OpKind, Register};
use serde::Serialize;
use serde_json::Value;
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_processes::{load_isf, read_virtual_bytes, scan_macos_processes};

const MAX_FUNCTION_BYTES: usize = 1024;

#[derive(Clone, Debug, Serialize)]
pub struct MacosSyscallShadowCandidate {
    pub dispatch_function: String,
    pub dispatch_function_address: u64,
    pub instruction_address: u64,
    pub referenced_table_address: u64,
    pub expected_sysent_address: u64,
    pub instruction: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosCheckSyscallShadowResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub symbol_source: Option<String>,
    pub kaslr_slide: Option<u64>,
    pub candidates: Vec<MacosSyscallShadowCandidate>,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

/// Locate x86_64 syscall dispatch instructions that refer to a noncanonical sysent table.
pub fn scan_macos_check_syscall_shadow(
    image: &MemoryImage,
    symbols_path: Option<&Path>,
) -> Result<MacosCheckSyscallShadowResult> {
    let process_scan = scan_macos_processes(image, 100_000, symbols_path)?;
    let (Some(symbol_source), Some(kernel_root), Some(slide)) = (
        process_scan.symbol_source.as_deref(),
        process_scan.kernel_page_table_root,
        process_scan.kaslr_slide,
    ) else {
        return Ok(blocked_result(process_scan));
    };
    let isf = load_isf(Path::new(symbol_source))?;
    let sysent = symbol_address(&isf, "sysent", slide)?;
    let exception_return = symbol_address(&isf, "thread_exception_return", slide)?;
    let mut candidates = Vec::new();
    let mut diagnostics = Vec::new();
    let mut checked_functions = 0usize;
    for name in ["unix_syscall_return", "unix_syscall64", "unix_syscall"] {
        let Some(function_address) = optional_symbol_address(&isf, name, slide) else {
            diagnostics.push(format!("matched ISF has no usable {name} symbol"));
            continue;
        };
        let bytes =
            match read_virtual_bytes(image, kernel_root, function_address, MAX_FUNCTION_BYTES) {
                Ok(bytes) => bytes,
                Err(error) => {
                    diagnostics.push(format!(
                        "cannot read {name} at 0x{function_address:x}: {error:#}"
                    ));
                    continue;
                }
            };
        checked_functions += 1;
        let mut decoder = Decoder::with_ip(64, &bytes, function_address, DecoderOptions::NONE);
        let mut formatter = IntelFormatter::new();
        while decoder.can_decode() {
            let instruction = decoder.decode();
            if instruction.is_invalid() {
                break;
            }
            if instruction.mnemonic() == Mnemonic::Call
                && instruction.op0_kind() == OpKind::NearBranch64
                && instruction.near_branch_target() == exception_return
            {
                break;
            }
            if !matches!(instruction.mnemonic(), Mnemonic::Add | Mnemonic::Cmp)
                || !matches!(
                    instruction.op0_register(),
                    Register::RSP
                        | Register::RBX
                        | Register::R12
                        | Register::R13
                        | Register::R14
                        | Register::R15
                )
                || !instruction.is_ip_rel_memory_operand()
            {
                continue;
            }
            let referenced_table_address = instruction.ip_rel_memory_address();
            if referenced_table_address == sysent {
                continue;
            }
            let mut text = String::new();
            formatter.format(&instruction, &mut text);
            candidates.push(MacosSyscallShadowCandidate {
                dispatch_function: name.to_string(),
                dispatch_function_address: function_address,
                instruction_address: instruction.ip(),
                referenced_table_address,
                expected_sysent_address: sysent,
                instruction: text,
            });
        }
    }
    let status =
        if checked_functions == 0 || !diagnostics.is_empty() || process_scan.status != "complete" {
            "incomplete"
        } else if candidates.is_empty() {
            "complete"
        } else {
            "candidate_found"
        };
    let mut limitations = process_scan.limitations;
    limitations.push("This reproduces the Volatility 2 x86_64 RIP-relative ADD/CMP check in the supported dispatch functions. A differing table reference is a candidate and does not prove the table is active or malicious; 32-bit decoding and image comparison remain pending.".into());
    Ok(MacosCheckSyscallShadowResult {
        extractor: "macos_check_syscall_shadow",
        status,
        kernel_banner: process_scan.kernel_banner,
        symbol_source: Some(symbol_source.to_string()),
        kaslr_slide: Some(slide),
        candidates,
        diagnostics,
        completed_checks: vec![
            "validated the exact-banner ISF, kernel version fields, KASLR slide, and BootPML4"
                .into(),
            format!(
                "disassembled {checked_functions} available syscall dispatch functions up to their thread-exception-return call"
            ),
            "compared RIP-relative ADD/CMP table references with the slid sysent symbol".into(),
        ],
        limitations,
    })
}

fn symbol_address(isf: &Value, name: &str, slide: u64) -> Result<u64> {
    optional_symbol_address(isf, name, slide)
        .with_context(|| format!("matched ISF has no usable {name} symbol"))
}

fn optional_symbol_address(isf: &Value, name: &str, slide: u64) -> Option<u64> {
    isf.pointer(&format!("/symbols/{name}/address"))
        .and_then(Value::as_u64)
        .and_then(|address| address.checked_add(slide))
}

fn blocked_result(
    scan: crate::macos_processes::MacosProcessResult,
) -> MacosCheckSyscallShadowResult {
    MacosCheckSyscallShadowResult {
        extractor: "macos_check_syscall_shadow",
        status: scan.status,
        kernel_banner: scan.kernel_banner,
        symbol_source: scan.symbol_source,
        kaslr_slide: scan.kaslr_slide,
        candidates: Vec::new(),
        diagnostics: scan.limitations.clone(),
        completed_checks: Vec::new(),
        limitations: scan.limitations,
    }
}
