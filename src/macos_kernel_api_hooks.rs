use anyhow::Result;
use iced_x86::{Decoder, DecoderOptions, FlowControl, Mnemonic, OpKind};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashMap;
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_kernel_tables::scan_macos_kernel_tables;
use crate::macos_processes::{load_isf, read_virtual_bytes};

const MAX_HANDLERS: usize = 100_000;
const PROLOGUE_BYTES: usize = 32;

#[derive(Clone, Debug, Serialize)]
pub struct MacosKernelApiHook {
    pub table_name: String,
    pub index: usize,
    pub function_address: u64,
    pub function_symbol: Option<String>,
    pub instruction_address: u64,
    pub redirect_type: String,
    pub target_address: u64,
    pub target_symbol: Option<String>,
    pub status: &'static str,
    pub diagnostic: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosKernelApiHooksResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub symbol_source: Option<String>,
    pub handler_count: usize,
    pub functions_scanned: usize,
    pub hooks_found: usize,
    pub entries: Vec<MacosKernelApiHook>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

/// Check XNU syscall and Mach trap entrypoints for early direct redirects.
/// Unknown targets are reported as leads because legitimate kexts and local
/// branch targets cannot be distinguished from hooks using the kernel ISF alone.
pub fn scan_macos_kernel_api_hooks(
    image: &MemoryImage,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosKernelApiHooksResult> {
    let max_results = max_results.clamp(1, MAX_HANDLERS);
    let tables = scan_macos_kernel_tables(image, MAX_HANDLERS, symbols_path)?;
    let Some(source) = tables.symbol_source.as_deref() else {
        return Ok(blocked(&tables, max_results));
    };
    let Some(root) = tables.kernel_page_table_root else {
        return Ok(blocked(&tables, max_results));
    };
    let Some(slide) = tables.kaslr_slide else {
        return Ok(blocked(&tables, max_results));
    };
    let isf = load_isf(Path::new(source))?;
    let symbols = symbols_by_address(&isf, slide);
    let mut entries = Vec::new();
    let mut diagnostics = tables.diagnostics.clone();
    let mut functions_scanned = 0usize;
    let mut unreadable = 0usize;
    let mut truncated = tables.truncated || tables.handlers.len() > MAX_HANDLERS;

    for handler in tables.handlers.iter().take(MAX_HANDLERS) {
        if entries.len() >= max_results {
            truncated = true;
            break;
        }
        let bytes = match read_virtual_bytes(image, root, handler.handler_address, PROLOGUE_BYTES) {
            Ok(bytes) => bytes,
            Err(error) => {
                unreadable = unreadable.saturating_add(1);
                diagnostics.push(format!(
                    "{}[{}] handler at 0x{:x} is unreadable: {error:#}",
                    handler.table_name, handler.index, handler.handler_address
                ));
                continue;
            }
        };
        functions_scanned = functions_scanned.saturating_add(1);
        if let Some((instruction_address, redirect_type, target_address)) =
            find_early_redirect(&bytes, handler.handler_address)
        {
            let target_symbol = symbols.get(&target_address).cloned();
            if target_symbol.is_none()
                && !is_local_target(target_address, handler.handler_address, bytes.len())
            {
                entries.push(MacosKernelApiHook {
                    table_name: handler.table_name.clone(),
                    index: handler.index,
                    function_address: handler.handler_address,
                    function_symbol: handler.handler_symbol.clone(),
                    instruction_address,
                    redirect_type,
                    target_address,
                    target_symbol,
                    status: "candidate",
                    diagnostic: "early branch target is not an exact kernel ISF symbol; a kext target, local control-flow target, stripped symbol, or hook may explain it".into(),
                });
            }
        }
    }
    if tables.handlers.len() > MAX_HANDLERS {
        truncated = true;
    }
    if unreadable > 0 {
        diagnostics.push(format!(
            "{unreadable} handler prologue(s) could not be read."
        ));
    }
    if truncated {
        diagnostics.push(format!("Kernel API-hook scan reached the {max_results}-candidate or {MAX_HANDLERS}-handler bound."));
    }
    let status = if tables.status == "blocked" {
        "blocked"
    } else if truncated
        || !diagnostics.is_empty()
        || unreadable > 0
        || tables.status == "incomplete"
    {
        "incomplete"
    } else if entries.is_empty() {
        "not_found"
    } else {
        "candidates_found"
    };
    Ok(MacosKernelApiHooksResult {
        extractor: "macos-kernel-api-hooks",
        status,
        kernel_banner: tables.kernel_banner,
        symbol_source: tables.symbol_source,
        handler_count: tables.handlers.len(),
        functions_scanned,
        hooks_found: entries.len(),
        entries,
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks: vec![
            "Profile-described XNU syscall and Mach trap handlers were read through the validated kernel page table and their first four x86_64 instructions were checked for direct branch redirects.".into(),
        ],
        limitations: vec![
            "This covers syscall and Mach trap table handlers only. It does not enumerate all kernel or kext Mach-O function symbols, inspect call references throughout function bodies, or validate trap-table permissions.",
            "A branch to an address without an exact kernel ISF symbol is a review lead, not proof of a hook; legitimate kext calls, local control flow, and stripped or incomplete symbol data can produce candidates.",
            "Requires the exact-banner x86_64 macOS ISF and captured kernel page tables. Other architectures, releases without compatible layouts, and image comparison remain pending.",
        ].into_iter().map(str::to_string).collect(),
    })
}

fn find_early_redirect(bytes: &[u8], address: u64) -> Option<(u64, String, u64)> {
    let mut decoder = Decoder::with_ip(64, bytes, address, DecoderOptions::NONE);
    let mut count = 0;
    while decoder.can_decode() && count < 4 {
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            break;
        }
        count += 1;
        if instruction.flow_control() == FlowControl::UnconditionalBranch
            && matches!(
                instruction.op0_kind(),
                OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
            )
        {
            return Some((
                instruction.ip(),
                "JMP".into(),
                instruction.near_branch_target(),
            ));
        }
        if instruction.flow_control() == FlowControl::Call
            && instruction.mnemonic() == Mnemonic::Call
            && matches!(
                instruction.op0_kind(),
                OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
            )
        {
            return Some((
                instruction.ip(),
                "CALL".into(),
                instruction.near_branch_target(),
            ));
        }
    }
    None
}

fn is_local_target(target: u64, function: u64, length: usize) -> bool {
    function
        .checked_add(length as u64)
        .is_some_and(|end| target >= function && target < end)
}

fn symbols_by_address(isf: &Value, slide: u64) -> HashMap<u64, String> {
    isf.get("symbols")
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(|symbols| symbols.iter())
        .filter_map(|(name, symbol)| {
            symbol
                .get("address")
                .and_then(Value::as_u64)
                .and_then(|address| address.checked_add(slide))
                .map(|address| (address, name.clone()))
        })
        .collect()
}

fn blocked(
    tables: &crate::macos_kernel_tables::MacosKernelTablesResult,
    max_results: usize,
) -> MacosKernelApiHooksResult {
    MacosKernelApiHooksResult {
        extractor: "macos-kernel-api-hooks",
        status: "blocked",
        kernel_banner: tables.kernel_banner.clone(),
        symbol_source: tables.symbol_source.clone(),
        handler_count: 0,
        functions_scanned: 0,
        hooks_found: 0,
        entries: Vec::new(),
        result_limit: max_results,
        truncated: false,
        diagnostics: tables.diagnostics.clone(),
        completed_checks: Vec::new(),
        limitations: tables
            .limitations
            .iter()
            .map(|value| value.to_string())
            .collect(),
    }
}
