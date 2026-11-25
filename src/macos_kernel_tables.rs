use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashMap;
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_processes::{load_isf, read_virtual_bytes, scan_macos_processes};

const MAX_ENTRIES_PER_TABLE: usize = 65_536;
const MAX_TOTAL_ENTRIES: usize = 100_000;
const MAX_ENTRY_SIZE: usize = 4096;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct MacosKernelTableEntry {
    pub table_name: String,
    pub table_virtual_address: u64,
    pub index: usize,
    pub handler_address: u64,
    pub handler_symbol: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosKernelTablesResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub kaslr_slide: Option<u64>,
    pub kernel_page_table_root: Option<u64>,
    pub symbol_source: Option<String>,
    pub syscall_table_address: Option<u64>,
    pub syscall_slot_count: usize,
    pub mach_trap_table_address: Option<u64>,
    pub mach_trap_slot_count: usize,
    pub handlers: Vec<MacosKernelTableEntry>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Enumerate the profile-described XNU syscall and Mach trap tables.
pub fn scan_macos_kernel_tables(
    image: &MemoryImage,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosKernelTablesResult> {
    let max_results = max_results.clamp(1, MAX_TOTAL_ENTRIES);
    let process_scan = scan_macos_processes(image, 100_000, symbols_path)?;
    let (Some(symbol_source), Some(kernel_root), Some(slide)) = (
        process_scan.symbol_source.as_deref(),
        process_scan.kernel_page_table_root,
        process_scan.kaslr_slide,
    ) else {
        return Ok(blocked_result(
            process_scan.kernel_banner,
            process_scan.kaslr_slide,
            process_scan.kernel_page_table_root,
            process_scan.symbol_source,
            max_results,
            process_scan.limitations.join("; "),
        ));
    };
    let isf = load_isf(Path::new(symbol_source))?;
    let pointer_size = isf
        .pointer("/base_types/pointer/size")
        .and_then(Value::as_u64)
        .context("ISF does not define the macOS pointer width")?;
    if pointer_size != 8 {
        anyhow::bail!("macOS kernel table extraction currently requires 64-bit pointers");
    }
    let symbols = exact_symbol_names(&isf, slide);
    let mut handlers = Vec::new();
    let mut diagnostics = Vec::new();
    let mut syscall_table_address = None;
    let mut mach_trap_table_address = None;
    let mut syscall_slot_count = 0;
    let mut mach_trap_slot_count = 0;
    let mut truncated = process_scan.status != "complete";

    for (symbol, field_name, table_name) in [
        ("sysent", "sy_call", "SysCall"),
        ("mach_trap_table", "mach_trap_function", "TrapTable"),
    ] {
        if handlers.len() >= max_results {
            truncated = true;
            break;
        }
        let Some(symbol_info) = isf.pointer(&format!("/symbols/{symbol}")) else {
            diagnostics.push(format!("matched ISF does not contain {symbol}"));
            continue;
        };
        let Some(table_address) = symbol_info
            .get("address")
            .and_then(Value::as_u64)
            .and_then(|address| address.checked_add(slide))
        else {
            diagnostics.push(format!("ISF symbol {symbol} has an invalid slid address"));
            continue;
        };
        let Some(count) = symbol_info
            .pointer("/type/count")
            .and_then(Value::as_u64)
            .and_then(|count| usize::try_from(count).ok())
            .filter(|count| (1..=MAX_ENTRIES_PER_TABLE).contains(count))
        else {
            diagnostics.push(format!(
                "ISF symbol {symbol} is not a bounded fixed-size array"
            ));
            continue;
        };
        match symbol {
            "sysent" => {
                syscall_table_address = Some(table_address);
                syscall_slot_count = count;
            }
            "mach_trap_table" => {
                mach_trap_table_address = Some(table_address);
                mach_trap_slot_count = count;
            }
            _ => unreachable!(),
        }
        let Some(structure_name) = symbol_info
            .pointer("/type/subtype/name")
            .and_then(Value::as_str)
        else {
            diagnostics.push(format!("ISF array {symbol} has no structure element type"));
            continue;
        };
        let Some(structure) = isf.pointer(&format!("/user_types/{structure_name}")) else {
            diagnostics.push(format!(
                "ISF array {symbol} element {structure_name} is undefined"
            ));
            continue;
        };
        let Some(entry_size) = structure
            .get("size")
            .and_then(Value::as_u64)
            .and_then(|size| usize::try_from(size).ok())
            .filter(|size| (8..=MAX_ENTRY_SIZE).contains(size))
        else {
            diagnostics.push(format!("ISF array {symbol} element size is invalid"));
            continue;
        };
        if count
            .checked_mul(entry_size)
            .is_none_or(|size| size > 64 * 1024 * 1024)
        {
            diagnostics.push(format!(
                "ISF array {symbol} exceeds the 64 MiB safety bound"
            ));
            continue;
        }
        let Some(handler_offset) = structure
            .pointer(&format!("/fields/{field_name}/offset"))
            .and_then(Value::as_u64)
            .and_then(|offset| usize::try_from(offset).ok())
        else {
            diagnostics.push(format!("ISF element {structure_name} lacks {field_name}"));
            continue;
        };
        if handler_offset
            .checked_add(8)
            .is_none_or(|end| end > entry_size)
        {
            diagnostics.push(format!(
                "ISF {structure_name}.{field_name} exceeds its element"
            ));
            continue;
        }
        for index in 0..count {
            if handlers.len() >= max_results {
                truncated = true;
                break;
            }
            let Some(entry_address) = index
                .checked_mul(entry_size)
                .and_then(|offset| u64::try_from(offset).ok())
                .and_then(|offset| table_address.checked_add(offset))
            else {
                diagnostics.push(format!("{symbol}[{index}] address overflows"));
                break;
            };
            let entry = match read_virtual_bytes(image, kernel_root, entry_address, entry_size) {
                Ok(entry) => entry,
                Err(error) => {
                    diagnostics.push(format!("unreadable {symbol}[{index}]: {error:#}"));
                    continue;
                }
            };
            let Some(handler) = entry
                .get(handler_offset..handler_offset + 8)
                .map(|bytes| u64::from_le_bytes(bytes.try_into().expect("8-byte slice")))
            else {
                diagnostics.push(format!("{symbol}[{index}] handler field is truncated"));
                continue;
            };
            if handler == 0 {
                continue;
            }
            handlers.push(MacosKernelTableEntry {
                table_name: table_name.to_string(),
                table_virtual_address: table_address,
                index,
                handler_address: handler,
                handler_symbol: symbols.get(&handler).cloned(),
            });
        }
    }
    let status = if truncated || !diagnostics.is_empty() {
        "incomplete"
    } else if handlers.is_empty() {
        "not_found"
    } else {
        "found"
    };
    Ok(MacosKernelTablesResult {
        extractor: "macos_kernel_tables",
        status,
        kernel_banner: process_scan.kernel_banner,
        kaslr_slide: Some(slide),
        kernel_page_table_root: Some(kernel_root),
        symbol_source: Some(symbol_source.to_string()),
        syscall_table_address,
        syscall_slot_count,
        mach_trap_table_address,
        mach_trap_slot_count,
        handlers,
        result_limit: max_results,
        truncated,
        diagnostics,
        limitations: vec![
            "Walks ISF-described sysent.sy_call and mach_trap_table.mach_trap_function arrays and reports every non-null handler; exact kernel ISF symbol matches are named.",
            "Requires exact-banner macOS symbols and captured x86_64 kernel page tables. The initial profile path covers Mavericks 10.9.3 x64; additional releases and image comparison remain pending.",
            "Handlers in kexts are not attributed to module/symbol ranges, and non-exact kernel symbol matches remain unnamed. A reported address is not by itself evidence of a hook.",
        ],
    })
}

fn exact_symbol_names(isf: &Value, slide: u64) -> HashMap<u64, String> {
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

fn blocked_result(
    banner: Option<String>,
    slide: Option<u64>,
    kernel_root: Option<u64>,
    symbol_source: Option<String>,
    max_results: usize,
    diagnostic: String,
) -> MacosKernelTablesResult {
    MacosKernelTablesResult {
        extractor: "macos_kernel_tables",
        status: "blocked",
        kernel_banner: banner,
        kaslr_slide: slide,
        kernel_page_table_root: kernel_root,
        symbol_source,
        syscall_table_address: None,
        syscall_slot_count: 0,
        mach_trap_table_address: None,
        mach_trap_slot_count: 0,
        handlers: Vec::new(),
        result_limit: max_results,
        truncated: false,
        diagnostics: vec![diagnostic],
        limitations: vec![
            "Requires exact-banner macOS symbols and captured x86_64 kernel page tables.",
            "The initial profile path covers Mavericks 10.9.3 x64; additional releases and image comparison remain pending.",
        ],
    }
}
