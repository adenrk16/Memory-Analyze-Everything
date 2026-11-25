use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashMap;
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_lsmod::scan_macos_lsmod_with_process_scan;
use crate::macos_processes::{
    MacosProcessResult, load_isf, read_virtual_bytes, read_virtual_u64, scan_macos_processes,
};

const MAX_CLASSES: usize = 16_384;
const MAX_VTABLE_ENTRIES: usize = 1024;
const MAX_RESULTS: usize = 100_000;
const MAX_STRING: usize = 4096;
const KERNEL_BASE: u64 = 0xffff_ff80_0000_0000;
const SUPPORTED_BANNER: &str = "Darwin Kernel Version 13.3.0";

#[derive(Clone, Debug, Serialize)]
pub struct MacosKernelClassEntry {
    pub class_name: String,
    pub metaclass_address: u64,
    pub vtable_index: usize,
    pub handler_address: u64,
    pub module: Option<String>,
    pub handler_symbol: Option<String>,
    pub status: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosKernelClassesResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub symbol_source: Option<String>,
    pub class_dictionary_address: Option<u64>,
    pub class_count: usize,
    pub classes: Vec<MacosKernelClassEntry>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

pub fn scan_macos_kernel_classes(
    image: &MemoryImage,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosKernelClassesResult> {
    let limit = max_results.clamp(1, MAX_RESULTS);
    let process_scan = scan_macos_processes(image, 100_000, symbols_path)?;
    let (Some(source), Some(root), Some(slide)) = (
        process_scan.symbol_source.as_deref(),
        process_scan.kernel_page_table_root,
        process_scan.kaslr_slide,
    ) else {
        return Ok(blocked(
            &process_scan,
            limit,
            "Exact-banner macOS symbols and captured kernel page tables are required.",
        ));
    };
    if !process_scan
        .kernel_banner
        .as_deref()
        .is_some_and(|banner| banner.contains(SUPPORTED_BANNER))
    {
        return Ok(blocked(
            &process_scan,
            limit,
            "The recovered OSMetaClass and OSCollection layouts currently support Darwin 13.3.0 (Mavericks 10.9.3) x64.",
        ));
    }
    let isf = load_isf(Path::new(source))?;
    let symbol = isf
        .pointer("/symbols/_ZL15sAllClassesDict/address")
        .or_else(|| isf.pointer("/symbols/sAllClassesDict/address"))
        .and_then(Value::as_u64)
        .context("matched ISF does not contain sAllClassesDict")?;
    let global = symbol
        .checked_add(slide)
        .context("sAllClassesDict address overflows")?;
    let dictionary = read_virtual_u64(image, root, global)?;
    if !kernel_ptr(dictionary) || dictionary % 8 != 0 {
        return Ok(failed(
            &process_scan,
            limit,
            global,
            format!("sAllClassesDict resolved to invalid pointer 0x{dictionary:x}"),
        ));
    }
    let symbols = isf
        .pointer("/symbols")
        .and_then(Value::as_object)
        .context("ISF symbol table is invalid")?
        .iter()
        .filter_map(|(name, value)| {
            value
                .get("address")
                .and_then(Value::as_u64)
                .and_then(|address| address.checked_add(slide))
                .map(|address| (address, name.clone()))
        })
        .collect::<HashMap<_, _>>();
    let modules = scan_macos_lsmod_with_process_scan(image, &process_scan, 16_384)?.modules;
    let mut diagnostics = Vec::new();
    let mut classes = Vec::new();
    let mut class_count = 0usize;
    let mut truncated = process_scan.truncated;
    let entries = match read_dictionary(image, root, dictionary) {
        Ok(entries) => entries,
        Err(error) => {
            return Ok(failed(
                &process_scan,
                limit,
                global,
                format!("sAllClassesDict unreadable: {error:#}"),
            ));
        }
    };
    if entries.len() >= MAX_CLASSES {
        truncated = true;
        diagnostics.push("class dictionary reached the 16,384-entry safety bound".into());
    }
    for (key, meta) in entries {
        class_count += 1;
        if classes.len() >= limit {
            truncated = true;
            break;
        }
        let meta_bytes = match read_virtual_bytes(image, root, meta, 40) {
            Ok(bytes) => bytes,
            Err(error) => {
                diagnostics.push(format!("OSMetaClass at 0x{meta:x} unreadable: {error:#}"));
                continue;
            }
        };
        let metaclass = u64_at(&meta_bytes, 0)?;
        let class_name_ptr = u64_at(&meta_bytes, 24)?;
        let class_name = read_osstring(image, root, class_name_ptr)
            .or_else(|_| read_osstring(image, root, key))
            .unwrap_or_else(|_| format!("<class@0x{meta:x}>"));
        if !kernel_ptr(metaclass) || metaclass % 8 != 0 {
            diagnostics.push(format!(
                "{class_name} has invalid metaclass vtable pointer 0x{metaclass:x}"
            ));
            continue;
        }
        let mut vtable_terminated = false;
        for index in 0..MAX_VTABLE_ENTRIES {
            if classes.len() >= limit {
                truncated = true;
                break;
            }
            let slot = match metaclass.checked_add((index * 8) as u64) {
                Some(address) => address,
                None => {
                    diagnostics.push(format!("{class_name} vtable address overflow"));
                    break;
                }
            };
            let handler = match read_virtual_u64(image, root, slot) {
                Ok(value) => value,
                Err(error) => {
                    diagnostics.push(format!(
                        "{class_name} vtable stopped unreadably at index {index}: {error:#}"
                    ));
                    break;
                }
            };
            if handler == 0 {
                vtable_terminated = true;
                break;
            }
            if !kernel_ptr(handler) {
                diagnostics.push(format!(
                    "{class_name} vtable contains non-kernel pointer 0x{handler:x} at index {index}"
                ));
                break;
            }
            let handler_symbol = symbols.get(&handler).cloned();
            let module = modules
                .iter()
                .find(|module| {
                    module.module_address.is_some_and(|base| {
                        module.size > 0
                            && handler >= base
                            && handler < base.saturating_add(module.size)
                    })
                })
                .map(|module| module.name.clone());
            let known = handler_symbol.is_some() || module.is_some();
            classes.push(MacosKernelClassEntry {
                class_name: class_name.clone(),
                metaclass_address: metaclass,
                vtable_index: index,
                handler_address: handler,
                module,
                handler_symbol,
                status: if known { "OK" } else { "UNKNOWN" },
            });
        }
        if !vtable_terminated && !truncated {
            diagnostics.push(format!(
                "{class_name} vtable did not terminate within {MAX_VTABLE_ENTRIES} entries"
            ));
        }
        if truncated {
            break;
        }
    }
    let incomplete = truncated || !diagnostics.is_empty() || process_scan.status != "complete";
    Ok(MacosKernelClassesResult {
        extractor: "macos_kernel_classes",
        status: if incomplete {
            "incomplete"
        } else if classes.is_empty() {
            "not_found"
        } else {
            "found"
        },
        kernel_banner: process_scan.kernel_banner,
        symbol_source: Some(source.to_owned()),
        class_dictionary_address: Some(dictionary),
        class_count,
        classes,
        result_limit: limit,
        truncated,
        diagnostics,
        limitations: vec![
            "Uses OSMetaClass and OSCollection class offsets from the Volatility 2 Mavericks 10.9.3 x64 profile because these C++ class layouts are absent from the local ISF.",
            "Each metaclass table is limited to 1,024 pointers and must terminate at a null entry; exact kernel symbol and linked kext attribution is partial.",
            "Other macOS releases and image comparison remain pending; UNKNOWN entries are unresolved pointers, not proof of hooking.",
        ],
    })
}

fn read_dictionary(image: &MemoryImage, root: u64, object: u64) -> Result<Vec<(u64, u64)>> {
    if !kernel_ptr(object) || object % 8 != 0 {
        anyhow::bail!("invalid OSDictionary pointer 0x{object:x}")
    };
    let bytes = read_virtual_bytes(image, root, object, 56)?;
    let entries = u64_at(&bytes, 24)?;
    let count = u32_at(&bytes, 32)? as usize;
    let capacity = u32_at(&bytes, 36)? as usize;
    if count > capacity || capacity > MAX_CLASSES || (count > 0 && !kernel_ptr(entries)) {
        anyhow::bail!("invalid OSDictionary bounds ({count}/{capacity})")
    };
    let mut result = Vec::with_capacity(count);
    for index in 0..count {
        let address = entries
            .checked_add((index * 16) as u64)
            .context("dictionary entry address overflow")?;
        let entry = read_virtual_bytes(image, root, address, 16)?;
        let key = u64_at(&entry, 0)?;
        let value = u64_at(&entry, 8)?;
        if kernel_ptr(key) && kernel_ptr(value) {
            result.push((key, value));
        }
    }
    Ok(result)
}
fn read_osstring(image: &MemoryImage, root: u64, object: u64) -> Result<String> {
    if !kernel_ptr(object) || object % 8 != 0 {
        anyhow::bail!("invalid OSString pointer")
    };
    let bytes = read_virtual_bytes(image, root, object, 32)?;
    let length = (u32_at(&bytes, 16)? as usize).min(MAX_STRING);
    let string = u64_at(&bytes, 24)?;
    if length == 0 || !kernel_ptr(string) {
        anyhow::bail!("invalid OSString fields")
    };
    let bytes = read_virtual_bytes(image, root, string, length)?;
    let end = bytes.iter().position(|v| *v == 0).unwrap_or(bytes.len());
    Ok(String::from_utf8_lossy(&bytes[..end]).into_owned())
}
fn u32_at(bytes: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        bytes
            .get(offset..offset + 4)
            .context("truncated u32")?
            .try_into()?,
    ))
}
fn u64_at(bytes: &[u8], offset: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(
        bytes
            .get(offset..offset + 8)
            .context("truncated u64")?
            .try_into()?,
    ))
}
fn kernel_ptr(value: u64) -> bool {
    value >= KERNEL_BASE || value >= 0x0000_00ff_8000_0000
}
fn blocked(scan: &MacosProcessResult, limit: usize, diagnostic: &str) -> MacosKernelClassesResult {
    MacosKernelClassesResult {
        extractor: "macos_kernel_classes",
        status: "blocked",
        kernel_banner: scan.kernel_banner.clone(),
        symbol_source: scan.symbol_source.clone(),
        class_dictionary_address: None,
        class_count: 0,
        classes: Vec::new(),
        result_limit: limit,
        truncated: false,
        diagnostics: vec![diagnostic.into()],
        limitations: vec!["Only the Mavericks 10.9.3 x64 class layout is currently supported."],
    }
}
fn failed(
    scan: &MacosProcessResult,
    limit: usize,
    global: u64,
    diagnostic: String,
) -> MacosKernelClassesResult {
    let mut result = blocked(scan, limit, "Class dictionary traversal failed.");
    result.status = "incomplete";
    result.class_dictionary_address = Some(global);
    result.diagnostics = vec![diagnostic];
    result
}
