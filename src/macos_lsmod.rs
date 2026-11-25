use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::Value;
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_processes::{
    MacosProcessResult, load_isf, read_virtual_bytes, read_virtual_u64, scan_macos_processes,
};

const MAX_MODULES: usize = 16_384;
const MAX_STRUCTURE_SIZE: usize = 4096;
const MAX_NAME_LENGTH: usize = 256;
const KERNEL_BASE: u64 = 0xffff_ff80_0000_0000;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct MacosKernelModule {
    /// Address of the in-memory kmod_info record (Volatility's Offset column).
    pub kernel_virtual_address: u64,
    pub name: String,
    pub size: u64,
    pub module_address: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosLsmodResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub kaslr_slide: Option<u64>,
    pub kernel_page_table_root: Option<u64>,
    pub symbol_source: Option<String>,
    pub list_status: &'static str,
    pub modules: Vec<MacosKernelModule>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

pub fn scan_macos_lsmod(
    image: &MemoryImage,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosLsmodResult> {
    let process_scan = scan_macos_processes(image, 100_000, symbols_path)?;
    scan_macos_lsmod_with_process_scan(image, &process_scan, max_results)
}

pub(crate) fn scan_macos_lsmod_with_process_scan(
    image: &MemoryImage,
    process_scan: &MacosProcessResult,
    max_results: usize,
) -> Result<MacosLsmodResult> {
    let max_results = max_results.clamp(1, MAX_MODULES);
    let (Some(symbol_source), Some(kernel_root), Some(slide)) = (
        process_scan.symbol_source.as_deref(),
        process_scan.kernel_page_table_root,
        process_scan.kaslr_slide,
    ) else {
        return Ok(blocked_result(
            process_scan.kernel_banner.clone(),
            process_scan.kaslr_slide,
            process_scan.kernel_page_table_root,
            process_scan.symbol_source.clone(),
            max_results,
            process_scan.status,
            process_scan.limitations.join("; "),
        ));
    };
    let isf = load_isf(Path::new(symbol_source))?;
    let symbol = isf
        .pointer("/symbols/kmod")
        .context("matched ISF has no kmod symbol")?;
    let kmod_symbol_rva = symbol
        .pointer("/address")
        .and_then(Value::as_u64)
        .context("ISF kmod symbol has no address")?;
    let kmod_global = kmod_symbol_rva
        .checked_add(slide)
        .context("slid kmod symbol address overflows")?;
    let first_module = read_virtual_u64(image, kernel_root, kmod_global)?;
    let structure_name = symbol
        .pointer("/type/subtype/name")
        .and_then(Value::as_str)
        .context("ISF kmod symbol does not identify its structure type")?;
    let type_info = isf
        .pointer(&format!("/user_types/{structure_name}"))
        .with_context(|| format!("ISF does not describe {structure_name}"))?;
    let structure_size = type_info
        .get("size")
        .and_then(Value::as_u64)
        .and_then(|size| usize::try_from(size).ok())
        .filter(|size| (8..=MAX_STRUCTURE_SIZE).contains(size))
        .context("ISF kmod_info structure size is invalid")?;
    let next_offset = field_offset(type_info, "next")?;
    let name_offset = field_offset(type_info, "name")?;
    let size_offset = field_offset(type_info, "size")?;
    let module_address_offset = field_offset(type_info, "address")?;
    let pointer_size = isf
        .pointer("/base_types/pointer/size")
        .and_then(Value::as_u64)
        .and_then(|size| usize::try_from(size).ok())
        .context("ISF does not define pointer width")?;
    if pointer_size != 8 {
        bail!("macOS kmod walk currently requires 64-bit pointers");
    }
    let size_width = field_width(&isf, type_info, "size")?;
    let address_width = field_width(&isf, type_info, "address")?;
    let name_length = array_length(type_info, "name")?.min(MAX_NAME_LENGTH);
    if name_length == 0
        || next_offset
            .checked_add(8)
            .is_none_or(|end| end > structure_size)
        || size_offset
            .checked_add(size_width)
            .is_none_or(|end| end > structure_size)
        || module_address_offset
            .checked_add(address_width)
            .is_none_or(|end| end > structure_size)
        || name_offset
            .checked_add(name_length)
            .is_none_or(|end| end > structure_size)
    {
        bail!("ISF kmod_info field extents exceed the declared structure size");
    }

    let mut modules = Vec::new();
    let mut diagnostics = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut current = first_module;
    let mut truncated = process_scan.status != "complete";
    while current != 0 {
        if !is_kernel_pointer(current) || current % 8 != 0 {
            diagnostics.push(format!(
                "kmod list contains an invalid pointer 0x{current:x}"
            ));
            break;
        }
        if !seen.insert(current) {
            diagnostics.push(format!("kmod list cycle repeated 0x{current:x}"));
            break;
        }
        if modules.len() >= max_results {
            truncated = true;
            break;
        }
        if seen.len() > MAX_MODULES {
            diagnostics.push("kmod list exceeded the 16,384 module safety bound".to_string());
            truncated = true;
            break;
        }
        let structure = match read_virtual_bytes(image, kernel_root, current, structure_size) {
            Ok(bytes) => bytes,
            Err(error) => {
                diagnostics.push(format!("unreadable kmod_info at 0x{current:x}: {error:#}"));
                break;
            }
        };
        let name_bytes = structure
            .get(name_offset..name_offset + name_length)
            .context("ISF kmod name field is truncated")?;
        let name_end = name_bytes
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(name_bytes.len());
        let name = String::from_utf8_lossy(&name_bytes[..name_end])
            .trim()
            .to_string();
        if name.is_empty() {
            diagnostics.push(format!("kmod_info at 0x{current:x} has an empty name"));
            break;
        }
        let size = read_integer(&structure, size_offset, size_width)?;
        let module_address = read_integer(&structure, module_address_offset, address_width)?;
        let next = read_integer(&structure, next_offset, pointer_size)?;
        if size > 0x4000_0000 {
            diagnostics.push(format!(
                "kmod_info at 0x{current:x} has implausible size 0x{size:x}"
            ));
            break;
        }
        modules.push(MacosKernelModule {
            kernel_virtual_address: current,
            name,
            size,
            module_address: (module_address != 0).then_some(module_address),
        });
        current = next;
    }
    let status = if truncated || !diagnostics.is_empty() {
        "incomplete"
    } else if modules.is_empty() {
        "not_found"
    } else {
        "found"
    };
    Ok(MacosLsmodResult {
        extractor: "macos_lsmod",
        status,
        kernel_banner: process_scan.kernel_banner.clone(),
        kaslr_slide: Some(slide),
        kernel_page_table_root: Some(kernel_root),
        symbol_source: Some(symbol_source.to_string()),
        list_status: if diagnostics.is_empty() && !truncated {
            "complete"
        } else {
            "incomplete"
        },
        modules,
        result_limit: max_results,
        truncated,
        diagnostics,
        limitations: vec![
            "Walks the ISF-described kmod_info singly linked list and reports the record address, name, size, and module load address when present.",
            "Requires exact-banner macOS symbols and captured x86_64 kernel page tables. The available local corpus profile is Mavericks 10.9.3 x64; additional releases and image comparison remain pending.",
            "The list reflects linked kmod records only; it does not detect unlinked or partially unloaded kernel extensions.",
        ],
    })
}

fn field_offset(type_info: &Value, name: &str) -> Result<usize> {
    type_info
        .pointer(&format!("/fields/{name}/offset"))
        .and_then(Value::as_u64)
        .and_then(|offset| usize::try_from(offset).ok())
        .with_context(|| format!("ISF does not provide kmod_info.{name} offset"))
}

fn field_type<'a>(type_info: &'a Value, name: &str) -> Result<&'a Value> {
    type_info
        .pointer(&format!("/fields/{name}/type"))
        .with_context(|| format!("ISF does not provide kmod_info.{name} type"))
}

fn field_width(isf: &Value, type_info: &Value, name: &str) -> Result<usize> {
    let field = field_type(type_info, name)?;
    let kind = field
        .get("kind")
        .and_then(Value::as_str)
        .context("ISF field kind is unavailable")?;
    let type_name = if kind == "pointer" {
        "pointer"
    } else {
        field
            .get("name")
            .and_then(Value::as_str)
            .with_context(|| format!("ISF {name} base type name is unavailable"))?
    };
    isf.pointer(&format!("/base_types/{type_name}/size"))
        .and_then(Value::as_u64)
        .and_then(|size| usize::try_from(size).ok())
        .filter(|size| (1..=8).contains(size))
        .with_context(|| format!("ISF {name} field width is invalid"))
}

fn array_length(type_info: &Value, name: &str) -> Result<usize> {
    field_type(type_info, name)?
        .get("count")
        .and_then(Value::as_u64)
        .and_then(|count| usize::try_from(count).ok())
        .filter(|count| *count > 0)
        .with_context(|| format!("ISF {name} field is not a fixed-size array"))
}

fn read_integer(bytes: &[u8], offset: usize, width: usize) -> Result<u64> {
    let bytes = bytes
        .get(offset..offset + width)
        .context("kmod_info integer field is truncated")?;
    let mut value = [0u8; 8];
    value[..width].copy_from_slice(bytes);
    Ok(u64::from_le_bytes(value))
}

fn is_kernel_pointer(address: u64) -> bool {
    address >= KERNEL_BASE || address >= 0x0000_00ff_8000_0000
}

fn blocked_result(
    banner: Option<String>,
    slide: Option<u64>,
    kernel_root: Option<u64>,
    symbol_source: Option<String>,
    max_results: usize,
    process_status: &'static str,
    diagnostic: String,
) -> MacosLsmodResult {
    MacosLsmodResult {
        extractor: "macos_lsmod",
        status: "blocked",
        kernel_banner: banner,
        kaslr_slide: slide,
        kernel_page_table_root: kernel_root,
        symbol_source,
        list_status: process_status,
        modules: Vec::new(),
        result_limit: max_results,
        truncated: false,
        diagnostics: vec![diagnostic],
        limitations: vec![
            "Requires exact-banner macOS symbols and captured x86_64 kernel page tables.",
            "The available local corpus profile is Mavericks 10.9.3 x64; additional releases and image comparison remain pending.",
        ],
    }
}
