use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_lsmod::scan_macos_lsmod_with_process_scan;
use crate::macos_processes::{
    MacosProcessResult, load_isf, read_virtual_bytes, read_virtual_u64, scan_macos_processes,
};

const MAX_FILTERS_PER_FAMILY: usize = 4096;
const MAX_CALLBACKS: usize = MAX_FILTERS_PER_FAMILY * 2 * 3;

#[derive(Clone, Debug, Serialize)]
pub struct MacosIpFilterCallback {
    pub family: String,
    pub filter_name: String,
    pub operation: String,
    pub address: u64,
    pub kernel_symbol: Option<String>,
    pub kext_name: Option<String>,
    pub status: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosIpFiltersResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub symbol_source: Option<String>,
    pub callbacks: Vec<MacosIpFilterCallback>,
    pub filter_count: usize,
    pub callback_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Recover IPv4 and IPv6 filter records and classify their non-null callbacks.
pub fn scan_macos_ip_filters(
    image: &MemoryImage,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosIpFiltersResult> {
    let process_scan = scan_macos_processes(image, 100_000, symbols_path)?;
    scan_macos_ip_filters_with_process_scan(image, &process_scan, max_results)
}

fn scan_macos_ip_filters_with_process_scan(
    image: &MemoryImage,
    process_scan: &MacosProcessResult,
    max_results: usize,
) -> Result<MacosIpFiltersResult> {
    let max_results = max_results.clamp(1, MAX_CALLBACKS);
    let (Some(source), Some(root), Some(slide)) = (
        process_scan.symbol_source.as_deref(),
        process_scan.kernel_page_table_root,
        process_scan.kaslr_slide,
    ) else {
        return Ok(blocked(process_scan, max_results));
    };
    let isf = load_isf(Path::new(source))?;
    let symbols = exact_symbols(&isf, slide);
    let modules = scan_macos_lsmod_with_process_scan(image, process_scan, 16_384)?.modules;
    let list_fields = fields(&isf, "ipfilter_list")?;
    let first_offset = field_offset(list_fields, "tqh_first")?;
    let entry_type = subtype_name(list_fields, "tqh_first")?;
    let entry_fields = fields(&isf, &entry_type)?;
    let link_offset = field_offset(entry_fields, "ipf_link")?;
    let link_type = aggregate_name(entry_fields, "ipf_link")?;
    let link_fields = fields(&isf, &link_type)?;
    let next_offset = field_offset(link_fields, "tqe_next")?;
    let filter_offset = field_offset(entry_fields, "ipf_filter")?;
    let filter_type = aggregate_name(entry_fields, "ipf_filter")?;
    let filter_fields = fields(&isf, &filter_type)?;
    let name_offset = field_offset(filter_fields, "name")?;
    if pointer_width(&isf, filter_fields, "name")? != 8 {
        anyhow::bail!("macOS IP filter scanner currently requires 64-bit pointers");
    }
    let callbacks: Vec<(&str, usize)> = ["ipf_input", "ipf_output", "ipf_detach"]
        .iter()
        .map(|name| Ok((*name, field_offset(filter_fields, name)?)))
        .collect::<Result<_>>()?;
    let mut rows = Vec::new();
    let mut diagnostics = Vec::new();
    let mut filter_count = 0usize;
    let mut truncated = process_scan.status != "complete";
    for family in ["ipv4", "ipv6"] {
        let Some(list_symbol) = isf.pointer(&format!("/symbols/{family}_filters")) else {
            diagnostics.push(format!("ISF does not describe {family}_filters"));
            continue;
        };
        let Some(head) = list_symbol
            .get("address")
            .and_then(Value::as_u64)
            .and_then(|v| v.checked_add(slide))
        else {
            diagnostics.push(format!("{family}_filters has an invalid slid address"));
            continue;
        };
        let mut current = match read_virtual_u64(image, root, head + first_offset as u64) {
            Ok(value) => value,
            Err(error) => {
                diagnostics.push(format!("cannot read {family} filter head: {error:#}"));
                continue;
            }
        };
        let mut seen = HashSet::new();
        while current != 0 {
            if !is_kernel_pointer(current) {
                diagnostics.push(format!(
                    "{family} filter list contains invalid pointer 0x{current:x}"
                ));
                break;
            }
            if !seen.insert(current) {
                diagnostics.push(format!("{family} filter list cycle repeated 0x{current:x}"));
                break;
            }
            if seen.len() > MAX_FILTERS_PER_FAMILY {
                truncated = true;
                diagnostics.push(format!("{family} filter list exceeded its safety bound"));
                break;
            }
            filter_count += 1;
            let filter = current + filter_offset as u64;
            let name_ptr = read_virtual_u64(image, root, filter + name_offset as u64)?;
            let name = read_cstring(image, root, name_ptr, 128)
                .unwrap_or_else(|_| format!("<unreadable@0x{name_ptr:x}>"));
            for (operation, offset) in &callbacks {
                let address = read_virtual_u64(image, root, filter + *offset as u64)?;
                if address == 0 {
                    continue;
                }
                if rows.len() >= max_results {
                    truncated = true;
                    continue;
                }
                let kernel_symbol = symbols.get(&address).cloned();
                let kext_name = modules
                    .iter()
                    .find(|module| {
                        module.module_address.is_some_and(|start| {
                            module.size > 0
                                && address >= start
                                && address < start.saturating_add(module.size)
                        })
                    })
                    .map(|module| module.name.clone());
                rows.push(MacosIpFilterCallback {
                    family: family.to_owned(),
                    filter_name: name.clone(),
                    operation: (*operation).to_owned(),
                    address,
                    status: if kernel_symbol.is_some() || kext_name.is_some() {
                        "OK"
                    } else {
                        "UNKNOWN"
                    },
                    kernel_symbol,
                    kext_name,
                });
            }
            current = match read_virtual_u64(
                image,
                root,
                current + link_offset as u64 + next_offset as u64,
            ) {
                Ok(value) => value,
                Err(error) => {
                    diagnostics.push(format!("cannot read {family} filter next link: {error:#}"));
                    break;
                }
            };
        }
    }
    let status = if truncated || !diagnostics.is_empty() {
        "incomplete"
    } else if rows.is_empty() {
        "not_found"
    } else {
        "found"
    };
    Ok(MacosIpFiltersResult {
        extractor: "macos_ip_filters",
        status,
        kernel_banner: process_scan.kernel_banner.clone(),
        symbol_source: Some(source.to_owned()),
        filter_count,
        callback_count: rows.len(),
        callbacks: rows,
        result_limit: max_results,
        truncated,
        diagnostics,
        limitations: vec![
            "Walks the ISF-described IPv4 and IPv6 ipfilter queues and reports non-null input, output, and detach callbacks. Exact kernel symbols and linked kext address ranges are used for attribution.",
            "The initial profile path covers Mavericks 10.9.3 x64; other layouts and image comparison remain pending. UNKNOWN means no exact kernel symbol or linked kext range matched, not proof of a malicious hook.",
        ],
    })
}

fn blocked(process: &MacosProcessResult, max_results: usize) -> MacosIpFiltersResult {
    MacosIpFiltersResult {
        extractor: "macos_ip_filters",
        status: process.status,
        kernel_banner: process.kernel_banner.clone(),
        symbol_source: process.symbol_source.clone(),
        callbacks: Vec::new(),
        filter_count: 0,
        callback_count: 0,
        result_limit: max_results,
        truncated: process.status != "complete",
        diagnostics: process.limitations.clone(),
        limitations: vec![
            "Requires exact-banner macOS symbols and captured x86_64 kernel page tables.",
        ],
    }
}

fn fields<'a>(isf: &'a Value, name: &str) -> Result<&'a Value> {
    isf.pointer(&format!("/user_types/{name}/fields"))
        .with_context(|| format!("ISF does not describe {name}"))
}
fn field_offset(fields: &Value, name: &str) -> Result<usize> {
    fields
        .pointer(&format!("/{name}/offset"))
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .with_context(|| format!("ISF does not provide {name} offset"))
}
fn subtype_name(fields: &Value, name: &str) -> Result<String> {
    fields
        .pointer(&format!("/{name}/type/subtype/name"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .with_context(|| format!("ISF {name} has no pointer subtype"))
}
fn aggregate_name(fields: &Value, name: &str) -> Result<String> {
    fields
        .pointer(&format!("/{name}/type/name"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .with_context(|| format!("ISF {name} has no aggregate type"))
}
fn pointer_width(isf: &Value, fields: &Value, name: &str) -> Result<usize> {
    let _ = fields.get(name).context("ISF pointer field is absent")?;
    isf.pointer("/base_types/pointer/size")
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .context("ISF pointer width is missing")
}
fn read_cstring(image: &MemoryImage, root: u64, address: u64, max: usize) -> Result<String> {
    if !is_kernel_pointer(address) {
        anyhow::bail!("invalid kernel string pointer");
    }
    let bytes = read_virtual_bytes(image, root, address, max)?;
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    Ok(String::from_utf8_lossy(&bytes[..end]).trim().to_owned())
}
fn exact_symbols(isf: &Value, slide: u64) -> HashMap<u64, String> {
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
fn is_kernel_pointer(address: u64) -> bool {
    address >= 0xffff_ff80_0000_0000 && address % 8 == 0
}
