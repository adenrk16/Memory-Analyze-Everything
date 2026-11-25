use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashSet;
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_processes::{
    load_isf, read_virtual_bytes, read_virtual_u64, scan_macos_processes,
};
use crate::macos_routes::{MacosRoute, derive_layout, read_route};

const MAX_ENTRIES: usize = 100_000;
const MAX_STRUCTURE_SIZE: usize = 16 * 1024;
const KERNEL_BASE: u64 = 0xffff_ff80_0000_0000;

#[derive(Clone, Debug, Serialize)]
pub struct MacosArpEntry {
    pub llinfo_address: u64,
    pub route: MacosRoute,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosArpResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub symbol_source: Option<String>,
    pub entry_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub entries: Vec<MacosArpEntry>,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Walk XNU's llinfo_arp list and resolve each neighbor's route record.
pub fn scan_macos_arp(
    image: &MemoryImage,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosArpResult> {
    let max_results = max_results.clamp(1, MAX_ENTRIES);
    let process_scan = scan_macos_processes(image, MAX_ENTRIES, symbols_path)?;
    let (Some(symbol_source), Some(kernel_root), Some(slide)) = (
        process_scan.symbol_source.clone(),
        process_scan.kernel_page_table_root,
        process_scan.kaslr_slide,
    ) else {
        return Ok(blocked_result(&process_scan, max_results));
    };
    let isf = load_isf(Path::new(&symbol_source))?;
    let route_layout = derive_layout(&isf)?;
    let (entry_size, first_link_offset, next_offset, route_offset) = derive_arp_layout(&isf)?;
    let symbol = isf
        .pointer("/symbols/llinfo_arp/address")
        .and_then(Value::as_u64)
        .context("matched ISF has no llinfo_arp global")?;
    let global = symbol
        .checked_add(slide)
        .context("slid llinfo_arp global address overflows")?;
    let mut entry_address = read_virtual_u64(image, kernel_root, global)
        .context("cannot read llinfo_arp head pointer")?;
    let mut entries = Vec::new();
    let mut diagnostics = Vec::new();
    let mut seen = HashSet::new();
    let mut truncated = false;
    while entry_address != 0 {
        if seen.len() >= max_results || seen.len() >= MAX_ENTRIES {
            truncated = true;
            break;
        }
        if !is_kernel_pointer(entry_address)
            || entry_address % route_layout.pointer_width as u64 != 0
            || !seen.insert(entry_address)
        {
            add_diagnostic(
                &mut diagnostics,
                format!(
                    "llinfo_arp chain contains invalid or repeated pointer 0x{entry_address:x}"
                ),
            );
            truncated = true;
            break;
        }
        let bytes = match read_virtual_bytes(image, kernel_root, entry_address, entry_size) {
            Ok(bytes) => bytes,
            Err(error) => {
                add_diagnostic(
                    &mut diagnostics,
                    format!("llinfo_arp entry 0x{entry_address:x} is unreadable: {error:#}"),
                );
                truncated = true;
                break;
            }
        };
        let route_address = read_u64(&bytes, route_offset)?;
        if is_kernel_pointer(route_address) {
            match read_route(image, kernel_root, route_address, &route_layout) {
                Ok(route) => entries.push(MacosArpEntry {
                    llinfo_address: entry_address,
                    route,
                }),
                Err(error) => add_diagnostic(
                    &mut diagnostics,
                    format!("llinfo_arp route at 0x{route_address:x} is unreadable: {error:#}"),
                ),
            }
        } else {
            add_diagnostic(
                &mut diagnostics,
                format!(
                    "llinfo_arp entry 0x{entry_address:x} has invalid rtentry pointer 0x{route_address:x}"
                ),
            );
        }
        let next_address = entry_address
            .checked_add(first_link_offset)
            .and_then(|address| address.checked_add(next_offset))
            .context("llinfo_arp next-link address overflows")?;
        entry_address = match read_virtual_u64(image, kernel_root, next_address) {
            Ok(next) => next,
            Err(error) => {
                add_diagnostic(
                    &mut diagnostics,
                    format!("llinfo_arp next link is unreadable: {error:#}"),
                );
                truncated = true;
                break;
            }
        };
    }
    let status = if truncated || !diagnostics.is_empty() {
        "incomplete"
    } else if entries.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    Ok(MacosArpResult {
        extractor: "macos_arp",
        status,
        kernel_banner: process_scan.kernel_banner,
        symbol_source: Some(symbol_source),
        entry_count: entries.len(),
        result_limit: max_results,
        truncated,
        entries,
        diagnostics,
        limitations: vec![
            "Walks the global llinfo_arp list and reports the linked rtentry destination, link-layer gateway, interface, and available counters.",
            "The initial profile path covers Mavericks 10.9.3 x64; Volatility's formatted time/expiration/delta values, other releases, and image comparison remain pending.",
        ],
    })
}

fn derive_arp_layout(isf: &Value) -> Result<(usize, u64, u64, u64)> {
    let entry = isf
        .pointer("/user_types/llinfo_arp")
        .context("ISF does not describe llinfo_arp")?;
    let entry_size = entry
        .get("size")
        .and_then(Value::as_u64)
        .and_then(|size| usize::try_from(size).ok())
        .filter(|size| (1..=MAX_STRUCTURE_SIZE).contains(size))
        .context("ISF llinfo_arp size is invalid")?;
    let link_offset = field_offset(entry, "la_le")?;
    let link_name = field_type(entry, "la_le")?
        .get("name")
        .and_then(Value::as_str)
        .context("ISF llinfo_arp.la_le has no structure type")?;
    let link = isf
        .pointer(&format!("/user_types/{link_name}"))
        .context("ISF llinfo_arp link structure is missing")?;
    let next_offset = field_offset(link, "le_next")?;
    let route_offset = field_offset(entry, "la_rt")?;
    for (offset, width, label) in [
        (link_offset, 8, "llinfo_arp.la_le"),
        (link_offset + next_offset, 8, "llinfo_arp.la_le.le_next"),
        (route_offset, 8, "llinfo_arp.la_rt"),
    ] {
        if offset
            .checked_add(width)
            .is_none_or(|end| end > entry_size as u64)
        {
            bail!("ISF field {label} exceeds llinfo_arp");
        }
    }
    Ok((entry_size, link_offset, next_offset, route_offset))
}

fn field_type<'a>(info: &'a Value, name: &str) -> Result<&'a Value> {
    info.pointer(&format!("/fields/{name}/type"))
        .with_context(|| format!("ISF field {name} has no type"))
}

fn field_offset(info: &Value, name: &str) -> Result<u64> {
    info.pointer(&format!("/fields/{name}/offset"))
        .and_then(Value::as_u64)
        .with_context(|| format!("ISF does not describe {name} offset"))
}

fn read_u64(bytes: &[u8], offset: u64) -> Result<u64> {
    let start = usize::try_from(offset)?;
    let value: [u8; 8] = bytes
        .get(start..start.checked_add(8).context("pointer extent overflows")?)
        .context("pointer field is truncated")?
        .try_into()?;
    Ok(u64::from_le_bytes(value))
}

fn is_kernel_pointer(address: u64) -> bool {
    address >= KERNEL_BASE && address != u64::MAX
}

fn add_diagnostic(diagnostics: &mut Vec<String>, message: String) {
    if diagnostics.len() < 100 {
        diagnostics.push(message);
    }
}

fn blocked_result(
    process_scan: &crate::macos_processes::MacosProcessResult,
    max_results: usize,
) -> MacosArpResult {
    MacosArpResult {
        extractor: "macos_arp",
        status: process_scan.status,
        kernel_banner: process_scan.kernel_banner.clone(),
        symbol_source: process_scan.symbol_source.clone(),
        entry_count: 0,
        result_limit: max_results,
        truncated: process_scan.truncated,
        entries: Vec::new(),
        diagnostics: process_scan
            .limitations
            .iter()
            .map(|value| (*value).to_string())
            .collect(),
        limitations: vec![
            "Requires exact-banner macOS symbols and captured x86_64 kernel page tables.",
        ],
    }
}
