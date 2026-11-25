use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashSet;
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_lsmod::scan_macos_lsmod_with_process_scan;
use crate::macos_processes::{
    MacosProcessResult, load_isf, read_virtual_u32, read_virtual_u64, scan_macos_processes,
};

const MAX_ENTRIES: usize = 16_384;
const MAX_RESULTS: usize = 16_384;
const MACHO_MAGIC_64: u32 = 0xfeed_facf;

#[derive(Clone, Debug, Serialize)]
pub struct MacosKextMapEntry {
    pub entry_address: u64,
    pub start: u64,
    pub end: u64,
    pub size: u64,
    pub macho_header: bool,
    pub module_name: Option<String>,
    pub module_record: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosGkextmapResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub symbol_source: Option<String>,
    pub map_address: Option<u64>,
    pub entries: Vec<MacosKextMapEntry>,
    pub entry_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Enumerate mapped kext regions from XNU's dedicated g_kext_map and correlate
/// their address ranges with records recovered by the standard kmod list.
pub fn scan_macos_gkextmap(
    image: &MemoryImage,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosGkextmapResult> {
    let process_scan = scan_macos_processes(image, 100_000, symbols_path)?;
    scan_macos_gkextmap_with_process_scan(image, &process_scan, max_results)
}

fn scan_macos_gkextmap_with_process_scan(
    image: &MemoryImage,
    process_scan: &MacosProcessResult,
    max_results: usize,
) -> Result<MacosGkextmapResult> {
    let max_results = max_results.clamp(1, MAX_RESULTS);
    let (Some(symbol_source), Some(kernel_root), Some(slide)) = (
        process_scan.symbol_source.as_deref(),
        process_scan.kernel_page_table_root,
        process_scan.kaslr_slide,
    ) else {
        return Ok(empty(
            process_scan,
            max_results,
            "profile or kernel page table unavailable",
        ));
    };
    let isf = load_isf(Path::new(symbol_source))?;
    let map_symbol = isf
        .pointer("/symbols/g_kext_map/address")
        .and_then(Value::as_u64)
        .context("ISF does not describe g_kext_map")?
        .checked_add(slide)
        .context("g_kext_map address overflows after KASLR slide")?;
    let map = read_virtual_u64(image, kernel_root, map_symbol)?;
    if !is_kernel_pointer(map) {
        return Ok(MacosGkextmapResult {
            extractor: "macos_gkextmap",
            status: "not_found",
            kernel_banner: process_scan.kernel_banner.clone(),
            symbol_source: Some(symbol_source.to_owned()),
            map_address: Some(map),
            entries: Vec::new(),
            entry_count: 0,
            result_limit: max_results,
            truncated: false,
            diagnostics: vec![format!("g_kext_map contains invalid pointer 0x{map:x}")],
            limitations: limitations(),
        });
    }
    let map_fields = fields(&isf, "_vm_map")?;
    let header_offset = offset(map_fields, "hdr")?;
    let header_type = map_fields
        .pointer("/hdr/type/name")
        .and_then(Value::as_str)
        .context("ISF _vm_map.hdr has no type")?;
    let header_fields = fields(&isf, header_type)?;
    let links_offset = offset(header_fields, "links")?;
    let links_type = header_fields
        .pointer("/links/type/name")
        .and_then(Value::as_str)
        .context("ISF vm_map_header.links has no type")?;
    let links_fields = fields(&isf, links_type)?;
    let first_entry_offset = offset(links_fields, "next")?;
    let entries_offset = offset(header_fields, "nentries")?;
    let entry_type = links_fields
        .pointer("/next/type/subtype/name")
        .and_then(Value::as_str)
        .context("ISF vm_map_links.next has no entry type")?;
    let entry_fields = fields(&isf, entry_type)?;
    let entry_links_offset = offset(entry_fields, "links")?;
    let entry_links_type = entry_fields
        .pointer("/links/type/name")
        .and_then(Value::as_str)
        .context("ISF vm_map_entry.links has no type")?;
    let entry_links_fields = fields(&isf, entry_links_type)?;
    let next_offset = offset(entry_links_fields, "next")?;
    let start_offset = offset(entry_links_fields, "start")?;
    let end_offset = offset(entry_links_fields, "end")?;
    let declared_count = read_virtual_u32(
        image,
        kernel_root,
        map + header_offset as u64 + entries_offset as u64,
    )? as usize;
    let walk_limit = declared_count.min(MAX_ENTRIES);
    let sentinel = map + header_offset as u64 + links_offset as u64;
    let mut current = read_virtual_u64(image, kernel_root, sentinel + first_entry_offset as u64)?;
    let modules = scan_macos_lsmod_with_process_scan(image, process_scan, MAX_RESULTS)?.modules;
    let mut entries = Vec::new();
    let mut diagnostics = Vec::new();
    let mut seen = HashSet::new();
    let mut truncated = process_scan.status != "complete" || declared_count > MAX_ENTRIES;
    for _ in 0..walk_limit {
        if current == sentinel || current == 0 {
            break;
        }
        if !is_kernel_pointer(current) || current % 8 != 0 {
            diagnostics.push(format!("kext map has invalid entry pointer 0x{current:x}"));
            break;
        }
        if !seen.insert(current) {
            diagnostics.push(format!("kext map list cycle repeated 0x{current:x}"));
            break;
        }
        let links = current + entry_links_offset as u64;
        let start = read_virtual_u64(image, kernel_root, links + start_offset as u64)?;
        let end = read_virtual_u64(image, kernel_root, links + end_offset as u64)?;
        if start >= end || end - start > 0x1_0000_0000 {
            diagnostics.push(format!(
                "kext map entry at 0x{current:x} has invalid range 0x{start:x}..0x{end:x}"
            ));
        } else {
            let magic = read_virtual_u32(image, kernel_root, start).ok();
            let is_macho = magic == Some(MACHO_MAGIC_64);
            let matched = modules.iter().find(|m| {
                m.module_address
                    .is_some_and(|address| address >= start && address < end)
            });
            if entries.len() < max_results {
                entries.push(MacosKextMapEntry {
                    entry_address: current,
                    start,
                    end,
                    size: end - start,
                    macho_header: is_macho,
                    module_name: matched.map(|m| m.name.clone()),
                    module_record: matched.map(|m| m.kernel_virtual_address),
                });
            } else {
                truncated = true;
            }
        }
        current = read_virtual_u64(image, kernel_root, links + next_offset as u64)?;
    }
    if seen.len() != declared_count.min(MAX_ENTRIES) && !truncated {
        diagnostics.push(format!(
            "kext map declared {declared_count} entries but yielded {}",
            seen.len()
        ));
    }
    if seen.len() < declared_count.min(MAX_ENTRIES) && current != sentinel && current != 0 {
        truncated = true;
        diagnostics.push(format!(
            "kext map yielded {} of {declared_count} declared entries",
            seen.len()
        ));
    }
    if declared_count > MAX_ENTRIES {
        diagnostics.push("kext map exceeded the 16,384 entry safety bound".into());
    }
    let status = if !diagnostics.is_empty() || truncated {
        "incomplete"
    } else if entries.is_empty() {
        "not_found"
    } else {
        "found"
    };
    Ok(MacosGkextmapResult {
        extractor: "macos_gkextmap",
        status,
        kernel_banner: process_scan.kernel_banner.clone(),
        symbol_source: Some(symbol_source.to_owned()),
        map_address: Some(map),
        entry_count: entries.len(),
        entries,
        result_limit: max_results,
        truncated,
        diagnostics,
        limitations: limitations(),
    })
}

fn empty(process: &MacosProcessResult, max_results: usize, why: &str) -> MacosGkextmapResult {
    MacosGkextmapResult {
        extractor: "macos_gkextmap",
        status: process.status,
        kernel_banner: process.kernel_banner.clone(),
        symbol_source: process.symbol_source.clone(),
        map_address: None,
        entries: Vec::new(),
        entry_count: 0,
        result_limit: max_results,
        truncated: process.status != "complete",
        diagnostics: vec![why.to_owned()],
        limitations: limitations(),
    }
}

fn limitations() -> Vec<&'static str> {
    vec![
        "Walks the ISF-described g_kext_map vm_map and validates 64-bit Mach-O headers at each mapped range start; linked kmod records are correlated by their load addresses.",
        "The available local profile path covers Mavericks 10.9.3 x64. Map entries whose Mach-O header is not at the range start are retained but not independently symbol-resolved; other releases and image comparison remain pending.",
    ]
}

fn fields<'a>(isf: &'a Value, name: &str) -> Result<&'a Value> {
    isf.pointer(&format!("/user_types/{name}/fields"))
        .with_context(|| format!("ISF does not describe {name}"))
}

fn offset(fields: &Value, name: &str) -> Result<usize> {
    fields
        .get(name)
        .and_then(|f| f.get("offset"))
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .with_context(|| format!("ISF does not provide {name} offset"))
}

fn is_kernel_pointer(address: u64) -> bool {
    address >= 0xffff_ff80_0000_0000 && address % 8 == 0
}
