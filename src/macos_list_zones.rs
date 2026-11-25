use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashSet;
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_processes::{
    MacosProcessResult, load_isf, read_virtual_bytes, read_virtual_u64, scan_macos_processes,
};

const MAX_ZONES: usize = 4096;
const MAX_ZONE_BYTES: u64 = 4096;
const MAX_NAME_BYTES: usize = 256;
const KERNEL_BASE: u64 = 0xffff_ff80_0000_0000;

#[derive(Clone, Debug, Serialize)]
pub struct MacosZone {
    pub kernel_virtual_address: u64,
    pub name: Option<String>,
    pub active_count: i32,
    pub free_count: Option<i64>,
    pub element_size: u64,
    pub sum_count: Option<u64>,
    pub next_zone: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosListZonesResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub kaslr_slide: Option<u64>,
    pub symbol_source: Option<String>,
    pub zone_count: usize,
    pub zones: Vec<MacosZone>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<String>,
}

/// List zones using `_first_zone`, or the legacy fixed zone array when present.
pub fn scan_macos_list_zones(
    image: &MemoryImage,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosListZonesResult> {
    let process_scan = scan_macos_processes(image, 100_000, symbols_path)?;
    scan_macos_list_zones_with_process_scan(image, &process_scan, max_results)
}

pub(crate) fn scan_macos_list_zones_with_process_scan(
    image: &MemoryImage,
    process_scan: &MacosProcessResult,
    max_results: usize,
) -> Result<MacosListZonesResult> {
    let max_results = max_results.clamp(1, MAX_ZONES);
    let (Some(source), Some(root), Some(slide)) = (
        process_scan.symbol_source.as_deref(),
        process_scan.kernel_page_table_root,
        process_scan.kaslr_slide,
    ) else {
        return Ok(blocked(process_scan, max_results));
    };
    let isf = load_isf(Path::new(source))?;
    let zone_type = isf
        .pointer("/user_types/zone")
        .context("ISF does not describe zone")?;
    let zone_size = zone_type
        .get("size")
        .and_then(Value::as_u64)
        .context("ISF zone size is missing")?;
    anyhow::ensure!(
        zone_size > 0 && zone_size <= MAX_ZONE_BYTES,
        "ISF zone size exceeds supported bounds"
    );
    let layout = ZoneLayout {
        size: zone_size,
        name: field(zone_type, "zone_name")?,
        active: field(zone_type, "count")?,
        elem_size: field(zone_type, "elem_size")?,
        sum_count: optional_field(zone_type, "sum_count"),
        next: optional_field(zone_type, "next_zone"),
    };
    validate_layout(&layout)?;

    let first_zone = symbol_address(&isf, "first_zone", slide);
    let zone_array = symbol_address(&isf, "zone_array", slide);
    let mut zones = Vec::new();
    let mut diagnostics = Vec::new();
    let mut truncated = false;
    if let Some(global) = first_zone {
        let mut current = match read_virtual_u64(image, root, global) {
            Ok(address) => address,
            Err(error) => {
                diagnostics.push(format!("_first_zone pointer is unreadable: {error:#}"));
                0
            }
        };
        let mut seen = HashSet::new();
        while current != 0 {
            if zones.len() >= max_results {
                truncated = true;
                break;
            }
            if !kernel_pointer(current) || !seen.insert(current) || seen.len() > MAX_ZONES {
                diagnostics.push(format!(
                    "_first_zone chain is invalid or cyclic at 0x{current:x}"
                ));
                break;
            }
            match read_zone(image, root, current, &layout) {
                Ok(zone) => {
                    current = zone.next_zone.unwrap_or(0);
                    if zone.name.as_ref().is_none_or(String::is_empty) {
                        diagnostics.push(format!(
                            "zone at 0x{:x} has no readable name",
                            zone.kernel_virtual_address
                        ));
                    }
                    zones.push(zone);
                }
                Err(error) => {
                    diagnostics.push(format!("zone at 0x{current:x} is unreadable: {error:#}"));
                    break;
                }
            }
        }
    } else if let Some(base) = zone_array {
        let count = isf
            .pointer("/symbols/zone_array/type/count")
            .and_then(Value::as_u64)
            .unwrap_or(256)
            .min(MAX_ZONES as u64) as usize;
        for index in 0..count {
            if zones.len() >= max_results {
                truncated = true;
                break;
            }
            let Some(address) = (index as u64)
                .checked_mul(layout.size)
                .and_then(|offset| base.checked_add(offset))
            else {
                diagnostics.push("zone_array address overflows".into());
                break;
            };
            match read_zone(image, root, address, &layout) {
                Ok(zone) if zone.name.as_ref().is_some_and(|name| !name.is_empty()) => {
                    zones.push(zone)
                }
                Ok(_) => {}
                Err(_) => {}
            }
        }
    } else {
        diagnostics.push("matched ISF defines neither first_zone nor zone_array".into());
    }
    let status = if truncated || !diagnostics.is_empty() || process_scan.status != "complete" {
        "incomplete"
    } else if zones.is_empty() {
        "not_found"
    } else {
        "complete"
    };
    Ok(MacosListZonesResult {
        extractor: "macos_list_zones",
        status,
        kernel_banner: process_scan.kernel_banner.clone(),
        kaslr_slide: process_scan.kaslr_slide,
        symbol_source: process_scan.symbol_source.clone(),
        zone_count: zones.len(),
        zones,
        result_limit: max_results,
        truncated,
        diagnostics,
        limitations: vec![
            "Reads the linked `_first_zone` chain when available and falls back to the profile-described `zone_array`; only allocator metadata present in the captured image is returned.".into(),
            "Exact-banner macOS ISF and captured x86_64 kernel page tables are required. The initial validated profile is Mavericks 10.9.3 x64; other releases and image comparison remain pending.".into(),
        ],
    })
}

struct ZoneLayout {
    size: u64,
    name: u64,
    active: u64,
    elem_size: u64,
    sum_count: Option<u64>,
    next: Option<u64>,
}

fn validate_layout(layout: &ZoneLayout) -> Result<()> {
    for (name, offset, width) in [
        ("zone_name", layout.name, 8),
        ("count", layout.active, 4),
        ("elem_size", layout.elem_size, 8),
    ] {
        if offset
            .checked_add(width)
            .is_none_or(|end| end > layout.size)
        {
            bail!("ISF zone.{name} exceeds the zone structure");
        }
    }
    for (name, offset, width) in [
        ("sum_count", layout.sum_count, 8),
        ("next_zone", layout.next, 8),
    ] {
        if offset.is_some_and(|value| value.checked_add(width).is_none_or(|end| end > layout.size))
        {
            bail!("ISF zone.{name} exceeds the zone structure");
        }
    }
    Ok(())
}

fn read_zone(
    image: &MemoryImage,
    root: u64,
    address: u64,
    layout: &ZoneLayout,
) -> Result<MacosZone> {
    let bytes = read_virtual_bytes(image, root, address, layout.size as usize)?;
    let name_pointer = read_u64(&bytes, layout.name as usize)?;
    let active_count = read_u32(&bytes, layout.active as usize)? as i32;
    let element_size = read_u64(&bytes, layout.elem_size as usize)?;
    let sum_count = layout
        .sum_count
        .map(|offset| read_u64(&bytes, offset as usize))
        .transpose()?;
    let free_count = sum_count
        .map(|sum| sum as i128 - i128::from(active_count))
        .and_then(|free| i64::try_from(free).ok());
    let next_zone = layout
        .next
        .map(|offset| read_u64(&bytes, offset as usize))
        .transpose()?;
    let name = if kernel_pointer(name_pointer) {
        Some(read_kernel_string(image, root, name_pointer)?)
    } else {
        None
    };
    Ok(MacosZone {
        kernel_virtual_address: address,
        name,
        active_count,
        free_count,
        element_size,
        sum_count,
        next_zone,
    })
}

fn read_kernel_string(image: &MemoryImage, root: u64, address: u64) -> Result<String> {
    let mut bytes = Vec::new();
    while bytes.len() < MAX_NAME_BYTES {
        let current = address
            .checked_add(bytes.len() as u64)
            .context("zone name address overflows")?;
        if !kernel_pointer(current) {
            break;
        }
        let chunk = (MAX_NAME_BYTES - bytes.len()).min((4096 - current as usize % 4096).max(1));
        let data = read_virtual_bytes(image, root, current, chunk)?;
        if let Some(end) = data.iter().position(|byte| *byte == 0) {
            bytes.extend_from_slice(&data[..end]);
            break;
        }
        bytes.extend_from_slice(&data);
    }
    Ok(String::from_utf8_lossy(&bytes).replace(' ', "."))
}

fn symbol_address(isf: &Value, name: &str, slide: u64) -> Option<u64> {
    isf.pointer(&format!("/symbols/{name}/address"))?
        .as_u64()?
        .checked_add(slide)
}
fn field(ty: &Value, name: &str) -> Result<u64> {
    ty.pointer(&format!("/fields/{name}/offset"))
        .and_then(Value::as_u64)
        .with_context(|| format!("ISF zone.{name} offset is missing"))
}
fn optional_field(ty: &Value, name: &str) -> Option<u64> {
    ty.pointer(&format!("/fields/{name}/offset"))
        .and_then(Value::as_u64)
}
fn read_u32(bytes: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        bytes
            .get(offset..offset + 4)
            .context("truncated zone field")?
            .try_into()?,
    ))
}
fn read_u64(bytes: &[u8], offset: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(
        bytes
            .get(offset..offset + 8)
            .context("truncated zone field")?
            .try_into()?,
    ))
}
fn kernel_pointer(address: u64) -> bool {
    (KERNEL_BASE..0xffff_ffff_ffff_f000).contains(&address)
}
fn blocked(processes: &MacosProcessResult, max_results: usize) -> MacosListZonesResult {
    MacosListZonesResult {
        extractor: "macos_list_zones", status: processes.status,
        kernel_banner: processes.kernel_banner.clone(), kaslr_slide: processes.kaslr_slide,
        symbol_source: processes.symbol_source.clone(), zone_count: 0, zones: Vec::new(),
        result_limit: max_results, truncated: false, diagnostics: processes.limitations.clone(),
        limitations: vec!["Requires an exact-banner macOS ISF with zone layouts and captured x86_64 kernel page tables.".into()],
    }
}
