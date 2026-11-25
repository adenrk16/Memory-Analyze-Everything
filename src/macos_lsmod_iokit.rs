use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_processes::{
    load_isf, read_virtual_bytes, read_virtual_u64, scan_macos_processes,
};

const MAX_RESULTS: usize = 16_384;
const MAX_STRING: usize = 4096;
const KERNEL_BASE: u64 = 0xffff_ff80_0000_0000;
const SUPPORTED_BANNER: &str = "Darwin Kernel Version 13.3.0";

#[derive(Clone, Debug, Serialize)]
pub struct MacosIokitModule {
    pub oskext_address: u64,
    pub kmod_info_address: Option<u64>,
    pub path: Option<String>,
    pub version_raw: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosLsmodIokitResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub symbol_source: Option<String>,
    pub kaslr_slide: Option<u64>,
    pub kernel_page_table_root: Option<u64>,
    pub loaded_kexts_address: Option<u64>,
    pub modules: Vec<MacosIokitModule>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

pub fn scan_macos_lsmod_iokit(
    image: &MemoryImage,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosLsmodIokitResult> {
    let max_results = max_results.clamp(1, MAX_RESULTS);
    let process_scan = scan_macos_processes(image, 100_000, symbols_path)?;
    let (Some(symbol_source), Some(kernel_root), Some(slide)) = (
        process_scan.symbol_source.as_deref(),
        process_scan.kernel_page_table_root,
        process_scan.kaslr_slide,
    ) else {
        return Ok(blocked(
            &process_scan,
            max_results,
            "Exact-banner symbols and captured kernel page tables are required.",
        ));
    };
    if !process_scan
        .kernel_banner
        .as_deref()
        .is_some_and(|b| b.contains(SUPPORTED_BANNER))
    {
        return Ok(blocked(
            &process_scan,
            max_results,
            "This implementation uses the OSArray, OSKext, and OSString layouts for Darwin 13.3.0 (Mavericks 10.9.3) x64.",
        ));
    }
    let isf = load_isf(Path::new(symbol_source))?;
    let global = isf
        .pointer("/symbols/sLoadedKexts")
        .and_then(|v| v.pointer("/address"))
        .and_then(Value::as_u64)
        .context("matched ISF does not describe sLoadedKexts")?
        .checked_add(slide)
        .context("sLoadedKexts address overflows")?;
    let array_object = read_virtual_u64(image, kernel_root, global)?;
    if !kernel_ptr(array_object) || array_object % 8 != 0 {
        return Ok(failed(
            &process_scan,
            max_results,
            global,
            format!("sLoadedKexts resolved to invalid OSArray pointer 0x{array_object:x}"),
        ));
    }
    let array = read_virtual_bytes(image, kernel_root, array_object, 56)?;
    let elements = le_u64(&array, 24)?;
    let count = le_u32(&array, 32)? as usize;
    let capacity = le_u32(&array, 36)? as usize;
    if count > capacity
        || capacity > MAX_RESULTS
        || (count > 0 && (!kernel_ptr(elements) || elements % 8 != 0))
    {
        return Ok(failed(
            &process_scan,
            max_results,
            global,
            format!(
                "OSArray bounds or element pointer are invalid (count={count}, capacity={capacity}, array=0x{elements:x})"
            ),
        ));
    }
    let mut modules = Vec::new();
    let mut diagnostics = Vec::new();
    let mut truncated = process_scan.truncated || count > max_results;
    for index in 0..count.min(max_results) {
        let Some(slot) = elements.checked_add((index * 8) as u64) else {
            diagnostics.push("OSArray element address overflow".into());
            break;
        };
        let object = match read_virtual_u64(image, kernel_root, slot) {
            Ok(value) if kernel_ptr(value) && value % 8 == 0 => value,
            Ok(_) => {
                diagnostics.push(format!("OSArray element {index} is null or invalid"));
                continue;
            }
            Err(error) => {
                diagnostics.push(format!("OSArray element {index} unreadable: {error:#}"));
                continue;
            }
        };
        let kext = match read_virtual_bytes(image, kernel_root, object, 120) {
            Ok(bytes) => bytes,
            Err(error) => {
                diagnostics.push(format!("OSKext at 0x{object:x} unreadable: {error:#}"));
                continue;
            }
        };
        let path_object = le_u64(&kext, 32)?;
        let version_raw = le_u64(&kext, 48)?;
        let kmod = le_u64(&kext, 72)?;
        modules.push(MacosIokitModule {
            oskext_address: object,
            kmod_info_address: kernel_ptr(kmod).then_some(kmod),
            path: read_osstring(image, kernel_root, path_object)
                .ok()
                .flatten(),
            version_raw,
        });
    }
    let incomplete = truncated || !diagnostics.is_empty() || process_scan.status != "complete";
    Ok(MacosLsmodIokitResult {
        extractor: "macos_lsmod_iokit",
        status: if incomplete {
            "incomplete"
        } else if modules.is_empty() {
            "not_found"
        } else {
            "found"
        },
        kernel_banner: process_scan.kernel_banner.clone(),
        symbol_source: Some(symbol_source.into()),
        kaslr_slide: Some(slide),
        kernel_page_table_root: Some(kernel_root),
        loaded_kexts_address: Some(global),
        modules,
        result_limit: max_results,
        truncated,
        diagnostics,
        limitations: vec![
            "Uses OSArray, OSKext, and OSString offsets from the Volatility 2 Mavericks 10.9.3 x64 profile because these class layouts are absent from the local ISF.",
            "Reports packed OSKext version as a raw 64-bit value; it does not decode the display version or independently verify entries against the kmod list.",
            "Other macOS releases, malformed-array recovery, and image comparison remain pending.",
        ],
    })
}

fn read_osstring(image: &MemoryImage, root: u64, object: u64) -> Result<Option<String>> {
    if !kernel_ptr(object) || object % 8 != 0 {
        return Ok(None);
    }
    let bytes = read_virtual_bytes(image, root, object, 32)?;
    let length = le_u32(&bytes, 16)? as usize;
    let string = le_u64(&bytes, 24)?;
    if length == 0 || length > MAX_STRING || !kernel_ptr(string) {
        return Ok(None);
    }
    let bytes = read_virtual_bytes(image, root, string, length)?;
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    Ok(Some(String::from_utf8_lossy(&bytes[..end]).into_owned()))
}
fn le_u32(bytes: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        bytes
            .get(offset..offset + 4)
            .context("truncated 32-bit field")?
            .try_into()?,
    ))
}
fn le_u64(bytes: &[u8], offset: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(
        bytes
            .get(offset..offset + 8)
            .context("truncated 64-bit field")?
            .try_into()?,
    ))
}
fn kernel_ptr(value: u64) -> bool {
    value >= KERNEL_BASE || value >= 0x0000_00ff_8000_0000
}
fn blocked(
    scan: &crate::macos_processes::MacosProcessResult,
    limit: usize,
    diagnostic: &str,
) -> MacosLsmodIokitResult {
    MacosLsmodIokitResult {
        extractor: "macos_lsmod_iokit",
        status: "blocked",
        kernel_banner: scan.kernel_banner.clone(),
        symbol_source: scan.symbol_source.clone(),
        kaslr_slide: scan.kaslr_slide,
        kernel_page_table_root: scan.kernel_page_table_root,
        loaded_kexts_address: None,
        modules: vec![],
        result_limit: limit,
        truncated: false,
        diagnostics: vec![diagnostic.into()],
        limitations: vec![
            "Only the Mavericks 10.9.3 x64 OSKext class layout is currently available.",
        ],
    }
}
fn failed(
    scan: &crate::macos_processes::MacosProcessResult,
    limit: usize,
    global: u64,
    diagnostic: String,
) -> MacosLsmodIokitResult {
    let mut result = blocked(
        scan,
        limit,
        "The IOKit array could not be traversed safely.",
    );
    result.status = "incomplete";
    result.loaded_kexts_address = Some(global);
    result.diagnostics = vec![diagnostic];
    result
}
