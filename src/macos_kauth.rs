use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashSet;
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_processes::{
    load_isf, read_virtual_bytes, read_virtual_u64, scan_macos_processes,
};

const MAX_SCOPES: usize = 4096;
const MAX_LISTENERS: usize = 61_440;
const MAX_LISTENERS_PER_SCOPE: usize = 256;
const MAX_STRUCTURE_SIZE: usize = 4096;
const MAX_STRING_LENGTH: usize = 128;
const KERNEL_BASE: u64 = 0xffff_ff80_0000_0000;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct MacosKauthScope {
    pub kernel_virtual_address: u64,
    pub identifier: String,
    pub idata: Option<u64>,
    pub callback: Option<u64>,
    pub listener_count: usize,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct MacosKauthListener {
    pub kernel_virtual_address: u64,
    pub scope_identifier: String,
    pub idata: Option<u64>,
    pub callback: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosKauthResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub kaslr_slide: Option<u64>,
    pub kernel_page_table_root: Option<u64>,
    pub symbol_source: Option<String>,
    pub list_status: &'static str,
    pub scopes: Vec<MacosKauthScope>,
    pub listeners: Vec<MacosKauthListener>,
    pub scope_limit: usize,
    pub listener_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Walk kauth scopes and each scope's fixed-size local-listener array.
pub fn scan_macos_kauth(
    image: &MemoryImage,
    max_scopes: usize,
    max_listeners: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosKauthResult> {
    let max_scopes = max_scopes.clamp(1, MAX_SCOPES);
    let max_listeners = max_listeners.clamp(1, MAX_LISTENERS);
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
            max_scopes,
            max_listeners,
            process_scan.status,
            process_scan.limitations.join("; "),
        ));
    };
    let isf = load_isf(Path::new(symbol_source))?;
    let pointer_size = isf
        .pointer("/base_types/pointer/size")
        .and_then(Value::as_u64)
        .context("ISF does not define the macOS pointer width")?;
    if pointer_size != 8 {
        bail!("macOS kauth extraction currently requires 64-bit pointers");
    }
    let scope_type = type_info(&isf, "kauth_scope")?;
    let scope_size = structure_size(scope_type, "kauth_scope")?;
    let listener_type = type_info(&isf, "kauth_local_listener")?;
    let listener_size = structure_size(listener_type, "kauth_local_listener")?;

    let link_offset = field_offset(scope_type, "ks_link")?;
    let link_type = field_type(scope_type, "ks_link")?
        .get("name")
        .and_then(Value::as_str)
        .context("ISF kauth_scope.ks_link does not identify its structure type")?;
    let next_offset = link_offset
        .checked_add(field_offset(type_info(&isf, link_type)?, "tqe_next")?)
        .context("kauth scope list next offset overflows")?;
    let identifier_offset = field_offset(scope_type, "ks_identifier")?;
    let idata_offset = field_offset(scope_type, "ks_idata")?;
    let callback_offset = field_offset(scope_type, "ks_callback")?;
    let listeners_offset = field_offset(scope_type, "ks_listeners")?;
    let listeners_type = field_type(scope_type, "ks_listeners")?;
    let listeners_count = listeners_type
        .get("count")
        .and_then(Value::as_u64)
        .and_then(|count| usize::try_from(count).ok())
        .filter(|count| (1..=MAX_LISTENERS_PER_SCOPE).contains(count))
        .context("ISF kauth_scope.ks_listeners count is missing or invalid")?;
    let listener_subtype = listeners_type
        .pointer("/subtype/name")
        .and_then(Value::as_str)
        .context("ISF kauth_scope.ks_listeners has no element type")?;
    if listener_subtype != "kauth_local_listener" {
        bail!("ISF kauth_scope.ks_listeners has unexpected element type {listener_subtype}");
    }
    let local_callback_offset = field_offset(listener_type, "kll_callback")?;
    let local_idata_offset = field_offset(listener_type, "kll_idata")?;
    for (offset, size, field) in [
        (next_offset, 8usize, "ks_link.tqe_next"),
        (identifier_offset, 8, "ks_identifier"),
        (idata_offset, 8, "ks_idata"),
        (callback_offset, 8, "ks_callback"),
        (
            listeners_offset,
            listener_size * listeners_count,
            "ks_listeners",
        ),
    ] {
        if offset.checked_add(size).is_none_or(|end| end > scope_size) {
            bail!("ISF field kauth_scope.{field} exceeds the declared structure size");
        }
    }
    for (offset, field) in [
        (local_callback_offset, "kll_callback"),
        (local_idata_offset, "kll_idata"),
    ] {
        if offset.checked_add(8).is_none_or(|end| end > listener_size) {
            bail!("ISF field kauth_local_listener.{field} exceeds its structure size");
        }
    }

    let head_symbol = isf
        .pointer("/symbols/kauth_scopes/address")
        .and_then(Value::as_u64)
        .and_then(|address| address.checked_add(slide))
        .context("ISF kauth_scopes symbol is missing or overflows after KASLR slide")?;
    let head_type = isf
        .pointer("/symbols/kauth_scopes/type/name")
        .and_then(Value::as_str)
        .context("ISF kauth_scopes symbol does not identify its list-head type")?;
    let first_offset = field_offset(type_info(&isf, head_type)?, "tqh_first")?;
    let first_address = head_symbol
        .checked_add(first_offset as u64)
        .context("kauth_scopes first pointer address overflows")?;
    let mut current = read_virtual_u64(image, kernel_root, first_address)?;
    let mut scopes = Vec::new();
    let mut listeners = Vec::new();
    let mut diagnostics = Vec::new();
    let mut seen_scopes = HashSet::new();
    let mut truncated = process_scan.status != "complete";

    while current != 0 {
        if scopes.len() >= max_scopes {
            truncated = true;
            break;
        }
        if !is_kernel_pointer(current) || current % 8 != 0 {
            diagnostics.push(format!(
                "kauth scope list has invalid pointer 0x{current:x}"
            ));
            break;
        }
        if !seen_scopes.insert(current) {
            diagnostics.push(format!("kauth scope list cycle repeated 0x{current:x}"));
            break;
        }
        if seen_scopes.len() > MAX_SCOPES {
            diagnostics.push("kauth scopes exceeded the 4,096-entry safety bound".into());
            truncated = true;
            break;
        }
        let record = match read_virtual_bytes(image, kernel_root, current, scope_size) {
            Ok(bytes) => bytes,
            Err(error) => {
                diagnostics.push(format!(
                    "unreadable kauth_scope at 0x{current:x}: {error:#}"
                ));
                break;
            }
        };
        let name_pointer = read_u64(&record, identifier_offset)?;
        let identifier = if is_kernel_pointer(name_pointer) {
            match read_c_string(image, kernel_root, name_pointer, MAX_STRING_LENGTH) {
                Ok(name) => name,
                Err(error) => {
                    diagnostics.push(format!(
                        "unreadable kauth scope identifier at 0x{current:x}: {error:#}"
                    ));
                    String::new()
                }
            }
        } else {
            String::new()
        };
        if identifier.is_empty() {
            diagnostics.push(format!("kauth scope at 0x{current:x} has no identifier"));
            break;
        }
        let idata = read_u64(&record, idata_offset)?;
        let callback = read_u64(&record, callback_offset)?;
        let mut listener_count = 0;
        for index in 0..listeners_count {
            let entry_offset = listeners_offset
                .checked_add(
                    index
                        .checked_mul(listener_size)
                        .context("listener offset overflows")?,
                )
                .context("listener offset overflows")?;
            let local_callback = read_u64(&record, entry_offset + local_callback_offset)?;
            if local_callback == 0 {
                continue;
            }
            listener_count += 1;
            if listeners.len() >= max_listeners {
                truncated = true;
                continue;
            }
            listeners.push(MacosKauthListener {
                kernel_virtual_address: current
                    .checked_add(entry_offset as u64)
                    .context("kauth local-listener address overflows")?,
                scope_identifier: identifier.clone(),
                idata: nonzero(read_u64(&record, entry_offset + local_idata_offset)?),
                callback: local_callback,
            });
        }
        scopes.push(MacosKauthScope {
            kernel_virtual_address: current,
            identifier,
            idata: nonzero(idata),
            callback: nonzero(callback),
            listener_count,
        });
        current = read_u64(&record, next_offset)?;
    }

    let status = if truncated || !diagnostics.is_empty() {
        "incomplete"
    } else if scopes.is_empty() {
        "not_found"
    } else {
        "found"
    };
    Ok(MacosKauthResult {
        extractor: "macos_kauth",
        status,
        kernel_banner: process_scan.kernel_banner,
        kaslr_slide: Some(slide),
        kernel_page_table_root: Some(kernel_root),
        symbol_source: Some(symbol_source.to_string()),
        list_status: if truncated || !diagnostics.is_empty() {
            "incomplete"
        } else {
            "complete"
        },
        scopes,
        listeners,
        scope_limit: max_scopes,
        listener_limit: max_listeners,
        truncated,
        diagnostics,
        limitations: vec![
            "Walks the ISF-described kauth_scopes TAILQ and each scope's fixed-size kauth_local_listener array, matching the data source used by Volatility 3 Kauth_scopes and Kauth_listeners.",
            "Requires exact-banner macOS symbols and captured x86_64 kernel page tables. The initial profile path covers Mavericks 10.9.3 x64; additional releases and image comparison remain pending.",
            "Callback module/symbol attribution is not included. Listener slots are embedded local-listener entries; the separate kauth_listener allocation is not traversed.",
        ],
    })
}

fn type_info<'a>(isf: &'a Value, name: &str) -> Result<&'a Value> {
    isf.pointer(&format!("/user_types/{name}"))
        .with_context(|| format!("ISF does not describe {name}"))
}

fn structure_size(info: &Value, name: &str) -> Result<usize> {
    info.get("size")
        .and_then(Value::as_u64)
        .and_then(|size| usize::try_from(size).ok())
        .filter(|size| (8..=MAX_STRUCTURE_SIZE).contains(size))
        .with_context(|| format!("ISF {name} structure size is invalid"))
}

fn field_type<'a>(info: &'a Value, name: &str) -> Result<&'a Value> {
    info.pointer(&format!("/fields/{name}/type"))
        .with_context(|| format!("ISF does not provide {name} field type"))
}

fn field_offset(info: &Value, name: &str) -> Result<usize> {
    info.pointer(&format!("/fields/{name}/offset"))
        .and_then(Value::as_u64)
        .and_then(|offset| usize::try_from(offset).ok())
        .with_context(|| format!("ISF does not provide {name} field offset"))
}

fn read_c_string(image: &MemoryImage, root: u64, address: u64, length: usize) -> Result<String> {
    if length == 0 || length > MAX_STRING_LENGTH {
        bail!("kauth string length exceeds the safety bound");
    }
    let bytes = read_virtual_bytes(image, root, address, length)?;
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    Ok(String::from_utf8_lossy(&bytes[..end]).trim().to_string())
}

fn read_u64(bytes: &[u8], offset: usize) -> Result<u64> {
    let value = bytes
        .get(offset..offset + 8)
        .context("kauth pointer field is truncated")?;
    Ok(u64::from_le_bytes(value.try_into().expect("8-byte slice")))
}

fn nonzero(value: u64) -> Option<u64> {
    (value != 0).then_some(value)
}

fn is_kernel_pointer(address: u64) -> bool {
    address >= KERNEL_BASE || address >= 0x0000_00ff_8000_0000
}

fn blocked_result(
    banner: Option<String>,
    slide: Option<u64>,
    kernel_root: Option<u64>,
    symbol_source: Option<String>,
    max_scopes: usize,
    max_listeners: usize,
    process_status: &'static str,
    diagnostic: String,
) -> MacosKauthResult {
    MacosKauthResult {
        extractor: "macos_kauth",
        status: "blocked",
        kernel_banner: banner,
        kaslr_slide: slide,
        kernel_page_table_root: kernel_root,
        symbol_source,
        list_status: process_status,
        scopes: Vec::new(),
        listeners: Vec::new(),
        scope_limit: max_scopes,
        listener_limit: max_listeners,
        truncated: false,
        diagnostics: vec![diagnostic],
        limitations: vec![
            "Requires exact-banner macOS symbols and captured x86_64 kernel page tables.",
            "The initial profile path covers Mavericks 10.9.3 x64; additional releases and image comparison remain pending.",
        ],
    }
}
