use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashMap;
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_lsmod::scan_macos_lsmod_with_process_scan;
use crate::macos_processes::{
    load_isf, read_virtual_bytes, read_virtual_u64, scan_macos_processes,
};

const MAX_ROWS: usize = 16_384;
const MAX_DICT: usize = 16_384;
const MAX_MATCHES: usize = 4096;
const KERNEL_BASE: u64 = 0xffff_ff80_0000_0000;
const BANNER: &str = "Darwin Kernel Version 13.3.0";

#[derive(Clone, Debug, Serialize)]
pub struct MacosNotifier {
    pub notification: String,
    pub notifier_address: u64,
    pub matches: Vec<String>,
    pub handler_address: u64,
    pub handler_symbol: Option<String>,
    pub module: Option<String>,
    pub status: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosNotifiersResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub symbol_source: Option<String>,
    pub notifications_address: Option<u64>,
    pub notifiers: Vec<MacosNotifier>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

pub fn scan_macos_notifiers(
    image: &MemoryImage,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosNotifiersResult> {
    let limit = max_results.clamp(1, MAX_ROWS);
    let scan = scan_macos_processes(image, 100_000, symbols_path)?;
    let (Some(source), Some(root), Some(slide)) = (
        scan.symbol_source.as_deref(),
        scan.kernel_page_table_root,
        scan.kaslr_slide,
    ) else {
        return Ok(blocked(
            &scan,
            limit,
            "Exact-banner macOS symbols and captured kernel page tables are required.",
        ));
    };
    if !scan
        .kernel_banner
        .as_deref()
        .is_some_and(|v| v.contains(BANNER))
    {
        return Ok(blocked(
            &scan,
            limit,
            "The recovered OS class offsets currently support Darwin 13.3.0 (Mavericks 10.9.3) x64.",
        ));
    }
    let isf = load_isf(Path::new(source))?;
    let sym = isf
        .pointer("/symbols/_ZL14gNotifications/address")
        .and_then(Value::as_u64)
        .context("ISF does not contain the gNotifications C++ symbol")?;
    let global = sym
        .checked_add(slide)
        .context("gNotifications address overflows")?;
    let root_obj = read_virtual_u64(image, root, global)?;
    let symbols = isf
        .pointer("/symbols")
        .and_then(Value::as_object)
        .context("ISF symbol table is invalid")?
        .iter()
        .filter_map(|(name, v)| {
            v.get("address")
                .and_then(Value::as_u64)
                .and_then(|a| a.checked_add(slide))
                .map(|a| (a, name.clone()))
        })
        .collect::<HashMap<_, _>>();
    let modules = scan_macos_lsmod_with_process_scan(image, &scan, 16_384)?.modules;
    let mut rows = Vec::new();
    let mut diagnostics = Vec::new();
    let mut truncated = scan.truncated;
    let notifications = match dictionary(image, root, root_obj) {
        Ok(entries) => entries,
        Err(e) => {
            return Ok(incomplete(
                &scan,
                limit,
                global,
                format!("gNotifications dictionary unreadable: {e:#}"),
            ));
        }
    };
    for (key_obj, ordered_obj) in notifications {
        let key = read_osstring(image, root, key_obj)
            .unwrap_or_else(|_| format!("<unreadable@0x{key_obj:x}>"));
        let ordered = match read_virtual_bytes(image, root, ordered_obj, 56) {
            Ok(b) => b,
            Err(e) => {
                diagnostics.push(format!("notification set for {key} unreadable: {e:#}"));
                continue;
            }
        };
        let array = u64_at(&ordered, 24)?;
        let count = u32_at(&ordered, 48)? as usize;
        if count > MAX_MATCHES || (count > 0 && !kernel_ptr(array)) {
            diagnostics.push(format!("notification set {key} has invalid array/count"));
            continue;
        }
        for i in 0..count {
            if rows.len() >= limit {
                truncated = true;
                break;
            }
            let slot = array
                .checked_add((i * 8) as u64)
                .context("notifier array address overflow")?;
            let notifier = match read_virtual_u64(image, root, slot) {
                Ok(v) if kernel_ptr(v) => v,
                Ok(_) => {
                    diagnostics.push(format!("{key} notifier {i} pointer invalid"));
                    continue;
                }
                Err(e) => {
                    diagnostics.push(format!("{key} notifier {i} unreadable: {e:#}"));
                    continue;
                }
            };
            let data = match read_virtual_bytes(image, root, notifier, 96) {
                Ok(v) => v,
                Err(e) => {
                    diagnostics.push(format!("notifier 0x{notifier:x} unreadable: {e:#}"));
                    continue;
                }
            };
            let matching = u64_at(&data, 24)?;
            let compat_handler = u64_at(&data, 40)?;
            let handler = if compat_handler != 0 {
                compat_handler
            } else {
                u64_at(&data, 32)?
            };
            if handler == 0 {
                diagnostics.push(format!("notifier 0x{notifier:x} has null handler"));
                continue;
            }
            let match_entries = match dictionary(image, root, matching) {
                Ok(v) => v,
                Err(e) => {
                    diagnostics.push(format!(
                        "notifier matches at 0x{matching:x} unreadable: {e:#}"
                    ));
                    Vec::new()
                }
            };
            let matches = match_entries
                .iter()
                .take(MAX_MATCHES)
                .filter_map(|(_, v)| read_osstring(image, root, *v).ok())
                .collect::<Vec<_>>();
            let handler_symbol = symbols.get(&handler).cloned();
            let module = modules
                .iter()
                .find(|m| {
                    m.module_address.is_some_and(|start| {
                        m.size > 0 && handler >= start && handler < start.saturating_add(m.size)
                    })
                })
                .map(|m| m.name.clone());
            let known = handler_symbol.is_some() || module.is_some();
            rows.push(MacosNotifier {
                notification: key.clone(),
                notifier_address: notifier,
                matches,
                handler_address: handler,
                handler_symbol,
                module,
                status: if known { "OK" } else { "UNKNOWN" },
            });
        }
        if rows.len() >= limit {
            truncated = true;
            break;
        }
    }
    let incomplete = truncated || !diagnostics.is_empty() || scan.status != "complete";
    Ok(MacosNotifiersResult {
        extractor: "macos_notifiers",
        status: if incomplete {
            "incomplete"
        } else if rows.is_empty() {
            "not_found"
        } else {
            "found"
        },
        kernel_banner: scan.kernel_banner.clone(),
        symbol_source: Some(source.into()),
        notifications_address: Some(global),
        notifiers: rows,
        result_limit: limit,
        truncated,
        diagnostics,
        limitations: vec![
            "Uses OS class offsets from the Volatility 2 Mavericks 10.9.3 x64 profile because these definitions are absent from the local ISF.",
            "Exact kernel symbol and linked kext range matches are reported; UNKNOWN callbacks may be valid external code and are not proof of a hook.",
            "Other macOS releases and image comparison remain pending.",
        ],
    })
}

// Mavericks OSCollection layouts from the Volatility 2 profile: OSDictionary
// stores dictEntry pointers at +24 and count at +32; dictEntry is 16 bytes.
fn dictionary(image: &MemoryImage, root: u64, object: u64) -> Result<Vec<(u64, u64)>> {
    if !kernel_ptr(object) || object % 8 != 0 {
        anyhow::bail!("invalid OSDictionary pointer 0x{object:x}");
    }
    let bytes = read_virtual_bytes(image, root, object, 56)?;
    let entries = u64_at(&bytes, 24)?;
    let count = u32_at(&bytes, 32)? as usize;
    let capacity = u32_at(&bytes, 36)? as usize;
    if count > capacity || capacity > MAX_DICT || (count > 0 && !kernel_ptr(entries)) {
        anyhow::bail!("invalid OSDictionary bounds ({count}/{capacity})");
    }
    let mut result = Vec::with_capacity(count);
    for i in 0..count {
        let address = entries
            .checked_add((i * 16) as u64)
            .context("dictionary entry address overflow")?;
        let e = read_virtual_bytes(image, root, address, 16)?;
        let key = u64_at(&e, 0)?;
        let value = u64_at(&e, 8)?;
        if kernel_ptr(key) && kernel_ptr(value) {
            result.push((key, value));
        }
    }
    Ok(result)
}
fn read_osstring(image: &MemoryImage, root: u64, object: u64) -> Result<String> {
    if !kernel_ptr(object) {
        anyhow::bail!("invalid OSString pointer")
    };
    let b = read_virtual_bytes(image, root, object, 32)?;
    let n = (u32_at(&b, 16)? as usize).min(4096);
    let p = u64_at(&b, 24)?;
    if n == 0 || !kernel_ptr(p) {
        anyhow::bail!("invalid OSString fields")
    };
    let b = read_virtual_bytes(image, root, p, n)?;
    let end = b.iter().position(|v| *v == 0).unwrap_or(b.len());
    Ok(String::from_utf8_lossy(&b[..end]).into_owned())
}
fn u32_at(b: &[u8], o: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        b.get(o..o + 4)
            .context("truncated 32-bit field")?
            .try_into()?,
    ))
}
fn u64_at(b: &[u8], o: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(
        b.get(o..o + 8)
            .context("truncated 64-bit field")?
            .try_into()?,
    ))
}
fn kernel_ptr(v: u64) -> bool {
    v >= KERNEL_BASE || v >= 0x0000_00ff_8000_0000
}
fn blocked(
    s: &crate::macos_processes::MacosProcessResult,
    n: usize,
    d: &str,
) -> MacosNotifiersResult {
    MacosNotifiersResult {
        extractor: "macos_notifiers",
        status: "blocked",
        kernel_banner: s.kernel_banner.clone(),
        symbol_source: s.symbol_source.clone(),
        notifications_address: None,
        notifiers: Vec::new(),
        result_limit: n,
        truncated: false,
        diagnostics: vec![d.into()],
        limitations: vec!["Only the Mavericks 10.9.3 x64 class layout is currently supported."],
    }
}
fn incomplete(
    s: &crate::macos_processes::MacosProcessResult,
    n: usize,
    a: u64,
    d: String,
) -> MacosNotifiersResult {
    let mut r = blocked(s, n, "Notification dictionary traversal failed.");
    r.status = "incomplete";
    r.notifications_address = Some(a);
    r.diagnostics = vec![d];
    r
}
