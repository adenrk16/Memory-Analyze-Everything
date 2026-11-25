use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashMap;
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_processes::{load_isf, read_virtual_bytes, scan_macos_processes};

const MAX_POLICIES: usize = 4096;
const MAX_HANDLERS: usize = 100_000;
const MAX_STRUCTURE_SIZE: usize = 16 * 1024;
const MAX_NAME_LENGTH: usize = 255;
const KERNEL_BASE: u64 = 0xffff_ff80_0000_0000;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct MacosTrustedbsdHandler {
    pub policy_address: u64,
    pub policy_name: String,
    pub member: String,
    pub handler_address: u64,
    pub handler_symbol: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosTrustedbsdResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub kaslr_slide: Option<u64>,
    pub kernel_page_table_root: Option<u64>,
    pub symbol_source: Option<String>,
    pub policy_list_address: Option<u64>,
    pub policy_slot_count: usize,
    pub policies_seen: usize,
    pub handlers: Vec<MacosTrustedbsdHandler>,
    pub policy_limit: usize,
    pub handler_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Enumerate loaded MAC policies and non-null callbacks in their ops tables.
pub fn scan_macos_trustedbsd(
    image: &MemoryImage,
    max_policies: usize,
    max_handlers: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosTrustedbsdResult> {
    let max_policies = max_policies.clamp(1, MAX_POLICIES);
    let max_handlers = max_handlers.clamp(1, MAX_HANDLERS);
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
            max_policies,
            max_handlers,
            process_scan.limitations.join("; "),
        ));
    };
    let isf = load_isf(Path::new(symbol_source))?;
    let pointer_size = isf
        .pointer("/base_types/pointer/size")
        .and_then(Value::as_u64)
        .context("ISF does not define the macOS pointer width")?;
    if pointer_size != 8 {
        bail!("macOS TrustedBSD extraction currently requires 64-bit pointers");
    }
    let list_symbol = isf
        .pointer("/symbols/mac_policy_list/address")
        .and_then(Value::as_u64)
        .and_then(|address| address.checked_add(slide))
        .context("ISF mac_policy_list symbol is missing or overflows after KASLR slide")?;
    let list_type = type_info(&isf, "mac_policy_list")?;
    let list_size = structure_size(list_type, "mac_policy_list")?;
    let staticmax_offset = field_offset(list_type, "staticmax")?;
    let entries_offset = field_offset(list_type, "entries")?;
    let entries_field = field_type(list_type, "entries")?;
    let entries_pointer_type = entries_field
        .pointer("/subtype/name")
        .and_then(Value::as_str)
        .context("ISF mac_policy_list.entries does not identify its element type")?;
    let entry_type = type_info(&isf, entries_pointer_type)?;
    let entry_size = structure_size(entry_type, entries_pointer_type)?;
    let conf_offset = field_offset(entry_type, "mpc")?;
    let conf_type = field_type(entry_type, "mpc")?
        .get("name")
        .and_then(Value::as_str)
        .context("ISF mac_policy_list_element.mpc has no structure type")?;
    let conf_info = type_info(&isf, conf_type)?;
    let conf_size = structure_size(conf_info, conf_type)?;
    let name_offset = field_offset(conf_info, "mpc_name")?;
    let ops_offset = field_offset(conf_info, "mpc_ops")?;
    let ops_type = field_type(conf_info, "mpc_ops")?
        .get("name")
        .and_then(Value::as_str)
        .context("ISF mac_policy_conf.mpc_ops has no structure type")?;
    let ops_info = type_info(&isf, ops_type)?;
    let ops_size = structure_size(ops_info, ops_type)?;
    let mut callback_fields = Vec::new();
    let ops_fields = ops_info
        .get("fields")
        .and_then(Value::as_object)
        .context("ISF mac_policy_ops has no fields")?;
    for (name, field) in ops_fields {
        let Some(field_type) = field.get("type") else {
            continue;
        };
        let is_function_pointer = field_type.get("kind").and_then(Value::as_str) == Some("pointer")
            && field_type.pointer("/subtype/kind").and_then(Value::as_str) == Some("function");
        if !is_function_pointer {
            continue;
        }
        let Some(offset) = field
            .get("offset")
            .and_then(Value::as_u64)
            .and_then(|offset| usize::try_from(offset).ok())
        else {
            continue;
        };
        if offset.checked_add(8).is_none_or(|end| end > ops_size) {
            bail!("ISF mac_policy_ops.{name} exceeds its structure size");
        }
        callback_fields.push((name.as_str(), offset));
    }
    callback_fields.sort_by_key(|(name, offset)| (*offset, *name));
    for (offset, size, structure, field) in [
        (
            staticmax_offset,
            4usize,
            list_size,
            "mac_policy_list.staticmax",
        ),
        (entries_offset, 8, list_size, "mac_policy_list.entries"),
        (conf_offset, 8, entry_size, "mac_policy_list_element.mpc"),
        (name_offset, 8, conf_size, "mac_policy_conf.mpc_name"),
        (ops_offset, 8, conf_size, "mac_policy_conf.mpc_ops"),
    ] {
        if offset.checked_add(size).is_none_or(|end| end > structure) {
            bail!("ISF field {field} exceeds its containing structure");
        }
    }

    let list = read_virtual_bytes(image, kernel_root, list_symbol, list_size)?;
    let staticmax = read_u32(&list, staticmax_offset)? as usize;
    let total_slot_count = staticmax
        .checked_add(1)
        .filter(|count| *count <= MAX_POLICIES)
        .context("mac_policy_list.staticmax exceeds the configured policy bound")?;
    let slot_count = total_slot_count.min(max_policies);
    let entries_address = read_u64(&list, entries_offset)?;
    if !is_kernel_pointer(entries_address) {
        return Ok(MacosTrustedbsdResult {
            extractor: "macos_trustedbsd",
            status: "incomplete",
            kernel_banner: process_scan.kernel_banner,
            kaslr_slide: Some(slide),
            kernel_page_table_root: Some(kernel_root),
            symbol_source: Some(symbol_source.to_string()),
            policy_list_address: Some(list_symbol),
            policy_slot_count: total_slot_count,
            policies_seen: 0,
            handlers: Vec::new(),
            policy_limit: max_policies,
            handler_limit: max_handlers,
            truncated: false,
            diagnostics: vec!["mac_policy_list.entries is null or not a kernel pointer".into()],
            limitations: limitations(),
        });
    }

    let symbols = exact_symbol_names(&isf, slide);
    let mut handlers = Vec::new();
    let mut diagnostics = Vec::new();
    let mut policies_seen = 0;
    let mut truncated = process_scan.status != "complete" || slot_count < total_slot_count;
    for index in 0..slot_count {
        let Some(slot_address) = index
            .checked_mul(entry_size)
            .and_then(|offset| u64::try_from(offset).ok())
            .and_then(|offset| entries_address.checked_add(offset))
        else {
            diagnostics.push(format!(
                "mac_policy_list.entries[{index}] address overflows"
            ));
            break;
        };
        let entry = match read_virtual_bytes(image, kernel_root, slot_address, entry_size) {
            Ok(bytes) => bytes,
            Err(error) => {
                diagnostics.push(format!("unreadable MAC policy slot {index}: {error:#}"));
                continue;
            }
        };
        let policy_address = read_u64(&entry, conf_offset)?;
        if policy_address == 0 {
            continue;
        }
        if !is_kernel_pointer(policy_address) {
            diagnostics.push(format!(
                "MAC policy slot {index} has invalid pointer 0x{policy_address:x}"
            ));
            continue;
        }
        policies_seen += 1;
        let conf = match read_virtual_bytes(image, kernel_root, policy_address, conf_size) {
            Ok(bytes) => bytes,
            Err(error) => {
                diagnostics.push(format!(
                    "unreadable mac_policy_conf at 0x{policy_address:x}: {error:#}"
                ));
                continue;
            }
        };
        let name_pointer = read_u64(&conf, name_offset)?;
        let policy_name = if is_kernel_pointer(name_pointer) {
            match read_c_string(image, kernel_root, name_pointer) {
                Ok(name) => name,
                Err(error) => {
                    diagnostics.push(format!(
                        "unreadable MAC policy name at slot {index}: {error:#}"
                    ));
                    "N/A".to_string()
                }
            }
        } else {
            "N/A".to_string()
        };
        let ops_address = read_u64(&conf, ops_offset)?;
        if !is_kernel_pointer(ops_address) {
            diagnostics.push(format!(
                "MAC policy {policy_name} has invalid ops pointer 0x{ops_address:x}"
            ));
            continue;
        }
        let ops = match read_virtual_bytes(image, kernel_root, ops_address, ops_size) {
            Ok(bytes) => bytes,
            Err(error) => {
                diagnostics.push(format!(
                    "unreadable mac_policy_ops for {policy_name}: {error:#}"
                ));
                continue;
            }
        };
        for (member, offset) in &callback_fields {
            let callback = read_u64(&ops, *offset)?;
            if callback == 0 {
                continue;
            }
            if handlers.len() >= max_handlers {
                truncated = true;
                break;
            }
            handlers.push(MacosTrustedbsdHandler {
                policy_address,
                policy_name: policy_name.clone(),
                member: (*member).to_string(),
                handler_address: callback,
                handler_symbol: symbols.get(&callback).cloned(),
            });
        }
        if truncated && handlers.len() >= max_handlers {
            break;
        }
    }
    let status = if truncated || !diagnostics.is_empty() {
        "incomplete"
    } else if policies_seen == 0 {
        "not_found"
    } else {
        "found"
    };
    Ok(MacosTrustedbsdResult {
        extractor: "macos_trustedbsd",
        status,
        kernel_banner: process_scan.kernel_banner,
        kaslr_slide: Some(slide),
        kernel_page_table_root: Some(kernel_root),
        symbol_source: Some(symbol_source.to_string()),
        policy_list_address: Some(list_symbol),
        policy_slot_count: total_slot_count,
        policies_seen,
        handlers,
        policy_limit: max_policies,
        handler_limit: max_handlers,
        truncated,
        diagnostics,
        limitations: limitations(),
    })
}

fn limitations() -> Vec<&'static str> {
    vec![
        "Walks mac_policy_list entries and reports non-null function-pointer members in each mac_policy_ops table; exact kernel ISF symbol matches are named.",
        "Requires exact-banner macOS symbols and captured x86_64 kernel page tables. The initial profile path covers Mavericks 10.9.3 x64; additional releases and image comparison remain pending.",
        "Kext module ranges and non-exact handler symbol attribution are not included. Non-null policy callbacks are review leads and do not alone prove a malicious hook.",
    ]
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

fn read_c_string(image: &MemoryImage, root: u64, address: u64) -> Result<String> {
    let bytes = read_virtual_bytes(image, root, address, MAX_NAME_LENGTH)?;
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    Ok(String::from_utf8_lossy(&bytes[..end]).trim().to_string())
}

fn read_u64(bytes: &[u8], offset: usize) -> Result<u64> {
    let value = bytes
        .get(offset..offset + 8)
        .context("MAC policy pointer field is truncated")?;
    Ok(u64::from_le_bytes(value.try_into().expect("8-byte slice")))
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32> {
    let value = bytes
        .get(offset..offset + 4)
        .context("MAC policy integer field is truncated")?;
    Ok(u32::from_le_bytes(value.try_into().expect("4-byte slice")))
}

fn is_kernel_pointer(address: u64) -> bool {
    address >= KERNEL_BASE || address >= 0x0000_00ff_8000_0000
}

fn blocked_result(
    banner: Option<String>,
    slide: Option<u64>,
    kernel_root: Option<u64>,
    symbol_source: Option<String>,
    max_policies: usize,
    max_handlers: usize,
    diagnostic: String,
) -> MacosTrustedbsdResult {
    MacosTrustedbsdResult {
        extractor: "macos_trustedbsd",
        status: "blocked",
        kernel_banner: banner,
        kaslr_slide: slide,
        kernel_page_table_root: kernel_root,
        symbol_source,
        policy_list_address: None,
        policy_slot_count: 0,
        policies_seen: 0,
        handlers: Vec::new(),
        policy_limit: max_policies,
        handler_limit: max_handlers,
        truncated: false,
        diagnostics: vec![diagnostic],
        limitations: vec![
            "Requires exact-banner macOS symbols and captured x86_64 kernel page tables.",
            "The initial profile path covers Mavericks 10.9.3 x64; additional releases and image comparison remain pending.",
        ],
    }
}
