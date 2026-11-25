use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashMap;
use std::collections::HashSet;
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_processes::{
    load_isf, read_virtual_bytes, read_virtual_u64, scan_macos_processes,
};

const MAX_FILTERS: usize = 4096;
const MAX_HANDLERS: usize = 61_440;
const MAX_STRUCTURE_SIZE: usize = 16 * 1024;
const MAX_STRING_LENGTH: usize = 128;
const KERNEL_BASE: u64 = 0xffff_ff80_0000_0000;
const CALLBACK_FIELDS: [&str; 15] = [
    "sf_unregistered",
    "sf_attach",
    "sf_detach",
    "sf_notify",
    "sf_getpeername",
    "sf_getsockname",
    "sf_data_in",
    "sf_data_out",
    "sf_connect_in",
    "sf_connect_out",
    "sf_bind",
    "sf_setoption",
    "sf_getoption",
    "sf_listen",
    "sf_ioctl",
];

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct MacosSocketFilterHandler {
    pub filter_address: u64,
    pub name: String,
    pub member: String,
    pub socket_address: Option<u64>,
    pub handler_address: u64,
    pub handler_symbol: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosSocketFiltersResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub kaslr_slide: Option<u64>,
    pub kernel_page_table_root: Option<u64>,
    pub symbol_source: Option<String>,
    pub list_status: &'static str,
    pub filters_seen: usize,
    pub handlers: Vec<MacosSocketFilterHandler>,
    pub filter_limit: usize,
    pub handler_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Walk `sock_filter_head` and report the non-null sflt_filter callbacks.
pub fn scan_macos_socket_filters(
    image: &MemoryImage,
    max_filters: usize,
    max_handlers: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosSocketFiltersResult> {
    let max_filters = max_filters.clamp(1, MAX_FILTERS);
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
            max_filters,
            max_handlers,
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
        bail!("macOS socket-filter extraction currently requires 64-bit pointers");
    }
    let container_type = type_info(&isf, "socket_filter")?;
    let container_size = structure_size(container_type, "socket_filter")?;
    let operation_type = type_info(&isf, "sflt_filter")?;
    let operation_size = structure_size(operation_type, "sflt_filter")?;
    let entry_type = type_info(&isf, "socket_filter_entry")?;
    let entry_size = structure_size(entry_type, "socket_filter_entry")?;
    let filter_offset = field_offset(container_type, "sf_filter")?;
    let entry_head_offset = field_offset(container_type, "sf_entry_head")?;
    let global_link_offset = field_offset(container_type, "sf_global_next")?;
    let global_link_type = field_type(container_type, "sf_global_next")?
        .get("name")
        .and_then(Value::as_str)
        .context("ISF socket_filter.sf_global_next has no structure type")?;
    let next_offset = global_link_offset
        .checked_add(field_offset(
            type_info(&isf, global_link_type)?,
            "tqe_next",
        )?)
        .context("socket-filter list next offset overflows")?;
    let name_offset = field_offset(operation_type, "sf_name")?;
    let mut callback_offsets = Vec::with_capacity(CALLBACK_FIELDS.len());
    for member in CALLBACK_FIELDS {
        let offset = field_offset(operation_type, member)?;
        if offset.checked_add(8).is_none_or(|end| end > operation_size) {
            bail!("ISF sflt_filter.{member} exceeds its structure size");
        }
        callback_offsets.push((member, offset));
    }
    let socket_offset = field_offset(entry_type, "sfe_socket")?;
    let head_type = isf
        .pointer("/symbols/sock_filter_head/type/name")
        .and_then(Value::as_str)
        .context("ISF sock_filter_head does not identify its list-head type")?;
    let first_offset = field_offset(type_info(&isf, head_type)?, "tqh_first")?;
    let head_address = isf
        .pointer("/symbols/sock_filter_head/address")
        .and_then(Value::as_u64)
        .and_then(|address| address.checked_add(slide))
        .context("ISF sock_filter_head address is missing or overflows after KASLR slide")?;
    for (offset, size, field, structure_size) in [
        (
            next_offset,
            8usize,
            "socket_filter.sf_global_next.tqe_next",
            container_size,
        ),
        (
            filter_offset,
            operation_size,
            "socket_filter.sf_filter",
            container_size,
        ),
        (
            entry_head_offset,
            8,
            "socket_filter.sf_entry_head",
            container_size,
        ),
        (name_offset, 8, "sflt_filter.sf_name", operation_size),
        (
            socket_offset,
            8,
            "socket_filter_entry.sfe_socket",
            entry_size,
        ),
    ] {
        if offset
            .checked_add(size)
            .is_none_or(|end| end > structure_size)
        {
            bail!("ISF field {field} exceeds its containing structure");
        }
    }

    let symbols = exact_symbol_names(&isf, slide);
    let first_address = head_address
        .checked_add(first_offset as u64)
        .context("socket-filter list head address overflows")?;
    let mut current = read_virtual_u64(image, kernel_root, first_address)?;
    let mut handlers = Vec::new();
    let mut diagnostics = Vec::new();
    let mut seen = HashSet::new();
    let mut filters_seen = 0;
    let mut truncated = process_scan.status != "complete";
    while current != 0 {
        if filters_seen >= max_filters {
            truncated = true;
            break;
        }
        if !is_kernel_pointer(current) || current % 8 != 0 {
            diagnostics.push(format!(
                "socket-filter list contains invalid pointer 0x{current:x}"
            ));
            break;
        }
        if !seen.insert(current) {
            diagnostics.push(format!("socket-filter list cycle repeated 0x{current:x}"));
            break;
        }
        if seen.len() > MAX_FILTERS {
            diagnostics.push("socket-filter list exceeded the 4,096-filter safety bound".into());
            truncated = true;
            break;
        }
        filters_seen += 1;
        let container = match read_virtual_bytes(image, kernel_root, current, container_size) {
            Ok(bytes) => bytes,
            Err(error) => {
                diagnostics.push(format!(
                    "unreadable socket_filter at 0x{current:x}: {error:#}"
                ));
                break;
            }
        };
        let filter_address = current
            .checked_add(filter_offset as u64)
            .context("embedded sflt_filter address overflows")?;
        let operation = match read_virtual_bytes(image, kernel_root, filter_address, operation_size)
        {
            Ok(bytes) => bytes,
            Err(error) => {
                diagnostics.push(format!(
                    "unreadable sflt_filter at 0x{filter_address:x}: {error:#}"
                ));
                current = read_u64(&container, next_offset)?;
                continue;
            }
        };
        let name_pointer = read_u64(&operation, name_offset)?;
        let name = if is_kernel_pointer(name_pointer) {
            match read_c_string(image, kernel_root, name_pointer, MAX_STRING_LENGTH) {
                Ok(name) => name,
                Err(error) => {
                    diagnostics.push(format!("unreadable socket-filter name: {error:#}"));
                    String::new()
                }
            }
        } else {
            String::new()
        };
        let entry_pointer = read_u64(&container, entry_head_offset)?;
        let socket_address = if is_kernel_pointer(entry_pointer) {
            let entry = match read_virtual_bytes(image, kernel_root, entry_pointer, entry_size) {
                Ok(bytes) => Some(bytes),
                Err(error) => {
                    diagnostics.push(format!(
                        "unreadable socket_filter_entry at 0x{entry_pointer:x}: {error:#}"
                    ));
                    None
                }
            };
            entry
                .as_deref()
                .and_then(|bytes| read_u64(bytes, socket_offset).ok())
                .filter(|address| *address != 0)
        } else {
            None
        };
        for (member, offset) in &callback_offsets {
            let handler = read_u64(&operation, *offset)?;
            if handler == 0 {
                continue;
            }
            if handlers.len() >= max_handlers {
                truncated = true;
                break;
            }
            handlers.push(MacosSocketFilterHandler {
                filter_address,
                name: name.clone(),
                member: (*member).to_string(),
                socket_address,
                handler_address: handler,
                handler_symbol: symbols.get(&handler).cloned(),
            });
        }
        if truncated && handlers.len() >= max_handlers {
            break;
        }
        current = read_u64(&container, next_offset)?;
    }
    let status = if truncated || !diagnostics.is_empty() {
        "incomplete"
    } else if handlers.is_empty() {
        "not_found"
    } else {
        "found"
    };
    Ok(MacosSocketFiltersResult {
        extractor: "macos_socket_filters",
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
        filters_seen,
        handlers,
        filter_limit: max_filters,
        handler_limit: max_handlers,
        truncated,
        diagnostics,
        limitations: vec![
            "Walks the ISF-described sock_filter_head TAILQ and checks the 15 callback members used by Volatility 3 Socket_filters; active socket information comes from the filter's first socket entry.",
            "Requires exact-banner macOS symbols and captured x86_64 kernel page tables. The initial profile path covers Mavericks 10.9.3 x64; additional releases and image comparison remain pending.",
            "Kext callback attribution and later socket entries in a filter's entry list are not enumerated. Non-null callbacks are reported as review leads, not proof of hooking.",
        ],
    })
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

fn read_c_string(image: &MemoryImage, root: u64, address: u64, length: usize) -> Result<String> {
    if length == 0 || length > MAX_STRING_LENGTH {
        bail!("socket-filter name length exceeds the safety bound");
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
        .context("socket-filter pointer field is truncated")?;
    Ok(u64::from_le_bytes(value.try_into().expect("8-byte slice")))
}

fn is_kernel_pointer(address: u64) -> bool {
    address >= KERNEL_BASE || address >= 0x0000_00ff_8000_0000
}

fn blocked_result(
    banner: Option<String>,
    slide: Option<u64>,
    kernel_root: Option<u64>,
    symbol_source: Option<String>,
    max_filters: usize,
    max_handlers: usize,
    process_status: &'static str,
    diagnostic: String,
) -> MacosSocketFiltersResult {
    MacosSocketFiltersResult {
        extractor: "macos_socket_filters",
        status: "blocked",
        kernel_banner: banner,
        kaslr_slide: slide,
        kernel_page_table_root: kernel_root,
        symbol_source,
        list_status: process_status,
        filters_seen: 0,
        handlers: Vec::new(),
        filter_limit: max_filters,
        handler_limit: max_handlers,
        truncated: false,
        diagnostics: vec![diagnostic],
        limitations: vec![
            "Requires exact-banner macOS symbols and captured x86_64 kernel page tables.",
            "The initial profile path covers Mavericks 10.9.3 x64; additional releases and image comparison remain pending.",
        ],
    }
}
