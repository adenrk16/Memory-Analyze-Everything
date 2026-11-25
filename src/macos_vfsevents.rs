use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::Value;
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_processes::{
    load_isf, read_virtual_bytes, read_virtual_u64, scan_macos_processes,
};

const MAX_WATCHERS: usize = 256;
const EVENT_TYPES: [&str; 13] = [
    "CREATE_FILE",
    "DELETE",
    "STAT_CHANGED",
    "RENAME",
    "CONTENT_MODIFIED",
    "EXCHANGE",
    "FINDER_INFO_CHANGED",
    "CREATE_DIR",
    "CHOWN",
    "XATTR_MODIFIED",
    "XATTR_REMOVED",
    "DOCID_CREATED",
    "DOCID_CHANGED",
];
const KERNEL_BASE: u64 = 0xffff_ff80_0000_0000;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct MacosVfsEventWatcher {
    pub kernel_virtual_address: u64,
    pub process_name: String,
    pub pid: i32,
    pub events: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosVfsEventsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub kaslr_slide: Option<u64>,
    pub kernel_page_table_root: Option<u64>,
    pub symbol_source: Option<String>,
    pub watcher_slots: usize,
    pub watchers: Vec<MacosVfsEventWatcher>,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Scan the ISF-described fixed watcher table for processes subscribed to VFS events.
pub fn scan_macos_vfsevents(
    image: &MemoryImage,
    max_watchers: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosVfsEventsResult> {
    let max_watchers = max_watchers.clamp(1, MAX_WATCHERS);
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
            process_scan.limitations.join("; "),
        ));
    };
    let isf = load_isf(Path::new(symbol_source))?;
    let pointer_size = isf
        .pointer("/base_types/pointer/size")
        .and_then(Value::as_u64)
        .context("ISF does not define the macOS pointer width")?;
    if pointer_size != 8 {
        bail!("macOS VFS event extraction currently requires 64-bit pointers");
    }
    let symbol = isf
        .pointer("/symbols/watcher_table")
        .context("matched ISF has no watcher_table symbol")?;
    let table_address = symbol
        .get("address")
        .and_then(Value::as_u64)
        .and_then(|address| address.checked_add(slide))
        .context("ISF watcher_table address is missing or overflows after KASLR slide")?;
    let slot_count = symbol
        .pointer("/type/count")
        .and_then(Value::as_u64)
        .and_then(|count| usize::try_from(count).ok())
        .filter(|count| (1..=MAX_WATCHERS).contains(count))
        .context("ISF watcher_table is not a bounded fixed-size array")?;
    let watcher_type = symbol
        .pointer("/type/subtype/subtype/name")
        .and_then(Value::as_str)
        .context("ISF watcher_table element does not identify fs_event_watcher")?;
    let watcher_info = type_info(&isf, watcher_type)?;
    let watcher_size = structure_size(watcher_info)?;
    let event_list_offset = field_offset(watcher_info, "event_list")?;
    let process_name_offset = field_offset(watcher_info, "proc_name")?;
    let process_name_count = field_type(watcher_info, "proc_name")?
        .get("count")
        .and_then(Value::as_u64)
        .and_then(|count| usize::try_from(count).ok())
        .filter(|count| (1..=256).contains(count))
        .context("ISF fs_event_watcher.proc_name is not a bounded character array")?;
    let pid_offset = field_offset(watcher_info, "pid")?;
    let num_events_offset = field_offset(watcher_info, "num_events")?;
    for (offset, size, field) in [
        (event_list_offset, 8usize, "event_list"),
        (process_name_offset, process_name_count, "proc_name"),
        (pid_offset, 4, "pid"),
        (num_events_offset, 4, "num_events"),
    ] {
        if offset
            .checked_add(size)
            .is_none_or(|end| end > watcher_size)
        {
            bail!("ISF fs_event_watcher.{field} exceeds its structure size");
        }
    }
    let mut watchers = Vec::new();
    let mut diagnostics = Vec::new();
    let truncated = process_scan.status != "complete" || slot_count > max_watchers;
    let scan_slots = slot_count.min(max_watchers);
    for index in 0..scan_slots {
        let slot_address = table_address
            .checked_add((index as u64) * 8)
            .context("watcher_table slot address overflows")?;
        let watcher_address = read_virtual_u64(image, kernel_root, slot_address)?;
        if watcher_address == 0 {
            continue;
        }
        if !is_kernel_pointer(watcher_address) || watcher_address % 8 != 0 {
            diagnostics.push(format!(
                "watcher_table[{index}] contains invalid pointer 0x{watcher_address:x}"
            ));
            continue;
        }
        let watcher = match read_virtual_bytes(image, kernel_root, watcher_address, watcher_size) {
            Ok(bytes) => bytes,
            Err(error) => {
                diagnostics.push(format!(
                    "watcher_table[{index}] at 0x{watcher_address:x} is unreadable: {error:#}"
                ));
                continue;
            }
        };
        let event_list = read_u64(&watcher, event_list_offset)?;
        if !is_kernel_pointer(event_list) {
            diagnostics.push(format!(
                "watcher_table[{index}] has an invalid event_list pointer 0x{event_list:x}"
            ));
            continue;
        }
        let event_bytes =
            match read_virtual_bytes(image, kernel_root, event_list, EVENT_TYPES.len()) {
                Ok(bytes) => bytes,
                Err(error) => {
                    diagnostics.push(format!(
                        "watcher_table[{index}] event list is unreadable: {error:#}"
                    ));
                    continue;
                }
            };
        let mut events = Vec::new();
        for (event_index, event_name) in EVENT_TYPES.iter().enumerate() {
            if event_bytes[event_index] == 1 {
                events.push((*event_name).to_string());
            }
        }
        if events.is_empty() {
            continue;
        }
        let process_name = read_c_string(&watcher, process_name_offset, process_name_count)?;
        let pid = read_u32(&watcher, pid_offset)? as i32;
        let _num_events = read_u32(&watcher, num_events_offset)?;
        watchers.push(MacosVfsEventWatcher {
            kernel_virtual_address: watcher_address,
            process_name,
            pid,
            events,
        });
    }
    let status = if truncated || !diagnostics.is_empty() {
        "incomplete"
    } else if watchers.is_empty() {
        "not_found"
    } else {
        "found"
    };
    Ok(MacosVfsEventsResult {
        extractor: "macos_vfsevents",
        status,
        kernel_banner: process_scan.kernel_banner,
        kaslr_slide: Some(slide),
        kernel_page_table_root: Some(kernel_root),
        symbol_source: Some(symbol_source.to_string()),
        watcher_slots: slot_count,
        watchers,
        truncated,
        diagnostics,
        limitations: vec![
            "Reads the ISF-described watcher_table and the 13 event flags used by Volatility 3 VFSevents; only watchers with at least one active event are returned.",
            "Requires exact-banner macOS symbols and captured x86_64 kernel page tables. The initial profile path covers Mavericks 10.9.3 x64; additional releases and image comparison remain pending.",
            "The fixed watcher table only exposes current registrations; terminated processes and historical filesystem events are not recovered.",
        ],
    })
}

fn type_info<'a>(isf: &'a Value, name: &str) -> Result<&'a Value> {
    isf.pointer(&format!("/user_types/{name}"))
        .with_context(|| format!("ISF does not describe {name}"))
}

fn structure_size(info: &Value) -> Result<usize> {
    info.get("size")
        .and_then(Value::as_u64)
        .and_then(|size| usize::try_from(size).ok())
        .filter(|size| (8..=4096).contains(size))
        .context("ISF fs_event_watcher structure size is invalid")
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

fn read_c_string(bytes: &[u8], offset: usize, length: usize) -> Result<String> {
    let field = bytes
        .get(offset..offset + length)
        .context("fs_event_watcher.proc_name is truncated")?;
    let end = field
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(field.len());
    Ok(String::from_utf8_lossy(&field[..end]).trim().to_string())
}

fn read_u64(bytes: &[u8], offset: usize) -> Result<u64> {
    let field = bytes
        .get(offset..offset + 8)
        .context("VFS event pointer field is truncated")?;
    Ok(u64::from_le_bytes(field.try_into().expect("8-byte slice")))
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32> {
    let field = bytes
        .get(offset..offset + 4)
        .context("VFS event integer field is truncated")?;
    Ok(u32::from_le_bytes(field.try_into().expect("4-byte slice")))
}

fn is_kernel_pointer(address: u64) -> bool {
    address >= KERNEL_BASE || address >= 0x0000_00ff_8000_0000
}

fn blocked_result(
    banner: Option<String>,
    slide: Option<u64>,
    kernel_root: Option<u64>,
    symbol_source: Option<String>,
    diagnostic: String,
) -> MacosVfsEventsResult {
    MacosVfsEventsResult {
        extractor: "macos_vfsevents",
        status: "blocked",
        kernel_banner: banner,
        kaslr_slide: slide,
        kernel_page_table_root: kernel_root,
        symbol_source,
        watcher_slots: 0,
        watchers: Vec::new(),
        truncated: false,
        diagnostics: vec![diagnostic],
        limitations: vec![
            "Requires exact-banner macOS symbols and captured x86_64 kernel page tables.",
            "The initial profile path covers Mavericks 10.9.3 x64; additional releases and image comparison remain pending.",
        ],
    }
}
