use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_memory_regions::{MacosMemoryRegion, scan_macos_memory_regions};
use crate::macos_processes::{
    load_isf, read_virtual_u32, read_virtual_u64, scan_macos_processes, translate_x64,
};

const MAX_PROCESSES: usize = 100_000;
const MAX_SCAN_BYTES_PER_PROCESS: usize = 64 * 1024 * 1024;
const MAX_HISTORY_ENTRIES_PER_PROCESS: usize = 20_000;
const MAX_COMMAND_BYTES: usize = 4096;
const MAX_RESULTS: usize = 100_000;
const PAGE_SIZE: u64 = 4096;

#[derive(Clone, Debug, Serialize)]
pub struct MacosBashEntry {
    pub pid: i32,
    pub process_name: String,
    pub timestamp_unix_seconds: u64,
    pub command: String,
    pub entry_virtual_address: u64,
    pub line_virtual_address: u64,
    pub timestamp_virtual_address: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosBashProcess {
    pub pid: i32,
    pub process_name: String,
    pub status: &'static str,
    pub regions_scanned: usize,
    pub bytes_scanned: usize,
    pub unreadable_pages: usize,
    pub entries: Vec<MacosBashEntry>,
    pub truncated: bool,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosBashResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub symbol_source: Option<String>,
    pub pid_filter: Option<i32>,
    pub processes_scanned: usize,
    pub total_entry_count: usize,
    pub processes: Vec<MacosBashProcess>,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

/// Recover timestamped history records from writable private regions of macOS shells.
pub fn scan_macos_bash(
    image: &MemoryImage,
    pid_filter: Option<i32>,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosBashResult> {
    let max_results = max_results.clamp(1, MAX_RESULTS);
    let process_scan = scan_macos_processes(image, MAX_PROCESSES, symbols_path)?;
    let regions = scan_macos_memory_regions(image, pid_filter, MAX_PROCESSES, symbols_path)?;
    let (Some(symbol_source), Some(kernel_root)) = (
        regions.symbol_source.clone(),
        process_scan.kernel_page_table_root,
    ) else {
        return Ok(blocked(
            max_results,
            pid_filter,
            regions.kernel_banner,
            regions.symbol_source,
            "macOS kernel symbols or kernel page-table root are unavailable",
        ));
    };
    if process_scan.symbol_source.as_deref() != Some(symbol_source.as_str()) {
        return Ok(blocked(
            max_results,
            pid_filter,
            regions.kernel_banner,
            Some(symbol_source),
            "process and memory-map scans resolved different symbol sources",
        ));
    }
    let isf = load_isf(Path::new(&symbol_source))?;
    let proc_fields = isf
        .pointer("/user_types/proc/fields")
        .context("ISF does not describe proc fields")?;
    let task_offset = field_offset(proc_fields, "task")?;
    let task_fields = fields(&isf, "task")?;
    let task_map_offset = field_offset(task_fields, "map")?;
    let map_name = pointer_subtype_name(task_fields, "map")?;
    let map_fields = fields(&isf, map_name)?;
    let pmap_offset = field_offset(map_fields, "pmap")?;
    let pmap_name = pointer_subtype_name(map_fields, "pmap")?;
    let pmap_fields = fields(&isf, pmap_name)?;
    let cr3_offset = field_offset(pmap_fields, "pm_cr3")?;
    let task_map_kind_offset = field_offset(pmap_fields, "pm_task_map")?;
    let map_enum = pmap_fields
        .pointer("/pm_task_map/type/name")
        .and_then(Value::as_str)
        .context("ISF does not describe pmap.pm_task_map enum")?;
    let expected_map_kind = isf
        .pointer(&format!("/enums/{map_enum}/constants/TASK_MAP_64BIT"))
        .and_then(Value::as_u64)
        .context("ISF does not define TASK_MAP_64BIT")? as u32;

    let mut processes = Vec::new();
    let mut truncated = regions.truncated;
    let mut remaining = max_results;
    for process in &regions.processes {
        if !matches!(process.name.as_str(), "bash" | "sh" | "dash") {
            continue;
        }
        if processes.len() >= MAX_PROCESSES {
            truncated = true;
            break;
        }
        let mut scan = scan_process(
            image,
            kernel_root,
            process.pid,
            &process.name,
            process.kernel_virtual_address,
            &process.regions,
            process.status,
            task_offset,
            task_map_offset,
            pmap_offset,
            task_map_kind_offset,
            cr3_offset,
            expected_map_kind,
        );
        if scan.entries.len() > remaining {
            scan.entries.truncate(remaining);
            scan.truncated = true;
        }
        remaining = remaining.saturating_sub(scan.entries.len());
        truncated |= scan.truncated;
        processes.push(scan);
    }
    let total_entry_count = processes.iter().map(|process| process.entries.len()).sum();
    let incomplete = process_scan.status != "complete"
        || process_scan.truncated
        || regions.status != "complete"
        || truncated
        || processes.iter().any(|process| process.status != "complete");
    let status = if incomplete {
        "incomplete"
    } else if total_entry_count > 0 {
        "found"
    } else {
        "not_found_after_completed_checks"
    };
    let mut limitations = regions.limitations.clone();
    limitations.extend([
        "The scan covers process leaders named bash, sh, or dash and writable private non-submap regions; file-backed private mappings cannot always be distinguished from anonymous memory.",
        "The history-entry layout follows Bash hist_entry's two pointer fields (line, timestamp); Bash versions with a different structure layout are not validated.",
        "History entries may be stale and do not prove a command completed successfully.",
        "Per-process memory scanning is capped at 64 MiB, history candidates at 20,000, and unreadable pages remain incomplete.",
    ].into_iter().map(str::to_string));
    Ok(MacosBashResult {
        extractor: "macos-bash",
        status,
        kernel_banner: regions.kernel_banner,
        symbol_source: regions.symbol_source,
        pid_filter,
        processes_scanned: processes.len(),
        total_entry_count,
        processes,
        result_limit: max_results,
        truncated,
        completed_checks: vec![
            "the matching macOS ISF supplied proc/task/vm_map/pmap offsets and the 64-bit task-map value".into(),
            "shell process user page tables were resolved through task.map.pmap.pm_cr3".into(),
            "writable private regions were scanned for #timestamp strings referenced by Bash hist_entry records".into(),
        ],
        limitations,
    })
}

#[allow(clippy::too_many_arguments)]
fn scan_process(
    image: &MemoryImage,
    kernel_root: u64,
    pid: i32,
    process_name: &str,
    process_va: u64,
    regions: &[MacosMemoryRegion],
    region_status: &str,
    task_offset: u64,
    task_map_offset: u64,
    pmap_offset: u64,
    task_map_kind_offset: u64,
    cr3_offset: u64,
    expected_map_kind: u32,
) -> MacosBashProcess {
    let mut result = MacosBashProcess {
        pid,
        process_name: process_name.to_string(),
        status: "incomplete",
        regions_scanned: 0,
        bytes_scanned: 0,
        unreadable_pages: 0,
        entries: Vec::new(),
        truncated: false,
        diagnostic: None,
    };
    if region_status != "complete" {
        result.diagnostic = Some("process VM map is incomplete".into());
        return result;
    }
    let Some(task_address) = process_va.checked_add(task_offset) else {
        result.diagnostic = Some("proc.task address overflows".into());
        return result;
    };
    let task = match read_virtual_u64(image, kernel_root, task_address) {
        Ok(value) if value != 0 => value,
        Ok(_) => {
            result.diagnostic = Some("proc.task is null".into());
            return result;
        }
        Err(error) => {
            result.diagnostic = Some(format!("cannot read proc.task: {error:#}"));
            return result;
        }
    };
    let task_map = match read_virtual_u64(image, kernel_root, task + task_map_offset) {
        Ok(value) if value != 0 => value,
        Ok(_) => {
            result.diagnostic = Some("task.map is null".into());
            return result;
        }
        Err(error) => {
            result.diagnostic = Some(format!("cannot read task.map: {error:#}"));
            return result;
        }
    };
    let pmap = match read_virtual_u64(image, kernel_root, task_map + pmap_offset) {
        Ok(value) if value != 0 => value,
        Ok(_) => {
            result.diagnostic = Some("vm_map.pmap is null".into());
            return result;
        }
        Err(error) => {
            result.diagnostic = Some(format!("cannot read vm_map.pmap: {error:#}"));
            return result;
        }
    };
    if read_virtual_u32(image, kernel_root, pmap + task_map_kind_offset).ok()
        != Some(expected_map_kind)
    {
        result.diagnostic = Some("process pmap is not the validated 64-bit task map".into());
        return result;
    }
    let cr3 = match read_virtual_u64(image, kernel_root, pmap + cr3_offset) {
        Ok(value) if value != 0 => value & 0xffff_ffff_ffff_ffe0,
        Ok(_) => {
            result.diagnostic = Some("pmap.pm_cr3 is zero".into());
            return result;
        }
        Err(error) => {
            result.diagnostic = Some(format!("cannot read pmap.pm_cr3: {error:#}"));
            return result;
        }
    };
    let mut region_buffers = Vec::new();
    let mut remaining = MAX_SCAN_BYTES_PER_PROCESS;
    for region in regions {
        if region.protection & 3 != 3 || region.shared || region.sub_map {
            continue;
        }
        if remaining == 0 {
            result.truncated = true;
            break;
        }
        let length = usize::try_from(region.size)
            .unwrap_or(usize::MAX)
            .min(remaining);
        if length == 0 {
            continue;
        }
        if length as u64 != region.size {
            result.truncated = true;
        }
        let (bytes, unreadable) = read_user_region(image, cr3, region.start, length);
        result.unreadable_pages = result.unreadable_pages.saturating_add(unreadable);
        result.bytes_scanned = result.bytes_scanned.saturating_add(length);
        result.regions_scanned += 1;
        remaining -= length;
        region_buffers.push((region.start, bytes));
    }
    let mut timestamp_pointers = HashMap::<Vec<u8>, (u64, u64)>::new();
    for (base, bytes) in &region_buffers {
        for (offset, byte) in bytes.iter().enumerate() {
            if *byte != b'#' {
                continue;
            }
            let Some(timestamp_text) = c_string(&bytes[offset + 1..], 32) else {
                continue;
            };
            if timestamp_text.len() < 10 || !timestamp_text.iter().all(u8::is_ascii_digit) {
                continue;
            }
            let Ok(timestamp) = std::str::from_utf8(timestamp_text)
                .ok()
                .and_then(|text| text.parse::<u64>().ok())
                .ok_or(())
            else {
                continue;
            };
            let Some(address) = base.checked_add(offset as u64) else {
                continue;
            };
            timestamp_pointers
                .entry(address.to_le_bytes().to_vec())
                .or_insert((timestamp, address));
        }
    }
    let mut seen = HashSet::new();
    for (base, bytes) in &region_buffers {
        for (field_offset, pointer_bytes) in bytes.windows(8).enumerate() {
            if field_offset < 8 {
                continue;
            }
            let Some(&(timestamp, timestamp_address)) = timestamp_pointers.get(pointer_bytes)
            else {
                continue;
            };
            let entry_offset = field_offset - 8;
            let Some(line_address) = read_pointer(bytes, entry_offset) else {
                continue;
            };
            let Some(command_bytes) = read_user_c_string(image, cr3, line_address) else {
                continue;
            };
            if command_bytes.is_empty()
                || command_bytes
                    .iter()
                    .any(|byte| matches!(*byte, b'\n' | b'\r') || byte.is_ascii_control())
            {
                continue;
            }
            let Some(entry_address) = base.checked_add(entry_offset as u64) else {
                continue;
            };
            if !seen.insert(entry_address) {
                continue;
            }
            result.entries.push(MacosBashEntry {
                pid,
                process_name: process_name.to_string(),
                timestamp_unix_seconds: timestamp,
                command: String::from_utf8_lossy(&command_bytes).into_owned(),
                entry_virtual_address: entry_address,
                line_virtual_address: line_address,
                timestamp_virtual_address: timestamp_address,
            });
        }
    }
    result
        .entries
        .sort_by_key(|entry| (entry.timestamp_unix_seconds, entry.entry_virtual_address));
    if result.entries.len() > MAX_HISTORY_ENTRIES_PER_PROCESS {
        result.entries.truncate(MAX_HISTORY_ENTRIES_PER_PROCESS);
        result.truncated = true;
    }
    result.status = if result.unreadable_pages == 0 && !result.truncated {
        "complete"
    } else {
        result.diagnostic =
            Some("one or more process pages were unreadable or scan bounds were reached".into());
        "incomplete"
    };
    result
}

fn read_user_region(image: &MemoryImage, root: u64, start: u64, length: usize) -> (Vec<u8>, usize) {
    let mut bytes = Vec::with_capacity(length);
    let mut unreadable = 0usize;
    let mut cursor = start;
    while bytes.len() < length {
        let count = (length - bytes.len()).min((PAGE_SIZE - (cursor & (PAGE_SIZE - 1))) as usize);
        match translate_x64(image, root, cursor)
            .and_then(|physical| image.read_page_frame_range(physical, count))
        {
            Ok(page) if page.len() == count => bytes.extend(page),
            _ => {
                unreadable += 1;
                bytes.resize(bytes.len() + count, 0);
            }
        }
        cursor = match cursor.checked_add(count as u64) {
            Some(value) => value,
            None => break,
        };
    }
    (bytes, unreadable)
}

fn read_user_c_string(image: &MemoryImage, root: u64, address: u64) -> Option<Vec<u8>> {
    if address == 0 || address >= 0x0000_8000_0000_0000 {
        return None;
    }
    let mut output = Vec::new();
    while output.len() < MAX_COMMAND_BYTES {
        let cursor = address.checked_add(output.len() as u64)?;
        let page_remaining = (PAGE_SIZE - (cursor & (PAGE_SIZE - 1))) as usize;
        let request = page_remaining.min(MAX_COMMAND_BYTES - output.len());
        let physical = translate_x64(image, root, cursor).ok()?;
        let bytes = image.read_page_frame_range(physical, request).ok()?;
        let Some(end) = bytes.iter().position(|byte| *byte == 0) else {
            output.extend(bytes);
            continue;
        };
        output.extend_from_slice(&bytes[..end]);
        return Some(output);
    }
    None
}

fn read_pointer(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?,
    ))
}

fn c_string(bytes: &[u8], max_length: usize) -> Option<&[u8]> {
    Some(&bytes[..bytes.iter().take(max_length).position(|byte| *byte == 0)?])
}

fn fields<'a>(isf: &'a Value, name: &str) -> Result<&'a Value> {
    isf.pointer(&format!("/user_types/{name}/fields"))
        .with_context(|| format!("ISF does not describe {name} fields"))
}

fn field_offset(fields: &Value, name: &str) -> Result<u64> {
    fields
        .get(name)
        .and_then(|field| field.get("offset"))
        .and_then(Value::as_u64)
        .with_context(|| format!("ISF does not provide the {name} offset"))
}

fn pointer_subtype_name<'a>(fields: &'a Value, name: &str) -> Result<&'a str> {
    fields
        .pointer(&format!("/{name}/type/subtype/name"))
        .and_then(Value::as_str)
        .with_context(|| format!("ISF does not describe the {name} pointer target"))
}

fn blocked(
    max_results: usize,
    pid_filter: Option<i32>,
    kernel_banner: Option<String>,
    symbol_source: Option<String>,
    diagnostic: &str,
) -> MacosBashResult {
    MacosBashResult {
        extractor: "macos-bash",
        status: "blocked",
        kernel_banner,
        symbol_source,
        pid_filter,
        processes_scanned: 0,
        total_entry_count: 0,
        processes: Vec::new(),
        result_limit: max_results,
        truncated: false,
        completed_checks: Vec::new(),
        limitations: vec![diagnostic.into()],
    }
}
