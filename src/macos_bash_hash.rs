use anyhow::{Context, Result};
use memchr::memmem;
use serde::Serialize;
use serde_json::Value;
use std::collections::HashSet;
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_memory_regions::{MacosMemoryRegion, scan_macos_memory_regions};
use crate::macos_processes::{
    MacosProcess, load_isf, read_virtual_u32, read_virtual_u64, scan_macos_processes, translate_x64,
};

const MAX_PROCESSES: usize = 100_000;
const MAX_REGION_BYTES: usize = 64 * 1024 * 1024;
const MAX_BUCKETS: usize = 64;
const MAX_ENTRIES_PER_TABLE: usize = 4096;
const MAX_STRING_BYTES: usize = 1024;
const MAX_RESULTS: usize = 100_000;
const PAGE_SIZE: u64 = 4096;
const USER_ADDRESS_LIMIT: u64 = 0x0000_8000_0000_0000;

#[derive(Clone, Debug, Serialize)]
pub struct MacosBashHashEntry {
    pub pid: i32,
    pub process_name: String,
    pub table_address: u64,
    pub bucket_index: usize,
    pub hits: i32,
    pub command: String,
    pub full_path: String,
    pub entry_address: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosBashHashProcess {
    pub pid: i32,
    pub process_name: String,
    pub status: &'static str,
    pub regions_scanned: usize,
    pub bytes_scanned: usize,
    pub tables_found: usize,
    pub entries_found: usize,
    pub unreadable_pages: usize,
    pub truncated: bool,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosBashHashResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub symbol_source: Option<String>,
    pub pid_filter: Option<i32>,
    pub scan_all_processes: bool,
    pub processes_scanned: usize,
    pub table_count: usize,
    pub entry_count: usize,
    pub entries: Vec<MacosBashHashEntry>,
    pub processes: Vec<MacosBashHashProcess>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<String>,
}

/// Recover command-path hash tables from macOS Bash process memory.
pub fn scan_macos_bash_hash(
    image: &MemoryImage,
    pid_filter: Option<i32>,
    scan_all_processes: bool,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosBashHashResult> {
    let max_results = max_results.clamp(1, MAX_RESULTS);
    let process_scan = scan_macos_processes(image, MAX_PROCESSES, symbols_path)?;
    let regions = scan_macos_memory_regions(image, pid_filter, MAX_PROCESSES, symbols_path)?;
    let mut diagnostics = Vec::new();
    let Some(symbol_source) = regions.symbol_source.clone() else {
        return Ok(blocked_result(
            process_scan.kernel_banner,
            regions.symbol_source,
            pid_filter,
            scan_all_processes,
            max_results,
            "macOS kernel symbols are unavailable",
        ));
    };
    let Some(kernel_root) = process_scan.kernel_page_table_root else {
        return Ok(blocked_result(
            process_scan.kernel_banner,
            Some(symbol_source),
            pid_filter,
            scan_all_processes,
            max_results,
            "captured kernel page-table root is unavailable",
        ));
    };
    if process_scan.symbol_source.as_deref() != Some(symbol_source.as_str()) {
        return Ok(blocked_result(
            process_scan.kernel_banner,
            Some(symbol_source),
            pid_filter,
            scan_all_processes,
            max_results,
            "process and VM-map scans resolved different ISFs",
        ));
    }
    let isf = load_isf(Path::new(&symbol_source))?;
    let (task_offset, map_offset, pmap_offset, task_map_offset, cr3_offset, task_map_kind) =
        pmap_layout(&isf)?;
    let mut entries = Vec::new();
    let mut process_rows = Vec::new();
    let mut tables_total = 0usize;
    let mut truncated = process_scan.truncated || regions.truncated;
    let mut remaining = max_results;
    for process in &process_scan.processes {
        if pid_filter.is_some_and(|pid| pid != process.pid) {
            continue;
        }
        if !scan_all_processes && process.name != "bash" {
            continue;
        }
        if process_rows.len() >= MAX_PROCESSES {
            truncated = true;
            break;
        }
        let region_process = regions.processes.iter().find(|row| {
            row.pid == process.pid && row.kernel_virtual_address == process.kernel_virtual_address
        });
        let process_regions = region_process
            .map(|row| row.regions.as_slice())
            .unwrap_or_default();
        let region_status = region_process
            .map(|row| row.status)
            .unwrap_or("unavailable");
        let mut scan = scan_process(
            image,
            kernel_root,
            process,
            process_regions,
            region_status,
            task_offset,
            map_offset,
            pmap_offset,
            task_map_offset,
            cr3_offset,
            task_map_kind,
            remaining,
        );
        remaining = remaining.saturating_sub(scan.entries.len());
        tables_total = tables_total.saturating_add(scan.row.tables_found);
        truncated |= scan.row.truncated;
        if scan.entries.len() > remaining {
            scan.entries.truncate(remaining);
            scan.row.truncated = true;
            truncated = true;
        }
        scan.row.entries_found = scan.entries.len();
        if let Some(diagnostic) = &scan.row.diagnostic {
            diagnostics.push(format!(
                "PID {} ({}): {diagnostic}",
                process.pid, process.name
            ));
        }
        entries.extend(scan.entries);
        process_rows.push(scan.row);
        if remaining == 0 {
            truncated = true;
            break;
        }
    }
    if process_rows.is_empty() {
        diagnostics.push(if let Some(pid) = pid_filter {
            format!("No selected macOS process was recovered for PID {pid}.")
        } else if scan_all_processes {
            "No process records were recovered for hash-table scanning.".into()
        } else {
            "No active process named bash was recovered.".into()
        });
    }
    diagnostics.extend(
        regions
            .processes
            .iter()
            .filter(|row| row.status != "complete")
            .filter(|row| process_rows.iter().any(|process| process.pid == row.pid))
            .filter_map(|row| {
                row.diagnostic
                    .as_ref()
                    .map(|detail| format!("PID {} VM map: {detail}", row.pid))
            }),
    );
    let incomplete = process_scan.status != "complete"
        || regions.status != "complete"
        || truncated
        || process_rows
            .iter()
            .any(|process| process.status != "complete");
    let status = if incomplete {
        "incomplete"
    } else if entries.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    Ok(MacosBashHashResult {
        extractor: "macos_bash_hash",
        status,
        kernel_banner: process_scan.kernel_banner,
        symbol_source: Some(symbol_source),
        pid_filter,
        scan_all_processes,
        processes_scanned: process_rows.len(),
        table_count: tables_total,
        entry_count: entries.len(),
        entries,
        processes: process_rows,
        result_limit: max_results,
        truncated,
        diagnostics,
        limitations: vec![
            "Uses the Volatility 2 mac_bash_hash layout heuristic: 64-bucket bash hash tables in writable private process regions, with bounded linked-list traversal.",
            "The initial implementation supports x86_64 macOS and the exact-banner ISF path validated for Mavericks 10.9.3; x86, additional Bash versions, runtime image comparison, and exhaustive heap-only discovery are pending.",
            "A recovered hash-table entry shows a command-to-path cache record, not proof that the command executed successfully or that the path still exists.",
        ]
        .into_iter()
        .map(str::to_string)
        .collect(),
    })
}

struct ProcessScan {
    row: MacosBashHashProcess,
    entries: Vec<MacosBashHashEntry>,
}

#[allow(clippy::too_many_arguments)]
fn scan_process(
    image: &MemoryImage,
    kernel_root: u64,
    process: &MacosProcess,
    regions: &[MacosMemoryRegion],
    region_status: &str,
    task_offset: u64,
    map_offset: u64,
    pmap_offset: u64,
    task_map_offset: u64,
    cr3_offset: u64,
    expected_map_kind: u32,
    max_results: usize,
) -> ProcessScan {
    let mut row = MacosBashHashProcess {
        pid: process.pid,
        process_name: process.name.clone(),
        status: "incomplete",
        regions_scanned: 0,
        bytes_scanned: 0,
        tables_found: 0,
        entries_found: 0,
        unreadable_pages: 0,
        truncated: false,
        diagnostic: None,
    };
    if region_status != "complete" {
        row.diagnostic = Some("process VM map is incomplete or unavailable".into());
        return ProcessScan {
            row,
            entries: Vec::new(),
        };
    }
    let root = match process_user_root(
        image,
        kernel_root,
        process.kernel_virtual_address,
        task_offset,
        map_offset,
        pmap_offset,
        task_map_offset,
        cr3_offset,
        expected_map_kind,
    ) {
        Ok(root) => root,
        Err(error) => {
            row.diagnostic = Some(format!(
                "process page-table root could not be validated: {error:#}"
            ));
            return ProcessScan {
                row,
                entries: Vec::new(),
            };
        }
    };
    let mut buffers = Vec::new();
    let mut remaining_bytes = MAX_REGION_BYTES;
    for region in regions {
        if region.protection & 3 != 3 || region.shared || region.sub_map {
            continue;
        }
        if remaining_bytes == 0 {
            row.truncated = true;
            break;
        }
        let length = usize::try_from(region.size)
            .unwrap_or(usize::MAX)
            .min(remaining_bytes);
        if length == 0 {
            continue;
        }
        if length as u64 != region.size {
            row.truncated = true;
        }
        let (bytes, unreadable) = read_region(image, root, region.start, length);
        row.unreadable_pages = row.unreadable_pages.saturating_add(unreadable);
        row.regions_scanned += 1;
        row.bytes_scanned = row.bytes_scanned.saturating_add(length);
        remaining_bytes -= length;
        buffers.push((region.start, bytes));
    }
    let mut table_seen = HashSet::new();
    let mut entries = Vec::new();
    for (base, bytes) in &buffers {
        for nbuckets_offset in memmem::find_iter(bytes, b"\x40\0\0\0") {
            let Some(table_offset) = nbuckets_offset.checked_sub(8) else {
                continue;
            };
            if read_u64(bytes, table_offset) == Some(0) {
                continue;
            }
            if read_u32(bytes, nbuckets_offset) != Some(MAX_BUCKETS as u32)
                || read_u32(bytes, nbuckets_offset + 4)
                    .is_none_or(|count| count > MAX_ENTRIES_PER_TABLE as u32)
            {
                continue;
            }
            let Some(table_address) = base.checked_add(table_offset as u64) else {
                continue;
            };
            if !table_seen.insert(table_address) {
                continue;
            }
            let Some(bucket_array) = read_u64(bytes, table_offset) else {
                continue;
            };
            if !user_pointer(bucket_array) {
                continue;
            }
            row.tables_found += 1;
            let Some(bucket_bytes) = read_user_bytes(image, root, bucket_array, MAX_BUCKETS * 8)
            else {
                continue;
            };
            for bucket_index in 0..MAX_BUCKETS {
                if entries.len() >= max_results {
                    row.truncated = true;
                    break;
                }
                let Some(mut entry_address) = read_u64(&bucket_bytes, bucket_index * 8) else {
                    continue;
                };
                let mut chain_seen = HashSet::new();
                for _ in 0..MAX_ENTRIES_PER_TABLE {
                    if entry_address == 0
                        || !user_pointer(entry_address)
                        || !chain_seen.insert(entry_address)
                    {
                        break;
                    }
                    let Some(entry_bytes) = read_user_bytes(image, root, entry_address, 32) else {
                        break;
                    };
                    let Some(next) = read_u64(&entry_bytes, 0) else {
                        break;
                    };
                    let Some(key_address) = read_u64(&entry_bytes, 8) else {
                        break;
                    };
                    let Some(data_address) = read_u64(&entry_bytes, 16) else {
                        break;
                    };
                    let Some(hits) = read_u32(&entry_bytes, 28).map(|value| value as i32) else {
                        break;
                    };
                    if hits > 0 && user_pointer(key_address) && user_pointer(data_address) {
                        let key = read_user_c_string(image, root, key_address);
                        let pathdata = read_user_bytes(image, root, data_address, 16);
                        if let (Some(key), Some(pathdata)) = (key, pathdata) {
                            let path_address = read_u64(&pathdata, 0).unwrap_or_default();
                            if user_pointer(path_address)
                                && let Some(path) = read_user_c_string(image, root, path_address)
                                && valid_text(&key)
                                && valid_text(&path)
                                && !key.is_empty()
                                && !path.is_empty()
                            {
                                entries.push(MacosBashHashEntry {
                                    pid: process.pid,
                                    process_name: process.name.clone(),
                                    table_address,
                                    bucket_index,
                                    hits,
                                    command: String::from_utf8_lossy(&key).into_owned(),
                                    full_path: String::from_utf8_lossy(&path).into_owned(),
                                    entry_address,
                                });
                            }
                        }
                    }
                    entry_address = next;
                }
            }
            if row.truncated {
                break;
            }
        }
        if row.truncated {
            break;
        }
    }
    row.entries_found = entries.len();
    row.status = if row.unreadable_pages == 0 && !row.truncated {
        "complete"
    } else {
        "incomplete"
    };
    if row.status == "incomplete" {
        row.diagnostic =
            Some("one or more user pages were unreadable or scan bounds were reached".into());
    }
    ProcessScan { row, entries }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn process_user_root(
    image: &MemoryImage,
    kernel_root: u64,
    process_address: u64,
    task_offset: u64,
    map_offset: u64,
    pmap_offset: u64,
    task_map_offset: u64,
    cr3_offset: u64,
    expected_map_kind: u32,
) -> Result<u64> {
    let task = read_virtual_u64(image, kernel_root, process_address + task_offset)?;
    anyhow::ensure!(kernel_pointer(task), "proc.task is null or invalid");
    let map = read_virtual_u64(image, kernel_root, task + map_offset)?;
    anyhow::ensure!(kernel_pointer(map), "task.map is null or invalid");
    let pmap = read_virtual_u64(image, kernel_root, map + pmap_offset)?;
    anyhow::ensure!(kernel_pointer(pmap), "vm_map.pmap is null or invalid");
    let map_kind = read_virtual_u32(image, kernel_root, pmap + task_map_offset)?;
    anyhow::ensure!(
        map_kind == expected_map_kind,
        "process pmap is not a validated 64-bit task map"
    );
    let root = read_virtual_u64(image, kernel_root, pmap + cr3_offset)? & 0xffff_ffff_ffff_ffe0;
    anyhow::ensure!(root != 0, "process pmap has no usable CR3");
    Ok(root)
}

pub(crate) fn pmap_layout(isf: &Value) -> Result<(u64, u64, u64, u64, u64, u32)> {
    let proc_fields = isf
        .pointer("/user_types/proc/fields")
        .context("ISF has no proc fields")?;
    let task_offset = field_offset(proc_fields, "task")?;
    let task_type = pointer_type(proc_fields, "task")?;
    let task_fields = fields(isf, task_type)?;
    let map_offset = field_offset(task_fields, "map")?;
    let map_type = pointer_type(task_fields, "map")?;
    let map_fields = fields(isf, map_type)?;
    let pmap_offset = field_offset(map_fields, "pmap")?;
    let pmap_type = pointer_type(map_fields, "pmap")?;
    let pmap_fields = fields(isf, pmap_type)?;
    let task_map_offset = field_offset(pmap_fields, "pm_task_map")?;
    let cr3_offset = field_offset(pmap_fields, "pm_cr3")?;
    let enum_name = pmap_fields
        .pointer("/pm_task_map/type/name")
        .and_then(Value::as_str)
        .context("ISF pm_task_map has no enum name")?;
    let expected_map_kind = isf
        .pointer(&format!("/enums/{enum_name}/constants/TASK_MAP_64BIT"))
        .and_then(Value::as_u64)
        .context("ISF has no TASK_MAP_64BIT enum value")? as u32;
    Ok((
        task_offset,
        map_offset,
        pmap_offset,
        task_map_offset,
        cr3_offset,
        expected_map_kind,
    ))
}

fn fields<'a>(isf: &'a Value, structure: &str) -> Result<&'a Value> {
    isf.pointer(&format!("/user_types/{structure}/fields"))
        .with_context(|| format!("ISF has no {structure} fields"))
}

fn field_offset(fields: &Value, field: &str) -> Result<u64> {
    fields
        .pointer(&format!("/{field}/offset"))
        .and_then(Value::as_u64)
        .with_context(|| format!("ISF has no offset for field {field}"))
}

fn pointer_type<'a>(fields: &'a Value, field: &str) -> Result<&'a str> {
    fields
        .pointer(&format!("/{field}/type/subtype/name"))
        .and_then(Value::as_str)
        .with_context(|| format!("ISF does not describe the {field} pointer target"))
}

pub(crate) fn read_region(
    image: &MemoryImage,
    root: u64,
    start: u64,
    length: usize,
) -> (Vec<u8>, usize) {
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
        let Some(next) = cursor.checked_add(count as u64) else {
            break;
        };
        cursor = next;
    }
    (bytes, unreadable)
}

pub(crate) fn read_user_bytes(
    image: &MemoryImage,
    root: u64,
    address: u64,
    length: usize,
) -> Option<Vec<u8>> {
    if !user_pointer(address) || address.checked_add(length as u64)? > USER_ADDRESS_LIMIT {
        return None;
    }
    let mut output = Vec::with_capacity(length);
    let mut cursor = address;
    while output.len() < length {
        let count = (length - output.len()).min((PAGE_SIZE - (cursor & (PAGE_SIZE - 1))) as usize);
        let physical = translate_x64(image, root, cursor).ok()?;
        let bytes = image.read_page_frame_range(physical, count).ok()?;
        if bytes.len() != count {
            return None;
        }
        output.extend(bytes);
        cursor = cursor.checked_add(count as u64)?;
    }
    Some(output)
}

fn read_user_c_string(image: &MemoryImage, root: u64, address: u64) -> Option<Vec<u8>> {
    if !user_pointer(address) {
        return None;
    }
    let mut output = Vec::new();
    while output.len() < MAX_STRING_BYTES {
        let cursor = address.checked_add(output.len() as u64)?;
        let amount = ((PAGE_SIZE - (cursor & (PAGE_SIZE - 1))) as usize)
            .min(MAX_STRING_BYTES - output.len());
        let page = read_user_bytes(image, root, cursor, amount)?;
        if let Some(end) = page.iter().position(|byte| *byte == 0) {
            output.extend_from_slice(&page[..end]);
            return Some(output);
        }
        output.extend(page);
    }
    None
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?,
    ))
}

fn user_pointer(address: u64) -> bool {
    address >= 0x1000 && address < USER_ADDRESS_LIMIT
}

fn kernel_pointer(address: u64) -> bool {
    address >= 0xffff_ff80_0000_0000 && address < 0xffff_ffff_ffff_f000
}

fn valid_text(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|byte| byte.is_ascii_graphic() || *byte == b' ' || *byte == b'\t')
}

fn blocked_result(
    kernel_banner: Option<String>,
    symbol_source: Option<String>,
    pid_filter: Option<i32>,
    scan_all_processes: bool,
    max_results: usize,
    diagnostic: &str,
) -> MacosBashHashResult {
    MacosBashHashResult {
        extractor: "macos_bash_hash",
        status: "blocked",
        kernel_banner,
        symbol_source,
        pid_filter,
        scan_all_processes,
        processes_scanned: 0,
        table_count: 0,
        entry_count: 0,
        entries: Vec::new(),
        processes: Vec::new(),
        result_limit: max_results,
        truncated: false,
        diagnostics: vec![diagnostic.into()],
        limitations: vec![
            "Requires exact macOS symbols and captured x86_64 kernel/process page tables.".into(),
        ],
    }
}
