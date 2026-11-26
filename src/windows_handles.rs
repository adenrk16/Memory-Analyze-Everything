use anyhow::Result;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::path::Path;

use crate::image::MemoryImage;
use crate::windows_files::{read_file_object_name, read_file_object_name_with_paging_mode};
use crate::windows_processes::{
    WindowsProcess, WindowsProcessResult, scan_windows_processes, scan_windows_processes_with_pdb,
};
use crate::windows_x86_paging::{
    WindowsX86PagingMode, detect_xp_paging_mode, read_xp_range, translate_xp_address,
};
use crate::x86_paging::{read_virtual_range_windows_x86_64, translate_windows_x86_64};

const WINDOWS_7_X64: &str = "Windows 6.1.7601 x64";
const WINDOWS_XP_SP3_X86: &str = "Windows XP SP3 x86";
const EPROCESS_OBJECT_TABLE: u64 = 0x200;
const HANDLE_TABLE_SIZE: usize = 0x68;
const HANDLE_TABLE_NEXT_HANDLE: usize = 0x5c;
const HANDLE_ENTRY_SIZE: usize = 0x10;
const OBJECT_HEADER_SIZE: usize = 0x38;
const MAX_HANDLE_SLOTS_PER_PROCESS: u64 = 1_048_576;
const MAX_HANDLE_RESULTS: usize = 100_000;
const MAX_NAME_BYTES: usize = 4096;
const HANDLE_COUNT_X64: usize = 0x58;
const HANDLE_COUNT_XP: usize = 0x3c;
const EPROCESS_OBJECT_TABLE_XP: u64 = 0xc4;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct WindowsHandle {
    pub process_id: u64,
    pub process_name: String,
    pub handle_value: u64,
    pub granted_access: u32,
    pub object_type: String,
    pub object_type_index: u8,
    pub object_header_virtual_address: u64,
    pub object_body_virtual_address: u64,
    pub file_offset: Option<u64>,
    pub physical_address: Option<u64>,
    pub object_name: Option<String>,
    pub file_name: Option<String>,
    pub registry_key_path: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsProcessHandleScan {
    pub pid: u64,
    pub process_name: String,
    pub status: &'static str,
    pub handle_slots_scanned: usize,
    pub handles_found: usize,
    pub unresolved_objects: usize,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsHandleResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub page_frame_source: &'static str,
    pub pid_filter: Option<u64>,
    pub handles: Vec<WindowsHandle>,
    pub processes: Vec<WindowsProcessHandleScan>,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Scan process handle tables for supported Windows layouts.
pub fn scan_windows_handles(
    image: &MemoryImage,
    pid: Option<u64>,
    max_results: usize,
) -> Result<WindowsHandleResult> {
    scan_windows_handles_with_pdb(image, pid, max_results, None)
}

pub fn scan_windows_handles_with_pdb(
    image: &MemoryImage,
    pid: Option<u64>,
    max_results: usize,
    pdb_path: Option<&Path>,
) -> Result<WindowsHandleResult> {
    let processes = if let Some(path) = pdb_path {
        scan_windows_processes_with_pdb(image, 100_000, path)?
    } else {
        scan_windows_processes(image, 100_000)?
    };
    extract_windows_handles(image, &processes, pid, max_results)
}

/// Read the cached HANDLE_TABLE.HandleCount value for each recovered process.
/// This matches Volatility PsList's field without enumerating and decoding every handle.
pub fn recover_windows_handle_counts(
    image: &MemoryImage,
    process_result: &WindowsProcessResult,
) -> (HashMap<u64, u64>, Vec<String>) {
    recover_windows_handle_counts_inner(image, process_result, true)
}

pub(crate) fn recover_windows_handle_counts_for_candidates(
    image: &MemoryImage,
    process_result: &WindowsProcessResult,
) -> (HashMap<u64, u64>, Vec<String>) {
    recover_windows_handle_counts_inner(image, process_result, false)
}

fn recover_windows_handle_counts_inner(
    image: &MemoryImage,
    process_result: &WindowsProcessResult,
    active_only: bool,
) -> (HashMap<u64, u64>, Vec<String>) {
    let Some(layout_name) = process_result.selected_layout else {
        return (
            HashMap::new(),
            vec!["handle counts unavailable: Windows layout is unknown".into()],
        );
    };
    let object_table_offset = if layout_name == WINDOWS_XP_SP3_X86 {
        EPROCESS_OBJECT_TABLE_XP
    } else if layout_name == WINDOWS_7_X64 {
        EPROCESS_OBJECT_TABLE
    } else {
        process_result
            .handle_layout
            .as_ref()
            .and_then(|layout| layout.eprocess_object_table)
            .unwrap_or(u64::MAX)
    };
    let handle_count_offset = if layout_name == WINDOWS_XP_SP3_X86 {
        Some(HANDLE_COUNT_XP as u64)
    } else if layout_name == WINDOWS_7_X64 {
        Some(HANDLE_COUNT_X64 as u64)
    } else {
        process_result
            .handle_layout
            .as_ref()
            .and_then(|layout| layout.handle_count)
    };
    let handle_table_size = if layout_name == WINDOWS_XP_SP3_X86 {
        0x44usize
    } else if layout_name == WINDOWS_7_X64 {
        HANDLE_TABLE_SIZE
    } else {
        process_result
            .handle_layout
            .as_ref()
            .and_then(|layout| usize::try_from(layout.handle_table_size).ok())
            .unwrap_or(0)
    };
    let Some(handle_count_offset) = handle_count_offset else {
        return (
            HashMap::new(),
            vec![format!(
                "handle counts unavailable for {layout_name}: matching PDB does not describe _HANDLE_TABLE.HandleCount"
            )],
        );
    };
    if object_table_offset == u64::MAX {
        return (
            HashMap::new(),
            vec![format!(
                "handle counts unavailable for {layout_name}: matching PDB does not describe EPROCESS.ObjectTable"
            )],
        );
    }
    let Some(kernel_dtb) = process_result
        .processes
        .iter()
        .find(|process| process.pid == 4)
        .map(|process| process.directory_table_base)
        .filter(|dtb| *dtb != 0)
    else {
        return (
            HashMap::new(),
            vec![
                "handle counts unavailable: System process page-table base was not recovered"
                    .into(),
            ],
        );
    };
    let xp_paging_mode = if layout_name == WINDOWS_XP_SP3_X86 {
        match detect_xp_paging_mode(image, kernel_dtb) {
            Ok(mode) => Some(mode),
            Err(error) => {
                return (
                    HashMap::new(),
                    vec![format!(
                        "handle counts unavailable: XP paging mode validation failed: {error:#}"
                    )],
                );
            }
        }
    } else {
        None
    };
    let mut counts = HashMap::new();
    let mut unreadable = 0usize;
    for process in &process_result.processes {
        if active_only && process.active_list_member != Some(true) {
            continue;
        }
        let Some(object_table_file_offset) = process
            .file_offset
            .checked_add(object_table_offset)
            .and_then(|offset| usize::try_from(offset).ok())
        else {
            unreadable += 1;
            continue;
        };
        let pointer_size = if layout_name == WINDOWS_XP_SP3_X86 {
            4
        } else {
            8
        };
        let Some(object_table_bytes) = image
            .bytes()
            .get(object_table_file_offset..object_table_file_offset.saturating_add(pointer_size))
        else {
            unreadable += 1;
            continue;
        };
        let object_table = if pointer_size == 4 {
            read_u32(object_table_bytes, 0).map(u64::from).unwrap_or(0)
        } else {
            read_u64(object_table_bytes, 0).unwrap_or(0)
        };
        let valid_pointer = if pointer_size == 4 {
            is_xp_kernel_pointer(object_table) && object_table & 3 == 0
        } else {
            is_kernel_pointer(object_table) && object_table & 7 == 0
        };
        if !valid_pointer {
            unreadable += 1;
            continue;
        }
        let count = if let Some(mode) = xp_paging_mode {
            read_xp_range(image, kernel_dtb, mode, object_table, handle_table_size)
                .ok()
                .and_then(|table| read_u32(&table, handle_count_offset as usize))
                .map(|count| count as i32)
                .filter(|count| *count >= 0)
                .map(|count| count as u64)
        } else {
            read_virtual_range_windows_x86_64(image, kernel_dtb, object_table, handle_table_size)
                .ok()
                .and_then(|table| read_u32(&table, handle_count_offset as usize))
                .map(u64::from)
        };
        if let Some(count) = count {
            counts.insert(process.pid, count);
        } else {
            unreadable += 1;
        }
    }
    let diagnostics = if unreadable == 0 {
        vec![format!(
            "read cached _HANDLE_TABLE.HandleCount values for {} process candidate(s)",
            counts.len()
        )]
    } else {
        vec![format!(
            "read cached handle counts for {} process candidate(s); {unreadable} _HANDLE_TABLE record(s) were unavailable or invalid",
            counts.len()
        )]
    };
    (counts, diagnostics)
}

/// Extract handle entries from an existing process scan.
pub fn extract_windows_handles(
    image: &MemoryImage,
    process_result: &WindowsProcessResult,
    pid_filter: Option<u64>,
    max_results: usize,
) -> Result<WindowsHandleResult> {
    let max_results = max_results.clamp(1, MAX_HANDLE_RESULTS);
    if process_result.selected_layout == Some("PDB-derived AMD64 EPROCESS") {
        return scan_pdb_handles(image, process_result, pid_filter, max_results);
    }
    if !matches!(
        process_result.selected_layout,
        Some(WINDOWS_7_X64 | WINDOWS_XP_SP3_X86)
    ) {
        return Ok(incomplete_result(
            max_results,
            process_result.selected_layout,
            pid_filter,
            "Windows handle enumeration supports Windows 6.1.7601 x64 and Windows XP SP3 x86.",
        ));
    }
    let selected = process_result
        .processes
        .iter()
        .filter(|process| pid_filter.is_none_or(|pid| process.pid == pid))
        .collect::<Vec<_>>();
    if selected.is_empty() {
        return Ok(incomplete_result(
            max_results,
            process_result.selected_layout,
            pid_filter,
            "no recovered process matched the requested PID filter",
        ));
    }
    let Some(kernel_dtb) = process_result
        .processes
        .iter()
        .find(|process| process.pid == 4)
        .map(|process| process.directory_table_base)
        .filter(|dtb| *dtb != 0)
    else {
        return Ok(incomplete_result(
            max_results,
            process_result.selected_layout,
            pid_filter,
            "the System process directory table base is unavailable for kernel handle-table reads",
        ));
    };
    let xp_paging_mode = if process_result.selected_layout == Some(WINDOWS_XP_SP3_X86) {
        match detect_xp_paging_mode(image, kernel_dtb) {
            Ok(mode) => Some(mode),
            Err(error) => {
                return Ok(incomplete_result(
                    max_results,
                    process_result.selected_layout,
                    pid_filter,
                    &format!("XP KPCR did not validate under one paging mode: {error:#}"),
                ));
            }
        }
    } else {
        None
    };

    let mut handles = Vec::new();
    let mut process_scans = Vec::new();
    let mut truncated = false;
    for (process_index, process) in selected.iter().enumerate() {
        if handles.len() >= max_results {
            truncated = true;
            for remaining in &selected[process_index..] {
                process_scans.push(WindowsProcessHandleScan {
                    pid: remaining.pid,
                    process_name: remaining.image_name.clone(),
                    status: "not_scanned",
                    handle_slots_scanned: 0,
                    handles_found: 0,
                    unresolved_objects: 0,
                    diagnostic: Some("global handle result limit was reached".into()),
                });
            }
            break;
        }
        let process_scan = if process_result.selected_layout == Some(WINDOWS_7_X64) {
            scan_process_handles(image, process, kernel_dtb, &mut handles, max_results)?
        } else {
            scan_process_handles_xp(
                image,
                process,
                kernel_dtb,
                xp_paging_mode.expect("XP paging mode was validated before scanning"),
                &mut handles,
                max_results,
            )?
        };
        truncated |= process_scan.status == "truncated";
        process_scans.push(process_scan);
        if truncated {
            for remaining in &selected[process_index + 1..] {
                process_scans.push(WindowsProcessHandleScan {
                    pid: remaining.pid,
                    process_name: remaining.image_name.clone(),
                    status: "not_scanned",
                    handle_slots_scanned: 0,
                    handles_found: 0,
                    unresolved_objects: 0,
                    diagnostic: Some("global handle result limit was reached".into()),
                });
            }
            break;
        }
    }
    let incomplete = process_scans.iter().any(|scan| scan.status != "complete");
    let status = if truncated || incomplete {
        "incomplete"
    } else if handles.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    Ok(WindowsHandleResult {
        extractor: "windows_handles",
        status,
        selected_layout: process_result.selected_layout,
        page_frame_source: image.page_frame_source(),
        pid_filter,
        handles,
        processes: process_scans,
        result_limit: max_results,
        truncated,
        completed_checks: vec![format!(
            "walked {} selected Windows process handle tables using the {} TableCode layout",
            selected.len(),
            process_result.selected_layout.unwrap_or("unknown")
        )],
        limitations: vec![
            "This fixed-layout path supports Windows 6.1.7601 x64 and Windows XP SP3 x86; other AMD64 builds require a matching kernel PDB.",
            "Windows XP flat VMware page-frame reads are a disclosed hypothesis when no snapshot map exists; no physical map is claimed in that case.",
            "Object-header names, FILE_OBJECT paths, and registry-key paths are returned when their backing records are readable. Malformed or unmapped name records remain unavailable.",
            "Unmapped object headers are counted as unresolved; handle tables can change while a memory image is acquired and may contain stale entries.",
        ],
    })
}

fn scan_pdb_handles(
    image: &MemoryImage,
    process_result: &WindowsProcessResult,
    pid_filter: Option<u64>,
    max_results: usize,
) -> Result<WindowsHandleResult> {
    let Some(layout) = process_result.handle_layout.as_ref() else {
        return Ok(incomplete_result(
            max_results,
            process_result.selected_layout,
            pid_filter,
            "matching AMD64 PDB lacks bounded HANDLE_TABLE or OBJECT_HEADER layouts",
        ));
    };
    let (
        Some(object_table_offset),
        Some(table_code_offset),
        Some(next_handle_offset),
        Some(pointer_count_offset),
        Some(type_index_offset),
        Some(info_mask_offset),
        Some(body_offset),
    ) = (
        layout.eprocess_object_table,
        layout.table_code,
        layout.next_handle_needing_pool,
        layout.pointer_count,
        layout.object_type_index,
        layout.info_mask,
        layout.body,
    )
    else {
        return Ok(incomplete_result(
            max_results,
            process_result.selected_layout,
            pid_filter,
            "matching PDB handle fields are incomplete",
        ));
    };
    let selected = process_result
        .processes
        .iter()
        .filter(|process| pid_filter.is_none_or(|pid| process.pid == pid))
        .collect::<Vec<_>>();
    if selected.is_empty() {
        return Ok(incomplete_result(
            max_results,
            process_result.selected_layout,
            pid_filter,
            "no recovered process matched the requested PID filter",
        ));
    }
    let Some(kernel_dtb) = process_result
        .processes
        .iter()
        .find(|p| p.pid == 4)
        .map(|process| process.directory_table_base)
        .filter(|dtb| *dtb != 0)
    else {
        return Ok(incomplete_result(
            max_results,
            process_result.selected_layout,
            pid_filter,
            "System process DTB is unavailable for handle-table reads",
        ));
    };
    let dump = image.windows_crash_dump_info();
    let mut cookie = None;
    let mut type_table = None;
    let kernel_base = if let Some(dump) = dump {
        read_virtual_range_windows_x86_64(
            image,
            dump.directory_table_base,
            dump.debugger_data_block,
            0x340,
        )
        .ok()
        .and_then(|kdbg| read_u64(&kdbg, 0x18))
    } else {
        process_result.symbol_source.as_deref().and_then(|source| {
            crate::windows_kernel_modules::discover_pdb_kernel_base_for_symbol(
                image, source, kernel_dtb,
            )
            .ok()
            .flatten()
        })
    };
    if let Some(kernel_base) = kernel_base {
        if let Some(rva) = layout.ob_header_cookie_rva {
            cookie = read_virtual_range_windows_x86_64(
                image,
                kernel_dtb,
                kernel_base.saturating_add(u64::from(rva)),
                1,
            )
            .ok()
            .and_then(|b| b.first().copied());
        }
        if let Some(rva) = layout.ob_type_index_table_rva {
            // ObTypeIndexTable is an inline pointer array in this kernel PDB,
            // not a pointer to a second array.
            type_table = Some(kernel_base.saturating_add(u64::from(rva)));
        }
    }

    let mut handles = Vec::new();
    let mut process_scans = Vec::new();
    let mut truncated = false;
    for (process_index, process) in selected.iter().enumerate() {
        if handles.len() >= max_results {
            truncated = true;
            for remaining in &selected[process_index..] {
                process_scans.push(WindowsProcessHandleScan {
                    pid: remaining.pid,
                    process_name: remaining.image_name.clone(),
                    status: "not_scanned",
                    handle_slots_scanned: 0,
                    handles_found: 0,
                    unresolved_objects: 0,
                    diagnostic: Some("global handle result limit was reached".into()),
                });
            }
            break;
        }
        let object_table_address = process
            .file_offset
            .checked_add(object_table_offset)
            .and_then(|offset| usize::try_from(offset).ok());
        let object_table = object_table_address
            .and_then(|offset| image.bytes().get(offset..offset.saturating_add(8)))
            .and_then(|bytes| read_u64(bytes, 0))
            .unwrap_or(0);
        if !is_kernel_pointer(object_table) || object_table & 7 != 0 {
            process_scans.push(process_scan_incomplete(
                process,
                0,
                0,
                0,
                "PDB-derived EPROCESS.ObjectTable is unreadable or invalid",
            ));
            continue;
        }
        let table = match read_virtual_range_windows_x86_64(
            image,
            kernel_dtb,
            object_table,
            usize::try_from(layout.handle_table_size).unwrap_or(0),
        ) {
            Ok(table) => table,
            Err(error) => {
                process_scans.push(process_scan_incomplete(
                    process,
                    0,
                    0,
                    0,
                    &format!("PDB-derived HANDLE_TABLE is unreadable: {error:#}"),
                ));
                continue;
            }
        };
        let table_code = read_u64(&table, table_code_offset as usize).unwrap_or(0);
        let next_handle = read_u32(&table, next_handle_offset as usize).unwrap_or(0);
        let level = (table_code & 7) as u8;
        let root = table_code & !7;
        let entry_size = layout.handle_entry_size;
        if level > 2
            || !is_kernel_pointer(root)
            || entry_size != 0x10
            || (level != 0 && root & 0xfff != 0)
        {
            process_scans.push(process_scan_incomplete(
                process,
                0,
                0,
                0,
                "PDB-derived HANDLE_TABLE.TableCode has an invalid level or root",
            ));
            continue;
        }
        let requested_slots = u64::from(next_handle).div_ceil(4);
        let slot_count = requested_slots.min(MAX_HANDLE_SLOTS_PER_PROCESS);
        let mut scanned = 0usize;
        let mut found = 0usize;
        let mut unresolved = 0usize;
        let mut diagnostic = None;
        let first_handle_index = handles.len();
        let mut slot = 0u64;
        while slot < slot_count {
            if handles.len() >= max_results {
                truncated = true;
                diagnostic =
                    Some("global handle result limit reached before process table closed".into());
                break;
            }
            let leaf_index = slot / 256;
            let table_page = match handle_leaf_page(image, kernel_dtb, root, level, leaf_index) {
                Ok(Some(page)) => page,
                Ok(None) => {
                    diagnostic = Some(format!("handle table page for slot {slot} is absent"));
                    break;
                }
                Err(error) => {
                    diagnostic = Some(format!("handle table page unreadable: {error:#}"));
                    break;
                }
            };
            let entries =
                match read_virtual_range_windows_x86_64(image, kernel_dtb, table_page, 0x1000) {
                    Ok(entries) => entries,
                    Err(error) => {
                        diagnostic = Some(format!("handle entry page unreadable: {error:#}"));
                        break;
                    }
                };
            let page_slots = (slot_count - slot).min(256) as usize;
            for index in 0..page_slots {
                if handles.len() >= max_results {
                    truncated = true;
                    break;
                }
                scanned += 1;
                let entry = &entries[index * 0x10..index * 0x10 + 0x10];
                let low = read_u64(entry, 0).unwrap_or(0);
                if low == 0 {
                    continue;
                }
                let encoded_pointer = (low >> layout.object_pointer_bit) << 4;
                let object_header = ((encoded_pointer as i64) << 16 >> 16) as u64;
                if !is_kernel_pointer(object_header) || object_header & 0xf != 0 {
                    unresolved += 1;
                    continue;
                }
                let object = match read_virtual_range_windows_x86_64(
                    image,
                    kernel_dtb,
                    object_header,
                    layout.object_header_size as usize,
                ) {
                    Ok(bytes) => bytes,
                    Err(_) => {
                        unresolved += 1;
                        continue;
                    }
                };
                let pointer_count =
                    read_u64(&object, pointer_count_offset as usize).unwrap_or(u64::MAX);
                let raw_type_index = *object.get(type_index_offset as usize).unwrap_or(&0);
                let info_mask = *object.get(info_mask_offset as usize).unwrap_or(&0);
                if pointer_count > 0x0100_0000 || raw_type_index == 0 {
                    unresolved += 1;
                    continue;
                }
                let decoded_type = cookie.map_or(raw_type_index, |cookie| {
                    raw_type_index ^ cookie ^ ((object_header >> 8) as u8)
                });
                let object_type = type_table
                    .and_then(|table| {
                        read_pointer(
                            image,
                            kernel_dtb,
                            table.saturating_add(u64::from(decoded_type) * 8),
                        )
                        .ok()
                    })
                    .filter(|address| is_kernel_pointer(*address))
                    .and_then(|address| {
                        pdb_object_type_name(
                            image,
                            kernel_dtb,
                            address,
                            layout.object_type_name.unwrap_or(0),
                        )
                    })
                    .unwrap_or_else(|| "Unknown".into());
                let body = object_header.saturating_add(body_offset);
                let physical = translate_windows_x86_64(image, kernel_dtb, body)
                    .ok()
                    .flatten();
                let object_name = read_object_name(image, kernel_dtb, object_header, info_mask);
                let file_name = if object_type == "File" {
                    layout
                        .file_name
                        .and_then(|offset| read_pdb_file_name(image, kernel_dtb, body, offset))
                } else {
                    None
                };
                let registry_key_path = if object_type == "Key" {
                    process_result
                        .registry_layout
                        .as_ref()
                        .and_then(|registry| {
                            read_pdb_registry_key_path(image, kernel_dtb, body, registry)
                        })
                } else {
                    None
                };
                let access =
                    read_u64(entry, 8).unwrap_or(0) as u32 & layout.granted_access_mask as u32;
                handles.push(WindowsHandle {
                    process_id: process.pid,
                    process_name: process.image_name.clone(),
                    handle_value: (slot + index as u64) * 4,
                    granted_access: access,
                    object_type,
                    object_type_index: decoded_type,
                    object_header_virtual_address: object_header,
                    object_body_virtual_address: body,
                    file_offset: physical.and_then(|pa| image.physical_to_file_offset(pa)),
                    physical_address: physical,
                    object_name,
                    file_name,
                    registry_key_path,
                });
                found += 1;
            }
            if truncated {
                break;
            }
            slot += page_slots as u64;
        }
        let unknown_types = handles[first_handle_index..]
            .iter()
            .filter(|handle| handle.object_type == "Unknown")
            .count();
        let status = if diagnostic.is_some()
            || truncated
            || requested_slots > MAX_HANDLE_SLOTS_PER_PROCESS
            || unresolved > 0
            || unknown_types > 0
        {
            "incomplete"
        } else {
            "complete"
        };
        if truncated && diagnostic.is_none() {
            diagnostic =
                Some("global handle result limit reached before process table closed".into());
        }
        if diagnostic.is_none() && requested_slots > MAX_HANDLE_SLOTS_PER_PROCESS {
            diagnostic = Some(format!(
                "handle slots exceeded bound {MAX_HANDLE_SLOTS_PER_PROCESS}"
            ));
        }
        if diagnostic.is_none() && (unresolved > 0 || unknown_types > 0) {
            diagnostic = Some(format!(
                "traversed {scanned} handle slots; {unresolved} object headers and {unknown_types} object types could not be resolved"
            ));
        }
        process_scans.push(WindowsProcessHandleScan {
            pid: process.pid,
            process_name: process.image_name.clone(),
            status,
            handle_slots_scanned: scanned,
            handles_found: found,
            unresolved_objects: unresolved,
            diagnostic,
        });
        if truncated {
            for remaining in &selected[process_index + 1..] {
                process_scans.push(WindowsProcessHandleScan {
                    pid: remaining.pid,
                    process_name: remaining.image_name.clone(),
                    status: "not_scanned",
                    handle_slots_scanned: 0,
                    handles_found: 0,
                    unresolved_objects: 0,
                    diagnostic: Some("global handle result limit was reached".into()),
                });
            }
            break;
        }
    }
    let incomplete = process_scans.iter().any(|scan| scan.status != "complete");
    let status = if truncated || incomplete {
        "incomplete"
    } else if handles.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    Ok(WindowsHandleResult {
        extractor: "windows_handles",
        status,
        selected_layout: process_result.selected_layout,
        page_frame_source: image.page_frame_source(),
        pid_filter,
        handles,
        processes: process_scans,
        result_limit: max_results,
        truncated,
        completed_checks: vec![format!(
            "used matching PDB HANDLE_TABLE/OBJECT_HEADER offsets and scanned {} process tables; ObHeaderCookie={} ObTypeIndexTable={}",
            selected.len(),
            cookie.is_some(),
            type_table.is_some()
        )],
        limitations: vec![
            "PDB-derived AMD64 handle entry decoding uses the documented x64 ObjectPointerBits layout where the public PDB omits _HANDLE_TABLE_ENTRY.",
            "Object types, FILE_OBJECT names, and registry-key paths are returned only when matching PDB fields and backing pages resolve; unavailable names remain null.",
            "Unmapped object headers are counted as unresolved; captured handle tables can be stale or change during acquisition.",
        ],
    })
}

fn pdb_object_type_name(
    image: &MemoryImage,
    dtb: u64,
    object_type: u64,
    name_offset: u64,
) -> Option<String> {
    let address = object_type.checked_add(name_offset)?;
    let descriptor = read_virtual_range_windows_x86_64(image, dtb, address, 16).ok()?;
    read_unicode_string(image, dtb, &descriptor, 0)
}

fn read_pdb_file_name(
    image: &MemoryImage,
    dtb: u64,
    body: u64,
    name_offset: u64,
) -> Option<String> {
    let address = body.checked_add(name_offset)?;
    let descriptor = read_virtual_range_windows_x86_64(image, dtb, address, 16).ok()?;
    read_unicode_string(image, dtb, &descriptor, 0)
}

fn read_pdb_registry_key_path(
    image: &MemoryImage,
    dtb: u64,
    key_body: u64,
    layout: &crate::windows_symbols::WindowsPdbRegistryLayout,
) -> Option<String> {
    let (
        Some(body_size),
        Some(body_kcb),
        Some(kcb_size),
        Some(kcb_parent),
        Some(kcb_name),
        Some(name_size),
        Some(name_length),
        Some(name_data),
    ) = (
        layout.cm_key_body_size,
        layout.cm_key_body_key_control_block,
        layout.cm_key_control_block_size,
        layout.cm_key_control_block_parent,
        layout.cm_key_control_block_name_block,
        layout.cm_name_control_block_size,
        layout.cm_name_control_block_name_length,
        layout.cm_name_control_block_name,
    )
    else {
        return None;
    };
    if !pdb_field_fits(body_size, body_kcb, 8)
        || !pdb_field_fits(kcb_size, kcb_parent, 8)
        || !pdb_field_fits(kcb_size, kcb_name, 8)
        || !pdb_field_fits(name_size, name_length, 2)
        || name_data > name_size.saturating_add(0x1000)
    {
        return None;
    }
    let body = read_virtual_range_windows_x86_64(image, dtb, key_body, body_size as usize).ok()?;
    let mut current = read_u64(&body, body_kcb as usize)?;
    if !is_kernel_pointer(current) || current & 7 != 0 {
        return None;
    }

    const KEY_HIVE_ENTRY: u32 = 0x04;
    let mut components = Vec::new();
    let mut seen = HashSet::new();
    for _ in 0..128 {
        if !seen.insert(current) {
            return None;
        }
        let kcb = read_virtual_range_windows_x86_64(image, dtb, current, kcb_size as usize).ok()?;
        let parent = read_u64(&kcb, kcb_parent as usize)?;
        if parent == 0 {
            return Some(
                components
                    .into_iter()
                    .rev()
                    .collect::<Vec<String>>()
                    .join("\\"),
            );
        }
        if !is_kernel_pointer(parent) || parent & 7 != 0 {
            return None;
        }
        let name_block = read_u64(&kcb, kcb_name as usize)?;
        if name_block == 0 {
            return Some(
                components
                    .into_iter()
                    .rev()
                    .collect::<Vec<String>>()
                    .join("\\"),
            );
        }
        if !is_kernel_pointer(name_block) || name_block & 7 != 0 {
            return None;
        }

        // Win10 14393 added CM_KEY_BODY.Trans. When it is present, a KCB
        // flagged KEY_HIVE_ENTRY is a synthetic boundary and Volatility's
        // full-name logic skips that component.
        let skip_hive_entry = if layout.cm_key_body_has_trans
            && let (Some(flags_offset), Some(position), Some(width)) = (
                layout.cm_key_control_block_flags,
                layout.cm_key_control_block_flags_bit_position,
                layout.cm_key_control_block_flags_bit_length,
            )
            && position < 32
            && width > 0
            && position.saturating_add(width) <= 32
            && pdb_field_fits(kcb_size, flags_offset, 4)
        {
            let flags = read_u32(&kcb, flags_offset as usize)?;
            let mask = if width == 32 {
                u32::MAX
            } else {
                (1u32 << width) - 1
            };
            ((flags >> position) & mask) & KEY_HIVE_ENTRY != 0
        } else {
            false
        };
        if skip_hive_entry {
            current = parent;
            continue;
        }

        let name =
            read_virtual_range_windows_x86_64(image, dtb, name_block, name_size as usize).ok()?;
        let length = usize::from(read_u16(&name, name_length as usize)?);
        if length == 0 || length > 1024 {
            return None;
        }
        let data_address = name_block.checked_add(name_data)?;
        let name_bytes =
            read_virtual_range_windows_x86_64(image, dtb, data_address, length).ok()?;
        let compressed = if let (Some(offset), Some(position), Some(width)) = (
            layout.cm_name_control_block_compressed_bit,
            layout.cm_name_control_block_compressed_position,
            layout.cm_name_control_block_compressed_length,
        ) {
            if position >= 32 || width == 0 || position.saturating_add(width) > 32 {
                return None;
            }
            let flags = read_u32(&name, offset as usize)?;
            ((flags >> position) & ((1u32 << width) - 1)) != 0
        } else {
            false
        };
        let component = if compressed {
            name_bytes
                .iter()
                .map(|byte| char::from(*byte))
                .collect::<String>()
        } else {
            if !length.is_multiple_of(2) {
                return None;
            }
            let (pairs, _) = name_bytes.as_chunks::<2>();
            String::from_utf16_lossy(
                &pairs
                    .iter()
                    .map(|pair| u16::from_le_bytes(*pair))
                    .collect::<Vec<_>>(),
            )
        };
        if component.is_empty() || component.contains('\\') || component.contains('\0') {
            return None;
        }
        components.push(component);
        current = parent;
    }
    None
}

fn pdb_field_fits(structure_size: u64, offset: u64, size: u64) -> bool {
    offset
        .checked_add(size)
        .is_some_and(|end| end <= structure_size)
}

fn read_unicode_string(
    image: &MemoryImage,
    dtb: u64,
    descriptor: &[u8],
    offset: usize,
) -> Option<String> {
    let length = read_u16(descriptor, offset)? as usize;
    let maximum_length = read_u16(descriptor, offset + 2)? as usize;
    let buffer = read_u64(descriptor, offset + 8)?;
    if length == 0
        || !length.is_multiple_of(2)
        || length > maximum_length
        || length > MAX_NAME_BYTES
        || !is_kernel_pointer(buffer)
    {
        return None;
    }
    let bytes = read_virtual_range_windows_x86_64(image, dtb, buffer, length).ok()?;
    Some(String::from_utf16_lossy(
        bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect::<Vec<_>>()
            .as_slice(),
    ))
}

fn scan_process_handles(
    image: &MemoryImage,
    process: &WindowsProcess,
    kernel_dtb: u64,
    output: &mut Vec<WindowsHandle>,
    max_results: usize,
) -> Result<WindowsProcessHandleScan> {
    let Some(object_table_offset) = process
        .file_offset
        .checked_add(EPROCESS_OBJECT_TABLE)
        .and_then(|offset| usize::try_from(offset).ok())
    else {
        return Ok(process_scan_incomplete(
            process,
            0,
            0,
            0,
            "EPROCESS.ObjectTable source-file offset overflowed",
        ));
    };
    let Some(object_table_bytes) = image
        .bytes()
        .get(object_table_offset..object_table_offset.saturating_add(8))
    else {
        return Ok(process_scan_incomplete(
            process,
            0,
            0,
            0,
            "EPROCESS.ObjectTable is outside the source image",
        ));
    };
    let object_table = read_u64(object_table_bytes, 0).unwrap_or(0);
    if !is_kernel_pointer(object_table) || object_table & 7 != 0 {
        return Ok(process_scan_incomplete(
            process,
            0,
            0,
            0,
            "EPROCESS.ObjectTable is null or not a valid kernel pointer",
        ));
    }
    let Ok(table) =
        read_virtual_range_windows_x86_64(image, kernel_dtb, object_table, HANDLE_TABLE_SIZE)
    else {
        return Ok(process_scan_incomplete(
            process,
            0,
            0,
            0,
            "HANDLE_TABLE header is unreadable through the process page tables",
        ));
    };
    let Some(table_code) = read_u64(&table, 0) else {
        return Ok(process_scan_incomplete(
            process,
            0,
            0,
            0,
            "HANDLE_TABLE.TableCode is unreadable",
        ));
    };
    let Some(next_handle) = read_u32(&table, HANDLE_TABLE_NEXT_HANDLE) else {
        return Ok(process_scan_incomplete(
            process,
            0,
            0,
            0,
            "HANDLE_TABLE.NextHandleNeedingPool is unreadable",
        ));
    };
    let level = (table_code & 7) as u8;
    let root = table_code & !7;
    if level > 2
        || !is_kernel_pointer(root)
        || (level != 0 && root & 0xfff != 0)
        || (level == 0 && root & (HANDLE_ENTRY_SIZE as u64 - 1) != 0)
    {
        return Ok(process_scan_incomplete(
            process,
            0,
            0,
            0,
            "HANDLE_TABLE.TableCode has an unsupported level or invalid root pointer",
        ));
    }
    let requested_slots = u64::from(next_handle).div_ceil(4);
    // A level-zero table is a single inline leaf array. Its first entry need
    // not be page aligned, so cap it to one leaf and report the oversized
    // NextHandleNeedingPool value as incomplete evidence.
    let slot_limit = if level == 0 {
        0x1000 / HANDLE_ENTRY_SIZE as u64
    } else {
        MAX_HANDLE_SLOTS_PER_PROCESS
    };
    let slot_count = requested_slots.min(slot_limit);
    let slot_scan_truncated = requested_slots > MAX_HANDLE_SLOTS_PER_PROCESS;
    let mut scanned = 0usize;
    let mut found = 0usize;
    let mut unresolved = 0usize;
    let mut diagnostic = None;
    let first_handle_index = output.len();
    let mut slot = 0u64;
    while slot < slot_count {
        if output.len() >= max_results {
            return Ok(WindowsProcessHandleScan {
                pid: process.pid,
                process_name: process.image_name.clone(),
                status: "truncated",
                handle_slots_scanned: scanned,
                handles_found: found,
                unresolved_objects: unresolved,
                diagnostic: Some(
                    "global handle result limit reached before this process table closed".into(),
                ),
            });
        }
        let leaf_index = slot / 256;
        let leaf_start = leaf_index * 256;
        let table_page = match handle_leaf_page(image, kernel_dtb, root, level, leaf_index) {
            Ok(Some(page)) => page,
            Ok(None) => {
                diagnostic = Some(format!("handle table page for slot {slot} is absent"));
                break;
            }
            Err(error) => {
                diagnostic = Some(format!(
                    "handle table page for slot {slot} is unreadable: {error:#}"
                ));
                break;
            }
        };
        let Ok(entries) = read_virtual_range_windows_x86_64(image, kernel_dtb, table_page, 0x1000)
        else {
            diagnostic = Some(format!(
                "handle entry page at 0x{table_page:x} is unreadable"
            ));
            break;
        };
        let page_slots = (slot_count - slot).min(256) as usize;
        for index_in_page in 0..page_slots {
            if output.len() >= max_results {
                return Ok(WindowsProcessHandleScan {
                    pid: process.pid,
                    process_name: process.image_name.clone(),
                    status: "truncated",
                    handle_slots_scanned: scanned,
                    handles_found: found,
                    unresolved_objects: unresolved,
                    diagnostic: Some(
                        "global handle result limit reached before this process table closed"
                            .into(),
                    ),
                });
            }
            let entry_offset = index_in_page * HANDLE_ENTRY_SIZE;
            let entry = &entries[entry_offset..entry_offset + HANDLE_ENTRY_SIZE];
            let object_value = read_u64(entry, 0).unwrap_or(0);
            let access = read_u32(entry, 8).unwrap_or(0);
            scanned += 1;
            if object_value == 0 {
                continue;
            }
            let object_header = object_value & !0xf;
            if !is_kernel_pointer(object_header) || object_header & 0xf != 0 {
                unresolved += 1;
                continue;
            }
            let object = match read_virtual_range_windows_x86_64(
                image,
                kernel_dtb,
                object_header,
                OBJECT_HEADER_SIZE,
            ) {
                Ok(object) => object,
                Err(_) => {
                    unresolved += 1;
                    continue;
                }
            };
            let pointer_count = read_u64(&object, 0).unwrap_or(u64::MAX);
            let type_index = object[0x18];
            if pointer_count > 0x0100_0000 || type_index == 0 {
                unresolved += 1;
                continue;
            }
            let body = object_header + 0x30;
            let physical = translate_windows_x86_64(image, kernel_dtb, body)
                .ok()
                .flatten();
            let object_type = object_type_name(type_index).to_string();
            let file_name = (object_type == "File")
                .then(|| read_file_object_name(image, kernel_dtb, body, WINDOWS_7_X64))
                .flatten();
            let registry_key_path = (object_type == "Key")
                .then(|| read_registry_key_path(image, kernel_dtb, body, WINDOWS_7_X64, None))
                .flatten();
            let object_name = read_object_name(image, kernel_dtb, object_header, object[0x1a]);
            output.push(WindowsHandle {
                process_id: process.pid,
                process_name: process.image_name.clone(),
                handle_value: (leaf_start + index_in_page as u64) * 4,
                granted_access: access,
                object_type,
                object_type_index: type_index,
                object_header_virtual_address: object_header,
                object_body_virtual_address: body,
                file_offset: physical.and_then(|address| image.physical_to_file_offset(address)),
                physical_address: physical,
                object_name,
                file_name,
                registry_key_path,
            });
            found += 1;
        }
        slot += page_slots as u64;
    }
    let unknown_types = output[first_handle_index..]
        .iter()
        .filter(|handle| handle.object_type == "Unknown")
        .count();
    let status =
        if diagnostic.is_some() || slot_scan_truncated || unresolved > 0 || unknown_types > 0 {
            "incomplete"
        } else {
            "complete"
        };
    if slot_scan_truncated {
        diagnostic.get_or_insert_with(|| {
            format!(
                "handle slot scan reached the per-process bound of {MAX_HANDLE_SLOTS_PER_PROCESS}"
            )
        });
    }
    if diagnostic.is_none() && (unresolved > 0 || unknown_types > 0) {
        diagnostic = Some(format!(
            "traversed {scanned} handle slots; {unresolved} object headers and {unknown_types} object types could not be resolved"
        ));
    }
    Ok(WindowsProcessHandleScan {
        pid: process.pid,
        process_name: process.image_name.clone(),
        status,
        handle_slots_scanned: scanned,
        handles_found: found,
        unresolved_objects: unresolved,
        diagnostic,
    })
}

fn scan_process_handles_xp(
    image: &MemoryImage,
    process: &WindowsProcess,
    kernel_dtb: u64,
    paging_mode: WindowsX86PagingMode,
    output: &mut Vec<WindowsHandle>,
    max_results: usize,
) -> Result<WindowsProcessHandleScan> {
    const EPROCESS_OBJECT_TABLE_XP: u64 = 0xc4;
    const HANDLE_TABLE_SIZE_XP: usize = 0x44;
    const HANDLE_TABLE_NEXT_HANDLE_XP: usize = 0x38;
    const HANDLE_ENTRY_SIZE_XP: usize = 8;
    const OBJECT_HEADER_SIZE_XP: usize = 0x20;
    const HANDLES_PER_PAGE_XP: u64 = 0x1000 / HANDLE_ENTRY_SIZE_XP as u64;

    let Some(object_table_offset) = process
        .file_offset
        .checked_add(EPROCESS_OBJECT_TABLE_XP)
        .and_then(|offset| usize::try_from(offset).ok())
    else {
        return Ok(process_scan_incomplete(
            process,
            0,
            0,
            0,
            "XP EPROCESS.ObjectTable source-file offset overflowed",
        ));
    };
    let Some(object_table) = image
        .bytes()
        .get(object_table_offset..object_table_offset.saturating_add(4))
        .and_then(|bytes| read_u32(bytes, 0))
        .map(u64::from)
    else {
        return Ok(process_scan_incomplete(
            process,
            0,
            0,
            0,
            "XP EPROCESS.ObjectTable is outside the source image",
        ));
    };
    if !is_xp_kernel_pointer(object_table) || object_table & 3 != 0 {
        return Ok(process_scan_incomplete(
            process,
            0,
            0,
            0,
            "XP EPROCESS.ObjectTable is null or not a valid kernel pointer",
        ));
    }
    let Ok(table) = read_xp_range(
        image,
        kernel_dtb,
        paging_mode,
        object_table,
        HANDLE_TABLE_SIZE_XP,
    ) else {
        return Ok(process_scan_incomplete(
            process,
            0,
            0,
            0,
            "XP HANDLE_TABLE header is unreadable through the validated System page tables",
        ));
    };
    let Some(table_code) = read_u32(&table, 0).map(u64::from) else {
        return Ok(process_scan_incomplete(
            process,
            0,
            0,
            0,
            "XP HANDLE_TABLE.TableCode is unreadable",
        ));
    };
    let Some(next_handle) = read_u32(&table, HANDLE_TABLE_NEXT_HANDLE_XP) else {
        return Ok(process_scan_incomplete(
            process,
            0,
            0,
            0,
            "XP HANDLE_TABLE.NextHandleNeedingPool is unreadable",
        ));
    };
    let level = (table_code & 7) as u8;
    let root = table_code & !7;
    if level > 2
        || !is_xp_kernel_pointer(root)
        || (level != 0 && root & 0xfff != 0)
        || (level == 0 && root & (HANDLE_ENTRY_SIZE_XP as u64 - 1) != 0)
    {
        return Ok(process_scan_incomplete(
            process,
            0,
            0,
            0,
            "XP HANDLE_TABLE.TableCode has an unsupported level or invalid root pointer",
        ));
    }
    let requested_slots = u64::from(next_handle).div_ceil(4);
    let slot_limit = if level == 0 {
        HANDLES_PER_PAGE_XP
    } else {
        MAX_HANDLE_SLOTS_PER_PROCESS
    };
    let slot_count = requested_slots.min(slot_limit);
    let slot_scan_truncated = requested_slots > slot_limit;
    let mut scanned = 0usize;
    let mut found = 0usize;
    let mut unresolved = 0usize;
    let mut diagnostic = None;
    let first_handle_index = output.len();
    let mut slot = 0u64;

    while slot < slot_count {
        if output.len() >= max_results {
            return Ok(WindowsProcessHandleScan {
                pid: process.pid,
                process_name: process.image_name.clone(),
                status: "truncated",
                handle_slots_scanned: scanned,
                handles_found: found,
                unresolved_objects: unresolved,
                diagnostic: Some(
                    "global handle result limit reached before this XP process table closed".into(),
                ),
            });
        }
        let leaf_index = slot / HANDLES_PER_PAGE_XP;
        let leaf_start = leaf_index * HANDLES_PER_PAGE_XP;
        let table_page =
            match handle_leaf_page_xp(image, kernel_dtb, paging_mode, root, level, leaf_index) {
                Ok(Some(page)) => page,
                Ok(None) => {
                    diagnostic = Some(format!("XP handle table page for slot {slot} is absent"));
                    break;
                }
                Err(error) => {
                    diagnostic = Some(format!(
                        "XP handle table page for slot {slot} is unreadable: {error:#}"
                    ));
                    break;
                }
            };
        let Ok(entries) = read_xp_range(image, kernel_dtb, paging_mode, table_page, 0x1000) else {
            diagnostic = Some(format!(
                "XP handle entry page at 0x{table_page:x} is unreadable"
            ));
            break;
        };
        let page_slots = (slot_count - slot).min(HANDLES_PER_PAGE_XP) as usize;
        for index_in_page in 0..page_slots {
            if output.len() >= max_results {
                return Ok(WindowsProcessHandleScan {
                    pid: process.pid,
                    process_name: process.image_name.clone(),
                    status: "truncated",
                    handle_slots_scanned: scanned,
                    handles_found: found,
                    unresolved_objects: unresolved,
                    diagnostic: Some(
                        "global handle result limit reached before this XP process table closed"
                            .into(),
                    ),
                });
            }
            let entry_offset = index_in_page * HANDLE_ENTRY_SIZE_XP;
            let entry = &entries[entry_offset..entry_offset + HANDLE_ENTRY_SIZE_XP];
            let object_value = read_u32(entry, 0).unwrap_or(0);
            let access = read_u32(entry, 4).unwrap_or(0);
            scanned += 1;
            if object_value == 0 {
                continue;
            }
            let object_header = u64::from(object_value & !7);
            if !is_xp_kernel_pointer(object_header) {
                unresolved += 1;
                continue;
            }
            let object = match read_xp_range(
                image,
                kernel_dtb,
                paging_mode,
                object_header,
                OBJECT_HEADER_SIZE_XP,
            ) {
                Ok(object) => object,
                Err(_) => {
                    unresolved += 1;
                    continue;
                }
            };
            let pointer_count = read_u32(&object, 0).unwrap_or(u32::MAX) as i32;
            let type_pointer = read_u32(&object, 8).map(u64::from).unwrap_or(0);
            if !(0..=0x0100_0000).contains(&pointer_count) || !is_xp_kernel_pointer(type_pointer) {
                unresolved += 1;
                continue;
            }
            let Some(object_type) = read_xp_type_name(image, kernel_dtb, paging_mode, type_pointer)
            else {
                unresolved += 1;
                continue;
            };
            let body = object_header + 0x18;
            let physical = translate_xp_address(image, kernel_dtb, paging_mode, body)
                .ok()
                .flatten();
            let file_name = (object_type == "File")
                .then(|| {
                    read_file_object_name_with_paging_mode(
                        image,
                        kernel_dtb,
                        body,
                        WINDOWS_XP_SP3_X86,
                        Some(paging_mode),
                    )
                })
                .flatten();
            let registry_key_path = (object_type == "Key")
                .then(|| {
                    read_registry_key_path(
                        image,
                        kernel_dtb,
                        body,
                        WINDOWS_XP_SP3_X86,
                        Some(paging_mode),
                    )
                })
                .flatten();
            let object_name =
                read_xp_object_name(image, kernel_dtb, paging_mode, object_header, &object);
            output.push(WindowsHandle {
                process_id: process.pid,
                process_name: process.image_name.clone(),
                handle_value: (leaf_start + index_in_page as u64) * 4,
                granted_access: access,
                object_type,
                object_type_index: 0,
                object_header_virtual_address: object_header,
                object_body_virtual_address: body,
                file_offset: physical.and_then(|address| image.page_frame_to_file_offset(address)),
                physical_address: physical
                    .filter(|address| image.physical_to_file_offset(*address).is_some()),
                object_name,
                file_name,
                registry_key_path,
            });
            found += 1;
        }
        slot += page_slots as u64;
    }

    if slot_scan_truncated {
        diagnostic.get_or_insert_with(|| {
            format!("XP handle slot scan reached the per-process bound of {slot_limit}")
        });
    }
    let unknown_types = output[first_handle_index..]
        .iter()
        .filter(|handle| handle.object_type == "Unknown")
        .count();
    if diagnostic.is_none() && (unresolved > 0 || unknown_types > 0) {
        diagnostic = Some(format!(
            "traversed {scanned} XP handle slots; {unresolved} object headers and {unknown_types} object types could not be resolved"
        ));
    }
    Ok(WindowsProcessHandleScan {
        pid: process.pid,
        process_name: process.image_name.clone(),
        status: if diagnostic.is_some() {
            "incomplete"
        } else {
            "complete"
        },
        handle_slots_scanned: scanned,
        handles_found: found,
        unresolved_objects: unresolved,
        diagnostic,
    })
}

fn handle_leaf_page_xp(
    image: &MemoryImage,
    dtb: u64,
    paging_mode: WindowsX86PagingMode,
    root: u64,
    level: u8,
    leaf_index: u64,
) -> Result<Option<u64>> {
    const POINTERS_PER_PAGE: u64 = 0x1000 / 4;
    let page = match level {
        0 => root,
        1 => read_pointer_xp(image, dtb, paging_mode, root + leaf_index * 4)?,
        2 => {
            let outer = leaf_index / POINTERS_PER_PAGE;
            let inner = leaf_index % POINTERS_PER_PAGE;
            let directory = read_pointer_xp(image, dtb, paging_mode, root + outer * 4)?;
            if directory == 0 {
                return Ok(None);
            }
            read_pointer_xp(image, dtb, paging_mode, directory + inner * 4)?
        }
        _ => return Ok(None),
    };
    Ok(
        (page != 0 && is_xp_kernel_pointer(page) && (level == 0 || page & 0xfff == 0))
            .then_some(page),
    )
}

fn read_pointer_xp(
    image: &MemoryImage,
    dtb: u64,
    paging_mode: WindowsX86PagingMode,
    address: u64,
) -> Result<u64> {
    let bytes = read_xp_range(image, dtb, paging_mode, address, 4)?;
    Ok(u64::from(read_u32(&bytes, 0).unwrap_or(0)))
}

fn read_xp_type_name(
    image: &MemoryImage,
    dtb: u64,
    paging_mode: WindowsX86PagingMode,
    type_object: u64,
) -> Option<String> {
    let descriptor =
        read_xp_range(image, dtb, paging_mode, type_object.checked_add(0x40)?, 8).ok()?;
    let length = read_u16(&descriptor, 0)? as usize;
    let maximum_length = read_u16(&descriptor, 2)? as usize;
    let buffer = u64::from(read_u32(&descriptor, 4)?);
    read_xp_unicode(image, dtb, paging_mode, length, maximum_length, buffer)
}

fn read_xp_object_name(
    image: &MemoryImage,
    dtb: u64,
    paging_mode: WindowsX86PagingMode,
    object_header: u64,
    object: &[u8],
) -> Option<String> {
    let name_info_offset = u64::from(*object.get(0x0c)?);
    if name_info_offset < 0x10 {
        return None;
    }
    let name_info = object_header.checked_sub(name_info_offset)?;
    let descriptor = read_xp_range(image, dtb, paging_mode, name_info + 4, 8).ok()?;
    let length = read_u16(&descriptor, 0)? as usize;
    let maximum_length = read_u16(&descriptor, 2)? as usize;
    let buffer = u64::from(read_u32(&descriptor, 4)?);
    read_xp_unicode(image, dtb, paging_mode, length, maximum_length, buffer)
}

fn read_xp_unicode(
    image: &MemoryImage,
    dtb: u64,
    paging_mode: WindowsX86PagingMode,
    length: usize,
    maximum_length: usize,
    buffer: u64,
) -> Option<String> {
    if length == 0
        || !length.is_multiple_of(2)
        || length > maximum_length
        || length > MAX_NAME_BYTES
        || !is_xp_kernel_pointer(buffer)
    {
        return None;
    }
    let bytes = read_xp_range(image, dtb, paging_mode, buffer, length).ok()?;
    let words = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect::<Vec<_>>();
    Some(String::from_utf16_lossy(&words))
}

fn is_xp_kernel_pointer(pointer: u64) -> bool {
    (0x8000_0000..=u32::MAX as u64).contains(&pointer)
}

fn handle_leaf_page(
    image: &MemoryImage,
    dtb: u64,
    root: u64,
    level: u8,
    leaf_index: u64,
) -> Result<Option<u64>> {
    let page = match level {
        0 => root,
        1 => read_pointer(image, dtb, root + leaf_index * 8)?,
        2 => {
            let outer = leaf_index / 512;
            let inner = leaf_index % 512;
            let directory = read_pointer(image, dtb, root + outer * 8)?;
            if directory == 0 {
                return Ok(None);
            }
            read_pointer(image, dtb, directory + inner * 8)?
        }
        _ => return Ok(None),
    };
    if page == 0 {
        return Ok(None);
    }
    if !is_kernel_pointer(page) || (level != 0 && page & 0xfff != 0) {
        return Ok(None);
    }
    Ok(Some(page))
}

fn read_pointer(image: &MemoryImage, dtb: u64, address: u64) -> Result<u64> {
    let bytes = read_virtual_range_windows_x86_64(image, dtb, address, 8)?;
    Ok(read_u64(&bytes, 0).unwrap_or(0))
}

fn read_registry_key_path(
    image: &MemoryImage,
    dtb: u64,
    key_body: u64,
    layout: &str,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Option<String> {
    let x64 = layout == WINDOWS_7_X64;
    let key_body_bytes = read_kernel_bytes(
        image,
        dtb,
        key_body,
        if x64 { 0x10 } else { 8 },
        layout,
        paging_mode,
    )
    .ok()?;
    let kcb_pointer = if x64 {
        read_u64(&key_body_bytes, 8)?
    } else {
        u64::from(read_u32(&key_body_bytes, 4)?)
    };
    if !is_kernel_pointer_for_layout(kcb_pointer, x64) {
        return None;
    }

    let parent_offset = if x64 { 0x48 } else { 0x18 };
    let name_block_offset = if x64 { 0x50 } else { 0x1c };
    let name_length_offset = if x64 { 0x18 } else { 0x0c };
    let name_offset = if x64 { 0x1a } else { 0x0e };
    let mut components = Vec::new();
    let mut seen = HashSet::new();
    let mut current = kcb_pointer;
    for _ in 0..256 {
        if !seen.insert(current) {
            return None;
        }
        let parent =
            read_pointer_for_layout(image, dtb, current + parent_offset, x64, paging_mode).ok()?;
        if parent == 0 {
            break;
        }
        if !is_kernel_pointer_for_layout(parent, x64) {
            return None;
        }
        let name_block =
            read_pointer_for_layout(image, dtb, current + name_block_offset, x64, paging_mode)
                .ok()?;
        if !is_kernel_pointer_for_layout(name_block, x64) {
            return None;
        }
        let header_length = name_offset;
        let header =
            read_kernel_bytes(image, dtb, name_block, header_length, layout, paging_mode).ok()?;
        let name_length = usize::from(read_u16(&header, name_length_offset)?);
        let compressed = if x64 {
            read_u32(&header, 0)? & 1 != 0
        } else {
            header.first().copied()? & 1 != 0
        };
        if name_length == 0 || name_length > 1024 || (!compressed && !name_length.is_multiple_of(2))
        {
            return None;
        }
        let name_data = read_kernel_bytes(
            image,
            dtb,
            name_block.checked_add(name_offset as u64)?,
            name_length,
            layout,
            paging_mode,
        )
        .ok()?;
        let name = if compressed {
            name_data
                .iter()
                .map(|byte| char::from(*byte))
                .collect::<String>()
        } else {
            let (pairs, _) = name_data.as_chunks::<2>();
            String::from_utf16_lossy(
                &pairs
                    .iter()
                    .map(|pair| u16::from_le_bytes(*pair))
                    .collect::<Vec<_>>(),
            )
        };
        if name.is_empty() || name.contains('\\') || name.contains('\0') {
            return None;
        }
        components.push(name);
        current = parent;
    }
    if seen.len() >= 256 || components.is_empty() {
        return None;
    }
    components.reverse();
    Some(components.join("\\"))
}

fn read_pointer_for_layout(
    image: &MemoryImage,
    dtb: u64,
    address: u64,
    x64: bool,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<u64> {
    if x64 {
        read_pointer(image, dtb, address)
    } else {
        read_pointer_xp(
            image,
            dtb,
            paging_mode.ok_or_else(|| anyhow::anyhow!("XP paging mode was not validated"))?,
            address,
        )
    }
}

fn read_kernel_bytes(
    image: &MemoryImage,
    dtb: u64,
    address: u64,
    length: usize,
    layout: &str,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<Vec<u8>> {
    if layout == WINDOWS_7_X64 {
        read_virtual_range_windows_x86_64(image, dtb, address, length)
    } else {
        read_xp_range(
            image,
            dtb,
            paging_mode.ok_or_else(|| anyhow::anyhow!("XP paging mode was not validated"))?,
            address,
            length,
        )
    }
}

fn is_kernel_pointer_for_layout(address: u64, x64: bool) -> bool {
    if x64 {
        is_kernel_pointer(address)
    } else {
        (0x8000_0000..=u64::from(u32::MAX)).contains(&address)
    }
}

pub(crate) fn read_object_name(
    image: &MemoryImage,
    dtb: u64,
    object_header: u64,
    info_mask: u8,
) -> Option<String> {
    if info_mask & 0x02 == 0 {
        return None;
    }
    let mut name_info_size = 0x20u64;
    if info_mask & 0x01 != 0 {
        name_info_size += 0x20;
    }
    let name_info = object_header.checked_sub(name_info_size)?;
    let descriptor = read_virtual_range_windows_x86_64(image, dtb, name_info + 8, 16).ok()?;
    let length = read_u16(&descriptor, 0)? as usize;
    let maximum_length = read_u16(&descriptor, 2)? as usize;
    let buffer = read_u64(&descriptor, 8)?;
    if length == 0
        || !length.is_multiple_of(2)
        || length > maximum_length
        || length > MAX_NAME_BYTES
    {
        return None;
    }
    if !is_kernel_pointer(buffer) {
        return None;
    }
    let bytes = read_virtual_range_windows_x86_64(image, dtb, buffer, length).ok()?;
    let words = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect::<Vec<_>>();
    Some(String::from_utf16_lossy(&words))
}

fn object_type_name(index: u8) -> &'static str {
    const TYPES: [&str; 44] = [
        "",
        "",
        "Type",
        "Directory",
        "SymbolicLink",
        "Token",
        "Job",
        "Process",
        "Thread",
        "UserApcReserve",
        "IoCompletionReserve",
        "DebugObject",
        "Event",
        "EventPair",
        "Mutant",
        "Callback",
        "Semaphore",
        "Timer",
        "Profile",
        "KeyedEvent",
        "WindowStation",
        "Desktop",
        "TpWorkerFactory",
        "Adapter",
        "Controller",
        "Device",
        "Driver",
        "IoCompletion",
        "File",
        "TmTm",
        "TmTx",
        "TmRm",
        "TmEn",
        "Section",
        "Session",
        "Key",
        "ALPC Port",
        "PowerRequest",
        "WmiGuid",
        "EtwRegistration",
        "EtwConsumer",
        "FilterConnectionPort",
        "FilterCommunicationPort",
        "PcwObject",
    ];
    TYPES.get(index as usize).copied().unwrap_or("")
}

fn process_scan_incomplete(
    process: &WindowsProcess,
    slots: usize,
    handles: usize,
    unresolved: usize,
    diagnostic: &str,
) -> WindowsProcessHandleScan {
    WindowsProcessHandleScan {
        pid: process.pid,
        process_name: process.image_name.clone(),
        status: "incomplete",
        handle_slots_scanned: slots,
        handles_found: handles,
        unresolved_objects: unresolved,
        diagnostic: Some(diagnostic.to_string()),
    }
}

fn incomplete_result(
    max_results: usize,
    selected_layout: Option<&'static str>,
    pid_filter: Option<u64>,
    diagnostic: &str,
) -> WindowsHandleResult {
    WindowsHandleResult {
        extractor: "windows_handles",
        status: "incomplete",
        selected_layout,
        page_frame_source: "not available",
        pid_filter,
        handles: Vec::new(),
        processes: Vec::new(),
        result_limit: max_results,
        truncated: false,
        completed_checks: vec![diagnostic.to_string()],
        limitations: vec![
            "Windows 7/XP use fixed layouts; other AMD64 builds require matching PDB HANDLE_TABLE and OBJECT_HEADER metadata.",
            "Windows XP flat VMware page-frame reads are a disclosed hypothesis when no snapshot map exists; no physical map is claimed in that case.",
        ],
    }
}

fn is_kernel_pointer(address: u64) -> bool {
    (0xffff_8000_0000_0000..=u64::MAX).contains(&address)
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?,
    ))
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
