use anyhow::{Context, Result};
use serde::Serialize;

use crate::image::MemoryImage;
use crate::windows_gahti::WINDOWS_7_USER_HANDLE_TYPES;
use crate::windows_kernel_modules::extract_windows_kernel_modules;
use crate::windows_pe_sections::read_mapped_windows_pe_section;
use crate::windows_processes::{WindowsProcessResult, scan_windows_processes};
use crate::windows_symbols::{
    WindowsPdbNamedTypeLayout, read_windows_pdb_type_layouts, resolve_windows_pdb_named,
};
use crate::x86_paging::read_virtual_range_windows_x86_64;

const WINDOWS_7_X64: &str = "Windows 6.1.7601 x64";
const MAX_HANDLES: usize = 1_000_000;
const MAX_TABLE_BYTES: usize = 64 * 1024 * 1024;
const SCAN_CHUNK_SIZE: usize = 1024 * 1024;
const MAX_SHARED_INFO_CANDIDATES: usize = 16;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsUserHandle {
    pub table_index: usize,
    pub handle_value: u32,
    pub handle_type_index: u8,
    pub handle_type: String,
    pub flags: u8,
    pub unique: u16,
    pub object_address: u64,
    pub owner_address: u64,
    pub object_handle_matches: Option<bool>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsUserHandlesResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub gui_symbol_source: Option<String>,
    pub shared_info_address: Option<u64>,
    pub handle_table_address: Option<u64>,
    pub shared_delta: Option<u64>,
    pub handle_entry_size: Option<usize>,
    pub handle_count: usize,
    pub handle_table_bytes: usize,
    pub entries: Vec<WindowsUserHandle>,
    pub table_entries_scanned: usize,
    pub invalid_entries: usize,
    pub unreadable_table_chunks: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

pub fn scan_windows_user_handles(
    image: &MemoryImage,
    handle_type: Option<&str>,
    include_free: bool,
    max_results: usize,
) -> Result<WindowsUserHandlesResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    extract_windows_user_handles(image, &processes, handle_type, include_free, max_results)
}

pub fn extract_windows_user_handles(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    handle_type: Option<&str>,
    include_free: bool,
    max_results: usize,
) -> Result<WindowsUserHandlesResult> {
    let max_results = max_results.clamp(1, MAX_HANDLES);
    let type_filter = parse_type_filter(handle_type)?;
    if processes.selected_layout != Some(WINDOWS_7_X64) {
        return Ok(result(
            "blocked",
            processes.selected_layout,
            None,
            None,
            None,
            None,
            None,
            0,
            0,
            Vec::new(),
            0,
            0,
            0,
            max_results,
            false,
            vec!["The current USER handle-table layout supports Windows 7 SP1 x64 only.".into()],
            Vec::new(),
        ));
    }
    let Some(system_dtb) = processes
        .processes
        .iter()
        .find(|process| process.pid == 4)
        .map(|process| process.directory_table_base)
        .filter(|dtb| *dtb != 0)
    else {
        return Ok(result(
            "incomplete",
            processes.selected_layout,
            None,
            None,
            None,
            None,
            None,
            0,
            0,
            Vec::new(),
            0,
            0,
            0,
            max_results,
            false,
            vec!["The System process page-table root is unavailable.".into()],
            Vec::new(),
        ));
    };
    let modules = extract_windows_kernel_modules(image, processes, 100_000)?;
    let Some(module) = modules.modules.iter().find(|module| {
        module.active_list_member
            && module
                .base_name
                .as_deref()
                .is_some_and(|name| name.eq_ignore_ascii_case("win32k.sys"))
    }) else {
        return Ok(result(
            "incomplete",
            processes.selected_layout,
            None,
            None,
            None,
            None,
            None,
            0,
            0,
            Vec::new(),
            0,
            0,
            0,
            max_results,
            false,
            vec!["The active module list has no win32k.sys entry.".into()],
            Vec::new(),
        ));
    };
    let Some(pdb_path) = resolve_windows_pdb_named(image, "win32k.pdb")? else {
        return Ok(result(
            "incomplete",
            processes.selected_layout,
            None,
            None,
            None,
            None,
            None,
            0,
            0,
            Vec::new(),
            0,
            0,
            0,
            max_results,
            false,
            vec!["No identity-matched win32k PDB was available.".into()],
            Vec::new(),
        ));
    };
    let source = pdb_path.display().to_string();
    let layouts = read_windows_pdb_type_layouts(
        &pdb_path,
        &["tagSHAREDINFO", "tagSERVERINFO", "_HANDLEENTRY", "tagHEAD"],
    )?;
    let Some(shared_layout) = layouts.get("tagSHAREDINFO") else {
        return Ok(incomplete(
            &processes.selected_layout,
            Some(source),
            max_results,
            "win32k PDB lacks tagSHAREDINFO",
        ));
    };
    let Some(server_layout) = layouts.get("tagSERVERINFO") else {
        return Ok(incomplete(
            &processes.selected_layout,
            Some(source),
            max_results,
            "win32k PDB lacks tagSERVERINFO",
        ));
    };
    let Some(handle_layout) = layouts.get("_HANDLEENTRY") else {
        return Ok(incomplete(
            &processes.selected_layout,
            Some(source),
            max_results,
            "win32k PDB lacks _HANDLEENTRY",
        ));
    };
    let Some(shared_fields) = shared_info_fields(shared_layout) else {
        return Ok(incomplete(
            &processes.selected_layout,
            Some(source),
            max_results,
            "tagSHAREDINFO lacks bounded ulSharedDelta, psi, or aheList fields",
        ));
    };
    let Some(server_fields) = server_info_fields(server_layout) else {
        return Ok(incomplete(
            &processes.selected_layout,
            Some(source),
            max_results,
            "tagSERVERINFO lacks bounded handle count and table size fields",
        ));
    };
    let Some(handle_fields) = handle_entry_fields(handle_layout) else {
        return Ok(incomplete(
            &processes.selected_layout,
            Some(source),
            max_results,
            "_HANDLEENTRY lacks bounded object, owner, type, flags, or uniqueness fields",
        ));
    };
    let head_handle_offset = layouts.get("tagHEAD").and_then(|layout| {
        let offset = *layout.members.get("h")?;
        (offset.checked_add(4)? <= layout.size).then_some(offset)
    });

    let Some(data_section) = read_mapped_windows_pe_section(
        image,
        system_dtb,
        module.dll_base,
        u64::from(module.size_of_image),
        ".data",
        MAX_TABLE_BYTES,
    )?
    else {
        return Ok(incomplete(
            &processes.selected_layout,
            Some(source),
            max_results,
            "the mapped win32k .data section is unavailable or exceeds the scan bound",
        ));
    };
    let data = match read_virtual_range_windows_x86_64(
        image,
        system_dtb,
        data_section.address,
        data_section.size,
    ) {
        Ok(bytes) => bytes,
        Err(error) => {
            return Ok(incomplete(
                &processes.selected_layout,
                Some(source),
                max_results,
                &format!("cannot read win32k .data: {error:#}"),
            ));
        }
    };

    let mut candidates = Vec::new();
    let scan_end = data.len().saturating_sub(shared_layout.size as usize);
    for offset in (0..=scan_end).step_by(4) {
        let Some(shared_bytes) = data.get(offset..offset + shared_layout.size as usize) else {
            continue;
        };
        if read_integer(shared_bytes, shared_fields.delta, 4) != Some(0) {
            continue;
        }
        let Some(server_address) = read_integer(shared_bytes, shared_fields.server_info, 8)
            .filter(|address| is_kernel_address(*address))
        else {
            continue;
        };
        let Some(table_address) = read_integer(shared_bytes, shared_fields.handle_table, 8)
            .filter(|address| is_kernel_address(*address))
        else {
            continue;
        };
        let Ok(server_bytes) = read_virtual_range_windows_x86_64(
            image,
            system_dtb,
            server_address,
            server_layout.size as usize,
        ) else {
            continue;
        };
        let Some(table_size) = read_integer(&server_bytes, server_fields.table_size, 4)
            .and_then(|value| usize::try_from(value).ok())
        else {
            continue;
        };
        let Some(handle_count) = read_integer(&server_bytes, server_fields.handle_count, 4)
            .and_then(|value| usize::try_from(value).ok())
        else {
            continue;
        };
        let Some(expected_size) = handle_count.checked_mul(handle_layout.size as usize) else {
            continue;
        };
        if table_size < 0x1000
            || table_size > MAX_TABLE_BYTES
            || table_size != expected_size
            || handle_count > MAX_HANDLES
        {
            continue;
        }
        candidates.push((
            data_section.address + offset as u64,
            table_address,
            table_size,
            handle_count,
        ));
        if candidates.len() >= MAX_SHARED_INFO_CANDIDATES {
            break;
        }
    }
    if candidates.len() != 1 {
        let message = if candidates.is_empty() {
            "No .data candidate passed the tagSHAREDINFO handle-table consistency checks."
                .to_string()
        } else {
            format!(
                "{} .data candidates passed the tagSHAREDINFO checks; the session table is ambiguous.",
                candidates.len()
            )
        };
        let status = if candidates.is_empty() {
            "not_found"
        } else {
            "incomplete"
        };
        return Ok(result(
            status,
            processes.selected_layout,
            Some(source),
            candidates.first().map(|candidate| candidate.0),
            candidates.first().map(|candidate| candidate.1),
            None,
            Some(handle_layout.size as usize),
            candidates.first().map_or(0, |candidate| candidate.3),
            candidates.first().map_or(0, |candidate| candidate.2),
            Vec::new(),
            0,
            0,
            0,
            max_results,
            false,
            vec![message],
            Vec::new(),
        ));
    }
    let (shared_address, table_address, table_size, handle_count) = candidates[0];
    let shared_offset = usize::try_from(shared_address - data_section.address)
        .context("shared info address precedes its .data section")?;
    let shared_bytes = &data[shared_offset..shared_offset + shared_layout.size as usize];
    let shared_delta = read_integer(shared_bytes, shared_fields.delta, 4).unwrap_or(0);
    let mut entries = Vec::new();
    let mut invalid_entries = 0usize;
    let mut unreadable_table_chunks = 0usize;
    let mut scanned = 0usize;
    let chunk_entries = (SCAN_CHUNK_SIZE / handle_layout.size as usize).max(1);
    while scanned < handle_count {
        let count = (handle_count - scanned).min(chunk_entries);
        let chunk_bytes = count * handle_layout.size as usize;
        let chunk_address = table_address + (scanned * handle_layout.size as usize) as u64;
        let bytes = match read_virtual_range_windows_x86_64(
            image,
            system_dtb,
            chunk_address,
            chunk_bytes,
        ) {
            Ok(bytes) => bytes,
            Err(_) => {
                unreadable_table_chunks = unreadable_table_chunks.saturating_add(1);
                scanned += count;
                continue;
            }
        };
        let mut processed = 0usize;
        for local_index in 0..count {
            processed = local_index + 1;
            let table_index = scanned + local_index;
            let start = local_index * handle_layout.size as usize;
            let row = &bytes[start..start + handle_layout.size as usize];
            let Some(object_address) = read_integer(row, handle_fields.object, 8) else {
                invalid_entries = invalid_entries.saturating_add(1);
                continue;
            };
            let Some(owner_address) = read_integer(row, handle_fields.owner, 8) else {
                invalid_entries = invalid_entries.saturating_add(1);
                continue;
            };
            let Some(type_id) = read_integer(row, handle_fields.kind, 1).map(|value| value as u8)
            else {
                invalid_entries = invalid_entries.saturating_add(1);
                continue;
            };
            let Some(flags) = read_integer(row, handle_fields.flags, 1).map(|value| value as u8)
            else {
                invalid_entries = invalid_entries.saturating_add(1);
                continue;
            };
            let Some(unique) = read_integer(row, handle_fields.unique, 2).map(|value| value as u16)
            else {
                invalid_entries = invalid_entries.saturating_add(1);
                continue;
            };
            let is_free = type_id == 0;
            if type_id as usize >= WINDOWS_7_USER_HANDLE_TYPES.len() {
                invalid_entries = invalid_entries.saturating_add(1);
                continue;
            }
            if is_free && !include_free {
                continue;
            }
            if type_filter.is_some_and(|filter| filter != type_id) {
                continue;
            }
            if !is_free && !is_kernel_address(object_address) {
                invalid_entries = invalid_entries.saturating_add(1);
                continue;
            }
            let handle_value = (u32::from(unique) << 16) | (table_index as u32 & 0xffff);
            let object_handle_matches = if !is_free {
                head_handle_offset
                    .map(|offset| {
                        let address = object_address.checked_add(offset)?;
                        let Ok(bytes) =
                            read_virtual_range_windows_x86_64(image, system_dtb, address, 4)
                        else {
                            return Some(false);
                        };
                        Some(
                            read_integer(&bytes, 0, 4)
                                .is_some_and(|observed| observed as u32 == handle_value),
                        )
                    })
                    .flatten()
            } else {
                None
            };
            if object_handle_matches == Some(false) {
                invalid_entries = invalid_entries.saturating_add(1);
                continue;
            }
            let handle_type = WINDOWS_7_USER_HANDLE_TYPES
                .get(type_id as usize)
                .map(|name| (*name).to_string())
                .unwrap_or_else(|| format!("TYPE_{type_id}"));
            entries.push(WindowsUserHandle {
                table_index,
                handle_value,
                handle_type_index: type_id,
                handle_type,
                flags,
                unique,
                object_address,
                owner_address,
                object_handle_matches,
            });
            if entries.len() >= max_results {
                break;
            }
        }
        scanned += processed;
        if entries.len() >= max_results {
            break;
        }
    }
    let truncated = scanned < handle_count;
    let mut diagnostics = Vec::new();
    if unreadable_table_chunks > 0 {
        diagnostics.push(format!(
            "{unreadable_table_chunks} handle-table chunk(s) could not be read."
        ));
    }
    if invalid_entries > 0 {
        diagnostics.push(format!("{invalid_entries} handle-table row(s) failed pointer or object-handle consistency checks."));
    }
    if truncated {
        diagnostics.push(format!(
            "Results stopped at the configured limit of {max_results} matching handles."
        ));
    }
    let status = if unreadable_table_chunks > 0 || truncated || invalid_entries > 0 {
        "incomplete"
    } else if entries.is_empty() {
        "not_found"
    } else {
        "found"
    };
    Ok(WindowsUserHandlesResult {
        extractor: "windows-user-handles",
        status,
        selected_layout: processes.selected_layout,
        gui_symbol_source: Some(source),
        shared_info_address: Some(shared_address),
        handle_table_address: Some(table_address),
        shared_delta: Some(shared_delta),
        handle_entry_size: Some(handle_layout.size as usize),
        handle_count,
        handle_table_bytes: table_size,
        entries,
        table_entries_scanned: scanned,
        invalid_entries,
        unreadable_table_chunks,
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks: vec![
            "A win32k .data candidate passed the shared-delta and handle-table size/count checks.".into(),
            "USER handles were decoded using image-matched PDB member offsets and bounded to the validated table count.".into(),
        ],
        limitations: limitations(),
    })
}

struct SharedFields {
    delta: u64,
    server_info: u64,
    handle_table: u64,
}

struct ServerFields {
    table_size: u64,
    handle_count: u64,
}

struct HandleFields {
    object: u64,
    owner: u64,
    kind: u64,
    flags: u64,
    unique: u64,
}

fn shared_info_fields(layout: &WindowsPdbNamedTypeLayout) -> Option<SharedFields> {
    let delta = *layout.members.get("ulSharedDelta")?;
    let server_info = *layout.members.get("psi")?;
    let handle_table = *layout.members.get("aheList")?;
    (layout.size > 0
        && delta.checked_add(4).is_some_and(|end| end <= layout.size)
        && server_info
            .checked_add(8)
            .is_some_and(|end| end <= layout.size)
        && handle_table
            .checked_add(8)
            .is_some_and(|end| end <= layout.size))
    .then_some(SharedFields {
        delta,
        server_info,
        handle_table,
    })
}

fn server_info_fields(layout: &WindowsPdbNamedTypeLayout) -> Option<ServerFields> {
    let table_size = *layout.members.get("cbHandleTable")?;
    let handle_count = *layout.members.get("cHandleEntries")?;
    (table_size
        .checked_add(4)
        .is_some_and(|end| end <= layout.size)
        && handle_count
            .checked_add(4)
            .is_some_and(|end| end <= layout.size))
    .then_some(ServerFields {
        table_size,
        handle_count,
    })
}

fn handle_entry_fields(layout: &WindowsPdbNamedTypeLayout) -> Option<HandleFields> {
    let object = *layout.members.get("phead")?;
    let owner = *layout.members.get("pOwner")?;
    let kind = *layout.members.get("bType")?;
    let flags = *layout.members.get("bFlags")?;
    let unique = *layout.members.get("wUniq")?;
    (layout.size > 0
        && layout.size <= 0x100
        && object.checked_add(8).is_some_and(|end| end <= layout.size)
        && owner.checked_add(8).is_some_and(|end| end <= layout.size)
        && kind < layout.size
        && flags < layout.size
        && unique.checked_add(2).is_some_and(|end| end <= layout.size))
    .then_some(HandleFields {
        object,
        owner,
        kind,
        flags,
        unique,
    })
}

fn parse_type_filter(value: Option<&str>) -> Result<Option<u8>> {
    let Some(value) = value else {
        return Ok(None);
    };
    let value = value.trim();
    if let Ok(index) = value.parse::<u8>() {
        anyhow::ensure!(
            (index as usize) < WINDOWS_7_USER_HANDLE_TYPES.len(),
            "Windows 7 USER handle type index must be below {}",
            WINDOWS_7_USER_HANDLE_TYPES.len()
        );
        return Ok(Some(index));
    }
    WINDOWS_7_USER_HANDLE_TYPES
        .iter()
        .position(|name| name.eq_ignore_ascii_case(value))
        .map(|index| Some(index as u8))
        .with_context(|| format!("unknown Windows 7 USER handle type {value:?}"))
}

fn is_kernel_address(value: u64) -> bool {
    value >= 0xffff_8000_0000_0000 && value != u64::MAX
}

fn read_integer(bytes: &[u8], offset: u64, width: usize) -> Option<u64> {
    let start = usize::try_from(offset).ok()?;
    let end = start.checked_add(width)?;
    let value = bytes.get(start..end)?;
    match width {
        1 => Some(u64::from(*value.first()?)),
        2 => Some(u64::from(u16::from_le_bytes(value.try_into().ok()?))),
        4 => Some(u64::from(u32::from_le_bytes(value.try_into().ok()?))),
        8 => Some(u64::from_le_bytes(value.try_into().ok()?)),
        _ => None,
    }
}

fn incomplete(
    selected_layout: &Option<&'static str>,
    symbol_source: Option<String>,
    max_results: usize,
    diagnostic: &str,
) -> WindowsUserHandlesResult {
    result(
        "incomplete",
        *selected_layout,
        symbol_source,
        None,
        None,
        None,
        None,
        0,
        0,
        Vec::new(),
        0,
        0,
        0,
        max_results,
        false,
        vec![diagnostic.to_string()],
        Vec::new(),
    )
}

#[allow(clippy::too_many_arguments)]
fn result(
    status: &'static str,
    selected_layout: Option<&'static str>,
    gui_symbol_source: Option<String>,
    shared_info_address: Option<u64>,
    handle_table_address: Option<u64>,
    shared_delta: Option<u64>,
    handle_entry_size: Option<usize>,
    handle_count: usize,
    handle_table_bytes: usize,
    entries: Vec<WindowsUserHandle>,
    table_entries_scanned: usize,
    invalid_entries: usize,
    unreadable_table_chunks: usize,
    result_limit: usize,
    truncated: bool,
    diagnostics: Vec<String>,
    completed_checks: Vec<String>,
) -> WindowsUserHandlesResult {
    WindowsUserHandlesResult {
        extractor: "windows-user-handles",
        status,
        selected_layout,
        gui_symbol_source,
        shared_info_address,
        handle_table_address,
        shared_delta,
        handle_entry_size,
        handle_count,
        handle_table_bytes,
        entries,
        table_entries_scanned,
        invalid_entries,
        unreadable_table_chunks,
        result_limit,
        truncated,
        diagnostics,
        completed_checks,
        limitations: limitations(),
    }
}

fn limitations() -> Vec<&'static str> {
    vec![
        "Currently supports Windows 7 SP1 x64 and the session-zero GUI mapping visible from PID 4.",
        "Reports USER object and owner pointers from _HANDLEENTRY but does not resolve thread/process ownership to TIDs or PIDs; other sessions remain uncovered.",
        "The tagHEAD handle value is checked when that PDB layout is available. Pool object lifetimes, broader Windows layouts, and image comparison with Volatility remain pending.",
    ]
}
