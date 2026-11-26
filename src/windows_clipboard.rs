use anyhow::Result;
use base64::Engine;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

use crate::image::MemoryImage;
use crate::windows_kernel_modules::extract_windows_kernel_modules;
use crate::windows_processes::{WindowsProcessResult, scan_windows_processes};
use crate::windows_symbols::{read_windows_pdb_type_layouts, resolve_windows_pdb_named};
use crate::windows_user_handles::{WindowsUserHandle, extract_windows_user_handles};
use crate::windows_windowstations::{WindowsWindowStation, extract_windows_windowstations};
use crate::x86_paging::read_virtual_range_windows_x86_64;

const WINDOWS_7_X64: &str = "Windows 6.1.7601 x64";
const MAX_ROWS: usize = 10_000;
const MAX_FORMATS_PER_STATION: usize = 4096;
const MAX_SINGLE_DATA_BYTES: usize = 16 * 1024 * 1024;
const MAX_TOTAL_DATA_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsClipboardEntry {
    pub session_id: u32,
    pub window_station: Option<String>,
    pub format_id: Option<u32>,
    pub format_name: Option<String>,
    pub handle_value: u32,
    pub object_address: u64,
    pub data_address: Option<u64>,
    pub data_length: Option<usize>,
    pub content_sha256: Option<String>,
    pub content_base64: Option<String>,
    pub text_content: Option<String>,
    pub status: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsClipboardResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub gui_symbol_source: Option<String>,
    pub window_station_status: &'static str,
    pub user_handle_status: &'static str,
    pub window_stations_scanned: usize,
    pub clip_handles_scanned: usize,
    pub content_bytes_returned: usize,
    pub entries: Vec<WindowsClipboardEntry>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

pub fn scan_windows_clipboard(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsClipboardResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    extract_windows_clipboard(image, &processes, max_results)
}

fn extract_windows_clipboard(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    max_results: usize,
) -> Result<WindowsClipboardResult> {
    let max_results = max_results.clamp(1, MAX_ROWS);
    if processes.selected_layout != Some(WINDOWS_7_X64) {
        return Ok(empty_result(
            "blocked",
            processes.selected_layout,
            Vec::new(),
            "blocked",
            "blocked",
            vec!["The current clipboard structures support Windows 7 SP1 x64 only.".into()],
            max_results,
        ));
    }
    let stations = extract_windows_windowstations(image, processes, 100_000)?;
    let handles =
        extract_windows_user_handles(image, processes, Some("TYPE_CLIPDATA"), false, 100_000)?;
    let Some(symbol_source) = handles
        .gui_symbol_source
        .clone()
        .or(stations.gui_symbol_source.clone())
    else {
        return Ok(empty_result(
            "incomplete",
            processes.selected_layout,
            Vec::new(),
            stations.status,
            handles.status,
            vec!["No identity-matched win32k PDB was available for clipboard layouts.".into()],
            max_results,
        ));
    };
    let Some(system_dtb) = processes
        .processes
        .iter()
        .find(|process| process.pid == 4)
        .map(|process| process.directory_table_base)
        .filter(|dtb| *dtb != 0)
    else {
        return Ok(empty_result(
            "incomplete",
            processes.selected_layout,
            Vec::new(),
            stations.status,
            handles.status,
            vec!["The System process page-table root is unavailable.".into()],
            max_results,
        ));
    };
    let Some(_module) = extract_windows_kernel_modules(image, processes, 100_000)?
        .modules
        .into_iter()
        .find(|module| {
            module.active_list_member
                && module
                    .base_name
                    .as_deref()
                    .is_some_and(|name| name.eq_ignore_ascii_case("win32k.sys"))
        })
    else {
        return Ok(empty_result(
            "incomplete",
            processes.selected_layout,
            Vec::new(),
            stations.status,
            handles.status,
            vec!["The active module list has no win32k.sys entry.".into()],
            max_results,
        ));
    };
    let Some(pdb_path) = resolve_windows_pdb_named(image, "win32k.pdb")? else {
        return Ok(empty_result(
            "incomplete",
            processes.selected_layout,
            Vec::new(),
            stations.status,
            handles.status,
            vec!["The identity-matched win32k PDB is unavailable.".into()],
            max_results,
        ));
    };
    let layouts =
        read_windows_pdb_type_layouts(&pdb_path, &["tagWINDOWSTATION", "tagCLIP", "tagCLIPDATA"])?;
    let Some(station_layout) = layouts.get("tagWINDOWSTATION") else {
        return Ok(empty_result(
            "incomplete",
            processes.selected_layout,
            Vec::new(),
            stations.status,
            handles.status,
            vec!["The win32k PDB lacks tagWINDOWSTATION.".into()],
            max_results,
        ));
    };
    let Some(clip_layout) = layouts.get("tagCLIP") else {
        return Ok(empty_result(
            "incomplete",
            processes.selected_layout,
            Vec::new(),
            stations.status,
            handles.status,
            vec!["The win32k PDB lacks tagCLIP.".into()],
            max_results,
        ));
    };
    let Some(clip_data_layout) = layouts.get("tagCLIPDATA") else {
        return Ok(empty_result(
            "incomplete",
            processes.selected_layout,
            Vec::new(),
            stations.status,
            handles.status,
            vec!["The win32k PDB lacks tagCLIPDATA.".into()],
            max_results,
        ));
    };
    let Some(station_fields) = station_fields(station_layout) else {
        return Ok(empty_result(
            "incomplete",
            processes.selected_layout,
            Vec::new(),
            stations.status,
            handles.status,
            vec!["tagWINDOWSTATION lacks bounded pClipBase or cNumClipFormats fields.".into()],
            max_results,
        ));
    };
    let Some(clip_fields) = clip_fields(clip_layout) else {
        return Ok(empty_result(
            "incomplete",
            processes.selected_layout,
            Vec::new(),
            stations.status,
            handles.status,
            vec!["tagCLIP lacks bounded fmt or hData fields.".into()],
            max_results,
        ));
    };
    let Some(data_fields) = clip_data_fields(clip_data_layout) else {
        return Ok(empty_result(
            "incomplete",
            processes.selected_layout,
            Vec::new(),
            stations.status,
            handles.status,
            vec!["tagCLIPDATA lacks bounded cbData or abData fields.".into()],
            max_results,
        ));
    };

    let handles_by_value = handles
        .entries
        .iter()
        .map(|handle| (handle.handle_value, handle))
        .collect::<HashMap<_, _>>();
    let mut consumed_handles = HashSet::new();
    let mut entries = Vec::new();
    let mut diagnostics = stations.diagnostics.clone();
    diagnostics.extend(handles.diagnostics.iter().cloned());
    let mut station_count = 0usize;
    let mut content_bytes_returned = 0usize;
    for station in &stations.stations {
        if station.session_id != 0 {
            diagnostics.push(format!(
                "Window station {} belongs to session {}; only session zero has a recovered shared handle table.",
                station.name, station.session_id
            ));
            continue;
        }
        station_count = station_count.saturating_add(1);
        if entries.len() >= max_results {
            break;
        }
        let Some(pointer) = read_u64_at(
            image,
            system_dtb,
            station
                .virtual_address
                .saturating_add(station_fields.clip_base),
        ) else {
            diagnostics.push(format!("Cannot read {}.pClipBase.", station.name));
            continue;
        };
        let Some(format_count) = read_u32_at(
            image,
            system_dtb,
            station
                .virtual_address
                .saturating_add(station_fields.format_count),
        )
        .and_then(|count| usize::try_from(count).ok()) else {
            diagnostics.push(format!("Cannot read {}.cNumClipFormats.", station.name));
            continue;
        };
        if format_count == 0 || pointer == 0 {
            continue;
        }
        if !is_kernel_address(pointer) || format_count > MAX_FORMATS_PER_STATION {
            diagnostics.push(format!(
                "{} has invalid pClipBase 0x{pointer:x} or format count {format_count}.",
                station.name
            ));
            continue;
        }
        let array_size = match format_count.checked_mul(clip_layout.size as usize) {
            Some(size) if size <= MAX_FORMATS_PER_STATION * 0x100 => size,
            _ => {
                diagnostics.push(format!(
                    "{} clipboard array exceeds its size bound.",
                    station.name
                ));
                continue;
            }
        };
        let clips = match read_virtual_range_windows_x86_64(image, system_dtb, pointer, array_size)
        {
            Ok(bytes) => bytes,
            Err(error) => {
                diagnostics.push(format!(
                    "Cannot read {} clipboard array: {error:#}",
                    station.name
                ));
                continue;
            }
        };
        for index in 0..format_count {
            if entries.len() >= max_results {
                break;
            }
            let offset = index * clip_layout.size as usize;
            let clip = &clips[offset..offset + clip_layout.size as usize];
            let Some(format_id) =
                read_integer(clip, clip_fields.format, 4).map(|value| value as u32)
            else {
                continue;
            };
            let Some(handle_value) =
                read_integer(clip, clip_fields.handle, 4).map(|value| value as u32)
            else {
                continue;
            };
            if handle_value == 0 {
                continue;
            }
            let handle = handles_by_value.get(&handle_value).copied();
            if handle.is_some() {
                consumed_handles.insert(handle_value);
            }
            entries.push(read_clip_entry(
                image,
                system_dtb,
                station,
                Some(format_id),
                handle_value,
                handle,
                data_fields,
                &mut content_bytes_returned,
            ));
        }
    }

    for handle in &handles.entries {
        if entries.len() >= max_results {
            break;
        }
        if consumed_handles.contains(&handle.handle_value) {
            continue;
        }
        entries.push(read_clip_entry(
            image,
            system_dtb,
            &unknown_station(),
            None,
            handle.handle_value,
            Some(handle),
            data_fields,
            &mut content_bytes_returned,
        ));
    }
    let truncated = entries.len() >= max_results
        || stations.truncated
        || handles.truncated
        || stations.status != "complete";
    if entries.len() >= max_results {
        diagnostics.push(format!(
            "Clipboard results reached the configured limit of {max_results}."
        ));
    }
    if stations.status != "complete" {
        diagnostics.push(format!(
            "Window station scan status is {}.",
            stations.status
        ));
    }
    if handles.status != "found" && handles.status != "not_found" {
        diagnostics.push(format!("USER handle scan status is {}.", handles.status));
    }
    let partial_entries = entries
        .iter()
        .filter(|entry| entry.status != "complete")
        .count();
    if partial_entries > 0 {
        diagnostics.push(format!(
            "{partial_entries} clipboard row(s) have missing or bounded content."
        ));
    }
    let status = if truncated || !diagnostics.is_empty() || partial_entries > 0 {
        "incomplete"
    } else if entries.is_empty() {
        "not_found"
    } else {
        "found"
    };
    Ok(WindowsClipboardResult {
        extractor: "windows-clipboard",
        status,
        selected_layout: processes.selected_layout,
        gui_symbol_source: Some(symbol_source),
        window_station_status: stations.status,
        user_handle_status: handles.status,
        window_stations_scanned: station_count,
        clip_handles_scanned: handles.entries.len(),
        content_bytes_returned,
        entries,
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks: vec![
            "The session-zero clipboard formats were linked to validated TYPE_CLIPDATA USER handles when the handle IDs matched.".into(),
            "Inline clipboard bytes were read using PDB-described tagCLIPDATA cbData and abData offsets and bounded by per-object and aggregate limits.".into(),
        ],
        limitations: limitations(),
    })
}

struct StationFields {
    clip_base: u64,
    format_count: u64,
}

struct ClipFields {
    format: u64,
    handle: u64,
}

#[derive(Clone, Copy)]
struct ClipDataFields {
    size: u64,
    data: u64,
}

fn station_fields(
    layout: &crate::windows_symbols::WindowsPdbNamedTypeLayout,
) -> Option<StationFields> {
    let clip_base = *layout.members.get("pClipBase")?;
    let format_count = *layout.members.get("cNumClipFormats")?;
    (clip_base
        .checked_add(8)
        .is_some_and(|end| end <= layout.size)
        && format_count
            .checked_add(4)
            .is_some_and(|end| end <= layout.size))
    .then_some(StationFields {
        clip_base,
        format_count,
    })
}

fn clip_fields(layout: &crate::windows_symbols::WindowsPdbNamedTypeLayout) -> Option<ClipFields> {
    let format = *layout.members.get("fmt")?;
    let handle = *layout.members.get("hData")?;
    (format.checked_add(4).is_some_and(|end| end <= layout.size)
        && handle.checked_add(4).is_some_and(|end| end <= layout.size))
    .then_some(ClipFields { format, handle })
}

fn clip_data_fields(
    layout: &crate::windows_symbols::WindowsPdbNamedTypeLayout,
) -> Option<ClipDataFields> {
    let size = *layout.members.get("cbData")?;
    let data = *layout.members.get("abData")?;
    (size.checked_add(4).is_some_and(|end| end <= layout.size)
        && data <= layout.size.saturating_add(0x100))
    .then_some(ClipDataFields { size, data })
}

fn read_clip_entry(
    image: &MemoryImage,
    dtb: u64,
    station: &WindowsWindowStation,
    format_id: Option<u32>,
    handle_value: u32,
    handle: Option<&WindowsUserHandle>,
    data_fields: ClipDataFields,
    content_bytes_returned: &mut usize,
) -> WindowsClipboardEntry {
    let Some(handle) = handle else {
        return WindowsClipboardEntry {
            session_id: station.session_id,
            window_station: Some(station.name.clone()),
            format_id,
            format_name: format_id.map(format_name),
            handle_value,
            object_address: 0,
            data_address: None,
            data_length: None,
            content_sha256: None,
            content_base64: None,
            text_content: None,
            status: "handle_not_found",
        };
    };
    let data_address = handle.object_address.checked_add(data_fields.data);
    let data_length = read_virtual_u32_at(
        image,
        dtb,
        handle.object_address.saturating_add(data_fields.size),
    )
    .and_then(|length| usize::try_from(length).ok());
    let Some(data_length) = data_length else {
        return unavailable_entry(
            station,
            format_id,
            handle_value,
            handle.object_address,
            data_address,
            "length_unreadable",
        );
    };
    if data_length > MAX_SINGLE_DATA_BYTES
        || data_length > MAX_TOTAL_DATA_BYTES.saturating_sub(*content_bytes_returned)
    {
        return WindowsClipboardEntry {
            session_id: station.session_id,
            window_station: Some(station.name.clone()),
            format_id,
            format_name: format_id.map(format_name),
            handle_value,
            object_address: handle.object_address,
            data_address,
            data_length: Some(data_length),
            content_sha256: None,
            content_base64: None,
            text_content: None,
            status: "content_limit",
        };
    }
    let Some(data_address) = data_address else {
        return unavailable_entry(
            station,
            format_id,
            handle_value,
            handle.object_address,
            None,
            "data_address_overflow",
        );
    };
    let bytes = match read_virtual_range_windows_x86_64(image, dtb, data_address, data_length) {
        Ok(bytes) => bytes,
        Err(_) => {
            return unavailable_entry(
                station,
                format_id,
                handle_value,
                handle.object_address,
                Some(data_address),
                "data_unreadable",
            );
        }
    };
    *content_bytes_returned = content_bytes_returned.saturating_add(bytes.len());
    let content_sha256 = format!("{:x}", Sha256::digest(&bytes));
    let content_base64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
    let text_content = decode_text(format_id, &bytes);
    WindowsClipboardEntry {
        session_id: station.session_id,
        window_station: Some(station.name.clone()),
        format_id,
        format_name: format_id.map(format_name),
        handle_value,
        object_address: handle.object_address,
        data_address: Some(data_address),
        data_length: Some(data_length),
        content_sha256: Some(content_sha256),
        content_base64: Some(content_base64),
        text_content,
        status: "complete",
    }
}

fn unavailable_entry(
    station: &WindowsWindowStation,
    format_id: Option<u32>,
    handle_value: u32,
    object_address: u64,
    data_address: Option<u64>,
    status: &'static str,
) -> WindowsClipboardEntry {
    WindowsClipboardEntry {
        session_id: station.session_id,
        window_station: Some(station.name.clone()),
        format_id,
        format_name: format_id.map(format_name),
        handle_value,
        object_address,
        data_address,
        data_length: None,
        content_sha256: None,
        content_base64: None,
        text_content: None,
        status,
    }
}

fn decode_text(format_id: Option<u32>, bytes: &[u8]) -> Option<String> {
    match format_id? {
        1 | 7 | 13 | 0x81 => {
            let decoded = if format_id == Some(13) {
                String::from_utf16_lossy(
                    &bytes
                        .chunks_exact(2)
                        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                        .collect::<Vec<_>>(),
                )
            } else {
                String::from_utf8_lossy(bytes).into_owned()
            };
            Some(decoded.trim_end_matches('\0').to_string())
        }
        _ => None,
    }
}

fn format_name(format: u32) -> String {
    match format {
        1 => "CF_TEXT".into(),
        2 => "CF_BITMAP".into(),
        3 => "CF_METAFILEPICT".into(),
        4 => "CF_SYLK".into(),
        5 => "CF_DIF".into(),
        6 => "CF_TIFF".into(),
        7 => "CF_OEMTEXT".into(),
        8 => "CF_DIB".into(),
        9 => "CF_PALETTE".into(),
        10 => "CF_PENDATA".into(),
        11 => "CF_RIFF".into(),
        12 => "CF_WAVE".into(),
        13 => "CF_UNICODETEXT".into(),
        14 => "CF_ENHMETAFILE".into(),
        15 => "CF_HDROP".into(),
        16 => "CF_LOCALE".into(),
        17 => "CF_DIBV5".into(),
        0x80 => "CF_OWNERDISPLAY".into(),
        0x81 => "CF_DSPTEXT".into(),
        0x82 => "CF_DSPBITMAP".into(),
        0x83 => "CF_DSPMETAFILEPICT".into(),
        0x8e => "CF_DSPENHMETAFILE".into(),
        value => format!("0x{value:x}"),
    }
}

fn read_integer(bytes: &[u8], offset: u64, width: usize) -> Option<u64> {
    let start = usize::try_from(offset).ok()?;
    let end = start.checked_add(width)?;
    let bytes = bytes.get(start..end)?;
    match width {
        4 => Some(u64::from(u32::from_le_bytes(bytes.try_into().ok()?))),
        8 => Some(u64::from_le_bytes(bytes.try_into().ok()?)),
        _ => None,
    }
}

fn read_u64_at(image: &MemoryImage, dtb: u64, address: u64) -> Option<u64> {
    let bytes = read_virtual_range_windows_x86_64(image, dtb, address, 8).ok()?;
    read_integer(&bytes, 0, 8)
}

fn read_u32_at(image: &MemoryImage, dtb: u64, address: u64) -> Option<u32> {
    let bytes = read_virtual_range_windows_x86_64(image, dtb, address, 4).ok()?;
    read_integer(&bytes, 0, 4).map(|value| value as u32)
}

fn read_virtual_u32_at(image: &MemoryImage, dtb: u64, address: u64) -> Option<u32> {
    read_u32_at(image, dtb, address)
}

fn is_kernel_address(address: u64) -> bool {
    address >= 0xffff_8000_0000_0000 && address != u64::MAX
}

fn unknown_station() -> WindowsWindowStation {
    WindowsWindowStation {
        virtual_address: 0,
        file_offset: None,
        physical_address: 0,
        name: "unknown".into(),
        session_id: 0,
        next_station: None,
        first_desktop: None,
    }
}

fn empty_result(
    status: &'static str,
    selected_layout: Option<&'static str>,
    entries: Vec<WindowsClipboardEntry>,
    window_station_status: &'static str,
    user_handle_status: &'static str,
    diagnostics: Vec<String>,
    max_results: usize,
) -> WindowsClipboardResult {
    WindowsClipboardResult {
        extractor: "windows-clipboard",
        status,
        selected_layout,
        gui_symbol_source: None,
        window_station_status,
        user_handle_status,
        window_stations_scanned: 0,
        clip_handles_scanned: 0,
        content_bytes_returned: 0,
        entries,
        result_limit: max_results,
        truncated: false,
        diagnostics,
        completed_checks: Vec::new(),
        limitations: limitations(),
    }
}

fn limitations() -> Vec<&'static str> {
    vec![
        "Currently supports Windows 7 SP1 x64 and the session-zero GUI mapping visible from PID 4; other sessions remain uncovered.",
        "Clipboard data is exported in Base64 and SHA-256 form up to 16 MiB per object and 64 MiB total. Larger or unreadable objects remain metadata-only with explicit status.",
        "Only formats linked to recovered tagCLIPDATA handles are decoded; delayed-rendered clipboard data and owner process/thread attribution are not reconstructed. Image comparison with Volatility remains pending.",
    ]
}
