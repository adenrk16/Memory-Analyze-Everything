use anyhow::Result;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

use crate::image::MemoryImage;
use crate::windows_atoms::{WindowsAtomsResult, scan_windows_atoms};
use crate::windows_processes::{WindowsProcessResult, scan_windows_processes};
use crate::windows_windows::{WindowsWindow, WindowsWindowsResult, scan_windows_windows};
use crate::x86_paging::read_virtual_range_windows_x86_64;

const WINDOWS_7_X64: &str = "Windows 6.1.7601 x64";
const MAX_ROWS: usize = 10_000;
const MAX_SINGLE_TEXT_BYTES: usize = 1024 * 1024;
const MAX_TOTAL_TEXT_BYTES: usize = 32 * 1024 * 1024;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsEditControl {
    pub session_id: u32,
    pub window_station: String,
    pub desktop: String,
    pub window_address: u64,
    pub window_title: Option<String>,
    pub class_atom_id: Option<u16>,
    pub class_name: Option<String>,
    pub control_type: &'static str,
    pub window_extra_pointer: Option<u64>,
    pub process_id: u64,
    pub process_name: String,
    pub text: Option<String>,
    pub text_length: Option<usize>,
    pub text_sha256: Option<String>,
    pub selection_start: Option<u32>,
    pub selection_end: Option<u32>,
    pub is_password_control: Option<bool>,
    pub password_text_decoded: Option<bool>,
    pub undo_text: Option<String>,
    pub undo_position: Option<i32>,
    pub undo_length: Option<i32>,
    pub list_items: Option<Vec<String>>,
    pub list_item_count: Option<u32>,
    pub caret_position: Option<i32>,
    pub first_visible_row: Option<u32>,
    pub rows_visible: Option<u32>,
    pub status: &'static str,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsEditboxResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub window_status: &'static str,
    pub atom_status: &'static str,
    pub windows_scanned: usize,
    pub controls_found: usize,
    pub unresolved_class_atom_windows: usize,
    pub content_bytes_read: usize,
    pub entries: Vec<WindowsEditControl>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

pub fn scan_windows_editbox(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsEditboxResult> {
    let max_results = max_results.clamp(1, MAX_ROWS);
    let processes = scan_windows_processes(image, 100_000)?;
    if processes.selected_layout != Some(WINDOWS_7_X64) {
        return Ok(empty_result(
            "blocked",
            processes.selected_layout,
            "blocked",
            "blocked",
            max_results,
            vec!["The current edit-control layout supports Windows 7 SP1 x64 only.".into()],
        ));
    }
    let windows = scan_windows_windows(image, 100_000)?;
    let atoms = scan_windows_atoms(image, 100_000)?;
    extract_windows_editbox(image, &processes, &windows, &atoms, max_results)
}

pub fn extract_windows_editbox(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    windows: &WindowsWindowsResult,
    atoms: &WindowsAtomsResult,
    max_results: usize,
) -> Result<WindowsEditboxResult> {
    let max_results = max_results.clamp(1, MAX_ROWS);
    if processes.selected_layout != Some(WINDOWS_7_X64) {
        return Ok(empty_result(
            "blocked",
            processes.selected_layout,
            windows.status,
            atoms.status,
            max_results,
            vec!["The current edit-control layout supports Windows 7 SP1 x64 only.".into()],
        ));
    }
    let names_by_atom = unique_atom_names(&atoms.atoms);
    let unresolved_class_atom_windows = windows
        .rows
        .iter()
        .filter(|window| {
            window
                .class_atom_id
                .is_some_and(|atom| !names_by_atom.contains_key(&atom))
        })
        .count();
    let mut entries = Vec::new();
    let mut diagnostics = windows.diagnostics.clone();
    let mut content_bytes_read = 0usize;
    let mut truncated = windows.truncated || atoms.truncated;
    for window in &windows.rows {
        if entries.len() >= max_results {
            truncated = true;
            break;
        }
        let class_name = window
            .class_atom_id
            .and_then(|atom| names_by_atom.get(&atom).cloned());
        let Some(control_type) = class_name.as_deref().map(control_kind).flatten() else {
            continue;
        };
        entries.push(read_control(
            image,
            window,
            class_name,
            control_type,
            &processes.processes,
            &mut content_bytes_read,
        ));
    }
    if atoms.status != "found" && atoms.status != "not_found" {
        diagnostics.push(format!("Windows atom scan status is {}.", atoms.status));
    }
    if windows.status != "found" && windows.status != "not_found" {
        diagnostics.push(format!("Windows window scan status is {}.", windows.status));
    }
    if unresolved_class_atom_windows > 0 {
        diagnostics.push(format!("{unresolved_class_atom_windows} window class atom ID(s) lacked a unique decoded atom name; controls with those IDs were skipped."));
    }
    if truncated {
        diagnostics.push(format!("Edit-control rows reached the configured limit of {max_results} or an upstream scan bound."));
    }
    let partial = entries
        .iter()
        .filter(|entry| entry.status != "complete")
        .count();
    if partial > 0 {
        diagnostics.push(format!(
            "{partial} recognized edit/list control(s) have unreadable or bounded content."
        ));
    }
    let status = if truncated || !diagnostics.is_empty() || partial > 0 {
        "incomplete"
    } else if entries.is_empty() {
        "not_found"
    } else {
        "found"
    };
    Ok(WindowsEditboxResult {
        extractor: "windows-editbox",
        status,
        selected_layout: processes.selected_layout,
        window_status: windows.status,
        atom_status: atoms.status,
        windows_scanned: windows.rows.len(),
        controls_found: entries.len(),
        unresolved_class_atom_windows,
        content_bytes_read,
        entries,
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks: vec![
            "Candidate Edit and ListBox windows were selected by resolving tagWND class atom IDs against scanned Windows string atoms.".into(),
            "Control text, selection, password marker, undo buffer, and list metadata were read using the Volatility Vista/Windows 7 x64 COMCTL layouts with explicit memory bounds.".into(),
        ],
        limitations: limitations(),
    })
}

fn read_control(
    image: &MemoryImage,
    window: &WindowsWindow,
    class_name: Option<String>,
    control_type: &'static str,
    processes: &[crate::windows_processes::WindowsProcess],
    content_bytes_read: &mut usize,
) -> WindowsEditControl {
    let process = processes.iter().find(|process| process.pid == window.pid);
    let Some(dtb) = process
        .map(|process| process.directory_table_base)
        .filter(|dtb| *dtb != 0)
    else {
        return empty_control(
            window,
            class_name,
            control_type,
            "process_dtb_unavailable",
            "The owning process page-table root is unavailable.",
        );
    };
    let Some(control) = window.window_extra_pointer else {
        return empty_control(
            window,
            class_name,
            control_type,
            "window_extra_unavailable",
            "The window-extra pointer could not be read through the owning process page tables.",
        );
    };
    if control_type == "COMCTL_EDIT" {
        read_edit_control(image, dtb, window, class_name, control, content_bytes_read)
    } else {
        read_list_control(image, dtb, window, class_name, control, content_bytes_read)
    }
}

fn read_edit_control(
    image: &MemoryImage,
    dtb: u64,
    window: &WindowsWindow,
    class_name: Option<String>,
    control: u64,
    content_bytes_read: &mut usize,
) -> WindowsEditControl {
    // Volatility's Vista/Windows 7 x64 COMCTL_EDIT layout.
    let chars = read_u32_at(image, dtb, control.saturating_add(0x10));
    let selection_start = read_u32_at(image, dtb, control.saturating_add(0x18));
    let selection_end = read_u32_at(image, dtb, control.saturating_add(0x20));
    let password_char = read_u16_at(image, dtb, control.saturating_add(0x34));
    let undo_buffer = read_u64_at(image, dtb, control.saturating_add(0xa8));
    let undo_position = read_i32_at(image, dtb, control.saturating_add(0xb0));
    let undo_length = read_i32_at(image, dtb, control.saturating_add(0xb4));
    let key = read_virtual_range_windows_x86_64(image, dtb, control.saturating_add(0x140), 1)
        .ok()
        .and_then(|bytes| bytes.first().copied());
    let Some(char_count) = chars.map(|value| value as usize) else {
        return empty_control(
            window,
            class_name,
            "COMCTL_EDIT",
            "control_metadata_unreadable",
            "COMCTL_EDIT character count is unreadable.",
        );
    };
    let Some(byte_count) = char_count
        .checked_mul(2)
        .filter(|bytes| *bytes <= MAX_SINGLE_TEXT_BYTES)
    else {
        return empty_control(
            window,
            class_name,
            "COMCTL_EDIT",
            "text_limit",
            "COMCTL_EDIT text length exceeds the one-megabyte bound.",
        );
    };
    if byte_count > MAX_TOTAL_TEXT_BYTES.saturating_sub(*content_bytes_read) {
        return empty_control(
            window,
            class_name,
            "COMCTL_EDIT",
            "aggregate_content_limit",
            "The aggregate control-text limit was reached.",
        );
    }
    let bytes = if byte_count == 0 {
        Vec::new()
    } else {
        let text_buffer = read_u32_at(image, dtb, control)
            .map(u64::from)
            .filter(|address| is_user_pointer(*address));
        let Some(text_buffer) = text_buffer else {
            return edit_row(
                window,
                class_name,
                "COMCTL_EDIT",
                None,
                Some(char_count),
                selection_start,
                selection_end,
                password_char.map(|value| value != 0),
                None,
                None,
                undo_position,
                undo_length,
                None,
                "buffer_pointer_invalid",
                Some("COMCTL_EDIT text buffer pointer is invalid or unreadable.".into()),
            );
        };
        match read_virtual_range_windows_x86_64(image, dtb, text_buffer, byte_count) {
            Ok(bytes) => bytes,
            Err(_) => {
                return edit_row(
                    window,
                    class_name,
                    "COMCTL_EDIT",
                    None,
                    Some(char_count),
                    selection_start,
                    selection_end,
                    password_char.map(|value| value != 0),
                    None,
                    None,
                    undo_position,
                    undo_length,
                    None,
                    "text_unreadable",
                    Some("COMCTL_EDIT text buffer is not fully mapped.".into()),
                );
            }
        }
    };
    *content_bytes_read = content_bytes_read.saturating_add(bytes.len());
    let password = password_char.is_some_and(|value| value != 0);
    let decoded = if password {
        key.map(|key| decode_password_text(key, &bytes))
    } else {
        Some(decode_utf16(&bytes))
    };
    let mut undo_ok = false;
    let undo = match undo_length {
        Some(0) => {
            undo_ok = true;
            Some(String::new())
        }
        Some(length) if length > 0 => {
            let byte_length = (length as usize).checked_mul(2);
            byte_length
                .filter(|bytes| *bytes <= MAX_SINGLE_TEXT_BYTES)
                .filter(|bytes| *bytes <= MAX_TOTAL_TEXT_BYTES.saturating_sub(*content_bytes_read))
                .and_then(|bytes| {
                    undo_buffer
                        .filter(|address| is_user_pointer(*address))
                        .map(|address| (address, bytes))
                })
                .and_then(|(address, bytes)| {
                    read_virtual_range_windows_x86_64(image, dtb, address, bytes).ok()
                })
                .map(|bytes| {
                    undo_ok = true;
                    *content_bytes_read = content_bytes_read.saturating_add(bytes.len());
                    decode_utf16(&bytes)
                })
        }
        _ => None,
    };
    let sha = format!("{:x}", Sha256::digest(&bytes));
    let complete = decoded.is_some()
        && selection_start.is_some()
        && selection_end.is_some()
        && password_char.is_some()
        && (!password || key.is_some())
        && undo_position.is_some()
        && undo_length.is_some()
        && undo_ok;
    edit_row(
        window,
        class_name,
        "COMCTL_EDIT",
        decoded,
        Some(char_count),
        selection_start,
        selection_end,
        Some(password),
        Some(password && key.is_some()),
        undo,
        undo_position,
        undo_length,
        Some(sha),
        if complete { "complete" } else { "undo_or_metadata_incomplete" },
        (!complete).then(|| "One or more selection, password, or undo fields were unreadable or exceeded content bounds.".into()),
    )
}

fn read_list_control(
    image: &MemoryImage,
    dtb: u64,
    window: &WindowsWindow,
    class_name: Option<String>,
    control: u64,
    content_bytes_read: &mut usize,
) -> WindowsEditControl {
    // Volatility's Vista/Windows 7 x64 COMCTL_LISTBOX layout.
    let first_visible_row = read_u32_at(image, dtb, control.saturating_add(0x20));
    let caret_position = read_i32_at(image, dtb, control.saturating_add(0x28));
    let rows_visible = read_u32_at(image, dtb, control.saturating_add(0x2c));
    let item_count = read_u32_at(image, dtb, control.saturating_add(0x30));
    let strings_pointer = read_u64_at(image, dtb, control.saturating_add(0x40));
    let strings_length =
        read_u32_at(image, dtb, control.saturating_add(0x4c)).map(|value| value as usize);
    let Some(length) = strings_length
        .filter(|length| *length <= MAX_SINGLE_TEXT_BYTES && length.is_multiple_of(2))
    else {
        return list_row(window, class_name, None, item_count, caret_position, first_visible_row, rows_visible, "list_metadata_invalid", Some("COMCTL_LISTBOX string length is unreadable, odd, or exceeds the one-megabyte limit.".into()));
    };
    if length > MAX_TOTAL_TEXT_BYTES.saturating_sub(*content_bytes_read) {
        return list_row(
            window,
            class_name,
            None,
            item_count,
            caret_position,
            first_visible_row,
            rows_visible,
            "aggregate_content_limit",
            Some("The aggregate control-text limit was reached.".into()),
        );
    }
    if length == 0 {
        let complete = item_count.is_some()
            && caret_position.is_some()
            && first_visible_row.is_some()
            && rows_visible.is_some();
        return list_row(
            window,
            class_name,
            Some(Vec::new()),
            item_count,
            caret_position,
            first_visible_row,
            rows_visible,
            if complete {
                "complete"
            } else {
                "list_metadata_incomplete"
            },
            (!complete)
                .then(|| "One or more COMCTL_LISTBOX metadata fields are unreadable.".into()),
        );
    }
    let Some(pointer) = strings_pointer.filter(|pointer| is_user_pointer(*pointer)) else {
        return list_row(
            window,
            class_name,
            None,
            item_count,
            caret_position,
            first_visible_row,
            rows_visible,
            "strings_pointer_invalid",
            Some("COMCTL_LISTBOX string buffer pointer is invalid or unreadable.".into()),
        );
    };
    let bytes = match read_virtual_range_windows_x86_64(image, dtb, pointer, length) {
        Ok(bytes) => bytes,
        Err(_) => {
            return list_row(
                window,
                class_name,
                None,
                item_count,
                caret_position,
                first_visible_row,
                rows_visible,
                "strings_unreadable",
                Some("COMCTL_LISTBOX strings are not fully mapped.".into()),
            );
        }
    };
    *content_bytes_read = content_bytes_read.saturating_add(bytes.len());
    let items = split_utf16_items(&bytes);
    let complete = item_count.is_some()
        && caret_position.is_some()
        && first_visible_row.is_some()
        && rows_visible.is_some();
    list_row(
        window,
        class_name,
        Some(items),
        item_count,
        caret_position,
        first_visible_row,
        rows_visible,
        if complete {
            "complete"
        } else {
            "list_metadata_incomplete"
        },
        (!complete).then(|| "One or more COMCTL_LISTBOX metadata fields are unreadable.".into()),
    )
}

#[allow(clippy::too_many_arguments)]
fn edit_row(
    window: &WindowsWindow,
    class_name: Option<String>,
    control_type: &'static str,
    text: Option<String>,
    text_length: Option<usize>,
    selection_start: Option<u32>,
    selection_end: Option<u32>,
    is_password_control: Option<bool>,
    password_text_decoded: Option<bool>,
    undo_text: Option<String>,
    undo_position: Option<i32>,
    undo_length: Option<i32>,
    text_sha256: Option<String>,
    status: &'static str,
    diagnostic: Option<String>,
) -> WindowsEditControl {
    base_row(
        window,
        class_name,
        control_type,
        status,
        diagnostic,
        text,
        text_length,
        text_sha256,
        selection_start,
        selection_end,
        is_password_control,
        password_text_decoded,
        undo_text,
        undo_position,
        undo_length,
        None,
        None,
        None,
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn list_row(
    window: &WindowsWindow,
    class_name: Option<String>,
    list_items: Option<Vec<String>>,
    item_count: Option<u32>,
    caret_position: Option<i32>,
    first_visible_row: Option<u32>,
    rows_visible: Option<u32>,
    status: &'static str,
    diagnostic: Option<String>,
) -> WindowsEditControl {
    base_row(
        window,
        class_name,
        "COMCTL_LISTBOX",
        status,
        diagnostic,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        list_items,
        item_count,
        caret_position,
        first_visible_row,
        rows_visible,
    )
}

#[allow(clippy::too_many_arguments)]
fn base_row(
    window: &WindowsWindow,
    class_name: Option<String>,
    control_type: &'static str,
    status: &'static str,
    diagnostic: Option<String>,
    text: Option<String>,
    text_length: Option<usize>,
    text_sha256: Option<String>,
    selection_start: Option<u32>,
    selection_end: Option<u32>,
    is_password_control: Option<bool>,
    password_text_decoded: Option<bool>,
    undo_text: Option<String>,
    undo_position: Option<i32>,
    undo_length: Option<i32>,
    list_items: Option<Vec<String>>,
    list_item_count: Option<u32>,
    caret_position: Option<i32>,
    first_visible_row: Option<u32>,
    rows_visible: Option<u32>,
) -> WindowsEditControl {
    WindowsEditControl {
        session_id: window.session_id,
        window_station: window.window_station.clone(),
        desktop: window.desktop.clone(),
        window_address: window.virtual_address,
        window_title: window.title.clone(),
        class_atom_id: window.class_atom_id,
        class_name,
        control_type,
        window_extra_pointer: window.window_extra_pointer,
        process_id: window.pid,
        process_name: window.process_name.clone(),
        text,
        text_length,
        text_sha256,
        selection_start,
        selection_end,
        is_password_control,
        password_text_decoded,
        undo_text,
        undo_position,
        undo_length,
        list_items,
        list_item_count,
        caret_position,
        first_visible_row,
        rows_visible,
        status,
        diagnostic,
    }
}

fn empty_control(
    window: &WindowsWindow,
    class_name: Option<String>,
    control_type: &'static str,
    status: &'static str,
    diagnostic: &str,
) -> WindowsEditControl {
    edit_row(
        window,
        class_name,
        control_type,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        status,
        Some(diagnostic.into()),
    )
}

fn unique_atom_names(atoms: &[crate::windows_atoms::WindowsAtom]) -> HashMap<u16, String> {
    let mut names = HashMap::<u16, HashSet<String>>::new();
    for atom in atoms.iter().filter(|atom| atom.status == "decoded") {
        names
            .entry(atom.atom_id)
            .or_default()
            .insert(atom.name.clone());
    }
    names
        .into_iter()
        .filter_map(|(id, variants)| {
            (variants.len() == 1).then(|| (id, variants.into_iter().next().unwrap_or_default()))
        })
        .collect()
}

fn control_kind(class_name: &str) -> Option<&'static str> {
    let normalized = class_name
        .rsplit('!')
        .next()
        .unwrap_or(class_name)
        .trim_start_matches('#');
    if normalized.eq_ignore_ascii_case("edit") {
        Some("COMCTL_EDIT")
    } else if normalized.eq_ignore_ascii_case("listbox") {
        Some("COMCTL_LISTBOX")
    } else {
        None
    }
}

fn split_utf16_items(bytes: &[u8]) -> Vec<String> {
    let words = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect::<Vec<_>>();
    let mut output = Vec::new();
    let mut start = 0usize;
    for (index, value) in words.iter().enumerate() {
        if *value == 0 {
            output.push(String::from_utf16_lossy(&words[start..index]));
            start = index + 1;
        }
    }
    if start < words.len() {
        output.push(String::from_utf16_lossy(&words[start..]));
    }
    output
}

fn decode_utf16(bytes: &[u8]) -> String {
    let words = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect::<Vec<_>>();
    String::from_utf16_lossy(&words)
        .trim_end_matches('\0')
        .to_string()
}

fn decode_password_text(key: u8, bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let mut decoded = Vec::with_capacity(bytes.len());
    decoded.push(bytes[0] ^ (key | 0x43));
    for index in 1..bytes.len() {
        decoded.push(bytes[index - 1] ^ bytes[index] ^ key);
    }
    decode_utf16(&decoded)
}

fn read_virtual(image: &MemoryImage, dtb: u64, address: u64, size: usize) -> Option<Vec<u8>> {
    read_virtual_range_windows_x86_64(image, dtb, address, size).ok()
}

fn read_u16_at(image: &MemoryImage, dtb: u64, address: u64) -> Option<u16> {
    let bytes = read_virtual(image, dtb, address, 2)?;
    Some(u16::from_le_bytes(bytes.try_into().ok()?))
}

fn read_u32_at(image: &MemoryImage, dtb: u64, address: u64) -> Option<u32> {
    let bytes = read_virtual(image, dtb, address, 4)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

fn read_i32_at(image: &MemoryImage, dtb: u64, address: u64) -> Option<i32> {
    Some(read_u32_at(image, dtb, address)? as i32)
}

fn read_u64_at(image: &MemoryImage, dtb: u64, address: u64) -> Option<u64> {
    let bytes = read_virtual(image, dtb, address, 8)?;
    Some(u64::from_le_bytes(bytes.try_into().ok()?))
}

fn is_user_pointer(address: u64) -> bool {
    (0x1_0000..0x0000_8000_0000_0000).contains(&address)
}

fn empty_result(
    status: &'static str,
    selected_layout: Option<&'static str>,
    window_status: &'static str,
    atom_status: &'static str,
    max_results: usize,
    diagnostics: Vec<String>,
) -> WindowsEditboxResult {
    WindowsEditboxResult {
        extractor: "windows-editbox",
        status,
        selected_layout,
        window_status,
        atom_status,
        windows_scanned: 0,
        controls_found: 0,
        unresolved_class_atom_windows: 0,
        content_bytes_read: 0,
        entries: Vec::new(),
        result_limit: max_results,
        truncated: false,
        diagnostics,
        completed_checks: Vec::new(),
        limitations: limitations(),
    }
}

fn limitations() -> Vec<&'static str> {
    vec![
        "Currently supports Windows 7 SP1 x64 GUI windows visible through PID 4 and the Volatility Vista/Windows 7 x64 COMCTL_EDIT and COMCTL_LISTBOX layouts.",
        "Class atom names must be uniquely resolved by the bounded string-atom scan. Atom-table collisions, controls with other class names, and windows without a recovered process are not included.",
        "Edit text buffers, password decoding, undo text, and listbox strings are bounded to one MiB per field and 32 MiB total. Image comparison and direct file export remain pending.",
    ]
}
