use anyhow::Result;
use serde::Serialize;
use std::path::Path;

use crate::image::MemoryImage;
use crate::windows_processes::{WindowsProcessResult, scan_windows_processes};
use crate::windows_symbols::{read_windows_pdb_type_layouts, resolve_windows_kernel_pdb};
use crate::windows_user_handles::{WindowsUserHandle, extract_windows_user_handles};
use crate::x86_paging::read_virtual_range_windows_x86_64;

const WINDOWS_7_X64: &str = "Windows 6.1.7601 x64";
const MAX_TIMERS: usize = 100_000;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsGdiTimer {
    pub session_id: u32,
    pub handle_value: u32,
    pub object_address: u64,
    pub thread_info_address: Option<u64>,
    pub thread_object_address: Option<u64>,
    pub thread_id: Option<u64>,
    pub process_address: Option<u64>,
    pub process_id: Option<u64>,
    pub process_name: Option<String>,
    pub timer_id: Option<u64>,
    pub rate_ms: Option<u32>,
    pub countdown_ms: Option<u32>,
    pub callback_address: Option<u64>,
    pub status: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsGdiTimersResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub gui_symbol_source: Option<String>,
    pub user_handle_status: &'static str,
    pub timers_scanned: usize,
    pub entries: Vec<WindowsGdiTimer>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

pub fn scan_windows_gdi_timers(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsGdiTimersResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    extract_windows_gdi_timers(image, &processes, max_results)
}

fn extract_windows_gdi_timers(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    max_results: usize,
) -> Result<WindowsGdiTimersResult> {
    let max_results = max_results.clamp(1, MAX_TIMERS);
    if processes.selected_layout != Some(WINDOWS_7_X64) {
        return Ok(empty_result(
            "blocked",
            processes.selected_layout,
            "blocked",
            max_results,
            vec!["The current GDI timer layout supports Windows 7 SP1 x64 only.".into()],
        ));
    }
    let handles =
        extract_windows_user_handles(image, processes, Some("TYPE_TIMER"), false, MAX_TIMERS)?;
    let Some(pdb_path) = handles.gui_symbol_source.as_deref() else {
        return Ok(empty_result(
            "incomplete",
            processes.selected_layout,
            handles.status,
            max_results,
            vec!["The identity-matched win32k PDB is unavailable.".into()],
        ));
    };
    let types = read_windows_pdb_type_layouts(
        Path::new(pdb_path),
        &["tagTIMER", "tagTHREADINFO", "tagPROCESSINFO"],
    )?;
    let Some(timer_layout) = types.get("tagTIMER") else {
        return Ok(empty_result(
            "incomplete",
            processes.selected_layout,
            handles.status,
            max_results,
            vec!["The matched win32k PDB does not describe tagTIMER.".into()],
        ));
    };
    let Some(thread_layout) = types.get("tagTHREADINFO") else {
        return Ok(empty_result(
            "incomplete",
            processes.selected_layout,
            handles.status,
            max_results,
            vec!["The matched win32k PDB does not describe tagTHREADINFO.".into()],
        ));
    };
    let Some(process_info_layout) = types.get("tagPROCESSINFO") else {
        return Ok(empty_result(
            "incomplete",
            processes.selected_layout,
            handles.status,
            max_results,
            vec!["The matched win32k PDB does not describe tagPROCESSINFO.".into()],
        ));
    };
    let timer_fields = ["pti", "nID", "cmsRate", "cmsCountdown", "pfn"]
        .map(|field| timer_layout.members.get(field).copied());
    let thread_ppi = thread_layout.members.get("ppi").copied();
    let thread_ethread = thread_layout.members.get("pEThread").copied();
    let process_pointer = process_info_layout.members.get("Process").copied();
    if timer_layout.size > 0x1000
        || thread_layout.size > 0x2000
        || process_info_layout.size > 0x2000
        || timer_fields.iter().any(Option::is_none)
        || thread_ppi.is_none()
        || process_pointer.is_none()
    {
        return Ok(empty_result(
            "incomplete",
            processes.selected_layout,
            handles.status,
            max_results,
            vec!["Required tagTIMER, tagTHREADINFO, or tagPROCESSINFO fields are missing or outside bounded layouts.".into()],
        ));
    }
    let [
        Some(pti_offset),
        Some(id_offset),
        Some(rate_offset),
        Some(countdown_offset),
        Some(callback_offset),
    ] = timer_fields
    else {
        unreachable!();
    };
    let (Some(thread_ppi), Some(process_pointer)) = (thread_ppi, process_pointer) else {
        unreachable!();
    };
    let thread_id_offset = resolve_windows_kernel_pdb(image)?.and_then(|path| {
        let layouts = read_windows_pdb_type_layouts(&path, &["_ETHREAD", "_CLIENT_ID"]).ok()?;
        let ethread = layouts.get("_ETHREAD")?;
        let client_id = layouts.get("_CLIENT_ID")?;
        let cid = *ethread.members.get("Cid")?;
        let unique_thread = *client_id.members.get("UniqueThread")?;
        (field_fits(ethread.size, cid, client_id.size)
            && field_fits(client_id.size, unique_thread, 8))
        .then_some(cid.saturating_add(unique_thread))
    });
    if !field_fits(timer_layout.size, pti_offset, 8)
        || !field_fits(timer_layout.size, id_offset, 8)
        || !field_fits(timer_layout.size, rate_offset, 4)
        || !field_fits(timer_layout.size, countdown_offset, 4)
        || !field_fits(timer_layout.size, callback_offset, 8)
        || !field_fits(thread_layout.size, thread_ppi, 8)
        || !field_fits(process_info_layout.size, process_pointer, 8)
        || thread_ethread.is_some_and(|offset| !field_fits(thread_layout.size, offset, 8))
    {
        return Ok(empty_result(
            "incomplete",
            processes.selected_layout,
            handles.status,
            max_results,
            vec![
                "One or more PDB-described timer fields exceed the validated object sizes.".into(),
            ],
        ));
    }

    let Some(dtb) = processes
        .processes
        .iter()
        .find(|process| process.pid == 4)
        .map(|process| process.directory_table_base)
        .filter(|dtb| *dtb != 0)
    else {
        return Ok(empty_result(
            "incomplete",
            processes.selected_layout,
            handles.status,
            max_results,
            vec!["The System process page-table root is unavailable.".into()],
        ));
    };
    let mut entries = Vec::new();
    let mut diagnostics = handles.diagnostics.clone();
    let timer_handles = handles
        .entries
        .iter()
        .filter(|handle| handle.handle_type == "TYPE_TIMER")
        .collect::<Vec<_>>();
    let truncated = handles.truncated || timer_handles.len() > max_results;
    for handle in timer_handles.iter().take(max_results) {
        entries.push(read_timer(
            image,
            dtb,
            handle,
            processes,
            pti_offset,
            id_offset,
            rate_offset,
            countdown_offset,
            callback_offset,
            thread_ppi,
            thread_ethread,
            thread_id_offset,
            process_pointer,
        ));
    }
    if truncated {
        diagnostics.push(format!(
            "Timer rows are limited to {max_results} entries or the USER table scan limit."
        ));
    }
    let incomplete_rows = entries
        .iter()
        .filter(|entry| entry.status != "complete")
        .count();
    if incomplete_rows > 0 {
        diagnostics.push(format!("{incomplete_rows} timer row(s) have unreadable fields or unresolved process attribution."));
    }
    let status = if truncated || !diagnostics.is_empty() || incomplete_rows > 0 {
        "incomplete"
    } else if entries.is_empty() {
        "not_found"
    } else {
        "found"
    };
    Ok(WindowsGdiTimersResult {
        extractor: "windows-gdi-timers",
        status,
        selected_layout: processes.selected_layout,
        gui_symbol_source: handles.gui_symbol_source,
        user_handle_status: handles.status,
        timers_scanned: entries.len(),
        entries,
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks: vec![
            "TYPE_TIMER USER handle entries were read through the image-matched session-zero shared handle table.".into(),
            "Timer fields were read using the image-matched win32k PDB tagTIMER layout.".into(),
        ],
        limitations: limitations(),
    })
}

#[allow(clippy::too_many_arguments)]
fn read_timer(
    image: &MemoryImage,
    dtb: u64,
    handle: &WindowsUserHandle,
    processes: &WindowsProcessResult,
    pti_offset: u64,
    id_offset: u64,
    rate_offset: u64,
    countdown_offset: u64,
    callback_offset: u64,
    thread_ppi: u64,
    thread_ethread: Option<u64>,
    thread_id_offset: Option<u64>,
    process_pointer: u64,
) -> WindowsGdiTimer {
    let read_ptr = |address| read_integer_at(image, dtb, address, 8);
    let pti = read_ptr(handle.object_address.saturating_add(pti_offset));
    let timer_id = read_ptr(handle.object_address.saturating_add(id_offset));
    let rate = read_integer_at(
        image,
        dtb,
        handle.object_address.saturating_add(rate_offset),
        4,
    )
    .and_then(|value| u32::try_from(value).ok());
    let countdown = read_integer_at(
        image,
        dtb,
        handle.object_address.saturating_add(countdown_offset),
        4,
    )
    .and_then(|value| u32::try_from(value).ok());
    let callback = read_ptr(handle.object_address.saturating_add(callback_offset));
    let ppi = pti.and_then(|address| read_ptr(address.saturating_add(thread_ppi)));
    let process_address = ppi.and_then(|address| read_ptr(address.saturating_add(process_pointer)));
    let process = process_address.and_then(|address| {
        processes
            .processes
            .iter()
            .find(|process| process.kernel_virtual_address == Some(address))
    });
    let thread_object = pti.and_then(|address| {
        thread_ethread.and_then(|offset| read_ptr(address.saturating_add(offset)))
    });
    let thread_id = thread_object.and_then(|address| {
        thread_id_offset.and_then(|offset| read_ptr(address.saturating_add(offset)))
    });
    let complete = pti.is_some()
        && timer_id.is_some()
        && rate.is_some()
        && countdown.is_some()
        && callback.is_some()
        && thread_id.is_some()
        && process.is_some();
    WindowsGdiTimer {
        session_id: 0,
        handle_value: handle.handle_value,
        object_address: handle.object_address,
        thread_info_address: pti,
        thread_object_address: thread_object,
        thread_id,
        process_address,
        process_id: process.map(|process| process.pid),
        process_name: process.map(|process| process.image_name.clone()),
        timer_id,
        rate_ms: rate,
        countdown_ms: countdown,
        callback_address: callback,
        status: if complete { "complete" } else { "incomplete" },
    }
}

fn read_integer_at(image: &MemoryImage, dtb: u64, address: u64, width: usize) -> Option<u64> {
    let bytes = read_virtual_range_windows_x86_64(image, dtb, address, width).ok()?;
    match width {
        4 => Some(u64::from(u32::from_le_bytes(bytes.try_into().ok()?))),
        8 => Some(u64::from_le_bytes(bytes.try_into().ok()?)),
        _ => None,
    }
}

fn field_fits(size: u64, offset: u64, width: u64) -> bool {
    offset.checked_add(width).is_some_and(|end| end <= size)
}

fn empty_result(
    status: &'static str,
    selected_layout: Option<&'static str>,
    user_handle_status: &'static str,
    max_results: usize,
    diagnostics: Vec<String>,
) -> WindowsGdiTimersResult {
    WindowsGdiTimersResult {
        extractor: "windows-gdi-timers",
        status,
        selected_layout,
        gui_symbol_source: None,
        user_handle_status,
        timers_scanned: 0,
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
        "Currently supports Windows 7 SP1 x64 timers in the session-zero USER handle table visible from PID 4; other sessions remain uncovered.",
        "Thread IDs require a matching kernel PDB describing _ETHREAD.Cid and _CLIENT_ID.UniqueThread; process attribution is limited to recovered EPROCESS records.",
        "Requires the identity-matched win32k PDB to describe tagTIMER, tagTHREADINFO, and tagPROCESSINFO. Pool-only or freed timer recovery and image comparison remain pending.",
    ]
}
