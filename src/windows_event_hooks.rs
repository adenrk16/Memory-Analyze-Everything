use anyhow::Result;
use serde::Serialize;
use std::path::Path;

use crate::image::MemoryImage;
use crate::windows_processes::{WindowsProcessResult, scan_windows_processes};
use crate::windows_symbols::{read_windows_pdb_type_layouts, resolve_windows_kernel_pdb};
use crate::windows_user_handles::{WindowsUserHandle, extract_windows_user_handles};
use crate::x86_paging::read_virtual_range_windows_x86_64;

const WINDOWS_7_X64: &str = "Windows 6.1.7601 x64";
const MAX_HOOKS: usize = 100_000;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsEventHook {
    pub session_id: u32,
    pub handle_value: u32,
    pub handle_flags: u8,
    pub object_address: u64,
    pub owner_thread_info: Option<u64>,
    pub owner_thread_object: Option<u64>,
    pub owner_thread_id: Option<u64>,
    pub owner_process_address: Option<u64>,
    pub owner_process_id: Option<u64>,
    pub owner_process_name: Option<String>,
    pub event_min: Option<u32>,
    pub event_min_name: Option<String>,
    pub event_max: Option<u32>,
    pub event_max_name: Option<String>,
    pub flags: Option<u32>,
    pub callback_offset: Option<u64>,
    pub target_process_id: Option<u32>,
    pub target_thread_id: Option<u32>,
    pub module_index: Option<i32>,
    pub status: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsEventHooksResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub gui_symbol_source: Option<String>,
    pub user_handle_status: &'static str,
    pub hooks_scanned: usize,
    pub entries: Vec<WindowsEventHook>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

pub fn scan_windows_event_hooks(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsEventHooksResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    extract_windows_event_hooks(image, &processes, max_results)
}

fn extract_windows_event_hooks(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    max_results: usize,
) -> Result<WindowsEventHooksResult> {
    let max_results = max_results.clamp(1, MAX_HOOKS);
    if processes.selected_layout != Some(WINDOWS_7_X64) {
        return Ok(empty_result(
            "blocked",
            processes.selected_layout,
            "blocked",
            max_results,
            vec!["The current event-hook layouts support Windows 7 SP1 x64 only.".into()],
        ));
    }
    let handles = extract_windows_user_handles(
        image,
        processes,
        Some("TYPE_WINEVENTHOOK"),
        false,
        MAX_HOOKS,
    )?;
    let Some(gui_pdb) = handles.gui_symbol_source.as_deref() else {
        return Ok(empty_result(
            "incomplete",
            processes.selected_layout,
            handles.status,
            max_results,
            vec!["The identity-matched win32k PDB is unavailable.".into()],
        ));
    };
    let layouts = read_windows_pdb_type_layouts(
        Path::new(gui_pdb),
        &["tagEVENTHOOK", "tagTHREADINFO", "tagPROCESSINFO"],
    )?;
    let Some(hook_layout) = layouts.get("tagEVENTHOOK") else {
        return Ok(empty_result(
            "incomplete",
            processes.selected_layout,
            handles.status,
            max_results,
            vec!["The matched win32k PDB does not describe tagEVENTHOOK.".into()],
        ));
    };
    let Some(thread_layout) = layouts.get("tagTHREADINFO") else {
        return Ok(empty_result(
            "incomplete",
            processes.selected_layout,
            handles.status,
            max_results,
            vec!["The matched win32k PDB does not describe tagTHREADINFO.".into()],
        ));
    };
    let Some(process_info_layout) = layouts.get("tagPROCESSINFO") else {
        return Ok(empty_result(
            "incomplete",
            processes.selected_layout,
            handles.status,
            max_results,
            vec!["The matched win32k PDB does not describe tagPROCESSINFO.".into()],
        ));
    };
    let hook_fields = [
        "eventMin",
        "eventMax",
        "dwFlags",
        "offPfn",
        "idProcess",
        "idThread",
        "ihmod",
    ]
    .map(|field| hook_layout.members.get(field).copied());
    let thread_ethread = thread_layout.members.get("pEThread").copied();
    let thread_ppi = thread_layout.members.get("ppi").copied();
    let process_pointer = process_info_layout.members.get("Process").copied();
    if hook_layout.size > 0x1000
        || thread_layout.size > 0x2000
        || process_info_layout.size > 0x2000
        || hook_fields.iter().any(Option::is_none)
        || thread_ethread.is_none()
        || thread_ppi.is_none()
        || process_pointer.is_none()
    {
        return Ok(empty_result("incomplete", processes.selected_layout, handles.status, max_results, vec!["Required event-hook owner or tagEVENTHOOK fields are missing from bounded PDB layouts.".into()]));
    }
    let [
        Some(event_min),
        Some(event_max),
        Some(flags),
        Some(callback),
        Some(target_pid),
        Some(target_tid),
        Some(module_index),
    ] = hook_fields
    else {
        unreachable!()
    };
    let (Some(thread_ethread), Some(thread_ppi), Some(process_pointer)) =
        (thread_ethread, thread_ppi, process_pointer)
    else {
        unreachable!()
    };
    if !field_fits(hook_layout.size, event_min, 4)
        || !field_fits(hook_layout.size, event_max, 4)
        || !field_fits(hook_layout.size, flags, 4)
        || !field_fits(hook_layout.size, callback, 8)
        || !field_fits(hook_layout.size, target_pid, 4)
        || !field_fits(hook_layout.size, target_tid, 4)
        || !field_fits(hook_layout.size, module_index, 4)
        || !field_fits(thread_layout.size, thread_ethread, 8)
        || !field_fits(thread_layout.size, thread_ppi, 8)
        || !field_fits(process_info_layout.size, process_pointer, 8)
    {
        return Ok(empty_result(
            "incomplete",
            processes.selected_layout,
            handles.status,
            max_results,
            vec!["A PDB-described event-hook member exceeds its containing structure.".into()],
        ));
    }
    let dtb = processes
        .processes
        .iter()
        .find(|process| process.pid == 4)
        .map(|process| process.directory_table_base)
        .filter(|dtb| *dtb != 0);
    let Some(dtb) = dtb else {
        return Ok(empty_result(
            "incomplete",
            processes.selected_layout,
            handles.status,
            max_results,
            vec!["The System process page-table root is unavailable.".into()],
        ));
    };
    let thread_id_offset = resolve_windows_kernel_pdb(image)?.and_then(|path| {
        let types = read_windows_pdb_type_layouts(&path, &["_ETHREAD", "_CLIENT_ID"]).ok()?;
        let ethread = types.get("_ETHREAD")?;
        let client_id = types.get("_CLIENT_ID")?;
        let cid = *ethread.members.get("Cid")?;
        let tid = *client_id.members.get("UniqueThread")?;
        (field_fits(ethread.size, cid, client_id.size) && field_fits(client_id.size, tid, 8))
            .then_some(cid.saturating_add(tid))
    });
    let hook_handles = handles
        .entries
        .iter()
        .filter(|handle| handle.handle_type == "TYPE_WINEVENTHOOK")
        .collect::<Vec<_>>();
    let truncated = handles.truncated || hook_handles.len() > max_results;
    let mut entries = hook_handles
        .iter()
        .take(max_results)
        .map(|handle| {
            read_hook(
                image,
                dtb,
                handle,
                processes,
                thread_ethread,
                thread_ppi,
                process_pointer,
                thread_id_offset,
                event_min,
                event_max,
                flags,
                callback,
                target_pid,
                target_tid,
                module_index,
            )
        })
        .collect::<Vec<_>>();
    let mut diagnostics = handles.diagnostics.clone();
    if thread_id_offset.is_none() {
        diagnostics.push("A matching kernel PDB with _ETHREAD.Cid and _CLIENT_ID.UniqueThread was unavailable; owner thread IDs may be absent.".into());
    }
    if truncated {
        diagnostics.push(format!("Event-hook rows reached the configured limit of {max_results} or USER-table scan bound."));
    }
    let incomplete = entries
        .iter()
        .filter(|entry| entry.status != "complete")
        .count();
    if incomplete > 0 {
        diagnostics.push(format!(
            "{incomplete} event-hook row(s) have unreadable fields or unresolved owners."
        ));
    }
    let status = if truncated || !diagnostics.is_empty() || incomplete > 0 {
        "incomplete"
    } else if entries.is_empty() {
        "not_found"
    } else {
        "found"
    };
    Ok(WindowsEventHooksResult {
        extractor: "windows-event-hooks",
        status,
        selected_layout: processes.selected_layout,
        gui_symbol_source: handles.gui_symbol_source,
        user_handle_status: handles.status,
        hooks_scanned: entries.len(),
        entries: std::mem::take(&mut entries),
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks: vec!["TYPE_WINEVENTHOOK entries were read from the validated session-zero USER handle table.".into(), "tagEVENTHOOK fields and thread/process owner links were decoded through identity-matched PDB layouts.".into()],
        limitations: limitations(),
    })
}

#[allow(clippy::too_many_arguments)]
fn read_hook(
    image: &MemoryImage,
    dtb: u64,
    handle: &WindowsUserHandle,
    processes: &WindowsProcessResult,
    thread_ethread: u64,
    thread_ppi: u64,
    process_pointer: u64,
    thread_id_offset: Option<u64>,
    event_min_offset: u64,
    event_max_offset: u64,
    flags_offset: u64,
    callback_offset: u64,
    target_pid_offset: u64,
    target_tid_offset: u64,
    module_index_offset: u64,
) -> WindowsEventHook {
    let ptr = |address| read_int(image, dtb, address, 8);
    let owner_thread = (handle.owner_address != 0).then_some(handle.owner_address);
    let thread_object =
        owner_thread.and_then(|address| ptr(address.saturating_add(thread_ethread)));
    let thread_id = thread_object.and_then(|address| {
        thread_id_offset.and_then(|offset| ptr(address.saturating_add(offset)))
    });
    let process_address = owner_thread
        .and_then(|address| ptr(address.saturating_add(thread_ppi)))
        .and_then(|address| ptr(address.saturating_add(process_pointer)));
    let process = process_address.and_then(|address| {
        processes
            .processes
            .iter()
            .find(|process| process.kernel_virtual_address == Some(address))
    });
    let event_min = read_int(
        image,
        dtb,
        handle.object_address.saturating_add(event_min_offset),
        4,
    )
    .and_then(|v| u32::try_from(v).ok());
    let event_max = read_int(
        image,
        dtb,
        handle.object_address.saturating_add(event_max_offset),
        4,
    )
    .and_then(|v| u32::try_from(v).ok());
    let flags = read_int(
        image,
        dtb,
        handle.object_address.saturating_add(flags_offset),
        4,
    )
    .and_then(|v| u32::try_from(v).ok());
    let callback = ptr(handle.object_address.saturating_add(callback_offset));
    let target_process_id = read_int(
        image,
        dtb,
        handle.object_address.saturating_add(target_pid_offset),
        4,
    )
    .and_then(|v| u32::try_from(v).ok());
    let target_thread_id = read_int(
        image,
        dtb,
        handle.object_address.saturating_add(target_tid_offset),
        4,
    )
    .and_then(|v| u32::try_from(v).ok());
    let module_index = read_int(
        image,
        dtb,
        handle.object_address.saturating_add(module_index_offset),
        4,
    )
    .and_then(|v| i32::try_from(v as u32).ok());
    let complete = event_min.is_some()
        && event_max.is_some()
        && flags.is_some()
        && callback.is_some()
        && target_process_id.is_some()
        && target_thread_id.is_some()
        && module_index.is_some()
        && thread_id.is_some()
        && process.is_some();
    WindowsEventHook {
        session_id: 0,
        handle_value: handle.handle_value,
        handle_flags: handle.flags,
        object_address: handle.object_address,
        owner_thread_info: owner_thread,
        owner_thread_object: thread_object,
        owner_thread_id: thread_id,
        owner_process_address: process_address,
        owner_process_id: process.map(|p| p.pid),
        owner_process_name: process.map(|p| p.image_name.clone()),
        event_min,
        event_min_name: event_min.map(event_name),
        event_max,
        event_max_name: event_max.map(event_name),
        flags,
        callback_offset: callback,
        target_process_id,
        target_thread_id,
        module_index,
        status: if complete { "complete" } else { "incomplete" },
    }
}

fn read_int(image: &MemoryImage, dtb: u64, address: u64, width: usize) -> Option<u64> {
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

fn event_name(event: u32) -> String {
    let name = match event {
        0x0001 => "EVENT_SYSTEM_SOUND",
        0x0002 => "EVENT_SYSTEM_ALERT",
        0x0003 => "EVENT_SYSTEM_FOREGROUND",
        0x0004 => "EVENT_SYSTEM_MENUSTART",
        0x0005 => "EVENT_SYSTEM_MENUEND",
        0x0006 => "EVENT_SYSTEM_MENUPOPUPSTART",
        0x0007 => "EVENT_SYSTEM_MENUPOPUPEND",
        0x0008 => "EVENT_SYSTEM_CAPTURESTART",
        0x0009 => "EVENT_SYSTEM_CAPTUREEND",
        0x000a => "EVENT_SYSTEM_MOVESIZESTART",
        0x000b => "EVENT_SYSTEM_MOVESIZEEND",
        0x000c => "EVENT_SYSTEM_CONTEXTHELPSTART",
        0x000d => "EVENT_SYSTEM_CONTEXTHELPEND",
        0x000e => "EVENT_SYSTEM_DRAGDROPSTART",
        0x000f => "EVENT_SYSTEM_DRAGDROPEND",
        0x0010 => "EVENT_SYSTEM_DIALOGSTART",
        0x0011 => "EVENT_SYSTEM_DIALOGEND",
        0x0012 => "EVENT_SYSTEM_SCROLLINGSTART",
        0x0013 => "EVENT_SYSTEM_SCROLLINGEND",
        0x0014 => "EVENT_SYSTEM_SWITCHSTART",
        0x0015 => "EVENT_SYSTEM_SWITCHEND",
        0x0016 => "EVENT_SYSTEM_MINIMIZESTART",
        0x0017 => "EVENT_SYSTEM_MINIMIZEEND",
        0x8000 => "EVENT_OBJECT_CREATE",
        0x8001 => "EVENT_OBJECT_DESTROY",
        0x8002 => "EVENT_OBJECT_SHOW",
        0x8003 => "EVENT_OBJECT_HIDE",
        0x8004 => "EVENT_OBJECT_REORDER",
        0x8005 => "EVENT_OBJECT_FOCUS",
        0x8006 => "EVENT_OBJECT_SELECTION",
        0x8007 => "EVENT_OBJECT_SELECTIONADD",
        0x8008 => "EVENT_OBJECT_SELECTIONREMOVE",
        0x8009 => "EVENT_OBJECT_SELECTIONWITHIN",
        0x800a => "EVENT_OBJECT_STATECHANGE",
        0x800b => "EVENT_OBJECT_LOCATIONCHANGE",
        0x800c => "EVENT_OBJECT_NAMECHANGE",
        0x800d => "EVENT_OBJECT_DESCRIPTIONCHANGE",
        0x800e => "EVENT_OBJECT_VALUECHANGE",
        0x800f => "EVENT_OBJECT_PARENTCHANGE",
        0x8010 => "EVENT_OBJECT_HELPCHANGE",
        0x8011 => "EVENT_OBJECT_DEFACTIONCHANGE",
        0x8012 => "EVENT_OBJECT_ACCELERATORCHANGE",
        0x8013 => "EVENT_OBJECT_INVOKED",
        0x8014 => "EVENT_OBJECT_TEXTSELECTIONCHANGED",
        0x8015 => "EVENT_OBJECT_CONTENTSCROLLED",
        _ => return format!("0x{event:x}"),
    };
    name.into()
}

fn empty_result(
    status: &'static str,
    selected_layout: Option<&'static str>,
    user_handle_status: &'static str,
    max_results: usize,
    diagnostics: Vec<String>,
) -> WindowsEventHooksResult {
    WindowsEventHooksResult {
        extractor: "windows-event-hooks",
        status,
        selected_layout,
        gui_symbol_source: None,
        user_handle_status,
        hooks_scanned: 0,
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
        "Currently supports Windows 7 SP1 x64 event hooks in the session-zero USER handle table visible from PID 4; other sessions remain uncovered.",
        "Owner process/thread IDs are resolved only when matching kernel PDB layouts and recovered EPROCESS records are available. Global atom module names are not resolved.",
        "Requires an identity-matched win32k PDB for tagEVENTHOOK and GUI owner structures. Freed handle recovery and image comparison remain pending.",
    ]
}
