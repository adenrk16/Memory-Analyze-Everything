use anyhow::Result;
use serde::Serialize;
use std::collections::HashSet;
use std::path::Path;

use crate::image::MemoryImage;
use crate::windows_processes::{WindowsProcessResult, scan_windows_processes};
use crate::windows_symbols::{read_windows_pdb_type_layouts, resolve_windows_kernel_pdb};
use crate::windows_windowstations::{WindowsWindowStation, extract_windows_windowstations};
use crate::x86_paging::read_virtual_range_windows_x86_64;

const WINDOWS_7_X64: &str = "Windows 6.1.7601 x64";
const MAX_HOOKS: usize = 100_000;
const MAX_DESKTOPS_PER_STATION: usize = 4096;
const MAX_THREADS_PER_DESKTOP: usize = 100_000;
const MAX_HOOKS_PER_CHAIN: usize = 4096;
const MESSAGE_TYPES: [(&str, i32); 15] = [
    ("WH_MSGFILTER", -1),
    ("WH_JOURNALRECORD", 0),
    ("WH_JOURNALPLAYBACK", 1),
    ("WH_KEYBOARD", 2),
    ("WH_GETMESSAGE", 3),
    ("WH_CALLWNDPROC", 4),
    ("WH_CBT", 5),
    ("WH_SYSMSGFILTER", 6),
    ("WH_MOUSE", 7),
    ("WH_HARDWARE", 8),
    ("WH_DEBUG", 9),
    ("WH_SHELL", 10),
    ("WH_FOREGROUNDIDLE", 11),
    ("WH_CALLWNDPROCRET", 12),
    ("WH_KEYBOARD_LL", 13),
];

#[derive(Clone, Debug, Serialize)]
pub struct WindowsMessageHook {
    pub session_id: u32,
    pub window_station: String,
    pub desktop_address: u64,
    pub scope: &'static str,
    pub hook_type: String,
    pub hook_type_id: i32,
    pub hook_address: u64,
    pub hook_flags: Option<u32>,
    pub callback_offset: Option<u64>,
    pub module_index: Option<i32>,
    pub owner_thread_info: Option<u64>,
    pub owner_thread_id: Option<u64>,
    pub owner_process_address: Option<u64>,
    pub owner_process_id: Option<u64>,
    pub owner_process_name: Option<String>,
    pub status: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsMessageHooksResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub gui_symbol_source: Option<String>,
    pub station_status: &'static str,
    pub entries: Vec<WindowsMessageHook>,
    pub desktops_scanned: usize,
    pub gui_threads_scanned: usize,
    pub hook_chains_scanned: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Copy)]
struct HookLayout {
    next: u64,
    flags: u64,
    callback: u64,
    module_index: u64,
}

#[derive(Clone, Copy)]
struct GuiLayouts {
    desktop_next: u64,
    desktop_info: u64,
    desktop_threads: u64,
    info_hook_flags: u64,
    info_hook_heads: u64,
    thread_hook_flags: u64,
    thread_hook_heads: u64,
    thread_link: u64,
    thread_process_info: u64,
    thread_ethread: u64,
    process_eprocess: u64,
    hook: HookLayout,
}

pub fn scan_windows_message_hooks(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsMessageHooksResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    extract_windows_message_hooks(image, &processes, max_results)
}

fn extract_windows_message_hooks(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    max_results: usize,
) -> Result<WindowsMessageHooksResult> {
    let max_results = max_results.clamp(1, MAX_HOOKS);
    if processes.selected_layout != Some(WINDOWS_7_X64) {
        return Ok(empty_result(
            "blocked",
            processes.selected_layout,
            "blocked",
            max_results,
            vec!["The current message-hook structures support Windows 7 SP1 x64 only.".into()],
        ));
    }
    let stations = extract_windows_windowstations(image, processes, 100_000)?;
    if stations.status == "blocked" {
        return Ok(empty_result(
            "blocked",
            processes.selected_layout,
            stations.status,
            max_results,
            stations.diagnostics,
        ));
    }
    let Some(gui_pdb) = stations.gui_symbol_source.as_deref() else {
        return Ok(empty_result(
            "incomplete",
            processes.selected_layout,
            stations.status,
            max_results,
            vec!["The identity-matched win32k PDB is unavailable.".into()],
        ));
    };
    let layouts = read_windows_pdb_type_layouts(
        Path::new(gui_pdb),
        &[
            "tagDESKTOP",
            "tagDESKTOPINFO",
            "tagTHREADINFO",
            "tagPROCESSINFO",
            "tagHOOK",
        ],
    )?;
    let Some(offsets) = gui_layouts(&layouts) else {
        return Ok(empty_result(
            "incomplete",
            processes.selected_layout,
            stations.status,
            max_results,
            vec!["The matched win32k PDB lacks bounded desktop, thread, process, or tagHOOK members.".into()],
        ));
    };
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
            stations.status,
            max_results,
            vec!["The System process page-table root is unavailable.".into()],
        ));
    };
    let thread_id_offset = resolve_windows_kernel_pdb(image)?.and_then(|path| {
        let layouts = read_windows_pdb_type_layouts(&path, &["_ETHREAD", "_CLIENT_ID"]).ok()?;
        let ethread = layouts.get("_ETHREAD")?;
        let client_id = layouts.get("_CLIENT_ID")?;
        let cid = *ethread.members.get("Cid")?;
        let tid = *client_id.members.get("UniqueThread")?;
        (field_fits(ethread.size, cid, client_id.size) && field_fits(client_id.size, tid, 8))
            .then_some(cid.saturating_add(tid))
    });
    let mut entries = Vec::new();
    let mut diagnostics = stations.diagnostics.clone();
    let mut desktops_scanned = 0usize;
    let mut gui_threads_scanned = 0usize;
    let mut hook_chains_scanned = 0usize;
    let mut truncated = stations.truncated;
    let mut thread_seen = HashSet::new();
    let mut hook_seen = HashSet::new();

    for station in &stations.stations {
        if station.session_id != 0 {
            diagnostics.push(format!(
                "Window station {} belongs to session {}; only session zero is mapped by PID 4.",
                station.name, station.session_id
            ));
            continue;
        }
        let mut desktop = station.first_desktop.unwrap_or(0);
        let mut desktop_seen = HashSet::new();
        for _ in 0..MAX_DESKTOPS_PER_STATION {
            if desktop == 0 || entries.len() >= max_results {
                break;
            }
            if !is_kernel_pointer(desktop) || !desktop_seen.insert(desktop) {
                diagnostics.push(format!(
                    "{} desktop list contains an invalid or repeated pointer 0x{desktop:x}.",
                    station.name
                ));
                break;
            }
            desktops_scanned = desktops_scanned.saturating_add(1);
            let pdesk_info = read_ptr(image, dtb, desktop.saturating_add(offsets.desktop_info));
            let Some(info_address) = pdesk_info.filter(|pointer| is_kernel_pointer(*pointer))
            else {
                diagnostics.push(format!(
                    "Desktop 0x{desktop:x} has an unreadable pDeskInfo pointer."
                ));
                break;
            };
            scan_hook_scope(
                image,
                dtb,
                station,
                desktop,
                info_address,
                "desktop",
                None,
                processes,
                offsets,
                thread_id_offset,
                max_results,
                &mut entries,
                &mut hook_seen,
                &mut hook_chains_scanned,
                &mut diagnostics,
                &mut truncated,
            );
            let mut thread_link =
                read_ptr(image, dtb, desktop.saturating_add(offsets.desktop_threads)).unwrap_or(0);
            let mut links_seen = HashSet::new();
            for _ in 0..MAX_THREADS_PER_DESKTOP {
                if thread_link == 0
                    || !is_kernel_pointer(thread_link)
                    || !links_seen.insert(thread_link)
                {
                    if thread_link != desktop.saturating_add(offsets.desktop_threads) {
                        diagnostics.push(format!(
                            "Desktop 0x{desktop:x} thread list is unreadable or did not close."
                        ));
                    }
                    break;
                }
                if thread_link == desktop.saturating_add(offsets.desktop_threads) {
                    break;
                }
                let Some(thread_info) = thread_link.checked_sub(offsets.thread_link) else {
                    diagnostics.push(format!(
                        "Desktop 0x{desktop:x} contains an underflowing PtiLink."
                    ));
                    break;
                };
                if !is_kernel_pointer(thread_info) {
                    diagnostics.push(format!(
                        "Desktop 0x{desktop:x} PtiLink does not yield a canonical tagTHREADINFO."
                    ));
                    break;
                }
                if thread_seen.insert(thread_info) {
                    gui_threads_scanned = gui_threads_scanned.saturating_add(1);
                    scan_hook_scope(
                        image,
                        dtb,
                        station,
                        desktop,
                        info_address,
                        "thread",
                        Some(thread_info),
                        processes,
                        offsets,
                        thread_id_offset,
                        max_results,
                        &mut entries,
                        &mut hook_seen,
                        &mut hook_chains_scanned,
                        &mut diagnostics,
                        &mut truncated,
                    );
                }
                thread_link = read_ptr(image, dtb, thread_link).unwrap_or(0);
                if entries.len() >= max_results {
                    truncated = true;
                    break;
                }
            }
            desktop =
                read_ptr(image, dtb, desktop.saturating_add(offsets.desktop_next)).unwrap_or(0);
        }
        if entries.len() >= max_results {
            truncated = true;
            break;
        }
    }
    if thread_id_offset.is_none() {
        diagnostics.push("The matching kernel PDB does not expose _ETHREAD.Cid and _CLIENT_ID.UniqueThread; hook owner thread IDs remain unavailable.".into());
    }
    if truncated {
        diagnostics.push(format!(
            "Message-hook output reached the configured {max_results}-row or traversal bound."
        ));
    }
    let incomplete_rows = entries
        .iter()
        .filter(|entry| entry.status != "complete")
        .count();
    if incomplete_rows > 0 {
        diagnostics.push(format!(
            "{incomplete_rows} hook row(s) have incomplete callback or owner fields."
        ));
    }
    let status = if truncated || !diagnostics.is_empty() || incomplete_rows > 0 {
        "incomplete"
    } else if entries.is_empty() {
        "not_found"
    } else {
        "found"
    };
    Ok(WindowsMessageHooksResult {
        extractor: "windows-message-hooks",
        status,
        selected_layout: processes.selected_layout,
        gui_symbol_source: stations.gui_symbol_source,
        station_status: stations.status,
        entries,
        desktops_scanned,
        gui_threads_scanned,
        hook_chains_scanned,
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks: vec![
            "Desktop and thread hook bitmaps were decoded using PDB-described fsHooks and aphkStart members.".into(),
            "Each active hook list was followed through tagHOOK.phkNext with per-chain cycle and length bounds.".into(),
        ],
        limitations: limitations(),
    })
}

#[allow(clippy::too_many_arguments)]
fn scan_hook_scope(
    image: &MemoryImage,
    dtb: u64,
    station: &WindowsWindowStation,
    desktop: u64,
    hook_owner: u64,
    scope: &'static str,
    thread_info: Option<u64>,
    processes: &WindowsProcessResult,
    offsets: GuiLayouts,
    thread_id_offset: Option<u64>,
    max_results: usize,
    entries: &mut Vec<WindowsMessageHook>,
    seen: &mut HashSet<u64>,
    chain_count: &mut usize,
    diagnostics: &mut Vec<String>,
    truncated: &mut bool,
) {
    let (bitmap_offset, heads_offset) = if scope == "desktop" {
        (offsets.info_hook_flags, offsets.info_hook_heads)
    } else {
        (offsets.thread_hook_flags, offsets.thread_hook_heads)
    };
    let Some(bitmap) = read_int(image, dtb, hook_owner.saturating_add(bitmap_offset), 8) else {
        diagnostics.push(format!(
            "Cannot read {scope} hook bitmap at 0x{hook_owner:x}."
        ));
        return;
    };
    for (index, (type_name, hook_id)) in MESSAGE_TYPES.iter().enumerate() {
        let bit = 1u64.checked_shl((*hook_id + 1) as u32).unwrap_or(0);
        if bitmap & bit == 0 {
            continue;
        }
        *chain_count = chain_count.saturating_add(1);
        let Some(head_address) = hook_owner
            .checked_add(heads_offset)
            .and_then(|address| address.checked_add((index * 8) as u64))
        else {
            diagnostics.push(format!("{scope} aphkStart address overflows."));
            continue;
        };
        let Some(mut hook) = read_ptr(image, dtb, head_address) else {
            diagnostics.push(format!("Cannot read {type_name} hook-list head."));
            continue;
        };
        let mut local_seen = HashSet::new();
        for _ in 0..MAX_HOOKS_PER_CHAIN {
            if hook == 0 {
                break;
            }
            if !is_kernel_pointer(hook) || !local_seen.insert(hook) {
                diagnostics.push(format!("{type_name} chain at {scope} 0x{hook_owner:x} has an invalid or cyclic pointer 0x{hook:x}."));
                break;
            }
            if entries.len() >= max_results {
                *truncated = true;
                return;
            }
            let thread_object = thread_info.and_then(|thread| {
                read_ptr(image, dtb, thread.saturating_add(offsets.thread_ethread))
            });
            let thread_id = thread_object.and_then(|thread| {
                thread_id_offset
                    .and_then(|offset| read_ptr(image, dtb, thread.saturating_add(offset)))
            });
            let process_address = thread_info
                .and_then(|thread| {
                    read_ptr(
                        image,
                        dtb,
                        thread.saturating_add(offsets.thread_process_info),
                    )
                })
                .and_then(|ppi| read_ptr(image, dtb, ppi.saturating_add(offsets.process_eprocess)));
            let process = process_address.and_then(|address| {
                processes
                    .processes
                    .iter()
                    .find(|process| process.kernel_virtual_address == Some(address))
            });
            let hook_flags = read_int(image, dtb, hook.saturating_add(offsets.hook.flags), 4)
                .and_then(|value| u32::try_from(value).ok());
            let callback_offset =
                read_int(image, dtb, hook.saturating_add(offsets.hook.callback), 8);
            let module_index = read_int(
                image,
                dtb,
                hook.saturating_add(offsets.hook.module_index),
                4,
            )
            .and_then(|value| i32::try_from(value as u32).ok());
            let complete = hook_flags.is_some()
                && callback_offset.is_some()
                && module_index.is_some()
                && (scope == "desktop" || (thread_id.is_some() && process.is_some()));
            if !seen.insert(hook) {
                diagnostics.push(format!(
                    "Hook object 0x{hook:x} appears in more than one active hook list."
                ));
            }
            entries.push(WindowsMessageHook {
                session_id: station.session_id,
                window_station: station.name.clone(),
                desktop_address: desktop,
                scope,
                hook_type: (*type_name).to_string(),
                hook_type_id: *hook_id,
                hook_address: hook,
                hook_flags,
                callback_offset,
                module_index,
                owner_thread_info: thread_info,
                owner_thread_id: thread_id,
                owner_process_address: process_address,
                owner_process_id: process.map(|process| process.pid),
                owner_process_name: process.map(|process| process.image_name.clone()),
                status: if complete { "complete" } else { "incomplete" },
            });
            let Some(next) = read_ptr(image, dtb, hook.saturating_add(offsets.hook.next)) else {
                diagnostics.push(format!(
                    "{type_name} hook 0x{hook:x} has unreadable phkNext."
                ));
                break;
            };
            hook = next;
        }
    }
}

fn gui_layouts(
    layouts: &std::collections::HashMap<String, crate::windows_symbols::WindowsPdbNamedTypeLayout>,
) -> Option<GuiLayouts> {
    let desktop = layouts.get("tagDESKTOP")?;
    let info = layouts.get("tagDESKTOPINFO")?;
    let thread = layouts.get("tagTHREADINFO")?;
    let process_info = layouts.get("tagPROCESSINFO")?;
    let hook = layouts.get("tagHOOK")?;
    let member = |layout: &crate::windows_symbols::WindowsPdbNamedTypeLayout, name: &str| {
        layout.members.get(name).copied()
    };
    let desktop_next = member(desktop, "rpdeskNext")?;
    let desktop_info = member(desktop, "pDeskInfo")?;
    let desktop_threads = member(desktop, "PtiList")?;
    let info_hook_flags = member(info, "fsHooks")?;
    let info_hook_heads = member(info, "aphkStart")?;
    let thread_hook_flags = member(thread, "fsHooks")?;
    let thread_hook_heads = member(thread, "aphkStart")?;
    let thread_link = member(thread, "PtiLink")?;
    let thread_process_info = member(thread, "ppi")?;
    let thread_ethread = member(thread, "pEThread")?;
    let process_eprocess = member(process_info, "Process")?;
    let hook_offsets = HookLayout {
        next: member(hook, "phkNext")?,
        flags: member(hook, "flags")?,
        callback: member(hook, "offPfn")?,
        module_index: member(hook, "ihmod")?,
    };
    if desktop.size > 0x1000
        || info.size > 0x2000
        || thread.size > 0x4000
        || process_info.size > 0x2000
        || hook.size > 0x1000
        || !field_fits(desktop.size, desktop_next, 8)
        || !field_fits(desktop.size, desktop_info, 8)
        || !field_fits(desktop.size, desktop_threads, 16)
        || !field_fits(info.size, info_hook_flags, 8)
        || !field_fits(info.size, info_hook_heads, (MESSAGE_TYPES.len() * 8) as u64)
        || !field_fits(thread.size, thread_hook_flags, 8)
        || !field_fits(
            thread.size,
            thread_hook_heads,
            (MESSAGE_TYPES.len() * 8) as u64,
        )
        || !field_fits(thread.size, thread_link, 16)
        || !field_fits(thread.size, thread_process_info, 8)
        || !field_fits(thread.size, thread_ethread, 8)
        || !field_fits(process_info.size, process_eprocess, 8)
        || !field_fits(hook.size, hook_offsets.next, 8)
        || !field_fits(hook.size, hook_offsets.flags, 4)
        || !field_fits(hook.size, hook_offsets.callback, 8)
        || !field_fits(hook.size, hook_offsets.module_index, 4)
    {
        return None;
    }
    Some(GuiLayouts {
        desktop_next,
        desktop_info,
        desktop_threads,
        info_hook_flags,
        info_hook_heads,
        thread_hook_flags,
        thread_hook_heads,
        thread_link,
        thread_process_info,
        thread_ethread,
        process_eprocess,
        hook: hook_offsets,
    })
}

fn read_int(image: &MemoryImage, dtb: u64, address: u64, width: usize) -> Option<u64> {
    let bytes = read_virtual_range_windows_x86_64(image, dtb, address, width).ok()?;
    match width {
        4 => Some(u64::from(u32::from_le_bytes(bytes.try_into().ok()?))),
        8 => Some(u64::from_le_bytes(bytes.try_into().ok()?)),
        _ => None,
    }
}

fn read_ptr(image: &MemoryImage, dtb: u64, address: u64) -> Option<u64> {
    read_int(image, dtb, address, 8)
}

fn field_fits(size: u64, offset: u64, width: u64) -> bool {
    offset.checked_add(width).is_some_and(|end| end <= size)
}

fn is_kernel_pointer(address: u64) -> bool {
    address >= 0xffff_8000_0000_0000 && address != u64::MAX && address & 7 == 0
}

fn empty_result(
    status: &'static str,
    selected_layout: Option<&'static str>,
    station_status: &'static str,
    max_results: usize,
    diagnostics: Vec<String>,
) -> WindowsMessageHooksResult {
    WindowsMessageHooksResult {
        extractor: "windows-message-hooks",
        status,
        selected_layout,
        gui_symbol_source: None,
        station_status,
        entries: Vec::new(),
        desktops_scanned: 0,
        gui_threads_scanned: 0,
        hook_chains_scanned: 0,
        result_limit: max_results,
        truncated: false,
        diagnostics,
        completed_checks: Vec::new(),
        limitations: limitations(),
    }
}

fn limitations() -> Vec<&'static str> {
    vec![
        "Currently supports Windows 7 SP1 x64 message hooks in session-zero window stations mapped through PID 4; other sessions remain uncovered.",
        "Hook callback RVAs and module indexes are reported; ihmod-to-DLL atom translation is not implemented. Hook candidates outside active desktop and thread aphkStart chains are not included.",
        "Requires an identity-matched win32k PDB describing the desktop, thread, process, and hook structures. Image comparison remains pending.",
    ]
}
