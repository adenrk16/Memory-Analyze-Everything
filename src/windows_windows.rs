use anyhow::Result;
use serde::Serialize;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;

use crate::image::MemoryImage;
use crate::windows_processes::{WindowsProcessResult, scan_windows_processes};
use crate::windows_symbols::{WindowsPdbNamedTypeLayout, read_windows_pdb_type_layouts};
use crate::windows_windowstations::extract_windows_windowstations;
use crate::x86_paging::read_virtual_range_windows_x86_64;

const WINDOWS_7_X64: &str = "Windows 6.1.7601 x64";
const MAX_WINDOWS: usize = 100_000;
const MAX_WINDOWS_PER_DESKTOP: usize = 10_000;
const MAX_DIAGNOSTICS: usize = 256;
const OBJECT_HEADER_BODY: u64 = 0x30;
const OBJECT_HEADER_INFO_MASK: u64 = 0x1a;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsWindow {
    pub virtual_address: u64,
    pub parent_window_virtual_address: Option<u64>,
    pub tree_depth: usize,
    pub file_offset: Option<u64>,
    pub session_id: u32,
    pub window_station: String,
    pub desktop: String,
    pub title: Option<String>,
    pub window_rect: Option<WindowsWindowRect>,
    pub client_rect: Option<WindowsWindowRect>,
    pub style: Option<u32>,
    pub window_procedure: Option<u64>,
    pub class_atom_id: Option<u16>,
    pub window_extra_pointer: Option<u64>,
    pub process_name: String,
    pub pid: u64,
}

#[derive(Clone, Copy, Debug, Serialize)]
pub struct WindowsWindowRect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsWindowsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub gui_symbol_source: Option<String>,
    pub rows: Vec<WindowsWindow>,
    pub station_status: &'static str,
    pub desktop_lists_status: &'static str,
    pub window_tree_status: &'static str,
    pub unattributed_windows: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

pub fn scan_windows_windows(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsWindowsResult> {
    let processes = scan_windows_processes(image, MAX_WINDOWS)?;
    extract_windows_windows(image, &processes, max_results)
}

pub fn scan_windows_wintree(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsWindowsResult> {
    let mut report = scan_windows_windows(image, max_results)?;
    report.extractor = "windows-wintree";
    Ok(report)
}

pub fn extract_windows_windows(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    max_results: usize,
) -> Result<WindowsWindowsResult> {
    let max_results = max_results.clamp(1, MAX_WINDOWS);
    if processes.selected_layout != Some(WINDOWS_7_X64) {
        return Ok(blocked_result(
            processes.selected_layout,
            max_results,
            "The first GUI window layout supports Windows 7 SP1 x64 only.",
        ));
    }
    let stations = extract_windows_windowstations(image, processes, max_results)?;
    if stations.status == "blocked" {
        return Ok(blocked_result(
            processes.selected_layout,
            max_results,
            stations
                .diagnostics
                .first()
                .map(String::as_str)
                .unwrap_or("window-station scan is blocked"),
        ));
    }
    let Some(system_dtb) = processes
        .processes
        .iter()
        .find(|process| process.pid == 4)
        .map(|process| process.directory_table_base)
        .filter(|dtb| *dtb != 0)
    else {
        return Ok(blocked_result(
            processes.selected_layout,
            max_results,
            "The System process page-table root is unavailable.",
        ));
    };
    let Some(gui_symbol_source) = stations.gui_symbol_source.clone() else {
        return Ok(blocked_result(
            processes.selected_layout,
            max_results,
            "No identity-matched win32k PDB contains the required GUI window structures.",
        ));
    };
    let gui_layouts = read_gui_layouts(Path::new(&gui_symbol_source))?;
    let Some(gui_layouts) = gui_layouts else {
        return Ok(blocked_result(
            processes.selected_layout,
            max_results,
            "The identity-matched win32k PDB does not contain all required GUI window structures.",
        ));
    };
    let required = [
        ("tagDESKTOP", "rpdeskNext"),
        ("tagDESKTOP", "pDeskInfo"),
        ("tagDESKTOPINFO", "spwnd"),
        ("tagWND", "head"),
        ("tagWND", "spwndNext"),
        ("tagWND", "spwndChild"),
        ("tagWND", "strName"),
        ("tagWND", "lpfnWndProc"),
        ("tagWND", "pcls"),
        ("tagCLS", "atomClassName"),
        ("_THRDESKHEAD", "rpdesk"),
        ("_THRDESKHEAD", "pti"),
        ("tagTHREADINFO", "ppi"),
        ("tagPROCESSINFO", "Process"),
        ("_LARGE_UNICODE_STRING", "Length"),
        ("_LARGE_UNICODE_STRING", "MaximumLength"),
        ("_LARGE_UNICODE_STRING", "Buffer"),
    ];
    for (type_name, member) in required {
        if gui_layouts
            .get(type_name)
            .is_none_or(|layout| !layout.members.contains_key(member))
        {
            return Ok(blocked_result(
                processes.selected_layout,
                max_results,
                &format!("The matching GUI PDB lacks {type_name}.{member}."),
            ));
        }
    }
    let offsets = GuiOffsets::from_layouts(&gui_layouts);
    let bounded_members = [
        ("tagDESKTOP", "rpdeskNext", 8),
        ("tagDESKTOP", "pDeskInfo", 8),
        ("tagDESKTOPINFO", "spwnd", 8),
        ("tagWND", "head", 40),
        ("tagWND", "spwndNext", 8),
        ("tagWND", "spwndChild", 8),
        ("tagWND", "strName", 16),
        ("tagWND", "lpfnWndProc", 8),
        ("tagWND", "pcls", 8),
        ("tagCLS", "atomClassName", 2),
        ("_THRDESKHEAD", "rpdesk", 8),
        ("_THRDESKHEAD", "pti", 8),
        ("tagTHREADINFO", "ppi", 8),
        ("tagPROCESSINFO", "Process", 8),
        ("_LARGE_UNICODE_STRING", "Length", 4),
        ("_LARGE_UNICODE_STRING", "MaximumLength", 4),
        ("_LARGE_UNICODE_STRING", "Buffer", 8),
    ];
    if bounded_members
        .iter()
        .any(|(ty, field, width)| !member_fits(&gui_layouts, ty, field, *width))
    {
        return Ok(blocked_result(
            processes.selected_layout,
            max_results,
            "One or more GUI PDB members lie outside their declared structure bounds.",
        ));
    }
    if gui_layouts.iter().any(|(name, layout)| {
        let bound = match name.as_str() {
            "tagDESKTOP" | "tagDESKTOPINFO" => 0x1000,
            "tagWND" | "tagTHREADINFO" | "tagPROCESSINFO" => 0x2000,
            "tagCLS" => 0x1000,
            "_THRDESKHEAD" | "_LARGE_UNICODE_STRING" => 0x100,
            _ => 0,
        };
        bound == 0 || layout.size == 0 || layout.size > bound
    }) {
        return Ok(blocked_result(
            processes.selected_layout,
            max_results,
            "A required GUI PDB type is outside the supported structure bounds.",
        ));
    }

    let process_by_address = processes
        .processes
        .iter()
        .filter_map(|process| {
            process
                .kernel_virtual_address
                .map(|address| (address, process))
        })
        .collect::<HashMap<_, _>>();
    let mut rows = Vec::new();
    let mut diagnostics = stations.diagnostics.clone();
    let mut desktop_lists_complete = true;
    let mut window_tree_complete = true;
    let mut truncated = stations.truncated;
    let mut unattributed_windows = 0usize;
    let mut seen_desktops = HashSet::new();
    for station in &stations.stations {
        let Some(mut desktop) = station.first_desktop else {
            continue;
        };
        let mut desktop_seen = HashSet::new();
        while desktop != 0 && desktop_seen.len() < 1024 {
            if !is_kernel_pointer(desktop) || desktop & 7 != 0 {
                push_diagnostic(
                    &mut diagnostics,
                    format!(
                        "invalid desktop pointer 0x{desktop:x} in station {}",
                        station.name
                    ),
                );
                desktop_lists_complete = false;
                break;
            }
            if !desktop_seen.insert(desktop) {
                if desktop != station.first_desktop.unwrap_or(0) {
                    push_diagnostic(
                        &mut diagnostics,
                        format!(
                            "desktop list for station {} cycles before its head",
                            station.name
                        ),
                    );
                    desktop_lists_complete = false;
                }
                break;
            }
            if seen_desktops.insert(desktop) {
                let desk_info = read_u64_at(
                    image,
                    system_dtb,
                    desktop.saturating_add(offsets.desktop_desk_info),
                );
                let top_window = desk_info.and_then(|address| {
                    is_kernel_pointer(address)
                        .then(|| {
                            read_u64_at(
                                image,
                                system_dtb,
                                address.saturating_add(offsets.deskinfo_spwnd),
                            )
                        })
                        .flatten()
                });
                if let Some(top_window) = top_window.filter(|address| *address != 0) {
                    let mut pending = VecDeque::from([(top_window, None, 0usize)]);
                    let mut seen_windows = HashSet::new();
                    while let Some((window, parent_window, tree_depth)) = pending.pop_front() {
                        if rows.len() >= max_results {
                            truncated = true;
                            break;
                        }
                        if seen_windows.len() >= MAX_WINDOWS_PER_DESKTOP {
                            push_diagnostic(
                                &mut diagnostics,
                                format!("window traversal bound reached in desktop 0x{desktop:x}"),
                            );
                            window_tree_complete = false;
                            break;
                        }
                        if !is_kernel_pointer(window) || window & 7 != 0 {
                            push_diagnostic(
                                &mut diagnostics,
                                format!(
                                    "invalid window pointer 0x{window:x} in desktop 0x{desktop:x}"
                                ),
                            );
                            window_tree_complete = false;
                            continue;
                        }
                        if !seen_windows.insert(window) {
                            continue;
                        }
                        let window_desktop = read_u64_at(
                            image,
                            system_dtb,
                            window
                                .saturating_add(offsets.wnd_head)
                                .saturating_add(offsets.thrdesk_rpdesk),
                        );
                        if window_desktop != Some(desktop) {
                            push_diagnostic(
                                &mut diagnostics,
                                format!("window 0x{window:x} points to a different desktop"),
                            );
                            window_tree_complete = false;
                            continue;
                        }
                        let next =
                            read_u64_at(image, system_dtb, window.saturating_add(offsets.wnd_next));
                        let child = read_u64_at(
                            image,
                            system_dtb,
                            window.saturating_add(offsets.wnd_child),
                        );
                        if next.is_none() || child.is_none() {
                            push_diagnostic(
                                &mut diagnostics,
                                format!(
                                    "window sibling/child links are unreadable at 0x{window:x}"
                                ),
                            );
                            window_tree_complete = false;
                        }
                        if let Some(pointer) = next.filter(|pointer| *pointer != 0) {
                            pending.push_back((pointer, parent_window, tree_depth));
                        }
                        if let Some(pointer) = child.filter(|pointer| *pointer != 0) {
                            pending.push_back((
                                pointer,
                                Some(window),
                                tree_depth.saturating_add(1),
                            ));
                        }
                        let thread_info = read_u64_at(
                            image,
                            system_dtb,
                            window
                                .saturating_add(offsets.wnd_head)
                                .saturating_add(offsets.thrdesk_pti),
                        );
                        let ppi = thread_info.and_then(|address| {
                            is_kernel_pointer(address)
                                .then(|| {
                                    read_u64_at(
                                        image,
                                        system_dtb,
                                        address.saturating_add(offsets.thread_ppi),
                                    )
                                })
                                .flatten()
                        });
                        let eprocess = ppi.and_then(|address| {
                            is_kernel_pointer(address)
                                .then(|| {
                                    read_u64_at(
                                        image,
                                        system_dtb,
                                        address.saturating_add(offsets.process_eprocess),
                                    )
                                })
                                .flatten()
                        });
                        let Some(process) =
                            eprocess.and_then(|address| process_by_address.get(&address))
                        else {
                            unattributed_windows = unattributed_windows.saturating_add(1);
                            continue;
                        };
                        let title = read_window_title(image, system_dtb, window, &offsets);
                        if title.is_none() {
                            push_diagnostic(
                                &mut diagnostics,
                                format!("window title at 0x{window:x} could not be read"),
                            );
                            window_tree_complete = false;
                        }
                        let physical =
                            crate::x86_paging::translate_windows_x86_64(image, system_dtb, window)
                                .ok()
                                .flatten();
                        let procedure = read_u64_at(
                            image,
                            system_dtb,
                            window.saturating_add(offsets.wnd_procedure),
                        )
                        .filter(|value| *value == 0 || *value > 0x1000);
                        let class_atom_id = read_u64_at(
                            image,
                            system_dtb,
                            window.saturating_add(offsets.wnd_class_list),
                        )
                        .filter(|address| is_kernel_pointer(*address))
                        .and_then(|address| {
                            read_u16_at(
                                image,
                                system_dtb,
                                address.saturating_add(offsets.cls_atom_name),
                            )
                        });
                        let window_extra_pointer = read_u64_at(
                            image,
                            process.directory_table_base,
                            window.saturating_add(offsets.wnd_size),
                        )
                        .filter(|address| is_user_pointer(*address));
                        let window_rect = offsets.wnd_rect.and_then(|offset| {
                            read_window_rect(image, system_dtb, window.saturating_add(offset))
                        });
                        let client_rect = offsets.wnd_client_rect.and_then(|offset| {
                            read_window_rect(image, system_dtb, window.saturating_add(offset))
                        });
                        let style = offsets.wnd_style.and_then(|offset| {
                            read_u32_at(image, system_dtb, window.saturating_add(offset))
                        });
                        rows.push(WindowsWindow {
                            virtual_address: window,
                            parent_window_virtual_address: parent_window,
                            tree_depth,
                            file_offset: physical
                                .and_then(|address| image.physical_to_file_offset(address)),
                            session_id: station.session_id,
                            window_station: station.name.clone(),
                            desktop: read_gui_name(image, system_dtb, desktop)
                                .unwrap_or_else(|| "unknown".into()),
                            title: title.filter(|value| !value.is_empty()),
                            window_rect,
                            client_rect,
                            style,
                            window_procedure: procedure,
                            class_atom_id,
                            window_extra_pointer,
                            process_name: process.image_name.clone(),
                            pid: process.pid,
                        });
                    }
                } else {
                    push_diagnostic(
                        &mut diagnostics,
                        format!("desktop 0x{desktop:x} has no readable top-level window"),
                    );
                    window_tree_complete = false;
                }
            }
            if truncated {
                break;
            }
            let Some(next) = read_u64_at(
                image,
                system_dtb,
                desktop.saturating_add(offsets.desktop_next),
            ) else {
                push_diagnostic(
                    &mut diagnostics,
                    format!("rpdeskNext unreadable in window station {}", station.name),
                );
                desktop_lists_complete = false;
                break;
            };
            desktop = next;
        }
        if desktop_seen.len() >= 1024 {
            desktop_lists_complete = false;
            push_diagnostic(
                &mut diagnostics,
                format!(
                    "desktop list bound reached in window station {}",
                    station.name
                ),
            );
        }
        if truncated {
            break;
        }
    }
    rows.sort_unstable_by_key(|row| (row.session_id, row.pid, row.virtual_address));
    Ok(WindowsWindowsResult {
        extractor: "windows-windows",
        status: "incomplete",
        selected_layout: processes.selected_layout,
        gui_symbol_source: Some(gui_symbol_source),
        rows,
        station_status: stations.status,
        desktop_lists_status: if desktop_lists_complete { "complete" } else { "incomplete" },
        window_tree_status: if window_tree_complete { "complete" } else { "incomplete" },
        unattributed_windows,
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks: vec![
            "window-station and desktop lists were traversed using identity-matched win32k layouts".into(),
            "desktop windows were walked through sibling/child pointers and checked against their owning desktop".into(),
            "window owning processes were mapped through THREADINFO to recovered EPROCESS candidates".into(),
        ],
        limitations: vec![
            "Currently supports Windows 7 SP1 x64 with an identity-matched win32k PDB containing GUI window structures.",
            "Only objects mapped in the System process address space are covered; other sessions and image comparison remain pending.",
            "Windows without a corresponding recovered EPROCESS are counted but omitted; stale or damaged GUI links can interrupt traversal.",
        ],
    })
}

#[derive(Clone, Copy)]
struct GuiOffsets {
    desktop_next: u64,
    desktop_desk_info: u64,
    deskinfo_spwnd: u64,
    wnd_head: u64,
    wnd_next: u64,
    wnd_child: u64,
    wnd_name: u64,
    wnd_procedure: u64,
    wnd_class_list: u64,
    wnd_rect: Option<u64>,
    wnd_client_rect: Option<u64>,
    wnd_style: Option<u64>,
    cls_atom_name: u64,
    wnd_size: u64,
    thrdesk_rpdesk: u64,
    thrdesk_pti: u64,
    thread_ppi: u64,
    process_eprocess: u64,
    unicode_length: u64,
    unicode_maximum_length: u64,
    unicode_buffer: u64,
}

impl GuiOffsets {
    fn from_layouts(
        layouts: &HashMap<String, crate::windows_symbols::WindowsPdbNamedTypeLayout>,
    ) -> Self {
        let member = |ty: &str, field: &str| layouts[ty].members[field];
        Self {
            desktop_next: member("tagDESKTOP", "rpdeskNext"),
            desktop_desk_info: member("tagDESKTOP", "pDeskInfo"),
            deskinfo_spwnd: member("tagDESKTOPINFO", "spwnd"),
            wnd_head: member("tagWND", "head"),
            wnd_next: member("tagWND", "spwndNext"),
            wnd_child: member("tagWND", "spwndChild"),
            wnd_name: member("tagWND", "strName"),
            wnd_procedure: member("tagWND", "lpfnWndProc"),
            wnd_class_list: member("tagWND", "pcls"),
            wnd_rect: layouts
                .get("tagWND")
                .and_then(|layout| layout.members.get("rcWindow").copied()),
            wnd_client_rect: layouts
                .get("tagWND")
                .and_then(|layout| layout.members.get("rcClient").copied()),
            wnd_style: layouts
                .get("tagWND")
                .and_then(|layout| layout.members.get("style").copied()),
            cls_atom_name: member("tagCLS", "atomClassName"),
            wnd_size: layouts["tagWND"].size,
            thrdesk_rpdesk: member("_THRDESKHEAD", "rpdesk"),
            thrdesk_pti: member("_THRDESKHEAD", "pti"),
            thread_ppi: member("tagTHREADINFO", "ppi"),
            process_eprocess: member("tagPROCESSINFO", "Process"),
            unicode_length: member("_LARGE_UNICODE_STRING", "Length"),
            unicode_maximum_length: member("_LARGE_UNICODE_STRING", "MaximumLength"),
            unicode_buffer: member("_LARGE_UNICODE_STRING", "Buffer"),
        }
    }
}

fn read_gui_layouts(path: &Path) -> Result<Option<HashMap<String, WindowsPdbNamedTypeLayout>>> {
    const TYPES: &[&str] = &[
        "tagDESKTOP",
        "tagDESKTOPINFO",
        "tagWND",
        "tagCLS",
        "tagTHREADINFO",
        "tagPROCESSINFO",
        "_THRDESKHEAD",
        "_LARGE_UNICODE_STRING",
    ];
    let layouts = read_windows_pdb_type_layouts(path, TYPES)?;
    Ok(TYPES
        .iter()
        .all(|name| layouts.contains_key(*name))
        .then_some(layouts))
}

fn member_fits(
    layouts: &HashMap<String, WindowsPdbNamedTypeLayout>,
    type_name: &str,
    member_name: &str,
    width: u64,
) -> bool {
    layouts
        .get(type_name)
        .and_then(|layout| {
            layout
                .members
                .get(member_name)
                .map(|offset| (layout.size, *offset))
        })
        .is_some_and(|(size, offset)| offset.checked_add(width).is_some_and(|end| end <= size))
}

fn read_window_title(
    image: &MemoryImage,
    dtb: u64,
    window: u64,
    offsets: &GuiOffsets,
) -> Option<String> {
    let descriptor = window
        .checked_add(offsets.wnd_name)?
        .checked_add(offsets.unicode_length)?;
    let length = read_u32_at(image, dtb, descriptor)? as usize;
    let maximum_length = read_u32_at(
        image,
        dtb,
        window
            .checked_add(offsets.wnd_name)?
            .checked_add(offsets.unicode_maximum_length)?,
    )? as usize;
    if length == 0 {
        return Some(String::new());
    }
    if length > maximum_length || maximum_length > 4096 || !length.is_multiple_of(2) {
        return None;
    }
    let buffer = read_u64_at(
        image,
        dtb,
        window
            .checked_add(offsets.wnd_name)?
            .checked_add(offsets.unicode_buffer)?,
    )?;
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

fn read_gui_name(image: &MemoryImage, dtb: u64, body: u64) -> Option<String> {
    let header = body.checked_sub(OBJECT_HEADER_BODY)?;
    let info_mask = read_virtual_range_windows_x86_64(
        image,
        dtb,
        header.checked_add(OBJECT_HEADER_INFO_MASK)?,
        1,
    )
    .ok()?
    .first()
    .copied()?;
    crate::windows_handles::read_object_name(image, dtb, header, info_mask)
}

fn read_u64_at(image: &MemoryImage, dtb: u64, address: u64) -> Option<u64> {
    let bytes = read_virtual_range_windows_x86_64(image, dtb, address, 8).ok()?;
    Some(u64::from_le_bytes(bytes.as_slice().try_into().ok()?))
}

fn read_u16_at(image: &MemoryImage, dtb: u64, address: u64) -> Option<u16> {
    let bytes = read_virtual_range_windows_x86_64(image, dtb, address, 2).ok()?;
    Some(u16::from_le_bytes(bytes.try_into().ok()?))
}

fn is_user_pointer(address: u64) -> bool {
    (0x1_0000..0x0000_8000_0000_0000).contains(&address)
}

fn read_u32_at(image: &MemoryImage, dtb: u64, address: u64) -> Option<u32> {
    let bytes = read_virtual_range_windows_x86_64(image, dtb, address, 4).ok()?;
    Some(u32::from_le_bytes(bytes.as_slice().try_into().ok()?))
}

fn read_window_rect(image: &MemoryImage, dtb: u64, address: u64) -> Option<WindowsWindowRect> {
    let bytes = read_virtual_range_windows_x86_64(image, dtb, address, 16).ok()?;
    let read = |offset: usize| -> Option<i32> {
        Some(i32::from_le_bytes(
            bytes.get(offset..offset + 4)?.try_into().ok()?,
        ))
    };
    let rect = WindowsWindowRect {
        left: read(0)?,
        top: read(4)?,
        right: read(8)?,
        bottom: read(12)?,
    };
    (rect.right >= rect.left && rect.bottom >= rect.top).then_some(rect)
}

fn is_kernel_pointer(value: u64) -> bool {
    value >= 0xffff_8000_0000_0000
}

fn push_diagnostic(diagnostics: &mut Vec<String>, diagnostic: String) {
    if diagnostics.len() < MAX_DIAGNOSTICS {
        diagnostics.push(diagnostic);
    }
}

fn blocked_result(
    selected_layout: Option<&'static str>,
    max_results: usize,
    diagnostic: &str,
) -> WindowsWindowsResult {
    WindowsWindowsResult {
        extractor: "windows-windows",
        status: "blocked",
        selected_layout,
        gui_symbol_source: None,
        rows: Vec::new(),
        station_status: "not_scanned",
        desktop_lists_status: "not_scanned",
        window_tree_status: "not_scanned",
        unattributed_windows: 0,
        result_limit: max_results,
        truncated: false,
        diagnostics: vec![diagnostic.to_string()],
        completed_checks: Vec::new(),
        limitations: vec![
            "Currently supports Windows 7 SP1 x64 with an identity-matched win32k PDB containing GUI window structures.",
            "Only objects mapped in the System process address space are covered; other sessions and image comparison remain pending.",
            "Windows without a corresponding recovered EPROCESS are counted but omitted; stale or damaged GUI links can interrupt traversal.",
        ],
    }
}
