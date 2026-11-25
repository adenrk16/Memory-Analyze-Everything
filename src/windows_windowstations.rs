use anyhow::Result;
use serde::Serialize;
use std::collections::HashSet;

use crate::image::MemoryImage;
use crate::windows_handles::read_object_name;
use crate::windows_pool_scan::{WindowsPoolScanResult, scan_windows_pool};
use crate::windows_processes::{WindowsProcessResult, scan_windows_processes};
use crate::windows_symbols::{
    WindowsPdbNamedTypeLayout, read_windows_pdb_type_layouts, resolve_windows_pdb_named,
};
use crate::x86_paging::{
    map_kernel_physical_addresses_x86_64, read_virtual_range_windows_x86_64,
    translate_windows_x86_64,
};

const WINDOWS_7_X64: &str = "Windows 6.1.7601 x64";
const MAX_STATIONS: usize = 100_000;
const WIN7_OBJECT_HEADER_BODY: u64 = 0x30;
const WIN7_OBJECT_HEADER_INFO_MASK: u64 = 0x1a;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsWindowStation {
    pub virtual_address: u64,
    pub file_offset: Option<u64>,
    pub physical_address: u64,
    pub name: String,
    pub session_id: u32,
    pub next_station: Option<u64>,
    pub first_desktop: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsWindowStationsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub gui_symbol_source: Option<String>,
    pub stations: Vec<WindowsWindowStation>,
    pub pool_scan_status: &'static str,
    pub pool_candidates: usize,
    pub mapped_candidates: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsDesktopThread {
    pub desktop_virtual_address: u64,
    pub desktop_file_offset: Option<u64>,
    pub window_station: String,
    pub session_id: u32,
    pub desktop_name: String,
    pub process_name: String,
    pub pid: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsDesktopsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub gui_symbol_source: Option<String>,
    pub rows: Vec<WindowsDesktopThread>,
    pub station_status: &'static str,
    pub desktop_lists_status: &'static str,
    pub unattributed_threads: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsDeskScanRow {
    pub desktop_virtual_address: u64,
    pub file_offset: Option<u64>,
    pub physical_address: u64,
    pub window_station: String,
    pub session_id: u32,
    pub desktop_name: String,
    pub process_name: Option<String>,
    pub pid: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsDeskScanResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub gui_symbol_source: Option<String>,
    pub rows: Vec<WindowsDeskScanRow>,
    pub pool_scan_status: &'static str,
    pub pool_candidates: usize,
    pub mapped_candidates: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

pub fn scan_windows_windowstations(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsWindowStationsResult> {
    let processes = scan_windows_processes(image, MAX_STATIONS)?;
    extract_windows_windowstations(image, &processes, max_results)
}

pub fn extract_windows_windowstations(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    max_results: usize,
) -> Result<WindowsWindowStationsResult> {
    let max_results = max_results.clamp(1, MAX_STATIONS);
    if processes.selected_layout != Some(WINDOWS_7_X64) {
        return Ok(blocked_result(
            processes.selected_layout,
            max_results,
            "The first GUI pool layout supports Windows 7 SP1 x64 only.",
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

    let Some((gui_symbol_source, station_layout)) = resolve_station_layout(image)? else {
        return Ok(blocked_result(
            processes.selected_layout,
            max_results,
            "No identity-matched win32k PDB with a complete tagWINDOWSTATION layout was available.",
        ));
    };
    let Some(next_offset) = station_layout.members.get("rpwinstaNext").copied() else {
        return Ok(blocked_result(
            processes.selected_layout,
            max_results,
            "The matching win32k PDB lacks tagWINDOWSTATION.rpwinstaNext.",
        ));
    };
    let Some(session_offset) = station_layout.members.get("dwSessionId").copied() else {
        return Ok(blocked_result(
            processes.selected_layout,
            max_results,
            "The matching win32k PDB lacks tagWINDOWSTATION.dwSessionId.",
        ));
    };
    let Some(desktop_list_offset) = station_layout.members.get("rpdeskList").copied() else {
        return Ok(blocked_result(
            processes.selected_layout,
            max_results,
            "The matching win32k PDB lacks tagWINDOWSTATION.rpdeskList.",
        ));
    };
    if station_layout.size == 0
        || station_layout.size > 0x1000
        || next_offset
            .checked_add(8)
            .is_none_or(|end| end > station_layout.size)
        || session_offset
            .checked_add(4)
            .is_none_or(|end| end > station_layout.size)
        || desktop_list_offset
            .checked_add(8)
            .is_none_or(|end| end > station_layout.size)
    {
        return Ok(blocked_result(
            processes.selected_layout,
            max_results,
            "The matching tagWINDOWSTATION layout exceeds the supported pool bounds.",
        ));
    }

    let tag_filter = vec!["Wind".to_string()];
    let pool = scan_windows_pool(image, &tag_filter, MAX_STATIONS)?;
    if pool.status == "blocked" || pool.selected_layout != Some(WINDOWS_7_X64) {
        return Ok(blocked_result(
            processes.selected_layout,
            max_results,
            "The Windows 7 GUI pool-tag scan could not be completed.",
        ));
    }
    let mut diagnostics = pool.diagnostics.clone();
    let mut physical_to_file = std::collections::HashMap::new();
    let mut physical_addresses = Vec::new();
    for candidate in &pool.candidates {
        let Some(header_physical) = candidate.header_physical_address else {
            continue;
        };
        let Some(object_physical) = header_physical
            .checked_add(u64::from(candidate.allocation_size))
            .and_then(|end| end.checked_sub(align_up(station_layout.size, 16)))
        else {
            continue;
        };
        if object_physical < header_physical + 0x10 {
            continue;
        }
        physical_addresses.push(object_physical);
        if let Some(file_offset) = image.physical_to_file_offset(object_physical) {
            physical_to_file.insert(object_physical, file_offset);
        }
    }
    physical_addresses.sort_unstable();
    physical_addresses.dedup();
    let aliases = match map_kernel_physical_addresses_x86_64(image, system_dtb, &physical_addresses)
    {
        Ok(aliases) => aliases,
        Err(error) => {
            diagnostics.push(format!(
                "System kernel page-table reverse map failed: {error:#}"
            ));
            return Ok(partial_result(
                processes.selected_layout,
                gui_symbol_source,
                pool,
                Vec::new(),
                max_results,
                diagnostics,
            ));
        }
    };

    let mut stations = Vec::new();
    let mut seen = HashSet::new();
    let mut truncated = pool.truncated;
    for (physical, virtual_addresses) in &aliases {
        for virtual_address in virtual_addresses {
            if stations.len() >= max_results {
                truncated = true;
                break;
            }
            if !seen.insert(*virtual_address) {
                continue;
            }
            let Some(session_id) = read_u32_at(
                image,
                system_dtb,
                virtual_address.saturating_add(session_offset),
            ) else {
                continue;
            };
            if session_id >= 256 {
                continue;
            }
            let object_header = virtual_address.checked_sub(WIN7_OBJECT_HEADER_BODY);
            let info_mask = object_header.and_then(|header| {
                read_virtual_range_windows_x86_64(
                    image,
                    system_dtb,
                    header.saturating_add(WIN7_OBJECT_HEADER_INFO_MASK),
                    1,
                )
                .ok()
                .and_then(|bytes| bytes.first().copied())
            });
            let Some(name) = object_header
                .zip(info_mask)
                .and_then(|(header, mask)| read_object_name(image, system_dtb, header, mask))
                .filter(|name| !name.is_empty() && name.len() <= 256)
            else {
                continue;
            };
            let next_station = read_u64_at(
                image,
                system_dtb,
                virtual_address.saturating_add(next_offset),
            )
            .filter(|address| *address >= 0xffff_8000_0000_0000 && *address & 7 == 0);
            let first_desktop = read_u64_at(
                image,
                system_dtb,
                virtual_address.saturating_add(desktop_list_offset),
            )
            .filter(|address| *address >= 0xffff_8000_0000_0000 && *address & 7 == 0);
            stations.push(WindowsWindowStation {
                virtual_address: *virtual_address,
                file_offset: physical_to_file.get(physical).copied(),
                physical_address: *physical,
                name,
                session_id,
                next_station,
                first_desktop,
            });
        }
        if truncated {
            break;
        }
    }
    stations
        .sort_unstable_by_key(|station| (station.session_id, station.name.to_ascii_lowercase()));
    Ok(WindowsWindowStationsResult {
        extractor: "windows-windowstations",
        // The System DTB exposes its own GUI session; other sessions need their own layers.
        status: "incomplete",
        selected_layout: processes.selected_layout,
        gui_symbol_source: Some(gui_symbol_source),
        mapped_candidates: aliases.len(),
        pool_candidates: pool.accepted_candidates,
        pool_scan_status: if pool.truncated { "incomplete" } else { "complete" },
        stations,
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks: vec![
            "Wind-tagged pool candidates were placed bottom-up using the identity-matched tagWINDOWSTATION size".into(),
            "physical candidates were reverse-mapped through PID 4 kernel page tables and checked for a bounded session ID and named object header".into(),
        ],
        limitations: vec![
            "Currently supports Windows 7 SP1 x64 with an identity-matched win32k PDB that exposes tagWINDOWSTATION.",
            "Only objects mapped in the System process address space are inspected; GUI stations in other sessions are not enumerated, so successful output remains partial.",
            "Pool-tag matches and object-header names are candidate evidence; freed or smeared objects can remain, and Volatility image comparison is pending.",
        ],
    })
}

pub fn scan_windows_desktops(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsDesktopsResult> {
    let processes = scan_windows_processes(image, MAX_STATIONS)?;
    extract_windows_desktops(image, &processes, max_results)
}

pub fn extract_windows_desktops(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    max_results: usize,
) -> Result<WindowsDesktopsResult> {
    let max_results = max_results.clamp(1, MAX_STATIONS);
    let stations = extract_windows_windowstations(image, processes, max_results)?;
    extract_windows_desktops_with_stations(image, processes, max_results, &stations)
}

pub fn extract_windows_desktops_with_stations(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    max_results: usize,
    stations: &WindowsWindowStationsResult,
) -> Result<WindowsDesktopsResult> {
    let max_results = max_results.clamp(1, MAX_STATIONS);
    if stations.status == "blocked" {
        return Ok(blocked_desktops_result(
            processes.selected_layout,
            max_results,
            stations
                .diagnostics
                .first()
                .map(String::as_str)
                .unwrap_or("window-station scan is blocked"),
        ));
    }
    let Some(gui_pdb) = stations.gui_symbol_source.as_deref() else {
        return Ok(blocked_desktops_result(
            processes.selected_layout,
            max_results,
            "The matching win32k PDB is unavailable.",
        ));
    };
    let layouts = read_windows_pdb_type_layouts(
        std::path::Path::new(gui_pdb),
        &["tagDESKTOP", "tagTHREADINFO", "tagPROCESSINFO"],
    )?;
    let Some(desktop_layout) = layouts.get("tagDESKTOP") else {
        return Ok(blocked_desktops_result(
            processes.selected_layout,
            max_results,
            "The matching win32k PDB does not contain tagDESKTOP.",
        ));
    };
    let Some(thread_layout) = layouts.get("tagTHREADINFO") else {
        return Ok(blocked_desktops_result(
            processes.selected_layout,
            max_results,
            "The matching win32k PDB does not contain tagTHREADINFO.",
        ));
    };
    let Some(process_info_layout) = layouts.get("tagPROCESSINFO") else {
        return Ok(blocked_desktops_result(
            processes.selected_layout,
            max_results,
            "The matching win32k PDB does not contain tagPROCESSINFO.",
        ));
    };
    let Some(desktop_next) = desktop_layout.members.get("rpdeskNext").copied() else {
        return Ok(blocked_desktops_result(
            processes.selected_layout,
            max_results,
            "tagDESKTOP.rpdeskNext is missing from the matching win32k PDB.",
        ));
    };
    let Some(desktop_station) = desktop_layout.members.get("rpwinstaParent").copied() else {
        return Ok(blocked_desktops_result(
            processes.selected_layout,
            max_results,
            "tagDESKTOP.rpwinstaParent is missing from the matching win32k PDB.",
        ));
    };
    let Some(desktop_thread_list) = desktop_layout.members.get("PtiList").copied() else {
        return Ok(blocked_desktops_result(
            processes.selected_layout,
            max_results,
            "tagDESKTOP.PtiList is missing from the matching win32k PDB.",
        ));
    };
    let Some(thread_link) = thread_layout.members.get("PtiLink").copied() else {
        return Ok(blocked_desktops_result(
            processes.selected_layout,
            max_results,
            "tagTHREADINFO.PtiLink is missing from the matching win32k PDB.",
        ));
    };
    let Some(thread_process_info) = thread_layout.members.get("ppi").copied() else {
        return Ok(blocked_desktops_result(
            processes.selected_layout,
            max_results,
            "tagTHREADINFO.ppi is missing from the matching win32k PDB.",
        ));
    };
    let Some(process_info_process) = process_info_layout.members.get("Process").copied() else {
        return Ok(blocked_desktops_result(
            processes.selected_layout,
            max_results,
            "tagPROCESSINFO.Process is missing from the matching win32k PDB.",
        ));
    };
    if desktop_layout.size > 0x1000
        || thread_layout.size > 0x2000
        || process_info_layout.size > 0x2000
        || [desktop_next, desktop_station, desktop_thread_list]
            .iter()
            .any(|offset| offset.saturating_add(8) > desktop_layout.size)
        || [thread_link, thread_process_info]
            .iter()
            .any(|offset| offset.saturating_add(8) > thread_layout.size)
        || process_info_process.saturating_add(8) > process_info_layout.size
    {
        return Ok(blocked_desktops_result(
            processes.selected_layout,
            max_results,
            "The matching GUI PDB structure bounds are outside the supported limits.",
        ));
    }
    let Some(system_dtb) = processes
        .processes
        .iter()
        .find(|process| process.pid == 4)
        .map(|process| process.directory_table_base)
        .filter(|dtb| *dtb != 0)
    else {
        return Ok(blocked_desktops_result(
            processes.selected_layout,
            max_results,
            "The System process page-table root is unavailable.",
        ));
    };
    let process_by_address = processes
        .processes
        .iter()
        .filter_map(|process| {
            process
                .kernel_virtual_address
                .map(|address| (address, process))
        })
        .collect::<std::collections::HashMap<_, _>>();
    let mut rows = Vec::new();
    let mut diagnostics = stations.diagnostics.clone();
    let mut lists_complete = true;
    let mut truncated = stations.truncated;
    let mut unattributed_threads = 0usize;
    let mut seen_desktops = HashSet::new();
    for station in &stations.stations {
        let Some(mut desktop) = station.first_desktop else {
            continue;
        };
        let mut station_seen = HashSet::new();
        while desktop != 0 && station_seen.len() < 1024 {
            if desktop < 0xffff_8000_0000_0000 || desktop & 7 != 0 {
                diagnostics.push(format!(
                    "invalid desktop pointer 0x{desktop:x} from station {}",
                    station.name
                ));
                lists_complete = false;
                break;
            }
            if !station_seen.insert(desktop) {
                if desktop != station.first_desktop.unwrap_or(0) {
                    diagnostics.push(format!(
                        "desktop list for station {} cycles before closing",
                        station.name
                    ));
                    lists_complete = false;
                }
                break;
            }
            let desktop_owner =
                read_u64_at(image, system_dtb, desktop.saturating_add(desktop_station));
            if desktop_owner != Some(station.virtual_address) {
                diagnostics.push(format!(
                    "desktop 0x{desktop:x} does not point back to station {}",
                    station.name
                ));
                lists_complete = false;
                break;
            }
            if seen_desktops.insert(desktop) {
                let object_header = desktop.checked_sub(WIN7_OBJECT_HEADER_BODY);
                let info_mask = object_header.and_then(|header| {
                    read_virtual_range_windows_x86_64(
                        image,
                        system_dtb,
                        header.saturating_add(WIN7_OBJECT_HEADER_INFO_MASK),
                        1,
                    )
                    .ok()
                    .and_then(|bytes| bytes.first().copied())
                });
                let desktop_name = object_header
                    .zip(info_mask)
                    .and_then(|(header, mask)| read_object_name(image, system_dtb, header, mask));
                if let Some(desktop_name) = desktop_name.filter(|name| !name.is_empty()) {
                    let head = desktop.saturating_add(desktop_thread_list);
                    let first = read_u64_at(image, system_dtb, head);
                    let tail = read_u64_at(image, system_dtb, head.saturating_add(8));
                    if let (Some(first), Some(tail)) = (first, tail) {
                        let mut link = first;
                        let mut previous = head;
                        let mut thread_seen = HashSet::new();
                        while link != head && thread_seen.len() < 4096 {
                            if link < thread_link
                                || link < 0xffff_8000_0000_0000
                                || link & 7 != 0
                                || !thread_seen.insert(link)
                            {
                                diagnostics.push(format!("invalid or repeated THREADINFO link 0x{link:x} in desktop {desktop_name}"));
                                lists_complete = false;
                                break;
                            }
                            let thread = link - thread_link;
                            let next =
                                read_u64_at(image, system_dtb, thread.saturating_add(thread_link));
                            let back = read_u64_at(
                                image,
                                system_dtb,
                                thread.saturating_add(thread_link).saturating_add(8),
                            );
                            if back != Some(previous) {
                                diagnostics.push(format!(
                                    "THREADINFO back-link mismatch in desktop {desktop_name}"
                                ));
                                lists_complete = false;
                                break;
                            }
                            let ppi = read_u64_at(
                                image,
                                system_dtb,
                                thread.saturating_add(thread_process_info),
                            );
                            let eprocess = ppi.and_then(|ppi| {
                                read_u64_at(
                                    image,
                                    system_dtb,
                                    ppi.saturating_add(process_info_process),
                                )
                            });
                            if let Some(process) =
                                eprocess.and_then(|address| process_by_address.get(&address))
                            {
                                let physical = translate_windows_x86_64(image, system_dtb, desktop)
                                    .ok()
                                    .flatten();
                                rows.push(WindowsDesktopThread {
                                    desktop_virtual_address: desktop,
                                    desktop_file_offset: physical
                                        .and_then(|address| image.physical_to_file_offset(address)),
                                    window_station: station.name.clone(),
                                    session_id: station.session_id,
                                    desktop_name: desktop_name.clone(),
                                    process_name: process.image_name.clone(),
                                    pid: process.pid,
                                });
                                if rows.len() >= max_results {
                                    truncated = true;
                                    break;
                                }
                            } else {
                                unattributed_threads = unattributed_threads.saturating_add(1);
                            }
                            previous = link;
                            let Some(next) = next else {
                                diagnostics.push(format!(
                                    "THREADINFO next link is unreadable in desktop {desktop_name}"
                                ));
                                lists_complete = false;
                                break;
                            };
                            link = next;
                        }
                        if link != head {
                            lists_complete = false;
                            diagnostics.push(format!(
                                "THREADINFO traversal bound reached in desktop {desktop_name}"
                            ));
                        } else if previous != tail {
                            lists_complete = false;
                            diagnostics.push(format!(
                                "THREADINFO tail pointer mismatch in desktop {desktop_name}"
                            ));
                        }
                    } else {
                        diagnostics
                            .push(format!("PtiList is unreadable in desktop {desktop_name}"));
                        lists_complete = false;
                    }
                }
            }
            if truncated {
                break;
            }
            let Some(next) = read_u64_at(image, system_dtb, desktop.saturating_add(desktop_next))
            else {
                diagnostics.push(format!(
                    "rpdeskNext is unreadable in station {}",
                    station.name
                ));
                lists_complete = false;
                break;
            };
            desktop = next;
        }
        if station_seen.len() >= 1024 {
            diagnostics.push(format!(
                "desktop traversal bound reached in station {}",
                station.name
            ));
            lists_complete = false;
        }
        if truncated {
            break;
        }
    }
    Ok(WindowsDesktopsResult {
        extractor: "windows-desktops",
        status: "incomplete",
        selected_layout: processes.selected_layout,
        gui_symbol_source: stations.gui_symbol_source.clone(),
        rows,
        station_status: stations.status,
        desktop_lists_status: if lists_complete { "complete" } else { "incomplete" },
        unattributed_threads,
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks: vec![
            "validated window stations were followed through rpdeskList and reciprocal desktop ownership pointers".into(),
            "desktop PtiList links were traversed and owning EPROCESS pointers were correlated with the recovered process candidate set".into(),
        ],
        limitations: vec![
            "Currently supports Windows 7 SP1 x64 with an identity-matched win32k PDB containing desktop, thread-info, and process-info layouts.",
            "Only GUI objects mapped in the System process address space are covered; other sessions, pool-only desktop recovery, and image comparison remain pending.",
            "Process attribution is limited to EPROCESS objects recovered by MAE; stale GUI links may be omitted or remain ambiguous.",
        ],
    })
}

pub fn scan_windows_deskscan(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsDeskScanResult> {
    let processes = scan_windows_processes(image, MAX_STATIONS)?;
    extract_windows_deskscan(image, &processes, max_results)
}

pub fn extract_windows_deskscan(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    max_results: usize,
) -> Result<WindowsDeskScanResult> {
    let max_results = max_results.clamp(1, MAX_STATIONS);
    if processes.selected_layout != Some(WINDOWS_7_X64) {
        return Ok(blocked_deskscan_result(
            processes.selected_layout,
            max_results,
            "The first Desk pool layout supports Windows 7 SP1 x64 only.",
        ));
    }
    let Some(system_dtb) = processes
        .processes
        .iter()
        .find(|process| process.pid == 4)
        .map(|process| process.directory_table_base)
        .filter(|dtb| *dtb != 0)
    else {
        return Ok(blocked_deskscan_result(
            processes.selected_layout,
            max_results,
            "The System process page-table root is unavailable.",
        ));
    };
    let Some((gui_symbol_source, station_layout)) = resolve_station_layout(image)? else {
        return Ok(blocked_deskscan_result(
            processes.selected_layout,
            max_results,
            "No identity-matched win32k PDB with GUI object layouts was available.",
        ));
    };
    let layouts = read_windows_pdb_type_layouts(
        std::path::Path::new(&gui_symbol_source),
        &["tagDESKTOP", "tagTHREADINFO", "tagPROCESSINFO"],
    )?;
    let Some(desktop_layout) = layouts.get("tagDESKTOP") else {
        return Ok(blocked_deskscan_result(
            processes.selected_layout,
            max_results,
            "The matching win32k PDB does not contain tagDESKTOP.",
        ));
    };
    let Some(thread_layout) = layouts.get("tagTHREADINFO") else {
        return Ok(blocked_deskscan_result(
            processes.selected_layout,
            max_results,
            "The matching win32k PDB does not contain tagTHREADINFO.",
        ));
    };
    let Some(process_info_layout) = layouts.get("tagPROCESSINFO") else {
        return Ok(blocked_deskscan_result(
            processes.selected_layout,
            max_results,
            "The matching win32k PDB does not contain tagPROCESSINFO.",
        ));
    };
    let (Some(parent_offset), Some(thread_list_offset), Some(session_offset)) = (
        desktop_layout.members.get("rpwinstaParent").copied(),
        desktop_layout.members.get("PtiList").copied(),
        station_layout.members.get("dwSessionId").copied(),
    ) else {
        return Ok(blocked_deskscan_result(
            processes.selected_layout,
            max_results,
            "A required tagDESKTOP or tagWINDOWSTATION member is missing from the matching PDB.",
        ));
    };
    let (Some(thread_link), Some(thread_ppi), Some(process_eprocess)) = (
        thread_layout.members.get("PtiLink").copied(),
        thread_layout.members.get("ppi").copied(),
        process_info_layout.members.get("Process").copied(),
    ) else {
        return Ok(blocked_deskscan_result(
            processes.selected_layout,
            max_results,
            "A required tagTHREADINFO or tagPROCESSINFO member is missing from the matching PDB.",
        ));
    };
    if desktop_layout.size == 0
        || desktop_layout.size > 0x1000
        || station_layout.size > 0x1000
        || [parent_offset, thread_list_offset]
            .iter()
            .any(|offset| offset.saturating_add(8) > desktop_layout.size)
        || session_offset.saturating_add(4) > station_layout.size
        || [thread_link, thread_ppi]
            .iter()
            .any(|offset| offset.saturating_add(8) > thread_layout.size)
        || process_eprocess.saturating_add(8) > process_info_layout.size
    {
        return Ok(blocked_deskscan_result(
            processes.selected_layout,
            max_results,
            "The matching GUI PDB structure bounds exceed the supported pool sizes.",
        ));
    }
    let pool = scan_windows_pool(image, &["Desk".to_string()], MAX_STATIONS)?;
    if pool.status == "blocked" || pool.selected_layout != Some(WINDOWS_7_X64) {
        return Ok(blocked_deskscan_result(
            processes.selected_layout,
            max_results,
            "The Windows 7 Desk pool scan could not be completed.",
        ));
    }
    let mut physical_addresses = Vec::new();
    let mut physical_to_file = std::collections::HashMap::new();
    for candidate in &pool.candidates {
        let Some(header_physical) = candidate.header_physical_address else {
            continue;
        };
        let Some(object_physical) = header_physical
            .checked_add(u64::from(candidate.allocation_size))
            .and_then(|end| end.checked_sub(align_up(desktop_layout.size, 16)))
        else {
            continue;
        };
        if object_physical < header_physical + 0x10 {
            continue;
        }
        physical_addresses.push(object_physical);
        if let Some(file_offset) = image.physical_to_file_offset(object_physical) {
            physical_to_file.insert(object_physical, file_offset);
        }
    }
    physical_addresses.sort_unstable();
    physical_addresses.dedup();
    let aliases = match map_kernel_physical_addresses_x86_64(image, system_dtb, &physical_addresses)
    {
        Ok(aliases) => aliases,
        Err(error) => {
            return Ok(WindowsDeskScanResult {
                extractor: "windows-deskscan",
                status: "incomplete",
                selected_layout: processes.selected_layout,
                gui_symbol_source: Some(gui_symbol_source),
                rows: Vec::new(),
                pool_scan_status: "incomplete",
                pool_candidates: pool.accepted_candidates,
                mapped_candidates: 0,
                result_limit: max_results,
                truncated: pool.truncated,
                diagnostics: vec![format!("System kernel reverse map failed: {error:#}")],
                completed_checks: Vec::new(),
                limitations: deskscan_limitations(),
            });
        }
    };
    let process_by_address = processes
        .processes
        .iter()
        .filter_map(|process| {
            process
                .kernel_virtual_address
                .map(|address| (address, process))
        })
        .collect::<std::collections::HashMap<_, _>>();
    let mut rows = Vec::new();
    let mut diagnostics = pool.diagnostics.clone();
    let mut seen = HashSet::new();
    let mut truncated = pool.truncated;
    for (physical, virtual_addresses) in &aliases {
        for desktop in virtual_addresses {
            if rows.len() >= max_results {
                truncated = true;
                break;
            }
            if !seen.insert(*desktop) {
                continue;
            }
            let Some(station_address) =
                read_u64_at(image, system_dtb, desktop.saturating_add(parent_offset))
                    .filter(|address| *address >= 0xffff_8000_0000_0000 && *address & 7 == 0)
            else {
                continue;
            };
            let Some(session_id) = read_u32_at(
                image,
                system_dtb,
                station_address.saturating_add(session_offset),
            )
            .filter(|session| *session < 256) else {
                continue;
            };
            let Some(window_station) = read_gui_object_name(image, system_dtb, station_address)
            else {
                continue;
            };
            let Some(desktop_name) =
                read_gui_object_name(image, system_dtb, *desktop).filter(|name| !name.is_empty())
            else {
                continue;
            };
            let head = desktop.saturating_add(thread_list_offset);
            let first = read_u64_at(image, system_dtb, head);
            let mut owner = None;
            if let Some(first) = first
                && first != head
                && first >= thread_link
                && first >= 0xffff_8000_0000_0000
                && first & 7 == 0
            {
                let thread = first - thread_link;
                let ppi = read_u64_at(image, system_dtb, thread.saturating_add(thread_ppi));
                let eprocess = ppi.and_then(|ppi| {
                    read_u64_at(image, system_dtb, ppi.saturating_add(process_eprocess))
                });
                owner = eprocess.and_then(|address| process_by_address.get(&address).copied());
                if read_u64_at(
                    image,
                    system_dtb,
                    thread.saturating_add(thread_link).saturating_add(8),
                ) != Some(head)
                {
                    diagnostics.push(format!(
                        "desktop {desktop_name} first PtiList backlink does not close to its head"
                    ));
                }
            }
            rows.push(WindowsDeskScanRow {
                desktop_virtual_address: *desktop,
                file_offset: physical_to_file.get(physical).copied(),
                physical_address: *physical,
                window_station,
                session_id,
                desktop_name,
                process_name: owner.map(|process| process.image_name.clone()),
                pid: owner.map(|process| process.pid),
            });
        }
        if truncated {
            break;
        }
    }
    rows.sort_unstable_by_key(|row| {
        (
            row.session_id,
            row.window_station.to_ascii_lowercase(),
            row.desktop_name.to_ascii_lowercase(),
        )
    });
    Ok(WindowsDeskScanResult {
        extractor: "windows-deskscan",
        status: "incomplete",
        selected_layout: processes.selected_layout,
        gui_symbol_source: Some(gui_symbol_source),
        rows,
        pool_scan_status: if pool.truncated { "incomplete" } else { "complete" },
        pool_candidates: pool.accepted_candidates,
        mapped_candidates: aliases.len(),
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks: vec![
            "Desk-tagged pool allocations were placed bottom-up using the matching tagDESKTOP size".into(),
            "mapped desktop candidates were checked for named object headers, valid parent window stations, and bounded session IDs".into(),
        ],
        limitations: deskscan_limitations(),
    })
}

fn read_gui_object_name(image: &MemoryImage, dtb: u64, body: u64) -> Option<String> {
    let header = body.checked_sub(WIN7_OBJECT_HEADER_BODY)?;
    let info_mask = read_virtual_range_windows_x86_64(
        image,
        dtb,
        header.saturating_add(WIN7_OBJECT_HEADER_INFO_MASK),
        1,
    )
    .ok()?
    .first()
    .copied()?;
    read_object_name(image, dtb, header, info_mask).filter(|name| name.len() <= 256)
}

fn deskscan_limitations() -> Vec<&'static str> {
    vec![
        "Currently supports Windows 7 SP1 x64 with an identity-matched win32k PDB containing desktop, thread-info, and process-info layouts.",
        "Only GUI objects mapped in the System process address space are covered; other sessions and image comparison remain pending.",
        "Pool-tag matches may be stale or freed. Process attribution checks only the first PtiList entry and leaves unknown owners unset.",
    ]
}

fn resolve_station_layout(
    image: &MemoryImage,
) -> Result<Option<(String, WindowsPdbNamedTypeLayout)>> {
    for basename in ["win32k.pdb", "win32kbase.pdb", "win32kfull.pdb"] {
        let Some(path) = resolve_windows_pdb_named(image, basename)? else {
            continue;
        };
        let layouts = read_windows_pdb_type_layouts(&path, &["tagWINDOWSTATION"])?;
        if let Some(layout) = layouts.get("tagWINDOWSTATION") {
            return Ok(Some((path.display().to_string(), layout.clone())));
        }
    }
    Ok(None)
}

fn read_u32_at(image: &MemoryImage, dtb: u64, address: u64) -> Option<u32> {
    let bytes = read_virtual_range_windows_x86_64(image, dtb, address, 4).ok()?;
    Some(u32::from_le_bytes(bytes.as_slice().try_into().ok()?))
}

fn read_u64_at(image: &MemoryImage, dtb: u64, address: u64) -> Option<u64> {
    let bytes = read_virtual_range_windows_x86_64(image, dtb, address, 8).ok()?;
    Some(u64::from_le_bytes(bytes.as_slice().try_into().ok()?))
}

fn align_up(value: u64, alignment: u64) -> u64 {
    value.div_ceil(alignment) * alignment
}

fn partial_result(
    selected_layout: Option<&'static str>,
    gui_symbol_source: String,
    pool: WindowsPoolScanResult,
    stations: Vec<WindowsWindowStation>,
    max_results: usize,
    diagnostics: Vec<String>,
) -> WindowsWindowStationsResult {
    WindowsWindowStationsResult {
        extractor: "windows-windowstations",
        status: "incomplete",
        selected_layout,
        gui_symbol_source: Some(gui_symbol_source),
        stations,
        pool_scan_status: if pool.truncated {
            "incomplete"
        } else {
            pool.status
        },
        pool_candidates: pool.accepted_candidates,
        mapped_candidates: 0,
        result_limit: max_results,
        truncated: pool.truncated,
        diagnostics,
        completed_checks: Vec::new(),
        limitations: vec![
            "Currently supports Windows 7 SP1 x64 with an identity-matched win32k PDB that exposes tagWINDOWSTATION.",
            "Only objects mapped in the System process address space are inspected; GUI stations in other sessions are not enumerated.",
            "Pool-tag matches and object-header names are candidate evidence; freed or smeared objects can remain, and Volatility image comparison is pending.",
        ],
    }
}

fn blocked_result(
    selected_layout: Option<&'static str>,
    max_results: usize,
    diagnostic: &str,
) -> WindowsWindowStationsResult {
    WindowsWindowStationsResult {
        extractor: "windows-windowstations",
        status: "blocked",
        selected_layout,
        gui_symbol_source: None,
        stations: Vec::new(),
        pool_scan_status: "not_scanned",
        pool_candidates: 0,
        mapped_candidates: 0,
        result_limit: max_results,
        truncated: false,
        diagnostics: vec![diagnostic.to_string()],
        completed_checks: Vec::new(),
        limitations: vec![
            "Currently supports Windows 7 SP1 x64 with an identity-matched win32k PDB that exposes tagWINDOWSTATION.",
            "Only objects mapped in the System process address space are inspected; GUI stations in other sessions are not enumerated.",
            "Pool-tag matches and object-header names are candidate evidence; freed or smeared objects can remain, and Volatility image comparison is pending.",
        ],
    }
}

fn blocked_desktops_result(
    selected_layout: Option<&'static str>,
    max_results: usize,
    diagnostic: &str,
) -> WindowsDesktopsResult {
    WindowsDesktopsResult {
        extractor: "windows-desktops",
        status: "blocked",
        selected_layout,
        gui_symbol_source: None,
        rows: Vec::new(),
        station_status: "not_scanned",
        desktop_lists_status: "not_scanned",
        unattributed_threads: 0,
        result_limit: max_results,
        truncated: false,
        diagnostics: vec![diagnostic.to_string()],
        completed_checks: Vec::new(),
        limitations: vec![
            "Currently supports Windows 7 SP1 x64 with an identity-matched win32k PDB containing desktop, thread-info, and process-info layouts.",
            "Only GUI objects mapped in the System process address space are covered; other sessions, pool-only desktop recovery, and image comparison remain pending.",
            "Process attribution is limited to EPROCESS objects recovered by MAE; stale GUI links may be omitted or remain ambiguous.",
        ],
    }
}

fn blocked_deskscan_result(
    selected_layout: Option<&'static str>,
    max_results: usize,
    diagnostic: &str,
) -> WindowsDeskScanResult {
    WindowsDeskScanResult {
        extractor: "windows-deskscan",
        status: "blocked",
        selected_layout,
        gui_symbol_source: None,
        rows: Vec::new(),
        pool_scan_status: "not_scanned",
        pool_candidates: 0,
        mapped_candidates: 0,
        result_limit: max_results,
        truncated: false,
        diagnostics: vec![diagnostic.to_string()],
        completed_checks: Vec::new(),
        limitations: deskscan_limitations(),
    }
}
