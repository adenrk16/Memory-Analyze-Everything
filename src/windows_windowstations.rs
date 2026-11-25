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
use crate::x86_paging::{map_kernel_physical_addresses_x86_64, read_virtual_range_windows_x86_64};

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
    if station_layout.size == 0
        || station_layout.size > 0x1000
        || next_offset
            .checked_add(8)
            .is_none_or(|end| end > station_layout.size)
        || session_offset
            .checked_add(4)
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
            stations.push(WindowsWindowStation {
                virtual_address: *virtual_address,
                file_offset: physical_to_file.get(physical).copied(),
                physical_address: *physical,
                name,
                session_id,
                next_station,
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
