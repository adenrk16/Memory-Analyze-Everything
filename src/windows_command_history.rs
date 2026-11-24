use anyhow::Result;
use memchr::memmem;
use serde::Serialize;
use std::collections::HashSet;

use crate::image::MemoryImage;
use crate::windows_processes::{WindowsProcess, WindowsProcessResult, scan_windows_processes};
use crate::windows_x86_paging::{
    WindowsX86PagingMode, detect_xp_paging_mode, read_xp_range, translate_xp_address,
};
use crate::x86_paging::{
    map_user_physical_addresses_x86_64, map_user_physical_addresses_x86_non_pae,
    map_user_physical_addresses_x86_pae, translate_windows_x86_64,
};

const WIN7: &str = "Windows 6.1.7601 x64";
const XP: &str = "Windows XP SP3 x86";
const MARKER: &[u8] = &[50, 0];
const MAX_HISTORIES: usize = 100_000;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct WindowsCommandHistoryCommand {
    pub index: usize,
    pub virtual_address: u64,
    pub file_offset: Option<u64>,
    pub command: String,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct WindowsCommandHistory {
    pub process_name: String,
    pub pid: u64,
    pub virtual_address: u64,
    pub file_offset: Option<u64>,
    pub application: String,
    pub flags: String,
    pub command_count: u16,
    pub last_added: i16,
    pub last_displayed: i16,
    pub first_command: u16,
    pub command_count_max: u16,
    pub process_handle: u64,
    pub commands: Vec<WindowsCommandHistoryCommand>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsCommandHistoryResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub page_frame_source: &'static str,
    pub histories: Vec<WindowsCommandHistory>,
    pub scanned_markers: usize,
    pub candidate_histories: usize,
    pub rejected_candidates: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Copy)]
struct Layout {
    width: usize,
    count: usize,
    last_added: usize,
    last_displayed: usize,
    first: usize,
    max: usize,
    handle: usize,
    popup: usize,
    bucket: usize,
    app: usize,
    flags: usize,
}

const WIN7_LAYOUT: Layout = Layout {
    width: 8,
    count: 0x20,
    last_added: 0x22,
    last_displayed: 0x24,
    first: 0x26,
    max: 0x28,
    handle: 0x30,
    popup: 0x38,
    bucket: 0x48,
    app: 0x18,
    flags: 0x10,
};
const XP_LAYOUT: Layout = Layout {
    width: 4,
    count: 0x10,
    last_added: 0x12,
    last_displayed: 0x14,
    first: 0x16,
    max: 0x18,
    handle: 0x1c,
    popup: 0x20,
    bucket: 0x28,
    app: 0x0c,
    flags: 0x08,
};

#[derive(Clone, Copy)]
struct Marker {
    mapping_address: u64,
}

pub fn scan_windows_command_history(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsCommandHistoryResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    extract_windows_command_history(image, &processes, max_results)
}

pub fn extract_windows_command_history(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    max_results: usize,
) -> Result<WindowsCommandHistoryResult> {
    let max_results = max_results.clamp(1, MAX_HISTORIES);
    let (layout_name, layout, process_name) = match processes.selected_layout {
        Some(WIN7) => (WIN7, WIN7_LAYOUT, "conhost.exe"),
        Some(XP) => (XP, XP_LAYOUT, "csrss.exe"),
        other => {
            return Ok(empty_result(
                image,
                other,
                max_results,
                "Command-history scanning supports Windows 7 SP1 x64 and XP SP3 x86.",
            ));
        }
    };
    let paging_mode = if layout_name == XP {
        let Some(system_dtb) = processes
            .processes
            .iter()
            .find(|process| process.pid == 4)
            .map(|process| process.directory_table_base)
            .filter(|dtb| *dtb != 0)
        else {
            return Ok(empty_result(
                image,
                Some(layout_name),
                max_results,
                "System process directory-table base is unavailable for XP paging-mode validation.",
            ));
        };
        match detect_xp_paging_mode(image, system_dtb) {
            Ok(mode) => Some(mode),
            Err(_) => {
                return Ok(empty_result(
                    image,
                    Some(layout_name),
                    max_results,
                    "XP KPCR did not validate uniquely under PAE or non-PAE page tables.",
                ));
            }
        }
    } else {
        None
    };
    let owner_processes = processes
        .processes
        .iter()
        .filter(|p| p.image_name.eq_ignore_ascii_case(process_name) && p.directory_table_base != 0)
        .collect::<Vec<_>>();
    if owner_processes.is_empty() {
        return Ok(empty_result(
            image,
            Some(layout_name),
            max_results,
            "Command-history owner process was not recovered.",
        ));
    }

    let mut scanned_markers = 0usize;
    let mut markers = Vec::new();
    image.scan_image_chunks_while(0x2000, |physical, file, owned_len, bytes| {
        for offset in memmem::find_iter(bytes, MARKER) {
            if offset >= owned_len || offset < layout.max {
                continue;
            }
            scanned_markers = scanned_markers.saturating_add(1);
            let object_offset = offset - layout.max;
            let file_offset = file + object_offset as u64;
            markers.push(Marker {
                mapping_address: physical
                    .map(|p| p + object_offset as u64)
                    .unwrap_or(file_offset),
            });
        }
        Ok(true)
    })?;
    let addresses = markers
        .iter()
        .map(|m| m.mapping_address)
        .collect::<Vec<_>>();
    let mut histories = Vec::new();
    let mut visited = HashSet::new();
    let mut rejected = 0usize;
    let mut truncated = false;
    for process in owner_processes {
        let mappings = if layout_name == WIN7 {
            map_user_physical_addresses_x86_64(image, process.directory_table_base, &addresses)?
        } else {
            match paging_mode.ok_or_else(|| anyhow::anyhow!("XP paging mode was not validated"))? {
                WindowsX86PagingMode::Pae => map_user_physical_addresses_x86_pae(
                    image,
                    process.directory_table_base,
                    &addresses,
                )?,
                WindowsX86PagingMode::NonPae => map_user_physical_addresses_x86_non_pae(
                    image,
                    process.directory_table_base,
                    &addresses,
                )?,
            }
        };
        for marker in &markers {
            for alias in mappings.get(&marker.mapping_address).into_iter().flatten() {
                if !visited.insert((process.pid, *alias)) {
                    continue;
                }
                let Some(history) =
                    parse_history(image, process, layout_name, layout, paging_mode, *alias)
                else {
                    rejected += 1;
                    continue;
                };
                if histories.len() >= max_results {
                    truncated = true;
                    break;
                }
                histories.push(history);
            }
            if truncated {
                break;
            }
        }
        if truncated {
            break;
        }
    }
    histories.sort_by_key(|h| (h.pid, h.virtual_address));
    let status = if truncated || processes.status != "found" || processes.truncated {
        "incomplete"
    } else if histories.is_empty() {
        "not_found"
    } else {
        "found"
    };
    Ok(WindowsCommandHistoryResult {
        extractor: "windows_command_history",
        status,
        selected_layout: Some(layout_name),
        page_frame_source: image.page_frame_source(),
        histories,
        scanned_markers,
        candidate_histories: visited.len(),
        rejected_candidates: rejected,
        result_limit: max_results,
        truncated,
        completed_checks: {
            let mut checks = vec![
                "supported Windows process scan completed".into(),
                "command-history markers were reverse-mapped through the console process page tables".into(),
                "history popup links and command buffers were validated".into(),
            ];
            if let Some(mode) = paging_mode {
                checks.push(format!(
                    "validated XP paging mode: {}",
                    if mode == WindowsX86PagingMode::Pae {
                        "PAE"
                    } else {
                        "non-PAE"
                    }
                ));
            }
            checks
        },
        limitations: vec![
            "Command-history layouts support Windows 7 SP1 x64 and XP SP3 x86 only.",
            "Only resident command-history structures in the recovered console process address space can be read; history buffers may contain stale command slots.",
            "XP flat VMware page-frame reads without snapshot metadata are a disclosed hypothesis; physical addresses remain unknown.",
        ],
    })
}

fn parse_history(
    image: &MemoryImage,
    process: &WindowsProcess,
    layout_name: &str,
    l: Layout,
    paging_mode: Option<WindowsX86PagingMode>,
    address: u64,
) -> Option<WindowsCommandHistory> {
    let b = read_virtual(
        image,
        process.directory_table_base,
        address,
        l.bucket + 8,
        layout_name,
        paging_mode,
    )
    .ok()?;
    if get_u16(&b, l.max)? != 50 {
        return None;
    }
    let count = get_u16(&b, l.count)?;
    let last_added = get_i16(&b, l.last_added)?;
    let last_displayed = get_i16(&b, l.last_displayed)?;
    let first_command = get_u16(&b, l.first)?;
    let handle = get_ptr(&b, l.handle, l.width)?;
    let popup_flink = get_ptr(&b, l.popup, l.width)?;
    let popup_blink = read_ptr(
        image,
        process.directory_table_base,
        popup_flink.checked_add(l.width as u64)?,
        l.width,
        layout_name,
        paging_mode,
    )
    .ok()?;
    if count > 50
        || !(-1..=50).contains(&last_added)
        || !(-1..=50).contains(&last_displayed)
        || first_command >= 50
        || (first_command != 0 && first_command != (last_added + 1) as u16)
        || !(1..=0xffff).contains(&handle)
        || popup_blink != address + l.popup as u64
    {
        return None;
    }
    let app_ptr = get_ptr(&b, l.app, l.width)?;
    let application = read_utf16(
        image,
        process.directory_table_base,
        app_ptr,
        512,
        layout_name,
        paging_mode,
    )
    .ok()?;
    if application.is_empty() || application.chars().any(char::is_control) {
        return None;
    }
    let mut commands = Vec::new();
    for index in 0..50usize {
        let slot = address
            .checked_add(l.bucket as u64)?
            .checked_add((index * l.width) as u64)?;
        let command_ptr = read_ptr(
            image,
            process.directory_table_base,
            slot,
            l.width,
            layout_name,
            paging_mode,
        )
        .ok()?;
        if command_ptr == 0 {
            continue;
        }
        let length = read_virtual(
            image,
            process.directory_table_base,
            command_ptr,
            2,
            layout_name,
            paging_mode,
        )
        .ok()
        .and_then(|v| get_u16(&v, 0))
        .unwrap_or(0) as usize;
        if length == 0 || !length.is_multiple_of(2) {
            continue;
        }
        // Volatility's cmdscan also decodes stale bucket entries. Their
        // length field can be corrupt, so bound reads and stop at NUL.
        let read_len = length.min(2048);
        let raw = read_virtual(
            image,
            process.directory_table_base,
            command_ptr + 2,
            read_len,
            layout_name,
            paging_mode,
        )
        .ok()?;
        let raw_end = raw
            .as_chunks::<2>()
            .0
            .iter()
            .position(|word| *word == [0, 0])
            .unwrap_or(raw.len() / 2)
            * 2;
        let words = raw[..raw_end]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|w| u16::from_le_bytes(*w))
            .collect::<Vec<_>>();
        let command = String::from_utf16_lossy(&words);
        if command.is_empty() {
            continue;
        }
        let file_offset = translate(
            image,
            process.directory_table_base,
            command_ptr,
            layout_name,
            paging_mode,
        )
        .ok()
        .flatten()
        .and_then(|p| image.page_frame_to_file_offset(p));
        commands.push(WindowsCommandHistoryCommand {
            index,
            virtual_address: command_ptr,
            file_offset,
            command,
        });
    }
    let flags = get_ptr(&b, l.flags, 4).unwrap_or(0);
    let flag_names = [(1, "Allocated"), (2, "Reset")]
        .iter()
        .filter_map(|(mask, name)| (flags & mask != 0).then_some(*name))
        .collect::<Vec<_>>()
        .join(", ");
    let file_offset = translate(
        image,
        process.directory_table_base,
        address,
        layout_name,
        paging_mode,
    )
    .ok()
    .flatten()
    .and_then(|p| image.page_frame_to_file_offset(p));
    Some(WindowsCommandHistory {
        process_name: process.image_name.clone(),
        pid: process.pid,
        virtual_address: address,
        file_offset,
        application,
        flags: flag_names,
        command_count: count,
        last_added,
        last_displayed,
        first_command,
        command_count_max: 50,
        process_handle: handle,
        commands,
    })
}

fn read_utf16(
    image: &MemoryImage,
    dtb: u64,
    address: u64,
    max_bytes: usize,
    layout: &str,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<String> {
    let bytes = read_virtual(image, dtb, address, max_bytes, layout, paging_mode)?;
    let end = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .position(|w| *w == [0, 0])
        .unwrap_or(bytes.len() / 2)
        * 2;
    let words = bytes[..end]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|w| u16::from_le_bytes(*w))
        .collect::<Vec<_>>();
    Ok(String::from_utf16_lossy(&words))
}
fn read_ptr(
    image: &MemoryImage,
    dtb: u64,
    address: u64,
    width: usize,
    layout: &str,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<u64> {
    let b = read_virtual(image, dtb, address, width, layout, paging_mode)?;
    get_ptr(&b, 0, width).ok_or_else(|| anyhow::anyhow!("short pointer"))
}
fn read_virtual(
    image: &MemoryImage,
    dtb: u64,
    address: u64,
    len: usize,
    layout: &str,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<Vec<u8>> {
    if layout == WIN7 {
        crate::x86_paging::read_virtual_range_windows_x86_64(image, dtb, address, len)
    } else {
        read_xp_range(
            image,
            dtb,
            paging_mode.ok_or_else(|| anyhow::anyhow!("XP paging mode was not validated"))?,
            address,
            len,
        )
    }
}
fn translate(
    image: &MemoryImage,
    dtb: u64,
    address: u64,
    layout: &str,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<Option<u64>> {
    if layout == WIN7 {
        translate_windows_x86_64(image, dtb, address)
    } else {
        translate_xp_address(
            image,
            dtb,
            paging_mode.ok_or_else(|| anyhow::anyhow!("XP paging mode was not validated"))?,
            address,
        )
    }
}
fn get_ptr(b: &[u8], o: usize, w: usize) -> Option<u64> {
    if w == 8 {
        get_u64(b, o)
    } else {
        get_u32(b, o).map(u64::from)
    }
}
fn get_u16(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}
fn get_i16(b: &[u8], o: usize) -> Option<i16> {
    Some(i16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}
fn get_u32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}
fn get_u64(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?))
}
fn empty_result(
    image: &MemoryImage,
    selected_layout: Option<&'static str>,
    result_limit: usize,
    limitation: &'static str,
) -> WindowsCommandHistoryResult {
    WindowsCommandHistoryResult {
        extractor: "windows_command_history",
        status: "blocked",
        selected_layout,
        page_frame_source: image.page_frame_source(),
        histories: Vec::new(),
        scanned_markers: 0,
        candidate_histories: 0,
        rejected_candidates: 0,
        result_limit,
        truncated: false,
        completed_checks: vec!["Windows build context scan completed".into()],
        limitations: vec![limitation],
    }
}
