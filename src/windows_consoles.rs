use anyhow::Result;
use memchr::memmem;
use serde::Serialize;
use std::collections::HashSet;

use crate::image::MemoryImage;
use crate::windows_handles::{WindowsHandle, extract_windows_handles};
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
const HISTORY_SIZE: &[u8; 2] = &[50, 0];
const MAX_CONSOLES: usize = 10_000;
const MAX_SCREENS: usize = 16;
const MAX_SCREEN_WIDTH: usize = 512;
const MAX_SCREEN_HEIGHT: usize = 1000;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct WindowsConsoleCommand {
    pub index: usize,
    pub virtual_address: u64,
    pub command: String,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct WindowsConsoleHistory {
    pub virtual_address: u64,
    pub application: String,
    pub flags: String,
    pub command_count: i16,
    pub last_added: i16,
    pub last_displayed: i16,
    pub first_command: i16,
    pub command_count_max: i16,
    pub process_handle: u64,
    pub commands: Vec<WindowsConsoleCommand>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct WindowsConsoleScreen {
    pub virtual_address: u64,
    pub file_offset: Option<u64>,
    pub width: usize,
    pub height: usize,
    pub rows: Vec<String>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct WindowsConsoleAttachedProcess {
    pub handle_value: u64,
    pub pid: Option<u64>,
    pub process_name: Option<String>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct WindowsConsole {
    pub process_name: String,
    pub pid: u64,
    pub virtual_address: u64,
    pub file_offset: Option<u64>,
    pub command_history_size: u16,
    pub history_buffer_count: u16,
    pub history_buffer_max: u16,
    pub original_title: Option<String>,
    pub title: Option<String>,
    pub attached_process_list_status: &'static str,
    pub attached_processes: Vec<WindowsConsoleAttachedProcess>,
    pub histories: Vec<WindowsConsoleHistory>,
    pub screens: Vec<WindowsConsoleScreen>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsConsoleResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub page_frame_source: &'static str,
    pub consoles: Vec<WindowsConsole>,
    pub scanned_markers: usize,
    pub candidate_consoles: usize,
    pub rejected_candidates: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Copy)]
struct Layout {
    paging_mode: Option<WindowsX86PagingMode>,
    width: usize,
    command_history_size: usize,
    history_buffer_count: usize,
    history_buffer_max: usize,
    history_list: usize,
    current_screen: usize,
    screen_buffer: usize,
    original_title: usize,
    title: usize,
    history_list_entry: usize,
    history_flags: usize,
    history_app: usize,
    history_count: usize,
    history_last_added: usize,
    history_last_displayed: usize,
    history_first: usize,
    history_max: usize,
    history_handle: usize,
    history_bucket: usize,
    screen_x: usize,
    screen_y: usize,
    screen_rows: usize,
    screen_next: usize,
    screen_console: Option<usize>,
    row_size: usize,
    process_list: usize,
    process_handle: usize,
}

const WIN7_LAYOUT: Layout = Layout {
    paging_mode: None,
    width: 8,
    command_history_size: 0x16c,
    history_buffer_count: 0x168,
    history_buffer_max: 0x16a,
    history_list: 0x148,
    current_screen: 0xe0,
    screen_buffer: 0xe8,
    original_title: 0x170,
    title: 0x178,
    history_list_entry: 0,
    history_flags: 0x10,
    history_app: 0x18,
    history_count: 0x20,
    history_last_added: 0x22,
    history_last_displayed: 0x24,
    history_first: 0x26,
    history_max: 0x28,
    history_handle: 0x30,
    history_bucket: 0x48,
    screen_x: 8,
    screen_y: 10,
    screen_rows: 0x48,
    screen_next: 0x128,
    screen_console: None,
    row_size: 0x28,
    process_list: 0x28,
    process_handle: 0x10,
};

const XP_LAYOUT: Layout = Layout {
    paging_mode: None,
    width: 4,
    command_history_size: 0x11c,
    history_buffer_count: 0x118,
    history_buffer_max: 0x11a,
    history_list: 0x108,
    current_screen: 0xb0,
    screen_buffer: 0xb4,
    original_title: 0x124,
    title: 0x128,
    history_list_entry: 4,
    history_flags: 0,
    history_app: 0x0c,
    history_count: 0x10,
    history_last_added: 0x12,
    history_last_displayed: 0x14,
    history_first: 0x16,
    history_max: 0x18,
    history_handle: 0x1c,
    history_bucket: 0x28,
    screen_x: 0x24,
    screen_y: 0x26,
    screen_rows: 0x58,
    screen_next: 0xf8,
    screen_console: Some(0),
    row_size: 0x1c,
    process_list: 0x100,
    process_handle: 0x08,
};

#[derive(Clone, Copy)]
struct Marker {
    mapping_address: u64,
}

pub fn scan_windows_consoles(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsConsoleResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    extract_windows_consoles(image, &processes, max_results)
}

pub fn extract_windows_consoles(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    max_results: usize,
) -> Result<WindowsConsoleResult> {
    let owner_name = if processes.selected_layout == Some(WIN7) {
        "conhost.exe"
    } else {
        "csrss.exe"
    };
    let mut handles = Vec::new();
    for owner in processes.processes.iter().filter(|process| {
        process.image_name.eq_ignore_ascii_case(owner_name) && process.directory_table_base != 0
    }) {
        handles
            .extend(extract_windows_handles(image, processes, Some(owner.pid), 100_000)?.handles);
    }
    extract_windows_consoles_with_handles(image, processes, &handles, max_results)
}

pub fn extract_windows_consoles_with_handles(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    handles: &[WindowsHandle],
    max_results: usize,
) -> Result<WindowsConsoleResult> {
    let max_results = max_results.clamp(1, MAX_CONSOLES);
    let (layout_name, mut layout, owner_name) = match processes.selected_layout {
        Some(WIN7) => (WIN7, WIN7_LAYOUT, "conhost.exe"),
        Some(XP) => (XP, XP_LAYOUT, "csrss.exe"),
        other => {
            return Ok(empty_result(
                image,
                other,
                max_results,
                "Console layouts support Windows 7 SP1 x64 and XP SP3 x86.",
            ));
        }
    };
    if layout_name == XP {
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
        layout.paging_mode = match detect_xp_paging_mode(image, system_dtb) {
            Ok(mode) => Some(mode),
            Err(_) => {
                return Ok(empty_result(
                    image,
                    Some(layout_name),
                    max_results,
                    "XP KPCR did not validate uniquely under PAE or non-PAE page tables.",
                ));
            }
        };
    }
    let owners = processes
        .processes
        .iter()
        .filter(|process| {
            process.image_name.eq_ignore_ascii_case(owner_name) && process.directory_table_base != 0
        })
        .collect::<Vec<_>>();
    if owners.is_empty() {
        return Ok(empty_result(
            image,
            Some(layout_name),
            max_results,
            "Console server process was not recovered with a usable page table.",
        ));
    }

    let mut scanned_markers = 0usize;
    let mut markers = Vec::new();
    image.scan_image_chunks_while(0x2000, |physical, file, owned_len, bytes| {
        for offset in memmem::find_iter(bytes, HISTORY_SIZE) {
            if offset >= owned_len || offset < layout.command_history_size {
                continue;
            }
            scanned_markers = scanned_markers.saturating_add(1);
            let object_offset = offset - layout.command_history_size;
            let file_offset = file + object_offset as u64;
            markers.push(Marker {
                mapping_address: physical
                    .map(|start| start + object_offset as u64)
                    .unwrap_or(file_offset),
            });
        }
        Ok(true)
    })?;
    let addresses = markers
        .iter()
        .map(|marker| marker.mapping_address)
        .collect::<Vec<_>>();

    let mut consoles = Vec::new();
    let mut visited = HashSet::new();
    let mut rejected = 0usize;
    let mut truncated = false;
    for owner in owners {
        let mappings = if layout_name == WIN7 {
            map_user_physical_addresses_x86_64(image, owner.directory_table_base, &addresses)?
        } else {
            match layout.paging_mode {
                Some(WindowsX86PagingMode::Pae) => map_user_physical_addresses_x86_pae(
                    image,
                    owner.directory_table_base,
                    &addresses,
                )?,
                Some(WindowsX86PagingMode::NonPae) => map_user_physical_addresses_x86_non_pae(
                    image,
                    owner.directory_table_base,
                    &addresses,
                )?,
                None => continue,
            }
        };
        for marker in &markers {
            for alias in mappings.get(&marker.mapping_address).into_iter().flatten() {
                if !visited.insert((owner.pid, *alias)) {
                    continue;
                }
                let Some(console) = parse_console(
                    image,
                    processes,
                    handles,
                    owner,
                    layout_name,
                    layout,
                    *alias,
                ) else {
                    rejected = rejected.saturating_add(1);
                    continue;
                };
                if consoles.len() >= max_results {
                    truncated = true;
                    break;
                }
                consoles.push(console);
            }
            if truncated {
                break;
            }
        }
        if truncated {
            break;
        }
    }
    consoles.sort_by_key(|console| (console.pid, console.virtual_address));
    let status = if truncated || processes.status != "found" || processes.truncated {
        "incomplete"
    } else if consoles.is_empty() {
        "not_found"
    } else {
        "found"
    };
    Ok(WindowsConsoleResult {
        extractor: "windows_consoles",
        status,
        selected_layout: Some(layout_name),
        page_frame_source: image.page_frame_source(),
        consoles,
        scanned_markers,
        candidate_consoles: visited.len(),
        rejected_candidates: rejected,
        result_limit: max_results,
        truncated,
        completed_checks: vec![
            "supported Windows process scan completed".to_string(),
            "console candidates were reverse-mapped through each console server page table"
                .to_string(),
            "history-buffer metadata and screen-buffer dimensions were validated".to_string(),
        ]
        .into_iter()
        .chain(
            layout
                .paging_mode
                .map(|mode| format!("validated XP paging mode: {}", paging_mode_name(mode))),
        )
        .collect(),
        limitations: vec![
            "Console layouts support Windows 7 SP1 x64 and XP SP3 x86 only.",
            "Attached process IDs resolve only when the console process handle matches a recovered process handle-table entry and EPROCESS candidate.",
            "Executable alias lists are not currently recovered; title strings can be absent when their pages are unavailable.",
            "Screen rows and linked histories must be resident and readable in the console server address space.",
            "XP flat VMware page-frame reads without snapshot metadata are a disclosed hypothesis; physical addresses remain unknown.",
        ],
    })
}

fn parse_console(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    handles: &[WindowsHandle],
    owner: &WindowsProcess,
    layout_name: &str,
    layout: Layout,
    address: u64,
) -> Option<WindowsConsole> {
    let bytes = read_virtual(
        image,
        owner.directory_table_base,
        address,
        layout.original_title + layout.width,
        layout_name,
        layout.paging_mode,
    )
    .ok()?;
    let history_buffer_count = get_u16(&bytes, layout.history_buffer_count)?;
    let history_buffer_max = get_u16(&bytes, layout.history_buffer_max)?;
    let command_history_size = get_u16(&bytes, layout.command_history_size)?;
    let current_screen = get_pointer(&bytes, layout.current_screen, layout.width)?;
    let screen_buffer = get_pointer(&bytes, layout.screen_buffer, layout.width)?;
    if command_history_size != 50
        || history_buffer_count == 0
        || history_buffer_count > 4
        || history_buffer_max != 4
        || !is_user_pointer(current_screen, layout_name)
        || !is_user_pointer(screen_buffer, layout_name)
    {
        return None;
    }
    let original_title =
        get_pointer(&bytes, layout.original_title, layout.width).and_then(|pointer| {
            read_string_pointer(
                image,
                owner.directory_table_base,
                pointer,
                layout_name,
                layout.paging_mode,
            )
        });
    let title = get_pointer(&bytes, layout.title, layout.width).and_then(|pointer| {
        read_string_pointer(
            image,
            owner.directory_table_base,
            pointer,
            layout_name,
            layout.paging_mode,
        )
    });
    let (attached_process_list_status, attached_processes) = read_attached_processes(
        image,
        processes,
        handles,
        owner,
        layout_name,
        layout,
        address,
    );
    if !validate_history_head(image, owner, layout_name, layout, address) {
        return None;
    }
    let histories = read_histories(image, owner, layout_name, layout, address)?;
    let screens = read_screens(
        image,
        owner,
        layout_name,
        layout,
        address,
        current_screen,
        screen_buffer,
    );
    if screens.is_empty() {
        return None;
    }
    let file_offset = translate(
        image,
        owner.directory_table_base,
        address,
        layout_name,
        layout.paging_mode,
    )
    .ok()
    .flatten()
    .and_then(|physical| image.page_frame_to_file_offset(physical));
    Some(WindowsConsole {
        process_name: owner.image_name.clone(),
        pid: owner.pid,
        virtual_address: address,
        file_offset,
        command_history_size,
        history_buffer_count,
        history_buffer_max,
        original_title,
        title,
        attached_process_list_status,
        attached_processes,
        histories,
        screens,
    })
}

fn read_attached_processes(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    handles: &[WindowsHandle],
    owner: &WindowsProcess,
    layout_name: &str,
    layout: Layout,
    console: u64,
) -> (&'static str, Vec<WindowsConsoleAttachedProcess>) {
    let head = console + layout.process_list as u64;
    let Ok(head_bytes) = read_virtual(
        image,
        owner.directory_table_base,
        head,
        layout.width * 2,
        layout_name,
        layout.paging_mode,
    ) else {
        return ("incomplete", Vec::new());
    };
    let Some(mut current) = get_pointer(&head_bytes, 0, layout.width) else {
        return ("incomplete", Vec::new());
    };
    let Some(last) = get_pointer(&head_bytes, layout.width, layout.width) else {
        return ("incomplete", Vec::new());
    };
    let mut previous = head;
    let mut seen = HashSet::new();
    let mut attached = Vec::new();
    while current != head && attached.len() < 64 {
        if !seen.insert(current) {
            return ("incomplete", attached);
        }
        let Ok(entry) = read_virtual(
            image,
            owner.directory_table_base,
            current,
            layout.width * 2,
            layout_name,
            layout.paging_mode,
        ) else {
            return ("incomplete", attached);
        };
        let Some(next) = get_pointer(&entry, 0, layout.width) else {
            return ("incomplete", attached);
        };
        let Some(back) = get_pointer(&entry, layout.width, layout.width) else {
            return ("incomplete", attached);
        };
        if back != previous || next == current {
            return ("incomplete", attached);
        }
        let process_handle = read_pointer(
            image,
            owner.directory_table_base,
            current + layout.process_handle as u64,
            4,
            layout_name,
            layout.paging_mode,
        );
        let Ok(process_handle) = process_handle else {
            return ("incomplete", attached);
        };
        let object = handles.iter().find(|handle| {
            handle.process_id == owner.pid
                && handle.handle_value == process_handle
                && handle.object_type.eq_ignore_ascii_case("Process")
        });
        let target = object.and_then(|handle| {
            processes.processes.iter().find(|process| {
                process.kernel_virtual_address == Some(handle.object_body_virtual_address)
            })
        });
        attached.push(WindowsConsoleAttachedProcess {
            handle_value: process_handle,
            pid: target.map(|process| process.pid),
            process_name: target.map(|process| process.image_name.clone()),
        });
        previous = current;
        current = next;
    }
    if current != head || last != previous {
        return ("incomplete", attached);
    }
    ("complete", attached)
}

fn validate_history_head(
    image: &MemoryImage,
    owner: &WindowsProcess,
    layout_name: &str,
    layout: Layout,
    console: u64,
) -> bool {
    let head = console + layout.history_list as u64;
    let Ok(bytes) = read_virtual(
        image,
        owner.directory_table_base,
        head,
        layout.width * 2,
        layout_name,
        layout.paging_mode,
    ) else {
        return false;
    };
    let Some(first) = get_pointer(&bytes, 0, layout.width) else {
        return false;
    };
    let Some(last) = get_pointer(&bytes, layout.width, layout.width) else {
        return false;
    };
    if first == head || last == head {
        return false;
    }
    let Some(history) = first.checked_sub(layout.history_list_entry as u64) else {
        return false;
    };
    let Ok(entry) = read_virtual(
        image,
        owner.directory_table_base,
        history + layout.history_list_entry as u64,
        layout.width * 2,
        layout_name,
        layout.paging_mode,
    ) else {
        return false;
    };
    get_pointer(&entry, layout.width, layout.width) == Some(head)
        && (0..=50).contains(
            &get_i16_from_virtual(
                image,
                owner.directory_table_base,
                history + layout.history_max as u64,
                layout_name,
                layout.paging_mode,
            )
            .unwrap_or(-1),
        )
}

fn read_histories(
    image: &MemoryImage,
    owner: &WindowsProcess,
    layout_name: &str,
    layout: Layout,
    console: u64,
) -> Option<Vec<WindowsConsoleHistory>> {
    let head = console.checked_add(layout.history_list as u64)?;
    let mut current = read_pointer(
        image,
        owner.directory_table_base,
        head,
        layout.width,
        layout_name,
        layout.paging_mode,
    )
    .ok()?;
    let mut previous = head;
    let mut seen = HashSet::new();
    let mut histories = Vec::new();
    while current != head && histories.len() < 4 {
        if !seen.insert(current) {
            return None;
        }
        let history_address = current.checked_sub(layout.history_list_entry as u64)?;
        let entry = read_virtual(
            image,
            owner.directory_table_base,
            current,
            layout.width * 2,
            layout_name,
            layout.paging_mode,
        )
        .ok()?;
        let next = get_pointer(&entry, 0, layout.width)?;
        let back = get_pointer(&entry, layout.width, layout.width)?;
        if back != previous || next == current {
            return None;
        }
        let metadata = read_virtual(
            image,
            owner.directory_table_base,
            history_address,
            layout.history_bucket,
            layout_name,
            layout.paging_mode,
        )
        .ok()?;
        let count = get_i16(&metadata, layout.history_count)?;
        let last_added = get_i16(&metadata, layout.history_last_added)?;
        let last_displayed = get_i16(&metadata, layout.history_last_displayed)?;
        let first_command = get_i16(&metadata, layout.history_first)?;
        let count_max = get_i16(&metadata, layout.history_max)?;
        let process_handle = get_pointer(&metadata, layout.history_handle, layout.width)?;
        if !(0..=50).contains(&count)
            || !(-1..=50).contains(&last_added)
            || !(-1..=50).contains(&last_displayed)
            || !(0..=50).contains(&first_command)
            || count_max != 50
        {
            return None;
        }
        let app_pointer = get_pointer(&metadata, layout.history_app, layout.width)?;
        let application = read_string(
            image,
            owner.directory_table_base,
            app_pointer,
            layout_name,
            layout.paging_mode,
            512,
        )
        .ok()?;
        let flags_value = get_pointer(&metadata, layout.history_flags, 4).unwrap_or(0);
        let flags = [(1, "Allocated"), (2, "Reset")]
            .iter()
            .filter_map(|(mask, name)| (flags_value & mask != 0).then_some(*name))
            .collect::<Vec<_>>()
            .join(", ");
        let mut commands = Vec::new();
        for index in 0..count as usize {
            let slot = history_address
                .checked_add(layout.history_bucket as u64)?
                .checked_add((index * layout.width) as u64)?;
            let command_pointer = read_pointer(
                image,
                owner.directory_table_base,
                slot,
                layout.width,
                layout_name,
                layout.paging_mode,
            )
            .ok()?;
            if command_pointer == 0 || !is_user_pointer(command_pointer, layout_name) {
                continue;
            }
            if let Some(command) = read_command(
                image,
                owner.directory_table_base,
                command_pointer,
                layout_name,
                layout.paging_mode,
            ) {
                commands.push(WindowsConsoleCommand {
                    index,
                    virtual_address: command_pointer,
                    command,
                });
            }
        }
        histories.push(WindowsConsoleHistory {
            virtual_address: history_address,
            application,
            flags,
            command_count: count,
            last_added,
            last_displayed,
            first_command,
            command_count_max: count_max,
            process_handle,
            commands,
        });
        previous = current;
        current = next;
    }
    if current != head || histories.is_empty() {
        return None;
    }
    Some(histories)
}

fn read_screens(
    image: &MemoryImage,
    owner: &WindowsProcess,
    layout_name: &str,
    layout: Layout,
    console: u64,
    current: u64,
    buffer: u64,
) -> Vec<WindowsConsoleScreen> {
    let mut screens = Vec::new();
    let mut seen = HashSet::new();
    for first in [current, buffer] {
        let mut address = first;
        for _ in 0..MAX_SCREENS {
            if address == 0 || !seen.insert(address) {
                break;
            }
            let Some(screen) = read_screen(image, owner, layout_name, layout, console, address)
            else {
                break;
            };
            let Ok(next) = read_pointer(
                image,
                owner.directory_table_base,
                address + layout.screen_next as u64,
                layout.width,
                layout_name,
                layout.paging_mode,
            ) else {
                break;
            };
            screens.push(screen);
            address = next;
        }
    }
    screens
}

fn read_screen(
    image: &MemoryImage,
    owner: &WindowsProcess,
    layout_name: &str,
    layout: Layout,
    console: u64,
    address: u64,
) -> Option<WindowsConsoleScreen> {
    let size = layout.screen_rows + layout.width;
    let bytes = read_virtual(
        image,
        owner.directory_table_base,
        address,
        size,
        layout_name,
        layout.paging_mode,
    )
    .ok()?;
    if layout
        .screen_console
        .is_some_and(|offset| get_pointer(&bytes, offset, layout.width) != Some(console))
    {
        return None;
    }
    let width = get_i16(&bytes, layout.screen_x)?;
    let height = get_i16(&bytes, layout.screen_y)?;
    if width <= 0
        || height <= 0
        || width as usize > MAX_SCREEN_WIDTH
        || height as usize > MAX_SCREEN_HEIGHT
    {
        return None;
    }
    let rows_pointer = get_pointer(&bytes, layout.screen_rows, layout.width)?;
    if !is_user_pointer(rows_pointer, layout_name) {
        return None;
    }
    let mut rows = Vec::with_capacity(height as usize);
    for index in 0..height as usize {
        let row_address = rows_pointer.checked_add((index * layout.row_size) as u64)?;
        // The profile's _ROW.Chars string is 256 bytes (128 UTF-16 units).
        let chars_pointer = read_pointer(
            image,
            owner.directory_table_base,
            row_address + 8,
            layout.width,
            layout_name,
            layout.paging_mode,
        )
        .ok()?;
        let raw = read_virtual(
            image,
            owner.directory_table_base,
            chars_pointer,
            256,
            layout_name,
            layout.paging_mode,
        )
        .ok()?;
        let mut row = decode_utf16_terminated(&raw);
        row.truncate(width as usize);
        if row.len() < width as usize {
            row.extend(std::iter::repeat_n(' ', width as usize - row.len()));
        }
        rows.push(row);
    }
    while rows.last().is_some_and(|row| row.trim().is_empty()) {
        rows.pop();
    }
    let file_offset = translate(
        image,
        owner.directory_table_base,
        address,
        layout_name,
        layout.paging_mode,
    )
    .ok()
    .flatten()
    .and_then(|physical| image.page_frame_to_file_offset(physical));
    Some(WindowsConsoleScreen {
        virtual_address: address,
        file_offset,
        width: width as usize,
        height: height as usize,
        rows,
    })
}

fn read_command(
    image: &MemoryImage,
    dtb: u64,
    address: u64,
    layout: &str,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Option<String> {
    let length = get_u16(
        &read_virtual(image, dtb, address, 2, layout, paging_mode).ok()?,
        0,
    )? as usize;
    if length == 0 || !length.is_multiple_of(2) {
        return None;
    }
    let raw = read_virtual(
        image,
        dtb,
        address.checked_add(2)?,
        length.min(2048),
        layout,
        paging_mode,
    )
    .ok()?;
    let command = decode_utf16_terminated(&raw);
    (!command.is_empty()).then_some(command)
}

fn read_string_pointer(
    image: &MemoryImage,
    dtb: u64,
    address: u64,
    layout: &str,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Option<String> {
    if address == 0 || !is_user_pointer(address, layout) {
        return None;
    }
    read_string(image, dtb, address, layout, paging_mode, 512).ok()
}

fn read_string(
    image: &MemoryImage,
    dtb: u64,
    address: u64,
    layout: &str,
    paging_mode: Option<WindowsX86PagingMode>,
    limit: usize,
) -> Result<String> {
    let bytes = read_virtual(image, dtb, address, limit, layout, paging_mode)?;
    Ok(decode_utf16_terminated(&bytes))
}

fn decode_utf16_terminated(bytes: &[u8]) -> String {
    let end = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .position(|word| *word == [0, 0])
        .unwrap_or(bytes.len() / 2)
        * 2;
    String::from_utf16_lossy(
        &bytes[..end]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|word| u16::from_le_bytes(*word))
            .collect::<Vec<_>>(),
    )
}

fn read_virtual(
    image: &MemoryImage,
    dtb: u64,
    address: u64,
    length: usize,
    layout: &str,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<Vec<u8>> {
    if layout == WIN7 {
        crate::x86_paging::read_virtual_range_windows_x86_64(image, dtb, address, length)
    } else {
        read_xp_range(
            image,
            dtb,
            paging_mode.ok_or_else(|| anyhow::anyhow!("XP paging mode was not validated"))?,
            address,
            length,
        )
    }
}

fn read_pointer(
    image: &MemoryImage,
    dtb: u64,
    address: u64,
    width: usize,
    layout: &str,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<u64> {
    let bytes = read_virtual(image, dtb, address, width, layout, paging_mode)?;
    get_pointer(&bytes, 0, width).ok_or_else(|| anyhow::anyhow!("short pointer"))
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

fn is_user_pointer(pointer: u64, layout: &str) -> bool {
    if layout == WIN7 {
        (0x1_0000..0x0000_8000_0000_0000).contains(&pointer)
    } else {
        (0x1_0000..0x8000_0000).contains(&pointer)
    }
}

fn paging_mode_name(mode: WindowsX86PagingMode) -> &'static str {
    match mode {
        WindowsX86PagingMode::Pae => "PAE",
        WindowsX86PagingMode::NonPae => "non-PAE",
    }
}

fn get_pointer(bytes: &[u8], offset: usize, width: usize) -> Option<u64> {
    if width == 8 {
        get_u64(bytes, offset)
    } else {
        get_u32(bytes, offset).map(u64::from)
    }
}
fn get_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(offset..offset + 2)?.try_into().ok()?,
    ))
}
fn get_i16(bytes: &[u8], offset: usize) -> Option<i16> {
    Some(i16::from_le_bytes(
        bytes.get(offset..offset + 2)?.try_into().ok()?,
    ))
}
fn get_i16_from_virtual(
    image: &MemoryImage,
    dtb: u64,
    address: u64,
    layout: &str,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<i16> {
    get_i16(
        &read_virtual(image, dtb, address, 2, layout, paging_mode)?,
        0,
    )
    .ok_or_else(|| anyhow::anyhow!("short i16"))
}
fn get_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}
fn get_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset + 8)?.try_into().ok()?,
    ))
}

fn empty_result(
    image: &MemoryImage,
    selected_layout: Option<&'static str>,
    result_limit: usize,
    limitation: &'static str,
) -> WindowsConsoleResult {
    WindowsConsoleResult {
        extractor: "windows_consoles",
        status: "blocked",
        selected_layout,
        page_frame_source: image.page_frame_source(),
        consoles: Vec::new(),
        scanned_markers: 0,
        candidate_consoles: 0,
        rejected_candidates: 0,
        result_limit,
        truncated: false,
        completed_checks: vec!["Windows build context scan completed".into()],
        limitations: vec![limitation],
    }
}
