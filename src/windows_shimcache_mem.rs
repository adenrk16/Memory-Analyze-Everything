use anyhow::{Context, Result};
use serde::Serialize;
use std::path::PathBuf;

use crate::image::MemoryImage;
use crate::windows_kernel_modules::extract_windows_kernel_modules;
use crate::windows_processes::{WindowsProcessResult, scan_windows_processes};
use crate::windows_symbols::{read_windows_pdb_type_layouts, resolve_windows_kernel_pdb};
use crate::windows_threads::format_filetime;
use crate::x86_paging::read_virtual_range_x86_64;

const AMD64_PDB_LAYOUT: &str = "PDB-derived AMD64 EPROCESS";
const MAX_SHIMCACHE_ROWS: usize = 100_000;
const MAX_IMAGE_SECTIONS: usize = 96;
const MAX_SECTION_BYTES: u32 = 64 * 1024 * 1024;
const MAX_PATH_BYTES: usize = 32 * 1024;
const RTL_AVL_TABLE_SIZE: usize = 0x68;
const SHIM_CACHE_ENTRY_SIZE: usize = 0x30;
const SHIM_CACHE_ENTRY_DETAIL_SIZE: usize = 0x20;
const SHIM_CACHE_HANDLE_SIZE: usize = 0x10;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct WindowsShimcacheMemoryEntry {
    pub path: Option<String>,
    pub last_modified_filetime: Option<u64>,
    pub last_modified: Option<String>,
    pub record_virtual_address: u64,
    pub status: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsShimcacheMemoryScan {
    pub extractor: &'static str,
    pub status: &'static str,
    pub entries: Vec<WindowsShimcacheMemoryEntry>,
    pub table_entry_count: Option<usize>,
    pub rows_traversed: usize,
    pub list_status: &'static str,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

pub fn scan_windows_shimcache_mem(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsShimcacheMemoryScan> {
    let processes = scan_windows_processes(image, 100_000)?;
    scan_windows_shimcache_memory(image, &processes, max_results)
}

#[derive(Clone, Copy)]
struct Section {
    start: u64,
    size: usize,
}

#[derive(Clone, Copy)]
struct Candidate {
    head: u64,
    table_count: usize,
}

#[derive(Clone, Copy)]
struct EresourceLayout {
    size: usize,
    list_offset: usize,
    shared_waiters_offset: usize,
    shared_waiter_count_offset: usize,
    semaphore_size: usize,
}

#[derive(Clone, Copy)]
struct UnicodeStringLayout {
    length_offset: usize,
    maximum_length_offset: usize,
    buffer_offset: usize,
}

pub fn scan_windows_shimcache_memory(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    max_results: usize,
) -> Result<WindowsShimcacheMemoryScan> {
    let max_results = max_results.clamp(1, MAX_SHIMCACHE_ROWS);
    if processes.selected_layout != Some(AMD64_PDB_LAYOUT)
        || !image
            .windows_crash_dump_info()
            .is_some_and(|dump| dump.minor_version == 26100)
    {
        return Ok(empty_scan(
            max_results,
            "blocked",
            "Shimcache memory parsing is gated to the validated Windows 11 build 26100 AMD64 path.",
        ));
    }
    let Some(dump) = image.windows_crash_dump_info() else {
        return Ok(empty_scan(
            max_results,
            "blocked",
            "Windows crash dump metadata is unavailable.",
        ));
    };
    let pdb_path = if let Some(symbol_source) = &processes.symbol_source {
        PathBuf::from(symbol_source)
    } else if let Some(path) = resolve_windows_kernel_pdb(image)? {
        path
    } else {
        return Ok(empty_scan(
            max_results,
            "blocked",
            "The image's matching kernel PDB could not be resolved.",
        ));
    };
    let type_layouts = read_windows_pdb_type_layouts(
        &pdb_path,
        &["_ERESOURCE", "_UNICODE_STRING", "_KSEMAPHORE"],
    )?;
    let Some(resource_layout) = type_layouts.get("_ERESOURCE") else {
        return Ok(empty_scan(
            max_results,
            "blocked",
            "The matching kernel PDB has no complete _ERESOURCE layout.",
        ));
    };
    let Some(unicode_layout) = type_layouts.get("_UNICODE_STRING") else {
        return Ok(empty_scan(
            max_results,
            "blocked",
            "The matching kernel PDB has no complete _UNICODE_STRING layout.",
        ));
    };
    let Some(semaphore_layout) = type_layouts.get("_KSEMAPHORE") else {
        return Ok(empty_scan(
            max_results,
            "blocked",
            "The matching kernel PDB has no complete _KSEMAPHORE layout.",
        ));
    };
    let required_member = |layout: &crate::windows_symbols::WindowsPdbNamedTypeLayout,
                           name: &str| {
        layout.members.get(name).copied()
    };
    let (Some(resource_list), Some(shared_waiters), Some(shared_waiter_count)) = (
        required_member(resource_layout, "SystemResourcesList"),
        required_member(resource_layout, "SharedWaiters"),
        required_member(resource_layout, "NumberOfSharedWaiters"),
    ) else {
        return Ok(empty_scan(
            max_results,
            "blocked",
            "The matching kernel PDB omits required _ERESOURCE members.",
        ));
    };
    let (Some(string_length), Some(string_maximum_length), Some(string_buffer)) = (
        required_member(unicode_layout, "Length"),
        required_member(unicode_layout, "MaximumLength"),
        required_member(unicode_layout, "Buffer"),
    ) else {
        return Ok(empty_scan(
            max_results,
            "blocked",
            "The matching kernel PDB omits required _UNICODE_STRING members.",
        ));
    };
    if resource_layout.size > 0x1000 || unicode_layout.size > 0x100 {
        return Ok(empty_scan(
            max_results,
            "blocked",
            "The PDB structure sizes exceed the Shimcache parser bounds.",
        ));
    }
    let resource_layout = EresourceLayout {
        size: resource_layout.size as usize,
        list_offset: resource_list as usize,
        shared_waiters_offset: shared_waiters as usize,
        shared_waiter_count_offset: shared_waiter_count as usize,
        semaphore_size: semaphore_layout.size as usize,
    };
    let unicode_layout = UnicodeStringLayout {
        length_offset: string_length as usize,
        maximum_length_offset: string_maximum_length as usize,
        buffer_offset: string_buffer as usize,
    };

    let module_result = extract_windows_kernel_modules(image, processes, 16_384)?;
    let Some(module) = module_result.modules.iter().find(|module| {
        module.active_list_member
            && module
                .base_name
                .as_deref()
                .is_some_and(|name| name.eq_ignore_ascii_case("ahcache.sys"))
    }) else {
        return Ok(empty_scan(
            max_results,
            "incomplete",
            "ahcache.sys was not recovered from the validated loaded-module list.",
        ));
    };
    let sections = read_pe_sections(
        image,
        dump.directory_table_base,
        module.dll_base,
        module.size_of_image,
    )?;
    let (Some(data_section), Some(page_section)) = (sections.get(".data"), sections.get("PAGE"))
    else {
        return Ok(empty_scan(
            max_results,
            "incomplete",
            "ahcache.sys .data or PAGE section was unavailable.",
        ));
    };
    let data = read_virtual_range_x86_64(
        image,
        dump.directory_table_base,
        data_section.start,
        data_section.size,
    )
    .context("cannot read ahcache.sys .data section")?;

    let mut valid_candidates = Vec::new();
    let mut offset = 0usize;
    while offset.checked_add(8).is_some_and(|end| end <= data.len()) {
        let variable_address = data_section.start + offset as u64;
        let handle = read_u64(&data, offset).unwrap_or(0);
        if is_kernel_pointer(handle)
            && let Some(candidate) = validate_handle(
                image,
                dump.directory_table_base,
                handle,
                resource_layout,
                page_section,
            )?
        {
            valid_candidates.push((variable_address, candidate));
            if valid_candidates.len() == 2 {
                break;
            }
        }
        offset += 8;
    }
    if valid_candidates.len() < 2 {
        return Ok(WindowsShimcacheMemoryScan {
            extractor: "windows_shimcachemem",
            status: "incomplete",
            entries: Vec::new(),
            table_entry_count: None,
            rows_traversed: 0,
            list_status: "unresolved",
            truncated: false,
            completed_checks: vec![format!(
                "scanned ahcache.sys .data at 0x{:x} for Shimcache handles; validated {} of 2 required handles",
                data_section.start,
                valid_candidates.len()
            )],
            limitations: limitations(),
        });
    }

    // Volatility selects the second valid cache handle on Windows 8.1 and later.
    let (_, selected) = valid_candidates[1];
    let mut entries = Vec::new();
    let mut current = read_pointer(image, dump.directory_table_base, selected.head)?;
    let mut previous = selected.head;
    let mut visited = std::collections::HashSet::new();
    let mut closed = false;
    let mut diagnostic = String::new();
    while current != selected.head {
        if entries.len() >= MAX_SHIMCACHE_ROWS {
            diagnostic = "Shimcache list exceeded the 100,000-row traversal bound".into();
            break;
        }
        if !visited.insert(current) || !is_kernel_pointer(current) || current & 7 != 0 {
            diagnostic = format!("Shimcache list repeated or invalid link 0x{current:x}");
            break;
        }
        let links = read_virtual_range_x86_64(image, dump.directory_table_base, current, 16)?;
        let next = read_u64(&links, 0).unwrap_or(0);
        let previous_link = read_u64(&links, 8).unwrap_or(0);
        if previous_link != previous || !is_kernel_pointer(next) || next & 7 != 0 {
            diagnostic =
                format!("Shimcache entry at 0x{current:x} has invalid reciprocal list links");
            break;
        }
        let next_links = read_virtual_range_x86_64(image, dump.directory_table_base, next, 16)?;
        if read_u64(&next_links, 8) != Some(current) {
            diagnostic = format!("Shimcache forward link at 0x{current:x} does not link back");
            break;
        }
        let entry = decode_entry(image, dump.directory_table_base, current, unicode_layout)?;
        if entries.len() < max_results {
            entries.push(entry);
        }
        previous = current;
        current = next;
    }
    if current == selected.head {
        let head = read_virtual_range_x86_64(image, dump.directory_table_base, selected.head, 16)?;
        closed = read_u64(&head, 8) == Some(previous);
        if !closed {
            diagnostic = "Shimcache list tail does not link back to its sentinel".into();
        }
    }
    let rows_traversed = visited.len();
    let truncated = rows_traversed > max_results;
    let table_count_matches = rows_traversed == selected.table_count;
    if closed && !table_count_matches {
        diagnostic = format!(
            "closed list row count {rows_traversed} differs from RTL_AVL_TABLE.NumberGenericTableElements {}",
            selected.table_count
        );
    }
    let status = if closed
        && table_count_matches
        && !truncated
        && entries.iter().all(|entry| entry.status == "decoded")
    {
        "found"
    } else {
        "incomplete"
    };
    let list_status = if closed { "complete" } else { "partial" };
    let mut completed_checks = vec![
        format!(
            "verified matching kernel PDB layout for _ERESOURCE and _UNICODE_STRING from {}",
            pdb_path.display()
        ),
        format!(
            "located active ahcache.sys at 0x{:x}; parsed its PE sections and validated two cache handles",
            module.dll_base
        ),
        format!(
            "selected the second Windows 8.1+ cache handle and traversed {rows_traversed} AVL-list entries; closure={list_status}"
        ),
    ];
    if !diagnostic.is_empty() {
        completed_checks.push(diagnostic);
    }
    Ok(WindowsShimcacheMemoryScan {
        extractor: "windows_shimcachemem",
        status,
        entries,
        table_entry_count: Some(selected.table_count),
        rows_traversed,
        list_status,
        truncated,
        completed_checks,
        limitations: limitations(),
    })
}

fn validate_handle(
    image: &MemoryImage,
    dtb: u64,
    handle: u64,
    resource_layout: EresourceLayout,
    page_section: &Section,
) -> Result<Option<Candidate>> {
    let handle_bytes = match read_virtual_range_x86_64(image, dtb, handle, SHIM_CACHE_HANDLE_SIZE) {
        Ok(bytes) => bytes,
        Err(_) => return Ok(None),
    };
    let resource = read_u64(&handle_bytes, 0).unwrap_or(0);
    let table = read_u64(&handle_bytes, 8).unwrap_or(0);
    if !is_kernel_pointer(resource) || !is_kernel_pointer(table) || table & 7 != 0 {
        return Ok(None);
    }
    let resource_bytes = match read_virtual_range_x86_64(image, dtb, resource, resource_layout.size)
    {
        Ok(bytes) => bytes,
        Err(_) => return Ok(None),
    };
    let list = resource
        .checked_add(resource_layout.list_offset as u64)
        .unwrap_or(0);
    let flink = read_u64(&resource_bytes, resource_layout.list_offset).unwrap_or(0);
    let blink = read_u64(&resource_bytes, resource_layout.list_offset + 8).unwrap_or(0);
    if !is_kernel_pointer(flink)
        || !is_kernel_pointer(blink)
        || read_u64(
            &read_virtual_range_x86_64(image, dtb, flink, 16).unwrap_or_default(),
            8,
        ) != Some(list)
        || read_u64(
            &read_virtual_range_x86_64(image, dtb, blink, 16).unwrap_or_default(),
            0,
        ) != Some(list)
        || read_u32(&resource_bytes, resource_layout.shared_waiter_count_offset).unwrap_or(u32::MAX)
            != 0
    {
        return Ok(None);
    }
    let shared_waiters =
        read_u64(&resource_bytes, resource_layout.shared_waiters_offset).unwrap_or(0);
    if shared_waiters != 0
        && (!is_kernel_pointer(shared_waiters)
            || read_virtual_range_x86_64(
                image,
                dtb,
                shared_waiters,
                resource_layout.semaphore_size,
            )
            .is_err())
    {
        return Ok(None);
    }

    let table_bytes = match read_virtual_range_x86_64(image, dtb, table, RTL_AVL_TABLE_SIZE) {
        Ok(bytes) => bytes,
        Err(_) => return Ok(None),
    };
    if read_u64(&table_bytes, 0) != Some(table) {
        return Ok(None);
    }
    let compare = read_u64(&table_bytes, 0x48).unwrap_or(0);
    let allocate = read_u64(&table_bytes, 0x50).unwrap_or(0);
    let free = read_u64(&table_bytes, 0x58).unwrap_or(0);
    if [compare, allocate, free]
        .iter()
        .any(|address| !contains(page_section, *address))
        || compare == allocate
        || compare == free
        || allocate == free
    {
        return Ok(None);
    }
    let table_count = read_u32(&table_bytes, 0x2c).unwrap_or(u32::MAX) as usize;
    if table_count > MAX_SHIMCACHE_ROWS {
        return Ok(None);
    }
    let head = table.checked_add(RTL_AVL_TABLE_SIZE as u64).unwrap_or(0);
    if !is_kernel_pointer(head) || head & 7 != 0 {
        return Ok(None);
    }
    let head_links = match read_virtual_range_x86_64(image, dtb, head, 16) {
        Ok(bytes) => bytes,
        Err(_) => return Ok(None),
    };
    let first = read_u64(&head_links, 0).unwrap_or(0);
    let last = read_u64(&head_links, 8).unwrap_or(0);
    if !is_kernel_pointer(first) || !is_kernel_pointer(last) || first == head || last == head {
        return Ok(None);
    }
    let first_links = match read_virtual_range_x86_64(image, dtb, first, 16) {
        Ok(bytes) => bytes,
        Err(_) => return Ok(None),
    };
    let last_links = match read_virtual_range_x86_64(image, dtb, last, 16) {
        Ok(bytes) => bytes,
        Err(_) => return Ok(None),
    };
    if read_u64(&first_links, 8) != Some(head) || read_u64(&last_links, 0) != Some(head) {
        return Ok(None);
    }
    Ok(Some(Candidate { head, table_count }))
}

fn decode_entry(
    image: &MemoryImage,
    dtb: u64,
    entry: u64,
    unicode_layout: UnicodeStringLayout,
) -> Result<WindowsShimcacheMemoryEntry> {
    let bytes = read_virtual_range_x86_64(image, dtb, entry, SHIM_CACHE_ENTRY_SIZE)?;
    let detail = read_u64(&bytes, 0x28).unwrap_or(0);
    let mut path = None;
    let length = read_u16(&bytes, 0x18 + unicode_layout.length_offset).unwrap_or(0) as usize;
    let maximum_length =
        read_u16(&bytes, 0x18 + unicode_layout.maximum_length_offset).unwrap_or(0) as usize;
    let buffer = read_u64(&bytes, 0x18 + unicode_layout.buffer_offset).unwrap_or(0);
    if length > 0
        && length <= maximum_length
        && length <= MAX_PATH_BYTES
        && length.is_multiple_of(2)
        && is_kernel_pointer(buffer)
        && let Ok(raw) = read_virtual_range_x86_64(image, dtb, buffer, length)
    {
        let units = (0..raw.len())
            .step_by(2)
            .filter_map(|offset| read_u16(&raw, offset))
            .collect::<Vec<_>>();
        let decoded = String::from_utf16_lossy(&units);
        if !decoded.is_empty() && !decoded.contains('\0') {
            path = Some(decoded);
        }
    }
    let mut last_modified_filetime = None;
    let mut last_modified = None;
    if is_kernel_pointer(detail)
        && let Ok(detail_bytes) =
            read_virtual_range_x86_64(image, dtb, detail, SHIM_CACHE_ENTRY_DETAIL_SIZE)
        && let Some(filetime) = read_u64(&detail_bytes, 8)
    {
        let formatted = format_filetime(filetime);
        if !formatted.is_empty() && filetime / 10_000_000 > 11_644_473_600 {
            last_modified_filetime = Some(filetime);
            last_modified = Some(formatted);
        }
    }
    let status = if path.is_some() && last_modified.is_some() {
        "decoded"
    } else {
        "partial"
    };
    Ok(WindowsShimcacheMemoryEntry {
        path,
        last_modified_filetime,
        last_modified,
        record_virtual_address: entry,
        status,
    })
}

fn read_pe_sections(
    image: &MemoryImage,
    dtb: u64,
    base: u64,
    size_of_image: u32,
) -> Result<std::collections::HashMap<String, Section>> {
    let dos = read_virtual_range_x86_64(image, dtb, base, 0x40)?;
    anyhow::ensure!(&dos[..2] == b"MZ", "ahcache.sys has no DOS signature");
    let pe_offset = read_u32(&dos, 0x3c).context("missing ahcache.sys e_lfanew")? as u64;
    anyhow::ensure!(pe_offset <= 0x1000, "ahcache.sys e_lfanew exceeds bounds");
    let pe = base
        .checked_add(pe_offset)
        .context("ahcache.sys PE address overflow")?;
    let headers = read_virtual_range_x86_64(image, dtb, pe, 24)?;
    anyhow::ensure!(
        &headers[..4] == b"PE\0\0",
        "ahcache.sys has no PE signature"
    );
    anyhow::ensure!(
        read_u16(&headers, 4) == Some(0x8664),
        "ahcache.sys is not AMD64"
    );
    let section_count = read_u16(&headers, 6).unwrap_or(0) as usize;
    let optional_size = read_u16(&headers, 20).unwrap_or(0) as usize;
    anyhow::ensure!(
        section_count > 0 && section_count <= MAX_IMAGE_SECTIONS,
        "invalid ahcache.sys section count"
    );
    anyhow::ensure!(
        (0x70..=0x400).contains(&optional_size),
        "invalid ahcache.sys optional header size"
    );
    let table = pe
        .checked_add(24 + optional_size as u64)
        .context("ahcache.sys section table overflow")?;
    let table_bytes = read_virtual_range_x86_64(image, dtb, table, section_count * 40)?;
    let mut sections = std::collections::HashMap::new();
    for offset in (0..table_bytes.len()).step_by(40) {
        let section = &table_bytes[offset..offset + 40];
        let end = section[..8].iter().position(|byte| *byte == 0).unwrap_or(8);
        let name = String::from_utf8_lossy(&section[..end]).to_string();
        let virtual_size = read_u32(section, 8).unwrap_or(0);
        let rva = read_u32(section, 12).unwrap_or(u32::MAX);
        if virtual_size == 0
            || virtual_size > MAX_SECTION_BYTES
            || rva >= size_of_image
            || rva
                .checked_add(virtual_size)
                .is_none_or(|end| end > size_of_image)
        {
            continue;
        }
        let start = base
            .checked_add(u64::from(rva))
            .context("section virtual address overflow")?;
        sections.insert(
            name,
            Section {
                start,
                size: virtual_size as usize,
            },
        );
    }
    Ok(sections)
}

fn read_pointer(image: &MemoryImage, dtb: u64, address: u64) -> Result<u64> {
    let bytes = read_virtual_range_x86_64(image, dtb, address, 8)?;
    Ok(read_u64(&bytes, 0).unwrap_or(0))
}

fn contains(section: &Section, address: u64) -> bool {
    address >= section.start && address < section.start.saturating_add(section.size as u64)
}

fn is_kernel_pointer(value: u64) -> bool {
    (0xffff_8000_0000_0000..=0xffff_ffff_ffff_ffff).contains(&value)
}

fn empty_scan(
    max_results: usize,
    status: &'static str,
    diagnostic: &'static str,
) -> WindowsShimcacheMemoryScan {
    let _ = max_results;
    WindowsShimcacheMemoryScan {
        extractor: "windows_shimcachemem",
        status,
        entries: Vec::new(),
        table_entry_count: None,
        rows_traversed: 0,
        list_status: "unresolved",
        truncated: false,
        completed_checks: vec![diagnostic.into()],
        limitations: limitations(),
    }
}

fn limitations() -> Vec<&'static str> {
    vec![
        "Memory-based Shimcache is currently gated to the PDB-derived Windows 11 build 26100 ahcache.sys layout.",
        "Shimcache compatibility records do not by themselves prove successful execution.",
        "The memory list reports only entries reachable from the selected active AVL cache handle; stale and unlinked records are outside this traversal.",
    ]
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?,
    ))
}
