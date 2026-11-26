use anyhow::Result;
use memchr::memmem;
use serde::Serialize;
use std::collections::HashSet;
use std::path::Path;

use crate::image::MemoryImage;
use crate::windows_processes::{
    WindowsProcessResult, scan_windows_processes, scan_windows_processes_with_pdb,
};
use crate::x86_paging::{read_virtual_range_x86_64, translate_x86_64};

const WINDOWS_7_X64: &str = "Windows 6.1.7601 x64";
const WINDOWS_XP_SP3_X86: &str = "Windows XP SP3 x86";
const THREAD_POOL_TAG: &[u8; 4] = b"Thr\xe5";
const MAX_THREADS: usize = 100_000;
const MAX_THREAD_ID: u64 = 1_000_000;
const MIN_POOL_ALLOCATION: usize = 0x278;
const WINDOWS_EPOCH_DELTA_SECONDS: u64 = 11_644_473_600;
const PLAUSIBLE_FILETIME_RANGE: std::ops::Range<u64> =
    116_444_736_000_000_000..2_650_467_743_999_999_990;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct WindowsThreadCandidate {
    /// Source-file offset of the ETHREAD body, matching Volatility's Offset(P).
    pub file_offset: u64,
    pub physical_address: Option<u64>,
    pub thread_virtual_address: Option<u64>,
    pub active_process_thread_list_member: Option<bool>,
    /// PID of the process list through which this ETHREAD was reached.
    pub process_list_process_id: Option<u64>,
    /// Whether the ETHREAD's Cid agrees with the process list that contains it.
    pub cid_matches_process_list: Option<bool>,
    pub thread_list_links_valid: Option<bool>,
    pub pool_header_file_offset: Option<u64>,
    pub pool_index: Option<u8>,
    pub pool_type: Option<u8>,
    pub pool_block_size: Option<u16>,
    pub process_id: u64,
    pub thread_id: u64,
    pub start_address: u64,
    pub win32_start_address: Option<u64>,
    pub create_time_encoded: u64,
    pub create_time_filetime: u64,
    pub create_time: String,
    pub exit_time_filetime: u64,
    pub exit_time: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsThreadResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub page_frame_source: &'static str,
    pub threads: Vec<WindowsThreadCandidate>,
    pub list_status: &'static str,
    pub process_lists: Vec<WindowsThreadProcessList>,
    pub scanned_pool_tags: usize,
    pub pool_candidates: usize,
    pub rejected_candidates: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsThreadProcessList {
    pub process_id: u64,
    pub process_image_name: String,
    pub status: &'static str,
    pub thread_count: usize,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Copy)]
struct ThreadLayout {
    pointer_width: usize,
    pool_header_size: usize,
    pool_alignment: usize,
    thread_size: usize,
    process_id_offset: usize,
    thread_id_offset: usize,
    start_address_offset: usize,
    create_time_offset: usize,
    exit_time_offset: usize,
    suspend_semaphore_offset: usize,
    keyed_wait_semaphore_offset: usize,
}

const WIN7_LAYOUT: ThreadLayout = ThreadLayout {
    pointer_width: 8,
    pool_header_size: 0x10,
    pool_alignment: 0x10,
    thread_size: 0x498,
    process_id_offset: 0x3b0,
    thread_id_offset: 0x3b8,
    start_address_offset: 0x388,
    create_time_offset: 0x360,
    exit_time_offset: 0x368,
    suspend_semaphore_offset: 0x2d8,
    keyed_wait_semaphore_offset: 0x3c0,
};

const XP_LAYOUT: ThreadLayout = ThreadLayout {
    pointer_width: 4,
    pool_header_size: 8,
    pool_alignment: 8,
    thread_size: 0x258,
    process_id_offset: 0x1ec,
    thread_id_offset: 0x1f0,
    start_address_offset: 0x224,
    create_time_offset: 0x1c0,
    exit_time_offset: 0x1c8,
    suspend_semaphore_offset: 0x19c,
    keyed_wait_semaphore_offset: 0x1f4,
};

pub fn scan_windows_threads(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsThreadResult> {
    scan_windows_threads_with_pdb(image, max_results, None)
}

pub fn scan_windows_threads_with_pdb(
    image: &MemoryImage,
    max_results: usize,
    pdb_path: Option<&Path>,
) -> Result<WindowsThreadResult> {
    let processes = if let Some(path) = pdb_path {
        scan_windows_processes_with_pdb(image, 100_000, path)?
    } else {
        scan_windows_processes(image, 100_000)?
    };
    extract_windows_threads(image, &processes, max_results)
}

pub fn extract_windows_threads(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    max_results: usize,
) -> Result<WindowsThreadResult> {
    let max_results = max_results.clamp(1, MAX_THREADS);
    if processes.selected_layout == Some("PDB-derived AMD64 EPROCESS") {
        return extract_pdb_threads(image, processes, max_results);
    }
    let (layout_name, layout) = match processes.selected_layout {
        Some(WINDOWS_7_X64) => (WINDOWS_7_X64, WIN7_LAYOUT),
        Some(WINDOWS_XP_SP3_X86) => (WINDOWS_XP_SP3_X86, XP_LAYOUT),
        selected_layout => {
            return Ok(incomplete_result(
                image,
                selected_layout,
                max_results,
                "Windows ETHREAD pool scanning supports Windows 7 SP1 x64 and XP SP3 x86.",
            ));
        }
    };
    let mut scanned_pool_tags = 0usize;
    let mut pool_candidates = 0usize;
    let mut rejected_candidates = 0usize;
    let mut truncated = false;
    let mut threads = Vec::new();
    let mut visited = HashSet::new();
    // A bottom-up ETHREAD may be near the end of the largest legal pool block.
    image.scan_image_chunks_while(0x2000, |physical_start, file_start, owned_len, bytes| {
        for tag_offset in memmem::find_iter(bytes, THREAD_POOL_TAG) {
            if tag_offset >= owned_len || tag_offset < 4 {
                continue;
            }
            scanned_pool_tags = scanned_pool_tags.saturating_add(1);
            let pool_header_offset = tag_offset - 4;
            let Some(header_end) = pool_header_offset.checked_add(layout.pool_header_size) else {
                rejected_candidates = rejected_candidates.saturating_add(1);
                continue;
            };
            let Some(header) = bytes.get(pool_header_offset..header_end) else {
                rejected_candidates = rejected_candidates.saturating_add(1);
                continue;
            };
            let (pool_index, block_size, pool_type) = parse_pool_header(header, layout_name);
            let allocation_size = usize::from(block_size).saturating_mul(layout.pool_alignment);
            if pool_index >= 5
                || block_size == 0
                || allocation_size < MIN_POOL_ALLOCATION
                || !pool_type_allowed(pool_type, layout_name)
            {
                rejected_candidates = rejected_candidates.saturating_add(1);
                continue;
            }
            pool_candidates = pool_candidates.saturating_add(1);
            let thread_size = align_up(layout.thread_size, layout.pool_alignment);
            let Some(thread_offset) = pool_header_offset
                .checked_add(allocation_size)
                .and_then(|end| end.checked_sub(thread_size))
            else {
                rejected_candidates = rejected_candidates.saturating_add(1);
                continue;
            };
            let Some(thread_end) = thread_offset.checked_add(layout.thread_size) else {
                rejected_candidates = rejected_candidates.saturating_add(1);
                continue;
            };
            let Some(thread) = bytes.get(thread_offset..thread_end) else {
                rejected_candidates = rejected_candidates.saturating_add(1);
                continue;
            };
            if !validate_thread(thread, layout) {
                rejected_candidates = rejected_candidates.saturating_add(1);
                continue;
            }
            let thread_file_offset = file_start + thread_offset as u64;
            if !visited.insert(thread_file_offset) {
                continue;
            }
            if threads.len() >= max_results {
                truncated = true;
                return Ok(false);
            }
            let Some(candidate) = parse_thread_candidate(
                thread,
                thread_file_offset,
                file_start + pool_header_offset as u64,
                physical_start.map(|start| start + thread_offset as u64),
                pool_index,
                pool_type,
                block_size,
                layout,
            ) else {
                rejected_candidates = rejected_candidates.saturating_add(1);
                continue;
            };
            threads.push(candidate);
        }
        Ok(true)
    })?;
    threads.sort_unstable_by_key(|thread| thread.file_offset);
    let status = if truncated {
        "incomplete"
    } else if threads.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    let recovered = threads.len();
    Ok(WindowsThreadResult {
        extractor: "windows_threads",
        status,
        selected_layout: Some(layout_name),
        page_frame_source: image.page_frame_source(),
        threads,
        list_status: "not_applicable",
        process_lists: Vec::new(),
        scanned_pool_tags,
        pool_candidates,
        rejected_candidates,
        result_limit: max_results,
        truncated,
        completed_checks: vec![
            format!("scanned mapped memory for the protected {THREAD_POOL_TAG:?} ETHREAD pool tag"),
            format!(
                "validated pool bounds and semaphore/start-address constraints using {layout_name}"
            ),
            format!(
                "pool tags scanned={scanned_pool_tags}; eligible allocations={pool_candidates}; threads recovered={recovered}"
            ),
        ],
        limitations: vec![
            "ETHREAD pool scanning supports Windows 7 SP1 x64 and XP SP3 x86 only; pool records can be stale or freed.",
            "Thread records are not cross-checked against their owning process thread list; a candidate does not prove a thread is currently running.",
            "XP flat VMware page-frame reads are a disclosed hypothesis when no snapshot map exists; physical addresses remain unknown in that case.",
        ],
    })
}

fn validate_thread(thread: &[u8], layout: ThreadLayout) -> bool {
    let (Some(pid), Some(start), Some(suspend), Some(keyed)) = (
        read_pointer(thread, layout.process_id_offset, layout.pointer_width),
        read_pointer(thread, layout.start_address_offset, layout.pointer_width),
        thread.get(layout.suspend_semaphore_offset..layout.suspend_semaphore_offset + 4),
        thread.get(layout.keyed_wait_semaphore_offset..layout.keyed_wait_semaphore_offset + 4),
    ) else {
        return false;
    };
    if pid != 0 && start == 0 {
        return false;
    }
    // Volatility rejects a semaphore only when both header fields differ from 5.
    let suspend_valid = suspend[0] == 5 || suspend[2] == 5;
    let keyed_valid = keyed[0] == 5 || keyed[2] == 5;
    suspend_valid && keyed_valid
}

#[allow(clippy::too_many_arguments)]
fn parse_thread_candidate(
    thread: &[u8],
    file_offset: u64,
    pool_header_file_offset: u64,
    physical_address: Option<u64>,
    pool_index: u8,
    pool_type: u8,
    pool_block_size: u16,
    layout: ThreadLayout,
) -> Option<WindowsThreadCandidate> {
    let process_id = read_pointer(thread, layout.process_id_offset, layout.pointer_width)?;
    let thread_id = read_pointer(thread, layout.thread_id_offset, layout.pointer_width)?;
    let start_address = read_pointer(thread, layout.start_address_offset, layout.pointer_width)?;
    let create_time_encoded = read_u64(thread, layout.create_time_offset)?;
    let create_time_filetime = if layout.pointer_width == 4 {
        create_time_encoded >> 3
    } else {
        create_time_encoded
    };
    let exit_time_filetime = read_u64(thread, layout.exit_time_offset)?;
    Some(WindowsThreadCandidate {
        file_offset,
        physical_address,
        thread_virtual_address: None,
        active_process_thread_list_member: None,
        process_list_process_id: None,
        cid_matches_process_list: None,
        thread_list_links_valid: None,
        pool_header_file_offset: Some(pool_header_file_offset),
        pool_index: Some(pool_index),
        pool_type: Some(pool_type),
        pool_block_size: Some(pool_block_size),
        process_id,
        thread_id,
        start_address,
        win32_start_address: None,
        create_time_encoded,
        create_time_filetime,
        create_time: format_filetime(create_time_filetime),
        exit_time_filetime,
        exit_time: format_filetime(exit_time_filetime),
    })
}

pub(crate) fn format_filetime(filetime: u64) -> String {
    if !PLAUSIBLE_FILETIME_RANGE.contains(&filetime) {
        return String::new();
    }
    let Some(unix_seconds) = filetime
        .checked_div(10_000_000)
        .and_then(|seconds| seconds.checked_sub(WINDOWS_EPOCH_DELTA_SECONDS))
    else {
        return String::new();
    };
    let days = unix_seconds / 86_400;
    let seconds_of_day = unix_seconds % 86_400;
    let (year, month, day) = civil_from_days(days as i64);
    let hour = seconds_of_day / 3600;
    let minute = seconds_of_day % 3600 / 60;
    let second = seconds_of_day % 60;
    let microseconds = filetime % 10_000_000 / 10;
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}.{microseconds:06} UTC")
}

fn civil_from_days(days_since_unix_epoch: i64) -> (i64, i64, i64) {
    let z = days_since_unix_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    };
    year += i64::from(month <= 2);
    (year, month, day)
}

fn parse_pool_header(bytes: &[u8], layout_name: &str) -> (u8, u16, u8) {
    if layout_name == WINDOWS_7_X64 {
        let word = read_u32(bytes, 0).unwrap_or(0);
        (
            ((word >> 8) & 0xff) as u8,
            ((word >> 16) & 0xff) as u16,
            (word >> 24) as u8,
        )
    } else {
        let first = read_u16(bytes, 0).unwrap_or(0);
        let second = read_u16(bytes, 2).unwrap_or(0);
        ((first >> 9) as u8, second & 0x1ff, (second >> 9) as u8)
    }
}

fn pool_type_allowed(pool_type: u8, layout_name: &str) -> bool {
    if layout_name == WINDOWS_7_X64 {
        pool_type == 0 || (pool_type > 0 && pool_type.is_multiple_of(2))
    } else {
        pool_type == 0 || pool_type % 2 == 1
    }
}

fn align_up(value: usize, alignment: usize) -> usize {
    value.saturating_add(alignment - 1) / alignment * alignment
}

fn read_pointer(bytes: &[u8], offset: usize, width: usize) -> Option<u64> {
    if width == 8 {
        read_u64(bytes, offset)
    } else {
        read_u32(bytes, offset).map(u64::from)
    }
}

fn incomplete_result(
    image: &MemoryImage,
    selected_layout: Option<&'static str>,
    result_limit: usize,
    diagnostic: &str,
) -> WindowsThreadResult {
    WindowsThreadResult {
        extractor: "windows_threads",
        status: "incomplete",
        selected_layout,
        page_frame_source: image.page_frame_source(),
        threads: Vec::new(),
        list_status: "incomplete",
        process_lists: Vec::new(),
        scanned_pool_tags: 0,
        pool_candidates: 0,
        rejected_candidates: 0,
        result_limit,
        truncated: false,
        completed_checks: vec![diagnostic.to_string()],
        limitations: vec![
            "PDB-derived process-list traversal requires a matching AMD64 kernel PDB; protected pool scanning covers Windows 7 SP1 x64 and XP SP3 x86.",
            "Pool records may be stale or freed and are not cross-checked against owning process thread lists.",
            "XP flat VMware page-frame reads are a disclosed hypothesis without snapshot metadata.",
        ],
    }
}

fn extract_pdb_threads(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    max_results: usize,
) -> Result<WindowsThreadResult> {
    let Some(layout) = processes.thread_layout.as_ref() else {
        return Ok(incomplete_result(
            image,
            processes.selected_layout,
            max_results,
            "the matching PDB does not provide a bounded _EPROCESS/_ETHREAD thread-list layout",
        ));
    };
    let Some(system) = processes.processes.iter().find(|process| process.pid == 4) else {
        return Ok(incomplete_result(
            image,
            processes.selected_layout,
            max_results,
            "the PDB-derived System process and directory table base were not recovered",
        ));
    };
    let to_usize = |value: Option<u64>| value.and_then(|v| usize::try_from(v).ok());
    let (
        Some(head_offset),
        Some(structure_size),
        Some(entry_offset),
        Some(cid_offset),
        Some(cid_process_offset),
        Some(cid_thread_offset),
        Some(start_offset),
        Some(create_offset),
        Some(exit_offset),
    ) = (
        to_usize(layout.eprocess_thread_list_head),
        usize::try_from(layout.structure_size).ok(),
        to_usize(layout.thread_list_entry),
        to_usize(layout.cid),
        to_usize(layout.cid_process),
        to_usize(layout.cid_thread),
        to_usize(layout.start_address),
        to_usize(layout.create_time),
        to_usize(layout.exit_time),
    )
    else {
        return Ok(incomplete_result(
            image,
            processes.selected_layout,
            max_results,
            "the matching PDB thread offsets are missing or outside the supported address width",
        ));
    };
    let win32_start_offset = to_usize(layout.win32_start_address);
    let fits = |offset: usize, length: usize| {
        offset
            .checked_add(length)
            .is_some_and(|end| end <= structure_size)
    };
    if structure_size == 0
        || structure_size > 0x4000
        || !fits(entry_offset, 16)
        || !fits(cid_offset + cid_process_offset, 8)
        || !fits(cid_offset + cid_thread_offset, 8)
        || !fits(start_offset, 8)
        || !fits(create_offset, 8)
        || !fits(exit_offset, 8)
        || win32_start_offset.is_some_and(|offset| !fits(offset, 8))
    {
        return Ok(incomplete_result(
            image,
            processes.selected_layout,
            max_results,
            "the matching PDB thread fields exceed the declared _ETHREAD bounds",
        ));
    }

    let mut threads = Vec::new();
    let mut process_lists = Vec::new();
    let mut truncated = false;
    for process in processes
        .processes
        .iter()
        .filter(|p| p.active_list_member == Some(true))
    {
        if threads.len() >= max_results {
            truncated = true;
            break;
        }
        let Some(process_va) = process.kernel_virtual_address else {
            process_lists.push(WindowsThreadProcessList {
                process_id: process.pid,
                process_image_name: process.image_name.clone(),
                status: "incomplete",
                thread_count: 0,
                diagnostic: Some("process kernel virtual address is unavailable".into()),
            });
            continue;
        };
        let Some(head) = process_va.checked_add(head_offset as u64) else {
            process_lists.push(WindowsThreadProcessList {
                process_id: process.pid,
                process_image_name: process.image_name.clone(),
                status: "incomplete",
                thread_count: 0,
                diagnostic: Some("thread-list head address overflowed".into()),
            });
            continue;
        };
        let mut process_threads = Vec::new();
        let mut diagnostic = None;
        let mut status = "complete";
        let head_bytes =
            match read_virtual_range_x86_64(image, system.directory_table_base, head, 16) {
                Ok(bytes) => bytes,
                Err(error) => {
                    status = "incomplete";
                    diagnostic = Some(format!("process thread-list head is unreadable: {error:#}"));
                    process_lists.push(WindowsThreadProcessList {
                        process_id: process.pid,
                        process_image_name: process.image_name.clone(),
                        status,
                        thread_count: 0,
                        diagnostic,
                    });
                    continue;
                }
            };
        let mut current = read_u64(&head_bytes, 0).unwrap_or(0);
        let head_previous = read_u64(&head_bytes, 8).unwrap_or(0);
        if !is_kernel_pointer(current) || !is_kernel_pointer(head_previous) || head & 7 != 0 {
            process_lists.push(WindowsThreadProcessList {
                process_id: process.pid,
                process_image_name: process.image_name.clone(),
                status: "incomplete",
                thread_count: 0,
                diagnostic: Some("process thread-list head links are invalid".into()),
            });
            continue;
        }
        let mut previous = head;
        let mut visited = HashSet::new();
        while current != head {
            if threads.len() + process_threads.len() >= max_results {
                truncated = true;
                status = "incomplete";
                diagnostic =
                    Some("thread result limit reached before closing all process lists".into());
                break;
            }
            if visited.len() >= max_results {
                truncated = true;
                status = "incomplete";
                diagnostic.get_or_insert_with(|| {
                    "thread-list traversal bound reached before closing the process list".into()
                });
                break;
            }
            if !is_kernel_pointer(current)
                || current & 7 != 0
                || !visited.insert(current)
                || current < entry_offset as u64
            {
                status = "incomplete";
                diagnostic = Some(format!(
                    "thread list repeated or contained invalid link 0x{current:x}"
                ));
                break;
            }
            let thread_va = current - entry_offset as u64;
            let bytes = match read_virtual_range_x86_64(
                image,
                system.directory_table_base,
                thread_va,
                structure_size,
            ) {
                Ok(bytes) => bytes,
                Err(error) => {
                    status = "incomplete";
                    diagnostic = Some(format!(
                        "ETHREAD at 0x{thread_va:x} is unreadable: {error:#}"
                    ));
                    break;
                }
            };
            let next = read_u64(&bytes, entry_offset).unwrap_or(0);
            let back = read_u64(&bytes, entry_offset + 8).unwrap_or(0);
            let back_matches = back == previous;
            let next_valid = is_kernel_pointer(next) && next & 7 == 0;
            if !back_matches || !next_valid {
                status = "incomplete";
                diagnostic.get_or_insert_with(|| {
                    format!("ETHREAD list links at 0x{thread_va:x} are inconsistent")
                });
            }
            let Some(pid) = read_u64(&bytes, cid_offset + cid_process_offset) else {
                status = "incomplete";
                diagnostic.get_or_insert_with(|| "ETHREAD process ID is unreadable".into());
                break;
            };
            let Some(tid) = read_u64(&bytes, cid_offset + cid_thread_offset) else {
                status = "incomplete";
                diagnostic.get_or_insert_with(|| "ETHREAD thread ID is unreadable".into());
                break;
            };
            let tid_valid = tid != 0 && tid <= MAX_THREAD_ID;
            let cid_matches_process_list = pid == process.pid && tid_valid;
            if !cid_matches_process_list {
                status = "incomplete";
                diagnostic.get_or_insert_with(|| {
                    format!(
                        "ETHREAD Cid is inconsistent with process-list PID {} (pid={pid}, tid={tid})",
                        process.pid
                    )
                });
            }
            let start = read_u64(&bytes, start_offset).unwrap_or(0);
            let win32_start = win32_start_offset.and_then(|offset| read_u64(&bytes, offset));
            let Some(physical) = translate_x86_64(image, system.directory_table_base, thread_va)
                .ok()
                .flatten()
            else {
                status = "incomplete";
                diagnostic.get_or_insert_with(|| {
                    format!("ETHREAD at 0x{thread_va:x} has no physical mapping")
                });
                break;
            };
            let Some(file_offset) = image.physical_to_file_offset(physical) else {
                status = "incomplete";
                diagnostic.get_or_insert_with(|| {
                    format!("ETHREAD physical address 0x{physical:x} has no image source offset")
                });
                break;
            };
            let create_time = read_u64(&bytes, create_offset).unwrap_or(0);
            let exit_time = read_u64(&bytes, exit_offset).unwrap_or(0);
            let create_time_filetime = if PLAUSIBLE_FILETIME_RANGE.contains(&create_time) {
                create_time
            } else {
                0
            };
            let exit_time_filetime = if PLAUSIBLE_FILETIME_RANGE.contains(&exit_time) {
                exit_time
            } else {
                0
            };
            process_threads.push(WindowsThreadCandidate {
                file_offset,
                physical_address: Some(physical),
                thread_virtual_address: Some(thread_va),
                active_process_thread_list_member: Some(true),
                process_list_process_id: Some(process.pid),
                cid_matches_process_list: Some(cid_matches_process_list),
                thread_list_links_valid: Some(back_matches && next_valid),
                pool_header_file_offset: None,
                pool_index: None,
                pool_type: None,
                pool_block_size: None,
                process_id: pid,
                thread_id: tid,
                start_address: start,
                win32_start_address: win32_start,
                create_time_encoded: create_time,
                create_time_filetime,
                create_time: format_filetime(create_time_filetime),
                exit_time_filetime,
                exit_time: format_filetime(exit_time_filetime),
            });
            previous = current;
            if !next_valid {
                break;
            }
            current = next;
        }
        if status == "complete" && previous != head_previous {
            status = "incomplete";
            diagnostic =
                Some("process thread-list tail pointer does not match the traversed list".into());
        }
        let thread_count = process_threads.len();
        threads.extend(process_threads);
        process_lists.push(WindowsThreadProcessList {
            process_id: process.pid,
            process_image_name: process.image_name.clone(),
            status,
            thread_count,
            diagnostic,
        });
        if truncated {
            break;
        }
    }
    threads.sort_unstable_by_key(|thread| (thread.process_id, thread.thread_id));
    let list_status = if !truncated && process_lists.iter().all(|row| row.status == "complete") {
        "complete"
    } else {
        "incomplete"
    };
    let status = if truncated || list_status != "complete" {
        "incomplete"
    } else if threads.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    let count = threads.len();
    Ok(WindowsThreadResult {
        extractor: "windows_threads",
        status,
        selected_layout: processes.selected_layout,
        page_frame_source: image.page_frame_source(),
        threads,
        list_status,
        process_lists,
        scanned_pool_tags: 0,
        pool_candidates: 0,
        rejected_candidates: 0,
        result_limit: max_results,
        truncated,
        completed_checks: vec![
            "matching AMD64 kernel PDB supplied EPROCESS and ETHREAD list/member offsets".into(),
            format!(
                "traversed {} active process thread lists; list_status={list_status}; threads={count}",
                processes
                    .processes
                    .iter()
                    .filter(|p| p.active_list_member == Some(true))
                    .count()
            ),
        ],
        limitations: vec![
            "PDB-derived thread results cover ETHREADs linked from active EPROCESS thread lists; pool-only stale or unlinked threads are not included.",
            "Thread-list membership proves structure linkage at capture time, not that a thread was executing.",
        ],
    })
}

fn is_kernel_pointer(value: u64) -> bool {
    value >= 0xffff_8000_0000_0000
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_windows_filetime_as_volatility_utc_text() {
        assert_eq!(
            format_filetime(132_106_992_710_000_000),
            "2019-08-19 14:41:11.000000 UTC"
        );
        assert_eq!(format_filetime(0), "");
    }

    #[test]
    fn validates_thread_start_and_dispatcher_headers() {
        let mut thread = vec![0; WIN7_LAYOUT.thread_size];
        thread[WIN7_LAYOUT.process_id_offset..WIN7_LAYOUT.process_id_offset + 8]
            .copy_from_slice(&4u64.to_le_bytes());
        thread[WIN7_LAYOUT.start_address_offset..WIN7_LAYOUT.start_address_offset + 8]
            .copy_from_slice(&0xffff_f800_0100_0000u64.to_le_bytes());
        thread[WIN7_LAYOUT.suspend_semaphore_offset] = 5;
        thread[WIN7_LAYOUT.keyed_wait_semaphore_offset + 2] = 5;
        assert!(validate_thread(&thread, WIN7_LAYOUT));
        thread[WIN7_LAYOUT.start_address_offset..WIN7_LAYOUT.start_address_offset + 8].fill(0);
        assert!(!validate_thread(&thread, WIN7_LAYOUT));
    }
}
