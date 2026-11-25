use anyhow::Result;
use serde::Serialize;
use std::collections::HashSet;

use crate::image::MemoryImage;
use crate::windows_processes::{WindowsProcess, WindowsProcessResult, scan_windows_processes};
use crate::windows_x86_paging::{WindowsX86PagingMode, detect_xp_paging_mode, read_xp_range};

const MAX_PROCESSES: usize = 100_000;
const MAX_HEAP_SEGMENTS: usize = 64;
const MAX_ENTRIES_PER_SEGMENT: usize = 200_000;
const MAX_TEXT_CANDIDATES: usize = 10_000;
const MAX_HEAP_ENTRY_TEXT: usize = 1024 * 1024;
const PEB_PROCESS_HEAP_OFFSET: u64 = 0x18;
const HEAP_SEGMENTS_OFFSET: u64 = 0x58;
const HEAP_ENTRY_SIZE: u64 = 8;
const HEAP_SIGNATURE: u32 = 0xeeff_eeff;
const HEAP_SEGMENT_SIGNATURE: u32 = 0xffee_ffee;
const HEAP_ENTRY_EXTRA: u8 = 1 << 1;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsNotepadText {
    pub pid: u64,
    pub process_name: String,
    pub heap_address: u64,
    pub segment_address: u64,
    pub heap_entry_address: u64,
    pub allocation_bytes: usize,
    pub text: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsNotepadProcess {
    pub pid: u64,
    pub process_name: String,
    pub peb_address: Option<u64>,
    pub heap_address: Option<u64>,
    pub segments_scanned: usize,
    pub heap_entries_scanned: usize,
    pub text_candidates: usize,
    pub status: &'static str,
    pub diagnostics: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsNotepadResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub processes: Vec<WindowsNotepadProcess>,
    pub text_candidates: Vec<WindowsNotepadText>,
    pub process_limit: usize,
    pub candidate_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Recover text-bearing extra heap allocations from Windows XP Notepad.
pub fn scan_windows_notepad(
    image: &MemoryImage,
    max_candidates: usize,
) -> Result<WindowsNotepadResult> {
    let processes = scan_windows_processes(image, MAX_PROCESSES)?;
    extract_windows_notepad(image, &processes, max_candidates)
}

pub fn extract_windows_notepad(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    max_candidates: usize,
) -> Result<WindowsNotepadResult> {
    let max_candidates = max_candidates.clamp(1, MAX_TEXT_CANDIDATES);
    let Some(layout) = processes.selected_layout else {
        return Ok(blocked(
            None,
            max_candidates,
            "Windows process layout was not identified",
        ));
    };
    if layout != "Windows XP SP3 x86" {
        return Ok(blocked(
            Some(layout),
            max_candidates,
            "Notepad heap offsets are currently validated only for Windows XP SP3 x86",
        ));
    }
    let Some(system_dtb) = processes
        .processes
        .iter()
        .find(|process| process.pid == 4)
        .map(|process| process.directory_table_base)
        .filter(|dtb| *dtb != 0)
    else {
        return Ok(blocked(
            Some(layout),
            max_candidates,
            "System process page tables are unavailable",
        ));
    };
    let paging_mode = match detect_xp_paging_mode(image, system_dtb) {
        Ok(mode) => mode,
        Err(error) => {
            return Ok(blocked(
                Some(layout),
                max_candidates,
                &format!("XP paging mode did not validate: {error:#}"),
            ));
        }
    };
    let notepads = processes
        .processes
        .iter()
        .filter(|process| process.image_name.eq_ignore_ascii_case("notepad.exe"))
        .collect::<Vec<_>>();
    let mut process_rows = Vec::new();
    let mut candidates = Vec::new();
    let mut diagnostics = Vec::new();
    let mut truncated = processes.truncated;
    for process in notepads {
        if candidates.len() >= max_candidates {
            truncated = true;
            break;
        }
        let (row, process_candidates) = scan_notepad_process(
            image,
            process,
            paging_mode,
            max_candidates + 1 - candidates.len(),
        );
        if row.status != "found" {
            diagnostics.extend(
                row.diagnostics
                    .iter()
                    .map(|detail| format!("PID {}: {detail}", process.pid)),
            );
        }
        candidates.extend(process_candidates);
        process_rows.push(row);
    }
    if candidates.len() > max_candidates {
        truncated = true;
        candidates.truncate(max_candidates);
    }
    let status = if truncated
        || processes.status != "found"
        || process_rows.iter().any(|row| row.status == "incomplete")
    {
        "incomplete"
    } else if candidates.is_empty() {
        if process_rows.is_empty() {
            "not_found"
        } else {
            "empty"
        }
    } else {
        "found"
    };
    Ok(WindowsNotepadResult {
        extractor: "windows_notepad",
        status,
        selected_layout: Some(layout),
        processes: process_rows,
        text_candidates: candidates,
        process_limit: MAX_PROCESSES,
        candidate_limit: max_candidates,
        truncated,
        diagnostics,
        completed_checks: vec![
            "selected notepad.exe process candidates from the validated XP EPROCESS scan".into(),
            "validated the process heap signature, segment signatures, heap ownership, and heap-entry boundaries".into(),
            "decoded only heap entries carrying HEAP_ENTRY_EXTRA and kept text candidates with printable UTF-16 content".into(),
        ],
        limitations: vec![
            "Heap and PEB offsets are currently supported only on Windows XP SP3 x86; XP SP2, Windows 2003, and newer heap layouts are pending.",
            "All plausible extra-flagged heap strings are returned as candidates; this does not prove a string is the currently displayed editor buffer.",
            "Only the process default heap's 64 segment slots are walked; front-end heaps, other process heaps, allocation metadata interpretation, and image comparison are pending.",
            "Notepad may retain stale, duplicate, or unrelated text in heap allocations; candidates need contextual review.",
        ],
    })
}

fn scan_notepad_process(
    image: &MemoryImage,
    process: &WindowsProcess,
    mode: WindowsX86PagingMode,
    remaining_candidates: usize,
) -> (WindowsNotepadProcess, Vec<WindowsNotepadText>) {
    let mut diagnostics = Vec::new();
    let Some(peb) = process.peb_address else {
        diagnostics.push("EPROCESS PEB pointer is unavailable".into());
        return empty_process(process, None, 0, 0, diagnostics);
    };
    let heap_pointer_address = match peb.checked_add(PEB_PROCESS_HEAP_OFFSET) {
        Some(address) => address,
        None => {
            diagnostics.push("PEB.ProcessHeap address overflows".into());
            return empty_process(process, Some(peb), 0, 0, diagnostics);
        }
    };
    let heap = match read_u32(
        image,
        process.directory_table_base,
        mode,
        heap_pointer_address,
    ) {
        Ok(address) if plausible_user_pointer(address) => u64::from(address),
        Ok(_) => {
            diagnostics.push("PEB.ProcessHeap is null or outside the XP user address range".into());
            return empty_process(process, Some(peb), 0, 0, diagnostics);
        }
        Err(error) => {
            diagnostics.push(format!("could not read PEB.ProcessHeap: {error:#}"));
            return empty_process(process, Some(peb), 0, 0, diagnostics);
        }
    };
    let heap_header = match read_xp_range(
        image,
        process.directory_table_base,
        mode,
        heap,
        HEAP_SEGMENTS_OFFSET as usize + 64 * 4,
    ) {
        Ok(bytes) => bytes,
        Err(error) => {
            diagnostics.push(format!(
                "could not read the process heap header and segment vector: {error:#}"
            ));
            return empty_process(process, Some(peb), heap, 0, diagnostics);
        }
    };
    if read_u32_at(&heap_header, 8) != Some(HEAP_SIGNATURE) {
        diagnostics.push("_HEAP.Signature does not match 0xeeffeeff".into());
        return empty_process(process, Some(peb), heap, 0, diagnostics);
    }
    let mut candidates = Vec::new();
    let mut segments_scanned = 0usize;
    let mut heap_entries_scanned = 0usize;
    let mut seen_segments = HashSet::new();
    for index in 0..MAX_HEAP_SEGMENTS {
        if candidates.len() >= remaining_candidates {
            break;
        }
        let slot = HEAP_SEGMENTS_OFFSET as usize + index * 4;
        let Some(segment) = read_u32_at(&heap_header, slot).map(u64::from) else {
            break;
        };
        if segment == 0 {
            continue;
        }
        if !plausible_user_pointer(segment as u32) || !seen_segments.insert(segment) {
            diagnostics.push(format!(
                "heap segment slot {index} contains an invalid or duplicate pointer 0x{segment:x}"
            ));
            continue;
        }
        let segment_header =
            match read_xp_range(image, process.directory_table_base, mode, segment, 0x3c) {
                Ok(bytes) => bytes,
                Err(error) => {
                    diagnostics.push(format!("segment 0x{segment:x} is unreadable: {error:#}"));
                    continue;
                }
            };
        if read_u32_at(&segment_header, 8) != Some(HEAP_SEGMENT_SIGNATURE)
            || read_u32_at(&segment_header, 0x10).map(u64::from) != Some(heap)
        {
            diagnostics.push(format!(
                "segment 0x{segment:x} failed signature or heap-owner validation"
            ));
            continue;
        }
        let pages = read_u32_at(&segment_header, 0x1c).unwrap_or(0);
        let segment_end = segment.checked_add(u64::from(pages).saturating_mul(0x1000));
        let last_valid = read_u32_at(&segment_header, 0x24).map(u64::from);
        let (Some(segment_end), Some(last_valid)) = (segment_end, last_valid) else {
            diagnostics.push(format!(
                "segment 0x{segment:x} has invalid page or entry bounds"
            ));
            continue;
        };
        let mut entry = segment;
        let mut entry_count = 0usize;
        let mut segment_incomplete = false;
        while entry < last_valid && entry_count < MAX_ENTRIES_PER_SEGMENT {
            if candidates.len() >= remaining_candidates {
                break;
            }
            if entry < segment
                || entry
                    .checked_add(HEAP_ENTRY_SIZE)
                    .is_none_or(|end| end > segment_end)
            {
                diagnostics.push(format!(
                    "heap entry 0x{entry:x} is outside segment 0x{segment:x}"
                ));
                segment_incomplete = true;
                break;
            }
            let header = match read_xp_range(
                image,
                process.directory_table_base,
                mode,
                entry,
                HEAP_ENTRY_SIZE as usize,
            ) {
                Ok(bytes) => bytes,
                Err(error) => {
                    diagnostics.push(format!("heap entry 0x{entry:x} is unreadable: {error:#}"));
                    segment_incomplete = true;
                    break;
                }
            };
            let units = u64::from(read_u16_at(&header, 0).unwrap_or(0));
            let flags = header[5];
            let allocation_size = units.checked_mul(HEAP_ENTRY_SIZE);
            let Some(allocation_size) = allocation_size.filter(|size| *size >= HEAP_ENTRY_SIZE)
            else {
                diagnostics.push(format!("heap entry 0x{entry:x} has an invalid size"));
                segment_incomplete = true;
                break;
            };
            let Some(next) = entry.checked_add(allocation_size) else {
                diagnostics.push(format!("heap entry 0x{entry:x} range overflows"));
                segment_incomplete = true;
                break;
            };
            if next <= entry
                || next > segment_end
                || next > last_valid.saturating_add(HEAP_ENTRY_SIZE)
            {
                diagnostics.push(format!(
                    "heap entry 0x{entry:x} advances beyond validated segment bounds"
                ));
                segment_incomplete = true;
                break;
            }
            entry_count += 1;
            heap_entries_scanned += 1;
            if flags & HEAP_ENTRY_EXTRA != 0 && allocation_size as usize <= MAX_HEAP_ENTRY_TEXT {
                let content_address = entry.saturating_add(HEAP_ENTRY_SIZE);
                let content = match read_xp_range(
                    image,
                    process.directory_table_base,
                    mode,
                    content_address,
                    allocation_size as usize,
                ) {
                    Ok(bytes) => bytes,
                    Err(error) => {
                        diagnostics.push(format!("extra-flagged heap payload at 0x{content_address:x} is unreadable: {error:#}"));
                        entry = next;
                        continue;
                    }
                };
                if let Some(text) = decode_candidate_text(&content) {
                    candidates.push(WindowsNotepadText {
                        pid: process.pid,
                        process_name: process.image_name.clone(),
                        heap_address: heap,
                        segment_address: segment,
                        heap_entry_address: entry,
                        allocation_bytes: content.len(),
                        text,
                    });
                }
            }
            entry = next;
        }
        if entry_count == MAX_ENTRIES_PER_SEGMENT {
            diagnostics.push(format!(
                "segment 0x{segment:x} reached the {MAX_ENTRIES_PER_SEGMENT}-entry safety limit"
            ));
            segment_incomplete = true;
        }
        segments_scanned += 1;
        if segment_incomplete {
            continue;
        }
    }
    let status = if diagnostics.is_empty() {
        "found"
    } else {
        "incomplete"
    };
    let row = WindowsNotepadProcess {
        pid: process.pid,
        process_name: process.image_name.clone(),
        peb_address: Some(peb),
        heap_address: Some(heap),
        segments_scanned,
        heap_entries_scanned,
        text_candidates: candidates.len(),
        status,
        diagnostics,
    };
    (row, candidates)
}

fn decode_candidate_text(bytes: &[u8]) -> Option<String> {
    let even_len = bytes.len() & !1;
    let units = bytes[..even_len]
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .take_while(|unit| *unit != 0)
        .collect::<Vec<_>>();
    if units.len() < 2 {
        return None;
    }
    let text = String::from_utf16_lossy(&units);
    let total = text.chars().count();
    let printable = text
        .chars()
        .filter(|character| !character.is_control() || matches!(character, '\n' | '\r' | '\t'))
        .count();
    if total == 0 || printable * 100 / total < 85 {
        return None;
    }
    let text = text.trim().to_string();
    (!text.is_empty()).then_some(text)
}

fn empty_process(
    process: &WindowsProcess,
    peb: Option<u64>,
    heap: u64,
    segments: usize,
    diagnostics: Vec<String>,
) -> (WindowsNotepadProcess, Vec<WindowsNotepadText>) {
    (
        WindowsNotepadProcess {
            pid: process.pid,
            process_name: process.image_name.clone(),
            peb_address: peb,
            heap_address: (heap != 0).then_some(heap),
            segments_scanned: segments,
            heap_entries_scanned: 0,
            text_candidates: 0,
            status: "incomplete",
            diagnostics,
        },
        Vec::new(),
    )
}

fn blocked(
    layout: Option<&'static str>,
    max_candidates: usize,
    diagnostic: &str,
) -> WindowsNotepadResult {
    WindowsNotepadResult {
        extractor: "windows_notepad",
        status: "blocked",
        selected_layout: layout,
        processes: Vec::new(),
        text_candidates: Vec::new(),
        process_limit: MAX_PROCESSES,
        candidate_limit: max_candidates,
        truncated: false,
        diagnostics: vec![diagnostic.to_string()],
        completed_checks: Vec::new(),
        limitations: limitations(),
    }
}

fn limitations() -> Vec<&'static str> {
    vec![
        "Heap and PEB offsets are currently supported only on Windows XP SP3 x86; XP SP2, Windows 2003, and newer heap layouts are pending.",
        "All plausible extra-flagged heap strings are returned as candidates; this does not prove a string is the currently displayed editor buffer.",
        "Only the process default heap's 64 segment slots are walked; front-end heaps, other process heaps, allocation metadata interpretation, and image comparison are pending.",
        "Notepad may retain stale, duplicate, or unrelated text in heap allocations; candidates need contextual review.",
    ]
}

fn plausible_user_pointer(value: u32) -> bool {
    (0x10000..0x7fff_0000).contains(&value) && value & 3 == 0
}

fn read_u32(
    image: &MemoryImage,
    dtb: u64,
    mode: WindowsX86PagingMode,
    address: u64,
) -> Result<u32> {
    let bytes = read_xp_range(image, dtb, mode, address, 4)?;
    Ok(u32::from_le_bytes(bytes[..4].try_into()?))
}

fn read_u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn read_u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}
