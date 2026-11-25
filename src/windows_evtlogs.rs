use anyhow::Result;
use memchr::memmem;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::windows_memory_regions::{WindowsMemoryRegion, extract_windows_memory_regions};
use crate::windows_processes::{
    WindowsProcessResult, is_windows_xp_x86_layout, scan_windows_processes,
};
use crate::windows_x86_paging::{WindowsX86PagingMode, detect_xp_paging_mode, read_xp_range};

const EVT_MAGIC: &[u8; 4] = b"LfLe";
const EVT_HEADER_SIZE: usize = 0x30;
const EVT_RECORD_SIZE: usize = 0x38;
const PAGE_SIZE: u64 = 4096;
const MAX_LOG_SIZE: u64 = 64 * 1024 * 1024;
const MAX_LOGS: usize = 256;
const MAX_RECORDS: usize = 100_000;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsEventLogRecord {
    pub log_file: String,
    pub process_id: u64,
    pub record_number: u32,
    pub time_generated_unix: u32,
    pub time_written_unix: u32,
    pub event_id: u32,
    pub event_type: String,
    pub event_category: u16,
    pub source: String,
    pub computer: String,
    pub user_sid: Option<String>,
    pub strings: Vec<String>,
    pub data_hex: String,
    pub virtual_address: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsEventLogFile {
    pub path: String,
    pub process_id: u64,
    pub virtual_address: u64,
    pub size_bytes: u64,
    pub readable_bytes: u64,
    pub records_found: usize,
    pub status: &'static str,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsEventLogsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub logs: Vec<WindowsEventLogFile>,
    pub records: Vec<WindowsEventLogRecord>,
    pub log_limit: usize,
    pub record_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Recover legacy Windows XP EVT records from .evt files mapped by services.exe.
pub fn scan_windows_evtlogs(
    image: &MemoryImage,
    max_records: usize,
) -> Result<WindowsEventLogsResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    extract_windows_evtlogs(image, &processes, max_records)
}

pub fn extract_windows_evtlogs(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    max_records: usize,
) -> Result<WindowsEventLogsResult> {
    let max_records = max_records.clamp(1, MAX_RECORDS);
    let Some(layout) = processes.selected_layout else {
        return Ok(empty_result(
            None,
            max_records,
            "Windows process layout was not identified",
        ));
    };
    if !is_windows_xp_x86_layout(layout) {
        return Ok(empty_result(
            Some(layout),
            max_records,
            "Volatility 2 EvtLogs supports Windows XP/2003 (NT 5.x); MAE currently supports XP SP2/SP3 x86 layouts only",
        ));
    }
    let Some(system_dtb) = processes
        .processes
        .iter()
        .find(|process| process.pid == 4)
        .map(|process| process.directory_table_base)
        .filter(|dtb| *dtb != 0)
    else {
        return Ok(empty_result(
            Some(layout),
            max_records,
            "System process page tables are unavailable",
        ));
    };
    let paging_mode = match detect_xp_paging_mode(image, system_dtb) {
        Ok(mode) => mode,
        Err(error) => {
            return Ok(empty_result(
                Some(layout),
                max_records,
                &format!("XP paging mode did not validate: {error:#}"),
            ));
        }
    };
    let regions = extract_windows_memory_regions(image, processes, None, 100_000)?;
    let mut candidates: Vec<&WindowsMemoryRegion> = regions
        .regions
        .iter()
        .filter(|region| {
            region
                .process_image_name
                .eq_ignore_ascii_case("services.exe")
                && region
                    .mapped_file_name
                    .as_deref()
                    .is_some_and(|name| name.to_ascii_lowercase().ends_with(".evt"))
        })
        .collect();
    candidates.sort_unstable_by_key(|region| (region.pid, region.start_address));
    let mut logs = Vec::new();
    let mut records = Vec::new();
    let mut diagnostics = Vec::new();
    let mut truncated = regions.truncated;
    let processes_by_pid = &processes.processes;
    for region in candidates {
        if logs.len() >= MAX_LOGS {
            truncated = true;
            diagnostics.push(format!("stopped after the {MAX_LOGS}-log safety limit"));
            break;
        }
        let Some(process) = processes_by_pid
            .iter()
            .find(|process| process.pid == region.pid)
        else {
            diagnostics.push(format!(
                "{}: mapped log has no matching process record",
                region.mapped_file_name.as_deref().unwrap_or(".evt")
            ));
            continue;
        };
        let path = region.mapped_file_name.clone().unwrap_or_default();
        if region.size_bytes > MAX_LOG_SIZE {
            logs.push(log_file(
                region,
                path,
                0,
                0,
                "incomplete",
                Some(format!(
                    "mapped log is larger than the {} MiB extraction limit",
                    MAX_LOG_SIZE / (1024 * 1024)
                )),
            ));
            continue;
        }
        let (data, readable_bytes, read_diagnostic) = read_region(
            image,
            process.directory_table_base,
            paging_mode,
            region.start_address,
            region.size_bytes,
        );
        let before = records.len();
        let parsed = parse_evt_records(
            &data,
            &path,
            region.pid,
            region.start_address,
            max_records.saturating_sub(records.len()),
        );
        let file_status = if read_diagnostic.is_some() || parsed.malformed > 0 {
            "incomplete"
        } else if parsed.records.is_empty() {
            "empty"
        } else {
            "found"
        };
        let diagnostic = read_diagnostic.or_else(|| {
            (parsed.malformed > 0)
                .then(|| format!("{} candidate records failed validation", parsed.malformed))
        });
        records.extend(parsed.records);
        let file_records = records.len().saturating_sub(before);
        logs.push(log_file(
            region,
            path,
            readable_bytes,
            file_records,
            file_status,
            diagnostic,
        ));
        truncated |= parsed.truncated;
        if records.len() >= max_records {
            truncated = true;
            diagnostics.push(format!("reached the {max_records}-record result limit"));
            break;
        }
    }
    if regions.status != "found" {
        diagnostics.push(format!("VAD scan status: {}", regions.status));
    }
    let has_incomplete =
        logs.iter().any(|log| log.status == "incomplete") || !diagnostics.is_empty();
    Ok(WindowsEventLogsResult {
        extractor: "windows_evtlogs",
        status: if truncated || has_incomplete { "incomplete" } else if records.is_empty() { "not_found" } else { "found" },
        selected_layout: Some(layout),
        logs,
        records,
        log_limit: MAX_LOGS,
        record_limit: max_records,
        truncated,
        diagnostics,
        completed_checks: vec![
            "validated the XP system-process paging mode before reading process mappings".into(),
            "selected .evt-backed VADs owned by services.exe and scanned validated legacy EVT record signatures".into(),
            "checked EVT record sizes, offsets, trailing lengths, and optional SID/data ranges before decoding".into(),
        ],
        limitations: vec![
            "Only Windows XP SP2/SP3 x86 process and VAD layouts are supported; Windows 2003 and newer event log formats are not implemented.",
            "Only .evt files mapped in services.exe are considered; logs not mapped in the captured process are not recovered.",
            "Each mapped log is capped at 64 MiB, the scan at 256 logs, and output at the requested 100,000-record maximum.",
            "Unreadable mapped pages are zero-filled and marked incomplete; event source message-resource rendering and registry SID-name enrichment are not implemented.",
            "This parses legacy EVT records, not modern EVTX chunks or their binary XML payloads.",
        ],
    })
}

struct ParsedRecords {
    records: Vec<WindowsEventLogRecord>,
    malformed: usize,
    truncated: bool,
}

fn parse_evt_records(data: &[u8], path: &str, pid: u64, base: u64, limit: usize) -> ParsedRecords {
    let mut result = ParsedRecords {
        records: Vec::new(),
        malformed: 0,
        truncated: false,
    };
    let mut cursor = if data.get(4..8) == Some(EVT_MAGIC) {
        EVT_HEADER_SIZE
    } else {
        0
    };
    while let Some(relative) = memmem::find(&data[cursor..], EVT_MAGIC) {
        let magic_offset = cursor + relative;
        let Some(record_start) = magic_offset.checked_sub(4) else {
            cursor = magic_offset + 4;
            continue;
        };
        let Some(prefix) = data.get(record_start..record_start + EVT_RECORD_SIZE) else {
            break;
        };
        let record_length = read_u32(prefix, 0).unwrap_or(0) as usize;
        let record_end = record_start.checked_add(record_length);
        let Some(record_end) = record_end.filter(|end| *end <= data.len()) else {
            result.malformed += 1;
            cursor = magic_offset + 4;
            continue;
        };
        let record = &data[record_start..record_end];
        let valid = record_length >= EVT_RECORD_SIZE + 4
            && record.get(4..8) == Some(EVT_MAGIC)
            && read_u32(record, record_length - 4) == Some(record_length as u32);
        if !valid {
            result.malformed += 1;
            cursor = magic_offset + 4;
            continue;
        }
        let string_offset = read_u32(record, 0x24).unwrap_or(0) as usize;
        let sid_length = read_u32(record, 0x28).unwrap_or(0) as usize;
        let sid_offset = read_u32(record, 0x2c).unwrap_or(0) as usize;
        let data_length = read_u32(record, 0x30).unwrap_or(0) as usize;
        let data_offset = read_u32(record, 0x34).unwrap_or(0) as usize;
        let number_strings = read_u16(record, 0x1a).unwrap_or(0) as usize;
        if number_strings > 1024 || string_offset < EVT_RECORD_SIZE || string_offset > record_length
        {
            result.malformed += 1;
            cursor = magic_offset + 4;
            continue;
        }
        let sid = if sid_length == 0 {
            None
        } else if sid_length <= 68
            && sid_offset
                .checked_add(sid_length)
                .is_some_and(|end| end <= record_length)
        {
            parse_sid(&record[sid_offset..sid_offset + sid_length])
        } else {
            result.malformed += 1;
            cursor = magic_offset + 4;
            continue;
        };
        let source_computer_end = if sid_length == 0 {
            string_offset
        } else {
            sid_offset
        };
        let source_computer = record
            .get(EVT_RECORD_SIZE..source_computer_end)
            .unwrap_or_default();
        let names = decode_utf16_fields(source_computer, 2);
        let strings = record
            .get(string_offset..)
            .map(|slice| decode_utf16_fields(slice, number_strings))
            .unwrap_or_default();
        let data_hex = if data_length > 0
            && data_offset
                .checked_add(data_length)
                .is_some_and(|end| end <= record_length)
        {
            hex_prefix(&record[data_offset..data_offset + data_length], 4096)
        } else if data_length == 0 {
            String::new()
        } else {
            result.malformed += 1;
            cursor = magic_offset + 4;
            continue;
        };
        if result.records.len() >= limit {
            result.truncated = true;
            break;
        }
        let event_type_code = read_u16(record, 0x18).unwrap_or(0);
        result.records.push(WindowsEventLogRecord {
            log_file: path.to_string(),
            process_id: pid,
            record_number: read_u32(record, 8).unwrap_or(0),
            time_generated_unix: read_u32(record, 0xc).unwrap_or(0),
            time_written_unix: read_u32(record, 0x10).unwrap_or(0),
            event_id: read_u32(record, 0x14).unwrap_or(0) & 0xffff,
            event_type: event_type_name(event_type_code).into(),
            event_category: read_u16(record, 0x1c).unwrap_or(0),
            source: names.first().cloned().unwrap_or_default(),
            computer: names.get(1).cloned().unwrap_or_default(),
            user_sid: sid,
            strings,
            data_hex,
            virtual_address: base.saturating_add(record_start as u64),
        });
        cursor = record_end;
    }
    result
}

fn read_region(
    image: &MemoryImage,
    dtb: u64,
    mode: WindowsX86PagingMode,
    start: u64,
    size: u64,
) -> (Vec<u8>, u64, Option<String>) {
    let Ok(length) = usize::try_from(size) else {
        return (
            Vec::new(),
            0,
            Some("mapped log size does not fit this host".into()),
        );
    };
    let mut bytes = vec![0; length];
    let mut readable = 0u64;
    let mut missing = 0u64;
    let mut page = start & !(PAGE_SIZE - 1);
    let end = start.saturating_add(size);
    while page < end {
        let chunk_start = page.max(start);
        let chunk_end = page.saturating_add(PAGE_SIZE).min(end);
        let dest_start = (chunk_start - start) as usize;
        let chunk_len = (chunk_end - chunk_start) as usize;
        match read_xp_range(image, dtb, mode, chunk_start, chunk_len) {
            Ok(page_bytes) if page_bytes.len() == chunk_len => {
                bytes[dest_start..dest_start + chunk_len].copy_from_slice(&page_bytes);
                readable = readable.saturating_add(chunk_len as u64);
            }
            Ok(_) => missing = missing.saturating_add(chunk_len as u64),
            Err(_) => missing = missing.saturating_add(chunk_len as u64),
        }
        page = page.saturating_add(PAGE_SIZE);
    }
    let diagnostic = (missing > 0).then(|| {
        format!("{readable} of {size} mapped bytes were readable; {missing} bytes were zero-filled")
    });
    (bytes, readable, diagnostic)
}

fn log_file(
    region: &WindowsMemoryRegion,
    path: String,
    readable: u64,
    records: usize,
    status: &'static str,
    diagnostic: Option<String>,
) -> WindowsEventLogFile {
    WindowsEventLogFile {
        path,
        process_id: region.pid,
        virtual_address: region.start_address,
        size_bytes: region.size_bytes,
        readable_bytes: readable,
        records_found: records,
        status,
        diagnostic,
    }
}

fn decode_utf16_fields(bytes: &[u8], max_fields: usize) -> Vec<String> {
    let mut fields = Vec::new();
    let mut units = Vec::new();
    for pair in bytes.chunks_exact(2) {
        let unit = u16::from_le_bytes([pair[0], pair[1]]);
        if unit == 0 {
            if !units.is_empty() {
                fields.push(String::from_utf16_lossy(&units).trim().to_string());
                units.clear();
                if fields.len() >= max_fields {
                    break;
                }
            }
        } else {
            units.push(unit);
        }
    }
    if !units.is_empty() && fields.len() < max_fields {
        fields.push(String::from_utf16_lossy(&units).trim().to_string());
    }
    fields
}

fn parse_sid(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 8 {
        return None;
    }
    let count = usize::from(bytes[1]);
    if count > 15 || 8usize.checked_add(count.checked_mul(4)?)? > bytes.len() {
        return None;
    }
    let authority = bytes[2..8]
        .iter()
        .fold(0u64, |value, byte| (value << 8) | u64::from(*byte));
    let mut sid = format!("S-{}-{}", bytes[0], authority);
    for index in 0..count {
        let start = 8 + index * 4;
        sid.push_str(&format!(
            "-{}",
            u32::from_le_bytes(bytes[start..start + 4].try_into().ok()?)
        ));
    }
    Some(sid)
}

fn event_type_name(value: u16) -> &'static str {
    match value {
        1 => "Error",
        2 => "Warning",
        4 => "Info",
        8 => "Success",
        16 => "Failure",
        _ => "Unknown",
    }
}

fn empty_result(
    layout: Option<&'static str>,
    limit: usize,
    diagnostic: &str,
) -> WindowsEventLogsResult {
    WindowsEventLogsResult {
        extractor: "windows_evtlogs",
        status: "blocked",
        selected_layout: layout,
        logs: Vec::new(),
        records: Vec::new(),
        log_limit: MAX_LOGS,
        record_limit: limit,
        truncated: false,
        diagnostics: vec![diagnostic.to_string()],
        completed_checks: Vec::new(),
        limitations: vec![
            "Only Windows XP SP2/SP3 x86 process and VAD layouts are supported; Windows 2003 and newer event log formats are not implemented.",
            "Only .evt files mapped in services.exe are considered; logs not mapped in the captured process are not recovered.",
            "Each mapped log is capped at 64 MiB, the scan at 256 logs, and output at the requested 100,000-record maximum.",
            "Unreadable mapped pages are zero-filled and marked incomplete; event source message-resource rendering and registry SID-name enrichment are not implemented.",
            "This parses legacy EVT records, not modern EVTX chunks or their binary XML payloads.",
        ],
    }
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

fn hex_prefix(bytes: &[u8], max_bytes: usize) -> String {
    let mut output = String::with_capacity(bytes.len().min(max_bytes).saturating_mul(2));
    for byte in bytes.iter().take(max_bytes) {
        output.push_str(&format!("{byte:02x}"));
    }
    output
}
