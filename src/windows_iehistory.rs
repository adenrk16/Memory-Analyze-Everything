use anyhow::Result;
use memchr::memmem;
use serde::Serialize;
use std::collections::HashSet;

use crate::image::MemoryImage;
use crate::windows_processes::{WindowsProcessResult, scan_windows_processes};
use crate::windows_x86_paging::{
    WindowsX86PagingMode, detect_xp_paging_mode, read_xp_range, translate_xp_address,
};
use crate::x86_paging::{
    map_user_physical_addresses_windows_x86_64, map_user_physical_addresses_x86_non_pae,
    map_user_physical_addresses_x86_pae, read_virtual_range_windows_x86_64,
};

const WIN7: &str = "Windows 6.1.7601 x64";
const XP: &str = "Windows XP SP3 x86";
const URL_TAG: &[u8] = b"URL ";
const MAX_RECORDS: usize = 100_000;
const MAX_RECORD_LENGTH: usize = 0x8000;
const MAX_URL_BYTES: usize = 4096;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct WindowsIeHistoryRecord {
    pub process_name: String,
    pub pid: u64,
    pub cache_type: String,
    pub virtual_address: u64,
    pub source_file_offset: Option<u64>,
    pub record_length: usize,
    pub url: String,
    pub title: Option<String>,
    pub url_status: &'static str,
    pub last_modified_filetime: u64,
    pub last_accessed_filetime: u64,
    pub file_name: Option<String>,
    pub file_name_status: &'static str,
    pub data_size: u32,
    pub data_preview: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsIeHistoryResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub page_frame_source: &'static str,
    pub records: Vec<WindowsIeHistoryRecord>,
    pub scanned_tags: usize,
    pub candidate_records: usize,
    pub rejected_candidates: usize,
    pub process_mapping_failures: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Copy)]
struct Candidate {
    mapping_address: u64,
    file_offset: u64,
    cache_type: &'static str,
}

pub fn scan_windows_iehistory(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsIeHistoryResult> {
    scan_windows_iehistory_with_options(image, max_results, false, false)
}

pub fn scan_windows_iehistory_with_options(
    image: &MemoryImage,
    max_results: usize,
    include_deleted: bool,
    include_redirected: bool,
) -> Result<WindowsIeHistoryResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    extract_windows_iehistory_with_options(
        image,
        &processes,
        max_results,
        include_deleted,
        include_redirected,
    )
}

pub fn extract_windows_iehistory(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    max_results: usize,
) -> Result<WindowsIeHistoryResult> {
    extract_windows_iehistory_with_options(image, processes, max_results, false, false)
}

pub fn extract_windows_iehistory_with_options(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    max_results: usize,
    include_deleted: bool,
    include_redirected: bool,
) -> Result<WindowsIeHistoryResult> {
    let max_results = max_results.clamp(1, MAX_RECORDS);
    let (layout, map_x64) = match processes.selected_layout {
        Some(WIN7) => (WIN7, true),
        Some(XP) => (XP, false),
        selected => {
            return Ok(blocked_result(
                image,
                selected,
                max_results,
                "IE cache records support Windows 7 SP1 x64 and XP SP3 x86 layouts.",
            ));
        }
    };

    let paging_mode = if layout == XP {
        let Some(system_dtb) = processes
            .processes
            .iter()
            .find(|process| process.pid == 4)
            .map(|process| process.directory_table_base)
            .filter(|dtb| *dtb != 0)
        else {
            return Ok(blocked_result(
                image,
                Some(layout),
                max_results,
                "System process directory-table base is unavailable for XP paging-mode validation.",
            ));
        };
        match detect_xp_paging_mode(image, system_dtb) {
            Ok(mode) => Some(mode),
            Err(_) => {
                return Ok(blocked_result(
                    image,
                    Some(layout),
                    max_results,
                    "XP KPCR did not validate uniquely under PAE or non-PAE page tables.",
                ));
            }
        }
    } else {
        None
    };

    let mut scanned_tags = 0usize;
    let mut candidates = Vec::new();
    let mut candidate_offsets = HashSet::new();
    image.scan_image_chunks_while(0x2000, |physical, file, owned_len, bytes| {
        let mut tags = vec![(URL_TAG, "URL "), (b"DEST", "DEST")];
        if include_deleted {
            tags.push((b"LEAK", "LEAK"));
        }
        if include_redirected {
            tags.push((b"REDR", "REDR"));
        }
        for (tag, cache_type) in tags {
            for offset in memmem::find_iter(bytes, tag) {
                if offset >= owned_len {
                    continue;
                }
                scanned_tags = scanned_tags.saturating_add(1);
                let file_offset = file + offset as u64;
                if !candidate_offsets.insert(file_offset) {
                    continue;
                }
                let mapping_address = physical
                    .map(|address| address + offset as u64)
                    .unwrap_or(file_offset);
                if plausible_record_at_file(image, file_offset, cache_type).is_some() {
                    candidates.push(Candidate {
                        mapping_address,
                        file_offset,
                        cache_type,
                    });
                }
                if candidates.len() >= MAX_RECORDS {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    })?;

    let addresses = candidates
        .iter()
        .map(|candidate| candidate.mapping_address)
        .collect::<Vec<_>>();
    let mut records = Vec::new();
    let mut rejected_candidates = 0usize;
    let mut process_mapping_failures = 0usize;
    let mut visited = HashSet::new();
    let mut emitted = HashSet::new();
    let mut truncated = candidates.len() >= MAX_RECORDS;
    for process in processes
        .processes
        .iter()
        .filter(|process| process.directory_table_base != 0 && process.peb_address.is_some())
    {
        let mapping_result = if map_x64 {
            map_user_physical_addresses_windows_x86_64(
                image,
                process.directory_table_base,
                &addresses,
            )
        } else {
            match paging_mode {
                Some(WindowsX86PagingMode::Pae) => map_user_physical_addresses_x86_pae(
                    image,
                    process.directory_table_base,
                    &addresses,
                ),
                Some(WindowsX86PagingMode::NonPae) => map_user_physical_addresses_x86_non_pae(
                    image,
                    process.directory_table_base,
                    &addresses,
                ),
                None => continue,
            }
        };
        let mappings = match mapping_result {
            Ok(mappings) => mappings,
            Err(_) => {
                process_mapping_failures = process_mapping_failures.saturating_add(1);
                continue;
            }
        };
        for candidate in &candidates {
            for address in mappings
                .get(&candidate.mapping_address)
                .into_iter()
                .flatten()
            {
                let key = (process.pid, *address);
                visited.insert(key);
                if emitted.contains(&key) {
                    continue;
                }
                let Some(record) = parse_record(
                    image,
                    process,
                    layout,
                    paging_mode,
                    *address,
                    candidate.file_offset,
                    candidate.cache_type,
                )?
                else {
                    rejected_candidates = rejected_candidates.saturating_add(1);
                    continue;
                };
                if records.len() >= max_results {
                    truncated = true;
                    break;
                }
                emitted.insert(key);
                records.push(record);
            }
            if truncated {
                break;
            }
        }
        if truncated {
            break;
        }
    }
    records.sort_by_key(|record| (record.pid, record.virtual_address));
    let status = if truncated
        || processes.status != "found"
        || processes.truncated
        || process_mapping_failures > 0
        || records.iter().any(|record| {
            record.file_name_status == "unavailable"
                || record.file_name_status == "partial"
                || record.url_status != "terminated"
        })
        || records
            .iter()
            .any(|record| record.source_file_offset.is_none())
    {
        "incomplete"
    } else if records.is_empty() {
        "not_found"
    } else {
        "found"
    };
    Ok(WindowsIeHistoryResult {
        extractor: "windows_iehistory",
        status,
        selected_layout: Some(layout),
        page_frame_source: image.page_frame_source(),
        records,
        scanned_tags,
        candidate_records: visited.len(),
        rejected_candidates,
        process_mapping_failures,
        result_limit: max_results,
        truncated,
        completed_checks: {
            let mut checks = vec![
                "Windows process candidates were scanned".to_string(),
                "requested URL, DEST, LEAK, and REDR cache markers were reverse-mapped through process page tables"
                    .to_string(),
                "record lengths, timestamps, URL offsets, and bounded strings were validated"
                    .to_string(),
            ];
            if let Some(mode) = paging_mode {
                checks.push(format!(
                    "validated XP paging mode: {}",
                    match mode {
                        WindowsX86PagingMode::Pae => "PAE",
                        WindowsX86PagingMode::NonPae => "non-PAE",
                    }
                ));
            }
            checks
        },
        limitations: vec![
            "Deleted LEAK and redirected REDR scans are opt-in, matching Volatility 2; they are absent unless requested.",
            "IE cache layouts support Windows 7 SP1 x64 and XP SP3 x86 only.",
            "Cache records can be stale and do not prove a user viewed or downloaded the URL content.",
            "URL and cache-name strings cut off by unmapped pages are returned with partial status.",
            "Record data bytes are summarized by declared size and a short text preview; the full cached object is not exported.",
        ],
    })
}

fn plausible_record_at_file(image: &MemoryImage, file_offset: u64, cache_type: &str) -> Option<()> {
    if cache_type == "DEST" {
        let head = image.read_file_range(file_offset, 0x60).ok()?;
        let (modified, accessed, url_offset) = validate_dest_header(&head)?;
        let url_data = image
            .read_file_range(file_offset + url_offset as u64, MAX_URL_BYTES)
            .ok()?;
        let (url, _) = decode_dest_strings(&url_data)?;
        return (modified != 0 && accessed != 0 && url.len() >= 4 && url.contains(':'))
            .then_some(());
    }
    if cache_type == "REDR" {
        let head = image.read_file_range(file_offset, 0x14).ok()?;
        let length = (u32_at(&head, 4)? as usize).checked_mul(0x80)?;
        if head.get(..4)? != b"REDR" || !(0x80..=MAX_RECORD_LENGTH).contains(&length) {
            return None;
        }
        let url = image
            .read_file_range(file_offset + 0x10, (length - 0x10).min(MAX_URL_BYTES))
            .ok()?;
        let url = c_string_prefix(&url);
        return (url.len() >= 4 && url.contains(':')).then_some(());
    }
    let head = image.read_file_range(file_offset, 0x50).ok()?;
    validate_record_header(head, cache_type).map(|_| ())
}

fn read_ie_range(
    image: &MemoryImage,
    dtb: u64,
    address: u64,
    length: usize,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<Vec<u8>> {
    match paging_mode {
        Some(mode) => read_xp_range(image, dtb, mode, address, length),
        None => read_virtual_range_windows_x86_64(image, dtb, address, length),
    }
}

fn validate_record_header(
    bytes: &[u8],
    cache_type: &str,
) -> Option<(usize, u64, u64, usize, usize, u32)> {
    let expected_tag = match cache_type {
        "URL " => URL_TAG,
        "LEAK" => b"LEAK",
        _ => return None,
    };
    if bytes.get(..4)? != expected_tag {
        return None;
    }
    let length = (u32_at(bytes, 4)? as usize).checked_mul(0x80)?;
    if !(0x80..=MAX_RECORD_LENGTH).contains(&length) || length % 0x80 != 0 {
        return None;
    }
    let modified = u64_at(bytes, 8)?;
    let accessed = u64_at(bytes, 0x10)?;
    if !plausible_filetime(modified) || !plausible_filetime(accessed) {
        return None;
    }
    let url_offset = *bytes.get(0x34)? as usize;
    let file_offset = u32_at(bytes, 0x3c)? as usize;
    let data_offset = u32_at(bytes, 0x44)? as usize;
    let data_size = u32_at(bytes, 0x48)?;
    if url_offset < 0x4c || url_offset >= length {
        return None;
    }
    if file_offset != 0 && file_offset >= length {
        return None;
    }
    if data_offset != 0 && data_offset >= length {
        return None;
    }
    Some((
        length,
        modified,
        accessed,
        url_offset,
        file_offset,
        data_size,
    ))
}

fn validate_dest_header(bytes: &[u8]) -> Option<(u64, u64, usize)> {
    if bytes.get(..4)? != b"DEST" || bytes.len() < 0x60 {
        return None;
    }
    let modified = u64_at(bytes, 0x1c)?;
    let accessed = u64_at(bytes, 0x24)?;
    if !plausible_filetime(modified) || !plausible_filetime(accessed) {
        return None;
    }
    // Volatility's DEST vtype places URLStart itself at record offset 0x5e;
    // it reads the UTF-16 URL beginning at that field's address.
    Some((modified, accessed, 0x5e))
}

fn parse_record(
    image: &MemoryImage,
    process: &crate::windows_processes::WindowsProcess,
    layout: &str,
    paging_mode: Option<WindowsX86PagingMode>,
    address: u64,
    file_offset: u64,
    cache_type: &str,
) -> Result<Option<WindowsIeHistoryRecord>> {
    if cache_type == "DEST" {
        return parse_dest_record(image, process, layout, paging_mode, address, file_offset);
    }
    if cache_type == "REDR" {
        return parse_redr_record(image, process, layout, paging_mode, address, file_offset);
    }
    let Ok(header) = read_ie_range(
        image,
        process.directory_table_base,
        address,
        0x50,
        paging_mode,
    ) else {
        return Ok(None);
    };
    let Some((length, modified, accessed, url_offset, cache_file_offset, data_size)) =
        validate_record_header(&header, cache_type)
    else {
        return Ok(None);
    };
    let url_read = read_virtual_c_string(
        image,
        process.directory_table_base,
        address + url_offset as u64,
        (length - url_offset).min(MAX_URL_BYTES),
        paging_mode,
    );
    let Ok((strings, url_status)) = url_read else {
        return Ok(None);
    };
    let url = String::from_utf8_lossy(&strings).trim().to_string();
    if url.len() < 4 || !url.contains(':') {
        return Ok(None);
    }
    let (file_name, file_name_status) = if cache_file_offset > 0 {
        match read_virtual_c_string(
            image,
            process.directory_table_base,
            address + cache_file_offset as u64,
            (length - cache_file_offset).min(MAX_URL_BYTES),
            paging_mode,
        ) {
            Ok((file_bytes, read_status)) => {
                let name = Some(String::from_utf8_lossy(&file_bytes).trim().to_string())
                    .filter(|name| !name.is_empty());
                let status = if name.is_none() {
                    "empty"
                } else if read_status == "terminated" {
                    "read"
                } else {
                    "partial"
                };
                (name, status)
            }
            Err(_) => (None, "unavailable"),
        }
    } else {
        (None, "not_present")
    };
    let data_preview = header
        .get(0x4c..)
        .and_then(|_| {
            if data_size == 0 {
                return Some(String::new());
            }
            let data_offset = u32_at(&header, 0x44)? as usize;
            if data_offset == 0 || data_offset >= length {
                return Some(String::new());
            }
            let amount = (data_size as usize).min(64).min(length - data_offset);
            let data = read_ie_range(
                image,
                process.directory_table_base,
                address + data_offset as u64,
                amount,
                paging_mode,
            )
            .ok()?;
            Some(
                String::from_utf8_lossy(&data)
                    .trim_matches('\0')
                    .to_string(),
            )
        })
        .unwrap_or_default();
    let translated = if layout == WIN7 {
        crate::x86_paging::translate_windows_x86_64(image, process.directory_table_base, address)
    } else {
        translate_xp_address(
            image,
            process.directory_table_base,
            paging_mode.unwrap_or(WindowsX86PagingMode::Pae),
            address,
        )
    }
    .ok()
    .flatten();
    let source_file_offset =
        translated.and_then(|physical| image.physical_to_file_offset(physical));
    Ok(Some(WindowsIeHistoryRecord {
        process_name: process.image_name.clone(),
        pid: process.pid,
        cache_type: cache_type.into(),
        virtual_address: address,
        source_file_offset: source_file_offset.or(Some(file_offset)),
        record_length: length,
        url,
        title: None,
        url_status,
        last_modified_filetime: modified,
        last_accessed_filetime: accessed,
        file_name,
        file_name_status,
        data_size,
        data_preview,
    }))
}

fn parse_redr_record(
    image: &MemoryImage,
    process: &crate::windows_processes::WindowsProcess,
    layout: &str,
    paging_mode: Option<WindowsX86PagingMode>,
    address: u64,
    file_offset: u64,
) -> Result<Option<WindowsIeHistoryRecord>> {
    let Ok(header) = read_ie_range(
        image,
        process.directory_table_base,
        address,
        0x14,
        paging_mode,
    ) else {
        return Ok(None);
    };
    if header.get(..4) != Some(b"REDR") {
        return Ok(None);
    }
    let Some(length) = u32_at(&header, 4)
        .and_then(|size| (size as usize).checked_mul(0x80))
        .filter(|length| (0x80..=MAX_RECORD_LENGTH).contains(length))
    else {
        return Ok(None);
    };
    let Ok(url_bytes) = read_ie_range(
        image,
        process.directory_table_base,
        address + 0x10,
        (length - 0x10).min(MAX_URL_BYTES),
        paging_mode,
    ) else {
        return Ok(None);
    };
    let url_status = if url_bytes.contains(&0) {
        "terminated"
    } else {
        "bounded"
    };
    let url = c_string_prefix(&url_bytes);
    if url.len() < 4 || !url.contains(':') {
        return Ok(None);
    }
    let translated = if layout == WIN7 {
        crate::x86_paging::translate_windows_x86_64(image, process.directory_table_base, address)
    } else {
        translate_xp_address(
            image,
            process.directory_table_base,
            paging_mode.unwrap_or(WindowsX86PagingMode::Pae),
            address,
        )
    }
    .ok()
    .flatten();
    let source_file_offset =
        translated.and_then(|physical| image.physical_to_file_offset(physical));
    Ok(Some(WindowsIeHistoryRecord {
        process_name: process.image_name.clone(),
        pid: process.pid,
        cache_type: "REDR".into(),
        virtual_address: address,
        source_file_offset: source_file_offset.or(Some(file_offset)),
        record_length: length,
        url,
        title: None,
        url_status,
        last_modified_filetime: 0,
        last_accessed_filetime: 0,
        file_name: None,
        file_name_status: "not_present",
        data_size: 0,
        data_preview: String::new(),
    }))
}

fn parse_dest_record(
    image: &MemoryImage,
    process: &crate::windows_processes::WindowsProcess,
    layout: &str,
    paging_mode: Option<WindowsX86PagingMode>,
    address: u64,
    file_offset: u64,
) -> Result<Option<WindowsIeHistoryRecord>> {
    let Ok(header) = read_ie_range(
        image,
        process.directory_table_base,
        address,
        0x60,
        paging_mode,
    ) else {
        return Ok(None);
    };
    let Some((modified, accessed, url_offset)) = validate_dest_header(&header) else {
        return Ok(None);
    };
    let url_address = address.saturating_add(url_offset as u64);
    let Ok(url_bytes) = read_ie_range(
        image,
        process.directory_table_base,
        url_address,
        MAX_URL_BYTES,
        paging_mode,
    ) else {
        return Ok(None);
    };
    let Some((url, title)) = decode_dest_strings(&url_bytes) else {
        return Ok(None);
    };
    if url.len() < 4 || !url.contains(':') {
        return Ok(None);
    }
    let translated = if layout == WIN7 {
        crate::x86_paging::translate_windows_x86_64(image, process.directory_table_base, address)
    } else {
        translate_xp_address(
            image,
            process.directory_table_base,
            paging_mode.unwrap_or(WindowsX86PagingMode::Pae),
            address,
        )
    }
    .ok()
    .flatten();
    let source_file_offset =
        translated.and_then(|physical| image.physical_to_file_offset(physical));
    Ok(Some(WindowsIeHistoryRecord {
        process_name: process.image_name.clone(),
        pid: process.pid,
        cache_type: "DEST".into(),
        virtual_address: address,
        source_file_offset: source_file_offset.or(Some(file_offset)),
        record_length: 0,
        url,
        title,
        url_status: "terminated",
        last_modified_filetime: modified,
        last_accessed_filetime: accessed,
        file_name: None,
        file_name_status: "not_present",
        data_size: 0,
        data_preview: String::new(),
    }))
}

fn decode_dest_strings(bytes: &[u8]) -> Option<(String, Option<String>)> {
    let mut url_end = None;
    let mut index = 0usize;
    while index + 1 < bytes.len() {
        if bytes[index] == 0 && bytes[index + 1] == 0 {
            url_end = Some(index);
            break;
        }
        index += 2;
    }
    let url_end = url_end?;
    let url = decode_utf16le(&bytes[..url_end]);
    if url.is_empty() {
        return None;
    }
    let title_start = url_end.checked_add(2)?;
    let mut title_end = None;
    index = title_start;
    while index + 1 < bytes.len() {
        if bytes[index] == 0 && bytes[index + 1] == 0 {
            title_end = Some(index);
            break;
        }
        index += 2;
    }
    let title = title_end
        .map(|end| decode_utf16le(&bytes[title_start..end]))
        .filter(|title| !title.is_empty());
    Some((url, title))
}

fn decode_utf16le(bytes: &[u8]) -> String {
    String::from_utf16_lossy(
        &bytes
            .chunks_exact(2)
            .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
            .collect::<Vec<_>>(),
    )
    .trim()
    .to_string()
}

fn c_string_prefix(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).trim().to_string()
}

fn read_virtual_c_string(
    image: &MemoryImage,
    directory_table_base: u64,
    address: u64,
    max_length: usize,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<(Vec<u8>, &'static str)> {
    let mut output = Vec::with_capacity(max_length.min(256));
    while output.len() < max_length {
        let current = address
            .checked_add(output.len() as u64)
            .ok_or_else(|| anyhow::anyhow!("virtual string address overflow"))?;
        let page_remaining = (0x1000 - (current & 0xfff)) as usize;
        let amount = page_remaining.min(max_length - output.len());
        let chunk = match read_ie_range(image, directory_table_base, current, amount, paging_mode) {
            Ok(chunk) => chunk,
            Err(_error) if !output.is_empty() => return Ok((output, "partial")),
            Err(error) => return Err(error),
        };
        if let Some(end) = chunk.iter().position(|byte| *byte == 0) {
            output.extend_from_slice(&chunk[..end]);
            return Ok((output, "terminated"));
        }
        output.extend_from_slice(&chunk);
    }
    Ok((output, "bounded"))
}

fn plausible_filetime(value: u64) -> bool {
    // Keep the same 1999–2074 time window used by Volatility's IE record validator.
    (125_911_584_000_000_000..149_532_192_000_000_000).contains(&value)
}

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn u64_at(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset + 8)?.try_into().ok()?,
    ))
}

fn blocked_result(
    image: &MemoryImage,
    selected_layout: Option<&'static str>,
    max_results: usize,
    reason: &'static str,
) -> WindowsIeHistoryResult {
    WindowsIeHistoryResult {
        extractor: "windows_iehistory",
        status: "blocked",
        selected_layout,
        page_frame_source: image.page_frame_source(),
        records: Vec::new(),
        scanned_tags: 0,
        candidate_records: 0,
        rejected_candidates: 0,
        process_mapping_failures: 0,
        result_limit: max_results,
        truncated: false,
        completed_checks: vec!["Windows process build context was checked".into()],
        limitations: vec![reason],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
        bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn page_boundary_image(bytes_at_end: &[u8]) -> (tempfile::NamedTempFile, MemoryImage) {
        let mut bytes = vec![0; 0x7000];
        put_u64(&mut bytes, 0x1000, 0x2003);
        put_u64(&mut bytes, 0x2000, 0x3003);
        put_u64(&mut bytes, 0x3000 + 2 * 8, 0x4003);
        put_u64(&mut bytes, 0x4000, 0x5003);
        let end = 0x5000 + 0x1000;
        bytes[end - bytes_at_end.len()..end].copy_from_slice(bytes_at_end);
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), &bytes).unwrap();
        let image = MemoryImage::open(file.path()).unwrap();
        (file, image)
    }

    #[test]
    fn validates_supported_url_cache_headers() {
        let mut bytes = vec![0; 0x50];
        bytes[..4].copy_from_slice(URL_TAG);
        bytes[4..8].copy_from_slice(&6u32.to_le_bytes());
        bytes[8..16].copy_from_slice(&130_000_000_000_000_000u64.to_le_bytes());
        bytes[0x10..0x18].copy_from_slice(&130_000_000_000_000_000u64.to_le_bytes());
        bytes[0x34] = 0x50;
        bytes[0x3c..0x40].copy_from_slice(&0u32.to_le_bytes());
        bytes[0x44..0x48].copy_from_slice(&0u32.to_le_bytes());
        assert!(validate_record_header(&bytes).is_some());
        bytes[4..8].copy_from_slice(&0u32.to_le_bytes());
        assert!(validate_record_header(&bytes).is_none());
    }

    #[test]
    fn stops_at_a_string_terminator_before_an_unmapped_next_page() {
        let (_file, image) = page_boundary_image(b"url\0");
        let string = read_virtual_c_string(&image, 0x1000, 0x0040_0ffc, 16, None).unwrap();
        assert_eq!(string, (b"url".to_vec(), "terminated"));
    }

    #[test]
    fn preserves_string_prefix_when_the_next_page_is_unmapped() {
        let (_file, image) = page_boundary_image(b"https://abc");
        let string = read_virtual_c_string(&image, 0x1000, 0x0040_0ff5, 16, None).unwrap();
        assert_eq!(string, (b"https://abc".to_vec(), "partial"));
    }
}
