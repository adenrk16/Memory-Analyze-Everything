use anyhow::Result;
use serde::Serialize;
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use crate::image::MemoryImage;
use crate::strings::{MemoryString, StringEncoding, extract_image_strings};
use crate::windows_memmap::extract_windows_memmap;
use crate::windows_processes::scan_windows_processes;

const MAX_RESULTS: usize = 100_000;
const PAGE_SIZE: u64 = 4096;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsStringRow {
    pub file_offset: u64,
    pub physical_address: Option<u64>,
    pub process_id: Option<u64>,
    pub process_name: Option<String>,
    pub virtual_address: Option<u64>,
    pub encoding: StringEncoding,
    pub text: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsStringsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub pid_filter: Option<u64>,
    pub scanned_string_count: usize,
    pub attributed_string_count: usize,
    pub row_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub rows: Vec<WindowsStringRow>,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Extract printable image strings and attribute captured process VAD pages.
pub fn scan_windows_strings(
    image: &MemoryImage,
    pid_filter: Option<u64>,
    min_chars: usize,
    max_results: usize,
    ascii: bool,
    utf16le: bool,
) -> Result<WindowsStringsResult> {
    let max_results = max_results.clamp(1, MAX_RESULTS);
    let processes = scan_windows_processes(image, 100_000)?;
    let strings =
        extract_image_strings(image, min_chars.clamp(2, 1024), max_results, ascii, utf16le)?;
    let input_truncated = strings.len() == max_results;
    attribute_strings(
        image,
        &processes,
        pid_filter,
        strings,
        max_results,
        input_truncated,
    )
}

/// Attribute decimal offsets from a standard `strings -t d` output file.
pub fn scan_windows_strings_file(
    image: &MemoryImage,
    strings_file: &Path,
    pid_filter: Option<u64>,
    max_results: usize,
) -> Result<WindowsStringsResult> {
    let max_results = max_results.clamp(1, MAX_RESULTS);
    let mut strings = Vec::new();
    let mut parse_diagnostics = Vec::new();
    let mut input_truncated = false;
    for (line_index, line) in BufReader::new(File::open(strings_file)?)
        .lines()
        .enumerate()
    {
        let line = line?;
        let line = line.trim_start();
        if line.is_empty() {
            continue;
        }
        let Some((offset, text)) = line.split_once(char::is_whitespace) else {
            parse_diagnostics.push(format!("line {} has no offset and string", line_index + 1));
            continue;
        };
        let Ok(offset) = offset.parse::<u64>() else {
            parse_diagnostics.push(format!(
                "line {} has an invalid decimal offset",
                line_index + 1
            ));
            continue;
        };
        let text = text.trim_start();
        if text.is_empty() {
            parse_diagnostics.push(format!("line {} has an empty string", line_index + 1));
            continue;
        }
        if strings.len() == max_results {
            input_truncated = true;
            break;
        }
        strings.push(MemoryString {
            offset,
            physical_address: image.file_offset_to_physical(offset),
            encoding: StringEncoding::Ascii,
            text: text.to_string(),
        });
    }
    let processes = scan_windows_processes(image, 100_000)?;
    let mut result = attribute_strings(
        image,
        &processes,
        pid_filter,
        strings,
        max_results,
        input_truncated,
    )?;
    if !parse_diagnostics.is_empty() && result.status != "blocked" {
        result.status = "incomplete";
    }
    result.completed_checks.insert(
        0,
        "parsed decimal offsets and strings from a supplied strings output file".into(),
    );
    result.diagnostics.splice(0..0, parse_diagnostics);
    Ok(result)
}

fn attribute_strings(
    image: &MemoryImage,
    processes: &crate::windows_processes::WindowsProcessResult,
    pid_filter: Option<u64>,
    strings: Vec<MemoryString>,
    max_results: usize,
    input_truncated: bool,
) -> Result<WindowsStringsResult> {
    let memmap = extract_windows_memmap(image, processes, pid_filter, 100_000)?;
    let mut reverse_map: HashMap<u64, Vec<_>> = HashMap::new();
    for mapping in &memmap.mappings {
        if mapping.captured != Some(true) {
            continue;
        }
        if let Some(physical) = mapping.physical_address {
            reverse_map
                .entry(physical & !(PAGE_SIZE - 1))
                .or_default()
                .push(mapping);
        }
    }

    let mut rows = Vec::new();
    let mut attributed_string_count = 0;
    let mut rows_truncated = false;
    for string in &strings {
        if rows.len() >= max_results {
            rows_truncated = true;
            break;
        }
        let matches = string
            .physical_address
            .and_then(|physical| reverse_map.get(&(physical & !(PAGE_SIZE - 1))))
            .into_iter()
            .flatten()
            .filter_map(|mapping| {
                let physical_start = mapping.physical_address?;
                let offset = string.physical_address?.checked_sub(physical_start)?;
                if offset >= mapping.page_size {
                    return None;
                }
                Some((mapping, mapping.virtual_address.checked_add(offset)?))
            })
            .collect::<Vec<_>>();
        if matches.is_empty() {
            rows.push(unattributed_row(string));
            continue;
        }
        attributed_string_count += 1;
        for (mapping, virtual_address) in matches {
            if rows.len() >= max_results {
                rows_truncated = true;
                break;
            }
            rows.push(WindowsStringRow {
                file_offset: string.offset,
                physical_address: string.physical_address,
                process_id: Some(mapping.pid),
                process_name: Some(mapping.process_image_name.clone()),
                virtual_address: Some(virtual_address),
                encoding: string.encoding,
                text: string.text.clone(),
            });
        }
        if rows_truncated {
            break;
        }
    }

    let truncated = input_truncated || memmap.truncated || rows_truncated;
    let mut diagnostics = processes
        .active_list_diagnostic
        .iter()
        .cloned()
        .collect::<Vec<_>>();
    diagnostics.extend(memmap.diagnostics.iter().take(100).cloned());
    if input_truncated {
        diagnostics.push(format!(
            "physical string scan reached the {max_results} string limit"
        ));
    }
    if rows_truncated {
        diagnostics.push(format!(
            "process-attributed output reached the {max_results} row limit"
        ));
    }
    let status = if truncated
        || processes.status != "found"
        || processes.active_list_status != "complete"
        || memmap.status != "complete"
    {
        "incomplete"
    } else if strings.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "found"
    };

    Ok(WindowsStringsResult {
        extractor: "windows-strings",
        status,
        selected_layout: processes.selected_layout,
        pid_filter,
        scanned_string_count: strings.len(),
        attributed_string_count,
        row_count: rows.len(),
        result_limit: max_results,
        truncated,
        rows,
        diagnostics,
        completed_checks: vec![
            "extracted printable strings from captured image bytes with file and physical offsets"
                .into(),
            "matched captured physical pages against supported Windows process VAD mappings".into(),
        ],
        limitations: vec![
            "Only captured process VAD pages are attributed; kernel and loaded-module virtual mappings are not included.",
            "Strings beginning in uncaptured or unmapped pages remain unattributed; each string is attributed by its first byte.",
            "Windows 7 SP1 x64, XP SP2/SP3 x86, and supported PDB-derived AMD64 VAD layouts are supported.",
            "Image-backed comparison with Volatility Windows Strings is pending.",
        ],
    })
}

fn unattributed_row(string: &MemoryString) -> WindowsStringRow {
    WindowsStringRow {
        file_offset: string.offset,
        physical_address: string.physical_address,
        process_id: None,
        process_name: None,
        virtual_address: None,
        encoding: string.encoding,
        text: string.text.clone(),
    }
}
