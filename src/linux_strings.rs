use anyhow::Result;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::linux_memory_regions::scan_linux_memmap;
use crate::linux_processes::scan_linux_processes;
use crate::strings::{MemoryString, StringEncoding, extract_image_strings};

const MAX_LINUX_STRING_ROWS: usize = 100_000;
const MAX_MAPPINGS: usize = 100_000;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxStringRow {
    pub file_offset: u64,
    pub physical_address: Option<u64>,
    pub process_id: Option<u32>,
    pub process_name: Option<String>,
    pub virtual_address: Option<u64>,
    pub encoding: StringEncoding,
    pub text: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxStringsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub pid_filter: Option<u32>,
    pub scanned_string_count: usize,
    pub attributed_string_count: usize,
    pub row_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub rows: Vec<LinuxStringRow>,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Debug)]
struct MappingSpan {
    physical_start: u64,
    physical_end: u64,
    virtual_start: u64,
    pid: u32,
    process_name: String,
}

/// Extract physical-image strings and map captured Linux process pages back to virtual addresses.
pub fn scan_linux_strings(
    image: &MemoryImage,
    pid_filter: Option<u32>,
    min_chars: usize,
    max_results: usize,
    ascii: bool,
    utf16le: bool,
) -> Result<LinuxStringsResult> {
    let max_results = max_results.clamp(1, MAX_LINUX_STRING_ROWS);
    let processes = scan_linux_processes(image, 100_000)?;
    let mappings = scan_linux_memmap(image, &processes, pid_filter, MAX_MAPPINGS)?;
    let mut strings = extract_image_strings(image, min_chars, max_results, ascii, utf16le)?;
    strings.sort_unstable_by_key(|item| (item.offset, item.encoding as u8));
    let input_truncated = strings.len() == max_results;

    let mut spans = Vec::new();
    for process in &mappings.processes {
        for mapping in &process.mappings {
            if mapping.mapping_status != "mapped_and_captured" {
                continue;
            }
            let Some(physical_start) = mapping.physical_address else {
                continue;
            };
            let Some(remaining_vma_bytes) = mapping.vma_end.checked_sub(mapping.virtual_address)
            else {
                continue;
            };
            if mapping.page_size == 0 {
                continue;
            }
            let bytes_to_page_boundary =
                mapping.page_size - mapping.virtual_address % mapping.page_size;
            let covered_bytes = bytes_to_page_boundary.min(remaining_vma_bytes);
            let Some(physical_end) = physical_start.checked_add(covered_bytes) else {
                continue;
            };
            spans.push(MappingSpan {
                physical_start,
                physical_end,
                virtual_start: mapping.virtual_address,
                pid: mapping.pid,
                process_name: mapping.comm.clone(),
            });
        }
    }
    spans.sort_unstable_by_key(|span| (span.physical_start, span.physical_end, span.pid));
    let mut prefix_max_end = Vec::with_capacity(spans.len());
    let mut maximum_end = 0u64;
    for span in &spans {
        maximum_end = maximum_end.max(span.physical_end);
        prefix_max_end.push(maximum_end);
    }

    let mut rows = Vec::new();
    let mut attributed_string_count = 0usize;
    let mut rows_truncated = false;
    for string in &strings {
        if rows.len() >= max_results {
            rows_truncated = true;
            break;
        }
        let matches = string
            .physical_address
            .map(|physical| find_mappings(&spans, &prefix_max_end, physical))
            .unwrap_or_default();
        if matches.is_empty() {
            rows.push(unattributed_row(string));
            continue;
        }
        let physical_address = string.physical_address.unwrap_or_default();
        let mut attributed = false;
        for span in matches {
            if rows.len() >= max_results {
                rows_truncated = true;
                break;
            }
            let Some(virtual_address) = span
                .virtual_start
                .checked_add(physical_address.saturating_sub(span.physical_start))
            else {
                continue;
            };
            if physical_address < span.physical_start || physical_address >= span.physical_end {
                continue;
            }
            attributed = true;
            rows.push(LinuxStringRow {
                file_offset: string.offset,
                physical_address: string.physical_address,
                process_id: Some(span.pid),
                process_name: Some(span.process_name.clone()),
                virtual_address: Some(virtual_address),
                encoding: string.encoding,
                text: string.text.clone(),
            });
        }
        if attributed {
            attributed_string_count += 1;
        } else {
            rows.push(unattributed_row(string));
        }
        if rows_truncated {
            break;
        }
    }

    let truncated = input_truncated || mappings.truncated || rows_truncated;
    let active_list_incomplete = processes.active_list_status != "complete";
    let status = if truncated
        || process_status_incomplete(processes.status)
        || process_status_incomplete(mappings.status)
        || active_list_incomplete
    {
        "incomplete"
    } else if strings.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    let mut diagnostics = Vec::new();
    if process_status_incomplete(processes.status) {
        diagnostics.push(format!("linux.pslist returned {}", processes.status));
    }
    if active_list_incomplete {
        diagnostics.push(format!(
            "linux.pslist active-list validation returned {}: {}",
            processes.active_list_status,
            processes
                .active_list_diagnostic
                .as_deref()
                .unwrap_or("no active-list diagnostic was returned")
        ));
    }
    if process_status_incomplete(mappings.status) {
        diagnostics.push(format!("linux.memmap returned {}", mappings.status));
        diagnostics.extend(mappings.diagnostics.iter().take(100).cloned());
    }
    if input_truncated {
        diagnostics.push(format!(
            "physical string scan reached the {max_results} row limit"
        ));
    }
    if rows_truncated {
        diagnostics.push(format!(
            "attributed string rows reached the {max_results} row limit"
        ));
    }
    if mappings.truncated {
        diagnostics.push(format!(
            "process mapping scan reached the {MAX_MAPPINGS} row limit"
        ));
    }

    Ok(LinuxStringsResult {
        extractor: "linux-strings",
        status,
        kernel_release: processes.kernel_release.clone(),
        profile_source: processes.profile_source.clone(),
        pid_filter,
        scanned_string_count: strings.len(),
        attributed_string_count,
        row_count: rows.len(),
        result_limit: max_results,
        truncated,
        rows,
        diagnostics,
        completed_checks: vec![
            "Extracted printable strings from captured image bytes and retained physical/file offsets."
                .into(),
            "Matched captured physical pages against profile-derived Linux process virtual mappings."
                .into(),
        ],
        limitations: vec![
            "Only process user mappings are attributed; Volatility kernel-space and loaded-module virtual mappings are not yet included.",
            "Strings in uncaptured pages remain unattributed, and process mapping failures are listed in diagnostics.",
            "A string may appear in more than one process mapping when physical pages are shared.",
            "The Linux process profile and page-table walk must match the image; physical offsets are not inferred for images without a physical map.",
            "Volatility 2 image comparison remains pending.",
        ],
    })
}

fn find_mappings<'a>(
    spans: &'a [MappingSpan],
    prefix_max_end: &[u64],
    physical_address: u64,
) -> Vec<&'a MappingSpan> {
    let mut low = 0usize;
    let mut high = spans.len();
    while low < high {
        let middle = low + (high - low) / 2;
        if spans[middle].physical_start <= physical_address {
            low = middle + 1;
        } else {
            high = middle;
        }
    }
    let mut matches = Vec::new();
    let mut index = low;
    while index > 0 {
        index -= 1;
        if prefix_max_end[index] <= physical_address {
            break;
        }
        let span = &spans[index];
        if physical_address < span.physical_end {
            matches.push(span);
        }
    }
    matches
}

fn unattributed_row(string: &MemoryString) -> LinuxStringRow {
    LinuxStringRow {
        file_offset: string.offset,
        physical_address: string.physical_address,
        process_id: None,
        process_name: None,
        virtual_address: None,
        encoding: string.encoding,
        text: string.text.clone(),
    }
}

fn process_status_incomplete(status: &str) -> bool {
    !matches!(status, "found" | "complete" | "not_found")
}
