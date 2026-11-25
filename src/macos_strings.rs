use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_memory_regions::scan_macos_memory_regions;
use crate::macos_processes::{
    load_isf, read_virtual_u32, read_virtual_u64, scan_macos_processes, translate_x64,
};
use crate::strings::{MemoryString, StringEncoding, extract_image_strings};

const MAX_MACOS_STRING_ROWS: usize = 100_000;
const MAX_PROCESS_PAGES: usize = 250_000;
const PAGE_SIZE: u64 = 4096;

#[derive(Clone, Debug, Serialize)]
pub struct MacosStringRow {
    pub file_offset: u64,
    pub physical_address: Option<u64>,
    pub process_id: Option<i32>,
    pub process_name: Option<String>,
    pub virtual_address: Option<u64>,
    pub encoding: StringEncoding,
    pub text: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosStringsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub symbol_source: Option<String>,
    pub pid_filter: Option<i32>,
    pub scanned_string_count: usize,
    pub attributed_string_count: usize,
    pub row_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub rows: Vec<MacosStringRow>,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Debug)]
struct MappingSpan {
    physical_start: u64,
    physical_end: u64,
    virtual_start: u64,
    pid: i32,
    name: String,
}

#[derive(Clone, Copy)]
struct PageTableLayout {
    proc_task: u64,
    task_map: u64,
    map_pmap: u64,
    pmap_cr3: u64,
    pmap_mode: u64,
    mode_64: u32,
}

/// Extract physical-image strings and attribute captured pages to macOS process VMAs.
pub fn scan_macos_strings(
    image: &MemoryImage,
    pid_filter: Option<i32>,
    min_chars: usize,
    max_results: usize,
    ascii: bool,
    utf16le: bool,
    symbols_path: Option<&Path>,
) -> Result<MacosStringsResult> {
    let max_results = max_results.clamp(1, MAX_MACOS_STRING_ROWS);
    let process_scan = scan_macos_processes(image, 100_000, symbols_path)?;
    let regions = scan_macos_memory_regions(image, pid_filter, 100_000, symbols_path)?;
    let Some(symbol_source) = process_scan.symbol_source.as_deref() else {
        return empty_result(
            process_scan.status,
            process_scan.kernel_banner,
            pid_filter,
            max_results,
            process_scan.limitations,
        );
    };
    let Some(kernel_root) = process_scan.kernel_page_table_root else {
        return empty_result(
            process_scan.status,
            process_scan.kernel_banner,
            pid_filter,
            max_results,
            process_scan.limitations,
        );
    };
    let isf = load_isf(Path::new(symbol_source))?;
    let layout = page_table_layout(&isf)?;
    let mut spans = Vec::new();
    let mut diagnostics = Vec::new();
    let mut incomplete_processes = 0usize;
    let mut page_attempts = 0usize;
    let mut unreadable_pages = 0usize;
    let mut page_limit_reached = false;
    for process_regions in &regions.processes {
        let Some(process) = process_scan
            .processes
            .iter()
            .find(|process| process.pid == process_regions.pid)
        else {
            incomplete_processes += 1;
            add_diagnostic(
                &mut diagnostics,
                format!("PID {} has no active process record", process_regions.pid),
            );
            continue;
        };
        if process_regions.status != "complete" {
            incomplete_processes += 1;
            if let Some(message) = &process_regions.diagnostic {
                add_diagnostic(&mut diagnostics, format!("PID {}: {message}", process.pid));
            }
        }
        let root = match process_page_table_root(
            image,
            kernel_root,
            process.kernel_virtual_address,
            layout,
        ) {
            Ok(root) => root,
            Err(error) => {
                incomplete_processes += 1;
                add_diagnostic(
                    &mut diagnostics,
                    format!("PID {} page-table root unavailable: {error:#}", process.pid),
                );
                continue;
            }
        };
        for region in &process_regions.regions {
            let mut virtual_address = region.start;
            while virtual_address < region.end {
                if page_attempts >= MAX_PROCESS_PAGES {
                    page_limit_reached = true;
                    break;
                }
                page_attempts += 1;
                let page_length =
                    (PAGE_SIZE - virtual_address % PAGE_SIZE).min(region.end - virtual_address);
                match translate_x64(image, root, virtual_address) {
                    Ok(physical_address)
                        if image
                            .read_physical_range(physical_address, page_length as usize)
                            .is_ok() =>
                    {
                        if let Some(physical_end) = physical_address.checked_add(page_length) {
                            spans.push(MappingSpan {
                                physical_start: physical_address,
                                physical_end,
                                virtual_start: virtual_address,
                                pid: process.pid,
                                name: process.name.clone(),
                            });
                        } else {
                            unreadable_pages += 1;
                        }
                    }
                    _ => unreadable_pages += 1,
                }
                virtual_address += page_length;
            }
            if page_limit_reached {
                break;
            }
        }
        if page_limit_reached {
            break;
        }
    }
    if page_limit_reached {
        add_diagnostic(
            &mut diagnostics,
            format!("process-page attribution reached the {MAX_PROCESS_PAGES} page bound"),
        );
    }
    if unreadable_pages > 0 {
        add_diagnostic(
            &mut diagnostics,
            format!(
                "{unreadable_pages} process VMA page(s) were unmapped or absent from the capture"
            ),
        );
    }
    spans.sort_unstable_by_key(|span| (span.physical_start, span.physical_end, span.pid));
    let mut prefix_max_end = Vec::with_capacity(spans.len());
    let mut maximum_end = 0u64;
    for span in &spans {
        maximum_end = maximum_end.max(span.physical_end);
        prefix_max_end.push(maximum_end);
    }

    let strings = extract_image_strings(image, min_chars, max_results, ascii, utf16le)?;
    let input_truncated = strings.len() == max_results;
    let mut rows = Vec::new();
    let mut attributed_string_count = 0usize;
    let mut row_limit_reached = false;
    for string in &strings {
        if rows.len() >= max_results {
            row_limit_reached = true;
            break;
        }
        let matches = string
            .physical_address
            .map(|address| find_mappings(&spans, &prefix_max_end, address))
            .unwrap_or_default();
        let mut attributed = false;
        for span in matches {
            if rows.len() >= max_results {
                row_limit_reached = true;
                break;
            }
            let physical_address = string.physical_address.unwrap_or_default();
            if physical_address < span.physical_start || physical_address >= span.physical_end {
                continue;
            }
            let Some(virtual_address) = span
                .virtual_start
                .checked_add(physical_address - span.physical_start)
            else {
                continue;
            };
            attributed = true;
            rows.push(attributed_row(string, span, virtual_address));
        }
        if attributed {
            attributed_string_count += 1;
        } else {
            rows.push(unattributed_row(string));
        }
        if row_limit_reached {
            break;
        }
    }
    let truncated = input_truncated || regions.truncated || page_limit_reached || row_limit_reached;
    if input_truncated {
        add_diagnostic(
            &mut diagnostics,
            format!("physical string scan reached the {max_results} result bound"),
        );
    }
    if row_limit_reached {
        add_diagnostic(
            &mut diagnostics,
            format!("attributed string rows reached the {max_results} result bound"),
        );
    }
    if regions.truncated {
        add_diagnostic(
            &mut diagnostics,
            "macOS vm_map enumeration was truncated".into(),
        );
    }
    let status = if truncated
        || process_scan.status != "complete"
        || regions.status != "complete"
        || incomplete_processes > 0
        || unreadable_pages > 0
    {
        "incomplete"
    } else if strings.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    Ok(MacosStringsResult {
        extractor: "macos_strings",
        status,
        kernel_banner: process_scan.kernel_banner,
        symbol_source: Some(symbol_source.to_owned()),
        pid_filter,
        scanned_string_count: strings.len(),
        attributed_string_count,
        row_count: rows.len(),
        result_limit: max_results,
        truncated,
        rows,
        diagnostics,
        completed_checks: vec![
            "extracted printable ASCII/UTF-16LE strings from captured physical image bytes".into(),
            format!("translated {page_attempts} bounded macOS process VMA pages and matched physical string addresses to process virtual mappings"),
        ],
        limitations: vec![
            "Only captured x86_64 process user mappings are attributed; Volatility kernel and loaded-kext mappings are not included.".into(),
            "Uncaptured physical pages, unreadable VMAs, and pages beyond the attribution bound remain unattributed; diagnostics identify incomplete coverage.".into(),
            "Shared physical pages can produce multiple process attribution rows. Image comparison with Volatility remains pending.".into(),
        ],
    })
}

fn page_table_layout(isf: &Value) -> Result<PageTableLayout> {
    let proc_fields = fields(isf, "proc")?;
    let task_fields = fields(isf, "task")?;
    let map_fields = fields(isf, &pointer_subtype_name(task_fields, "map")?)?;
    let pmap_fields = fields(isf, &pointer_subtype_name(map_fields, "pmap")?)?;
    let mode_enum = pmap_fields
        .pointer("/pm_task_map/type/name")
        .and_then(Value::as_str)
        .context("ISF does not describe pmap.pm_task_map enum")?;
    let mode_64 = isf
        .pointer(&format!("/enums/{mode_enum}/constants/TASK_MAP_64BIT"))
        .and_then(Value::as_u64)
        .context("ISF does not define TASK_MAP_64BIT")? as u32;
    Ok(PageTableLayout {
        proc_task: field_offset(proc_fields, "task")?,
        task_map: field_offset(task_fields, "map")?,
        map_pmap: field_offset(map_fields, "pmap")?,
        pmap_cr3: field_offset(pmap_fields, "pm_cr3")?,
        pmap_mode: field_offset(pmap_fields, "pm_task_map")?,
        mode_64,
    })
}

fn process_page_table_root(
    image: &MemoryImage,
    kernel_root: u64,
    process_address: u64,
    layout: PageTableLayout,
) -> Result<u64> {
    let task = read_virtual_u64(image, kernel_root, process_address + layout.proc_task)?;
    anyhow::ensure!(task != 0, "proc.task is null");
    let map = read_virtual_u64(image, kernel_root, task + layout.task_map)?;
    anyhow::ensure!(map != 0, "task.map is null");
    let pmap = read_virtual_u64(image, kernel_root, map + layout.map_pmap)?;
    anyhow::ensure!(pmap != 0, "vm_map.pmap is null");
    let mode = read_virtual_u32(image, kernel_root, pmap + layout.pmap_mode)?;
    anyhow::ensure!(mode == layout.mode_64, "unsupported page-table mode {mode}");
    let root =
        read_virtual_u64(image, kernel_root, pmap + layout.pmap_cr3)? & 0xffff_ffff_ffff_ffe0;
    anyhow::ensure!(root != 0, "pmap.pm_cr3 is zero");
    Ok(root)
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

fn attributed_row(
    string: &MemoryString,
    span: &MappingSpan,
    virtual_address: u64,
) -> MacosStringRow {
    MacosStringRow {
        file_offset: string.offset,
        physical_address: string.physical_address,
        process_id: Some(span.pid),
        process_name: Some(span.name.clone()),
        virtual_address: Some(virtual_address),
        encoding: string.encoding,
        text: string.text.clone(),
    }
}

fn unattributed_row(string: &MemoryString) -> MacosStringRow {
    MacosStringRow {
        file_offset: string.offset,
        physical_address: string.physical_address,
        process_id: None,
        process_name: None,
        virtual_address: None,
        encoding: string.encoding,
        text: string.text.clone(),
    }
}

fn add_diagnostic(diagnostics: &mut Vec<String>, diagnostic: String) {
    if diagnostics.len() < 100 {
        diagnostics.push(diagnostic);
    }
}

fn empty_result(
    status: &'static str,
    kernel_banner: Option<String>,
    pid_filter: Option<i32>,
    result_limit: usize,
    limitations: Vec<String>,
) -> Result<MacosStringsResult> {
    Ok(MacosStringsResult {
        extractor: "macos_strings",
        status,
        kernel_banner,
        symbol_source: None,
        pid_filter,
        scanned_string_count: 0,
        attributed_string_count: 0,
        row_count: 0,
        result_limit,
        truncated: false,
        rows: Vec::new(),
        diagnostics: Vec::new(),
        completed_checks: Vec::new(),
        limitations,
    })
}

fn fields<'a>(isf: &'a Value, name: &str) -> Result<&'a Value> {
    isf.pointer(&format!("/user_types/{name}/fields"))
        .with_context(|| format!("ISF does not describe {name} fields"))
}

fn field_offset(fields: &Value, name: &str) -> Result<u64> {
    fields
        .get(name)
        .and_then(|field| field.get("offset"))
        .and_then(Value::as_u64)
        .with_context(|| format!("ISF does not describe field {name}"))
}

fn pointer_subtype_name(fields: &Value, name: &str) -> Result<String> {
    fields
        .pointer(&format!("/{name}/type/subtype/name"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .with_context(|| format!("ISF field {name} has no pointer subtype"))
}
