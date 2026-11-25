use anyhow::Result;
use memchr::memmem;
use serde::Serialize;
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_bash_hash::{pmap_layout, process_user_root, read_region};
use crate::macos_memory_regions::scan_macos_memory_regions_with_process_scan;
use crate::macos_processes::{load_isf, scan_macos_processes};

const MAX_PROCESSES: usize = 100_000;
const MAX_RESULTS: usize = 100_000;
const MAX_PROCESS_BYTES: usize = 64 * 1024 * 1024;
const MAX_TOTAL_BYTES: usize = 1024 * 1024 * 1024;
const CONTACT_MARKER: &[u8] = b":ABPerson";
const SQLITE_HEADER: &[u8] = b"SQLite format 3\0";
const CONTACT_STRING_BYTES: usize = 256;

#[derive(Clone, Debug, Serialize)]
pub struct MacosContact {
    pub pid: i32,
    pub process_name: String,
    pub region_start: u64,
    pub virtual_address: u64,
    pub contact: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosContactProcess {
    pub pid: i32,
    pub process_name: String,
    pub status: &'static str,
    pub sqlite_regions: usize,
    pub regions_scanned: usize,
    pub bytes_scanned: usize,
    pub unreadable_pages: usize,
    pub contacts_found: usize,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosContactsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub symbol_source: Option<String>,
    pub requested_pid: Option<i32>,
    pub contacts: Vec<MacosContact>,
    pub processes: Vec<MacosContactProcess>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<String>,
}

/// Recover Contacts.app identifiers from private writable SQLite mappings.
pub fn scan_macos_contacts(
    image: &MemoryImage,
    pid_filter: Option<i32>,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosContactsResult> {
    let max_results = max_results.clamp(1, MAX_RESULTS);
    let process_scan = scan_macos_processes(image, MAX_PROCESSES, symbols_path)?;
    let region_scan = scan_macos_memory_regions_with_process_scan(
        image,
        &process_scan,
        pid_filter,
        MAX_PROCESSES,
    )?;
    let Some(symbol_source) = region_scan.symbol_source.clone() else {
        return Ok(blocked(
            process_scan.kernel_banner,
            None,
            pid_filter,
            max_results,
            "An exact-banner macOS ISF and kernel page-table root are required.",
        ));
    };
    if process_scan.symbol_source.as_deref() != Some(symbol_source.as_str()) {
        return Ok(blocked(
            process_scan.kernel_banner,
            Some(symbol_source),
            pid_filter,
            max_results,
            "Process and VM-map scans resolved different macOS ISFs.",
        ));
    }
    let Some(kernel_root) = process_scan.kernel_page_table_root else {
        return Ok(blocked(
            process_scan.kernel_banner,
            Some(symbol_source),
            pid_filter,
            max_results,
            "The captured kernel page-table root is unavailable.",
        ));
    };
    let isf = load_isf(Path::new(&symbol_source))?;
    let layout = pmap_layout(&isf)?;
    let mut contacts = Vec::new();
    let mut process_rows = Vec::new();
    let mut diagnostics = Vec::new();
    let mut total_bytes = 0usize;
    let mut truncated = process_scan.truncated || region_scan.truncated;

    for process in process_scan
        .processes
        .iter()
        .filter(|process| pid_filter.is_none_or(|pid| process.pid == pid))
    {
        let Some(regions) = region_scan.processes.iter().find(|row| {
            row.pid == process.pid && row.kernel_virtual_address == process.kernel_virtual_address
        }) else {
            continue;
        };
        let mut row = MacosContactProcess {
            pid: process.pid,
            process_name: process.name.clone(),
            status: "complete",
            sqlite_regions: 0,
            regions_scanned: 0,
            bytes_scanned: 0,
            unreadable_pages: 0,
            contacts_found: 0,
            diagnostic: None,
        };
        if regions.status != "complete" {
            row.status = "incomplete";
            row.diagnostic = Some(
                "The process VM map was incomplete; recovered regions were still scanned.".into(),
            );
        }
        let user_root = match process_user_root(
            image,
            kernel_root,
            process.kernel_virtual_address,
            layout.0,
            layout.1,
            layout.2,
            layout.3,
            layout.4,
            layout.5,
        ) {
            Ok(root) => root,
            Err(error) => {
                row.status = "unavailable";
                row.diagnostic = Some(format!(
                    "The process page-table root could not be validated: {error:#}"
                ));
                process_rows.push(row);
                continue;
            }
        };
        let mut process_bytes = 0usize;
        for region in &regions.regions {
            if region.protection_text != "rw-" || region.shared || region.sub_map {
                continue;
            }
            if row.bytes_scanned >= MAX_PROCESS_BYTES || total_bytes >= MAX_TOTAL_BYTES {
                truncated = true;
                row.status = "incomplete";
                row.diagnostic =
                    Some("The per-process or image-wide readable byte bound was reached.".into());
                break;
            }
            let requested = usize::try_from(region.size).unwrap_or(usize::MAX);
            let length = requested
                .min(MAX_PROCESS_BYTES.saturating_sub(row.bytes_scanned))
                .min(MAX_TOTAL_BYTES.saturating_sub(total_bytes));
            if length == 0 {
                continue;
            }
            if length < requested {
                truncated = true;
                row.status = "incomplete";
                row.diagnostic =
                    Some("A writable private mapping exceeded the scan byte bound.".into());
            }
            let (bytes, unreadable) = read_region(image, user_root, region.start, length);
            row.unreadable_pages = row.unreadable_pages.saturating_add(unreadable);
            row.regions_scanned = row.regions_scanned.saturating_add(1);
            row.bytes_scanned = row.bytes_scanned.saturating_add(length);
            total_bytes = total_bytes.saturating_add(length);
            process_bytes = process_bytes.saturating_add(length);
            if unreadable > 0 {
                row.status = "incomplete";
            }
            if bytes.len() < SQLITE_HEADER.len() || !bytes.starts_with(SQLITE_HEADER) {
                continue;
            }
            row.sqlite_regions = row.sqlite_regions.saturating_add(1);
            for marker_offset in memmem::find_iter(&bytes, CONTACT_MARKER) {
                if contacts.len() >= max_results {
                    truncated = true;
                    row.status = "incomplete";
                    break;
                }
                let text_start = marker_offset.saturating_add(CONTACT_MARKER.len());
                let text_end = text_start
                    .saturating_add(CONTACT_STRING_BYTES.saturating_sub(CONTACT_MARKER.len()))
                    .min(bytes.len());
                let text = &bytes[text_start..text_end];
                let text_end = text
                    .iter()
                    .position(|byte| *byte == 0)
                    .unwrap_or(text.len());
                let contact = String::from_utf8_lossy(&text[..text_end])
                    .split_whitespace()
                    .take(8)
                    .collect::<Vec<_>>()
                    .join(" ");
                if contact.is_empty() {
                    continue;
                }
                let Some(virtual_address) = region.start.checked_add(marker_offset as u64) else {
                    continue;
                };
                contacts.push(MacosContact {
                    pid: process.pid,
                    process_name: process.name.clone(),
                    region_start: region.start,
                    virtual_address,
                    contact,
                });
                row.contacts_found = row.contacts_found.saturating_add(1);
            }
            if contacts.len() >= max_results {
                truncated = true;
                row.status = "incomplete";
                break;
            }
        }
        if process_bytes == 0 && row.status == "complete" {
            row.status = "not_found";
        }
        process_rows.push(row);
    }
    if region_scan.status != "complete" {
        diagnostics.push(format!(
            "VM-map extraction status is {}.",
            region_scan.status
        ));
    }
    if process_scan.status != "complete" {
        diagnostics.push(format!(
            "Process extraction status is {}.",
            process_scan.status
        ));
    }
    if truncated {
        diagnostics.push("The selected process, result, or byte limit was reached.".into());
    }
    let any_partial = process_rows
        .iter()
        .any(|row| row.status == "incomplete" || row.status == "unavailable");
    let status = if !contacts.is_empty() {
        if any_partial
            || truncated
            || process_scan.status != "complete"
            || region_scan.status != "complete"
        {
            "incomplete"
        } else {
            "found"
        }
    } else if any_partial
        || truncated
        || process_scan.status != "complete"
        || region_scan.status != "complete"
    {
        "incomplete"
    } else {
        "not_found"
    };
    Ok(MacosContactsResult {
        extractor: "macos_contacts",
        status,
        kernel_banner: process_scan.kernel_banner,
        symbol_source: Some(symbol_source),
        requested_pid: pid_filter,
        contacts,
        processes: process_rows,
        result_limit: max_results,
        truncated,
        diagnostics,
        limitations: vec![
            "Supports exact-banner x86_64 macOS ISFs and scans at most 64 MiB of writable private mappings per process and 1 GiB per image.".into(),
            "Requires the SQLite 3 file header at mapping start and extracts bounded :ABPerson strings; it does not parse SQLite pages or recover records beyond the captured mapped bytes.".into(),
            "The current VM-map inventory does not expose backing file paths, so private copy-on-write mappings cannot be excluded as strictly as Volatility's empty-path filter. Image comparison remains pending.".into(),
        ],
    })
}

fn blocked(
    kernel_banner: Option<String>,
    symbol_source: Option<String>,
    pid_filter: Option<i32>,
    max_results: usize,
    diagnostic: &str,
) -> MacosContactsResult {
    MacosContactsResult {
        extractor: "macos_contacts",
        status: "blocked",
        kernel_banner,
        symbol_source,
        requested_pid: pid_filter,
        contacts: Vec::new(),
        processes: Vec::new(),
        result_limit: max_results,
        truncated: false,
        diagnostics: vec![diagnostic.into()],
        limitations: vec![
            "Requires an exact-banner macOS x86_64 ISF and captured process page tables.".into(),
        ],
    }
}
