use anyhow::{Context, Result};
use memchr::memmem;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::image::MemoryImage;
use crate::macos_bash_hash::{pmap_layout, process_user_root, read_region};
use crate::macos_memory_regions::scan_macos_memory_regions_with_process_scan;
use crate::macos_processes::{load_isf, scan_macos_processes};

const MAX_PROCESSES: usize = 100_000;
const MAX_RESULTS: usize = 10_000;
const MAX_PROCESS_BYTES: usize = 64 * 1024 * 1024;
const MAX_TOTAL_BYTES: usize = 1024 * 1024 * 1024;
const MAX_FRAGMENT_BYTES: usize = 64 * 1024;
const CONTEXT_BYTES: usize = 200;
const MESSAGE_MARKER: &[u8] = b"<span class=\"x-message\"";
const TIME_MARKER: &[u8] = b"<span class=\"x-ltime\"";
const SENDER_MARKER: &[u8] = b"<span class=\"x-sender\"";
const SPAN_END: &[u8] = b"</span>";

#[derive(Clone, Debug, Serialize)]
pub struct MacosAdiumDump {
    pub pid: i32,
    pub process_name: String,
    pub virtual_address: u64,
    pub bytes_written: usize,
    pub sha256: String,
    pub output_path: PathBuf,
    pub status: &'static str,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosAdiumProcess {
    pub pid: i32,
    pub process_name: String,
    pub status: &'static str,
    pub regions_scanned: usize,
    pub bytes_scanned: usize,
    pub unreadable_pages: usize,
    pub messages_recovered: usize,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosAdiumResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub symbol_source: Option<String>,
    pub output_directory: PathBuf,
    pub requested_pid: Option<i32>,
    pub wide: bool,
    pub adium_processes: usize,
    pub dumps: Vec<MacosAdiumDump>,
    pub processes: Vec<MacosAdiumProcess>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<String>,
}

/// Extract bounded Adium message fragments from process-private memory.
pub fn dump_macos_adium_messages(
    image: &MemoryImage,
    pid_filter: Option<i32>,
    output_directory: &Path,
    wide: bool,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosAdiumResult> {
    fs::create_dir_all(output_directory).with_context(|| {
        format!(
            "cannot create output directory {}",
            output_directory.display()
        )
    })?;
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
            output_directory,
            pid_filter,
            wide,
            max_results,
            "An exact-banner macOS ISF and kernel page-table root are required.",
        ));
    };
    if process_scan.symbol_source.as_deref() != Some(symbol_source.as_str()) {
        return Ok(blocked(
            process_scan.kernel_banner,
            Some(symbol_source),
            output_directory,
            pid_filter,
            wide,
            max_results,
            "Process and VM-map scans resolved different macOS ISFs.",
        ));
    }
    let Some(kernel_root) = process_scan.kernel_page_table_root else {
        return Ok(blocked(
            process_scan.kernel_banner,
            Some(symbol_source),
            output_directory,
            pid_filter,
            wide,
            max_results,
            "The captured kernel page-table root is unavailable.",
        ));
    };
    let isf = load_isf(Path::new(&symbol_source))?;
    let layout = pmap_layout(&isf)?;
    let width = if wide { 2 } else { 1 };
    let message_marker = maybe_wide(MESSAGE_MARKER, wide);
    let time_marker = maybe_wide(TIME_MARKER, wide);
    let sender_marker = maybe_wide(SENDER_MARKER, wide);
    let span_end = maybe_wide(SPAN_END, wide);
    let adium_processes = process_scan
        .processes
        .iter()
        .filter(|process| {
            pid_filter.is_none_or(|pid| pid == process.pid)
                && process.name.to_ascii_lowercase().contains("adium")
        })
        .count();
    let mut dumps = Vec::new();
    let mut processes = Vec::new();
    let mut diagnostics = Vec::new();
    let mut total_bytes = 0usize;
    let mut truncated = process_scan.truncated || region_scan.truncated;

    for process in process_scan.processes.iter().filter(|process| {
        pid_filter.is_none_or(|pid| pid == process.pid)
            && process.name.to_ascii_lowercase().contains("adium")
    }) {
        let Some(regions) = region_scan.processes.iter().find(|row| {
            row.pid == process.pid && row.kernel_virtual_address == process.kernel_virtual_address
        }) else {
            processes.push(empty_process(
                process,
                "unavailable",
                "The process VM map was not recovered.",
            ));
            continue;
        };
        let mut row = empty_process(
            process,
            if regions.status == "complete" {
                "complete"
            } else {
                "incomplete"
            },
            if regions.status == "complete" {
                ""
            } else {
                "The process VM map was incomplete; recovered mappings were still scanned."
            },
        );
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
                processes.push(row);
                continue;
            }
        };
        for region in &regions.regions {
            if region.protection_text != "rw-" || region.shared || region.sub_map {
                continue;
            }
            if row.bytes_scanned >= MAX_PROCESS_BYTES || total_bytes >= MAX_TOTAL_BYTES {
                truncated = true;
                row.status = "incomplete";
                row.diagnostic =
                    Some("The per-process or image-wide scan byte bound was reached.".into());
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
            if unreadable > 0 {
                row.status = "incomplete";
            }
            let mut cursor = 0usize;
            while let Some(relative) = memmem::find(&bytes[cursor..], &message_marker) {
                let start = cursor.saturating_add(relative);
                let end_search = start.saturating_add(MAX_FRAGMENT_BYTES).min(bytes.len());
                let Some(end_relative) = memmem::find(&bytes[start..end_search], &span_end) else {
                    row.status = "incomplete";
                    row.diagnostic = Some(
                        "An Adium message span has no closing span within the 64 KiB record bound."
                            .into(),
                    );
                    cursor = start.saturating_add(width);
                    continue;
                };
                let message_end = start + end_relative + span_end.len();
                if dumps.len() >= max_results {
                    truncated = true;
                    row.status = "incomplete";
                    break;
                }
                let context_size = CONTEXT_BYTES.saturating_mul(width);
                let context_start = start.saturating_sub(context_size);
                let context = &bytes[context_start..start];
                let time = extract_span(context, &time_marker, &span_end, 130 * width);
                let sender = extract_span(context, &sender_marker, &span_end, 60 * width);
                let mut record =
                    Vec::with_capacity(time.len() + sender.len() + message_end - start);
                record.extend_from_slice(&time);
                record.extend_from_slice(&sender);
                record.extend_from_slice(&bytes[start..message_end]);
                let Some(virtual_address) = region.start.checked_add(start as u64) else {
                    cursor = message_end;
                    continue;
                };
                let output_path =
                    output_directory.join(format!("Adium.{}.{virtual_address:x}.txt", process.pid));
                let sha256 = Sha256::digest(&record)
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect();
                let dump = write_fragment(&output_path, &record, process, virtual_address, sha256);
                if dump.status == "complete" {
                    row.messages_recovered = row.messages_recovered.saturating_add(1);
                } else {
                    row.status = "incomplete";
                }
                dumps.push(dump);
                cursor = message_end;
            }
            if dumps.len() >= max_results {
                truncated = true;
                row.status = "incomplete";
                break;
            }
        }
        if row.messages_recovered == 0 && row.status == "complete" {
            row.status = "not_found";
        }
        processes.push(row);
        if dumps.len() >= max_results {
            break;
        }
    }
    if process_scan.status != "complete" {
        diagnostics.push(format!(
            "Process extraction status is {}.",
            process_scan.status
        ));
    }
    if region_scan.status != "complete" {
        diagnostics.push(format!(
            "VM-map extraction status is {}.",
            region_scan.status
        ));
    }
    if truncated {
        diagnostics.push("The selected process, result, or scan byte limit was reached.".into());
    }
    let incomplete = truncated
        || process_scan.status != "complete"
        || region_scan.status != "complete"
        || processes
            .iter()
            .any(|row| row.status == "incomplete" || row.status == "unavailable")
        || dumps.iter().any(|dump| dump.status != "complete");
    let status = if !dumps.is_empty() {
        if incomplete { "incomplete" } else { "found" }
    } else if incomplete {
        "incomplete"
    } else {
        "not_found"
    };
    Ok(MacosAdiumResult {
        extractor: "macos_adium",
        status,
        kernel_banner: process_scan.kernel_banner,
        symbol_source: Some(symbol_source),
        output_directory: output_directory.to_path_buf(),
        requested_pid: pid_filter,
        wide,
        adium_processes,
        dumps,
        processes,
        result_limit: max_results,
        truncated,
        diagnostics,
        limitations: vec![
            "Requires exact-banner x86_64 macOS ISFs and captured process page tables; scans at most 64 MiB per Adium process and 1 GiB per image.".into(),
            "Searches writable private mappings for the plugin's message/time/sender span markers and exports bounded raw fragments; string escaping and conversation reconstruction are not performed.".into(),
            "Backing paths are not exposed by the current VM-map inventory, so private copy-on-write mappings cannot be excluded as strictly as Volatility's empty-path filter. Existing output files are not overwritten; image comparison remains pending.".into(),
        ],
    })
}

fn maybe_wide(bytes: &[u8], wide: bool) -> Vec<u8> {
    if wide {
        bytes.iter().flat_map(|byte| [*byte, 0]).collect()
    } else {
        bytes.to_vec()
    }
}

fn extract_span(context: &[u8], marker: &[u8], end_marker: &[u8], max_bytes: usize) -> Vec<u8> {
    let Some(start) = memmem::find(context, marker) else {
        return Vec::new();
    };
    let end = start.saturating_add(max_bytes).min(context.len());
    let Some(relative_end) = memmem::find(&context[start..end], end_marker) else {
        return Vec::new();
    };
    context[start..start + relative_end + end_marker.len()].to_vec()
}

fn empty_process(
    process: &crate::macos_processes::MacosProcess,
    status: &'static str,
    diagnostic: &str,
) -> MacosAdiumProcess {
    MacosAdiumProcess {
        pid: process.pid,
        process_name: process.name.clone(),
        status,
        regions_scanned: 0,
        bytes_scanned: 0,
        unreadable_pages: 0,
        messages_recovered: 0,
        diagnostic: (!diagnostic.is_empty()).then(|| diagnostic.to_string()),
    }
}

fn write_fragment(
    output_path: &Path,
    bytes: &[u8],
    process: &crate::macos_processes::MacosProcess,
    virtual_address: u64,
    sha256: String,
) -> MacosAdiumDump {
    let result = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output_path);
    let (status, diagnostic) = match result {
        Ok(mut file) => match file.write_all(bytes) {
            Ok(()) => ("complete", None),
            Err(error) => {
                drop(file);
                let _ = fs::remove_file(output_path);
                (
                    "unavailable",
                    Some(format!("Cannot finish writing message output: {error}")),
                )
            }
        },
        Err(error) => (
            "unavailable",
            Some(format!(
                "Cannot create message output without overwriting: {error}"
            )),
        ),
    };
    MacosAdiumDump {
        pid: process.pid,
        process_name: process.name.clone(),
        virtual_address,
        bytes_written: if status == "complete" { bytes.len() } else { 0 },
        sha256,
        output_path: output_path.to_path_buf(),
        status,
        diagnostic,
    }
}

fn blocked(
    kernel_banner: Option<String>,
    symbol_source: Option<String>,
    output_directory: &Path,
    pid_filter: Option<i32>,
    wide: bool,
    max_results: usize,
    diagnostic: &str,
) -> MacosAdiumResult {
    MacosAdiumResult {
        extractor: "macos_adium",
        status: "blocked",
        kernel_banner,
        symbol_source,
        output_directory: output_directory.to_path_buf(),
        requested_pid: pid_filter,
        wide,
        adium_processes: 0,
        dumps: Vec::new(),
        processes: Vec::new(),
        result_limit: max_results,
        truncated: false,
        diagnostics: vec![diagnostic.into()],
        limitations: vec![
            "Requires an exact-banner macOS x86_64 ISF and captured process page tables.".into(),
        ],
    }
}
