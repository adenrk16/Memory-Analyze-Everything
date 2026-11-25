use anyhow::Result;
use serde::Serialize;
use std::collections::HashSet;
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_bash_hash::{pmap_layout, process_user_root, read_region, read_user_bytes};
use crate::macos_memory_regions::scan_macos_memory_regions_with_process_scan;
use crate::macos_processes::{load_isf, scan_macos_processes};

const MAX_PROCESSES: usize = 100_000;
const MAX_RESULTS: usize = 100_000;
const KEY_MAP_SIZE: u64 = 0x10_0000;
const KEY_BYTES: usize = 24;
const MIN_MAP_START: u64 = 0x0000_7f00_0000_0000;
const MAX_MAP_END: u64 = 0x0000_7fff_0000_0000;
const MAX_MAPS: usize = 4096;
const MAX_TOTAL_BYTES: usize = 1024 * 1024 * 1024;

#[derive(Clone, Debug, Serialize)]
pub struct MacosKeychainKey {
    pub pid: i32,
    pub process_name: String,
    pub map_start: u64,
    pub map_virtual_address: u64,
    pub key_virtual_address: u64,
    pub key_hex: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosKeychainProcess {
    pub pid: i32,
    pub process_name: String,
    pub status: &'static str,
    pub candidate_maps: usize,
    pub maps_scanned: usize,
    pub bytes_scanned: usize,
    pub unreadable_pages: usize,
    pub candidates_found: usize,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosKeychainResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub symbol_source: Option<String>,
    pub requested_pid: Option<i32>,
    pub keys: Vec<MacosKeychainKey>,
    pub processes: Vec<MacosKeychainProcess>,
    pub result_limit: usize,
    pub maps_scanned: usize,
    pub bytes_scanned: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<String>,
}

/// Find the 24-byte key buffers referenced by Volatility's securityd signature.
pub fn scan_macos_keychain(
    image: &MemoryImage,
    pid_filter: Option<i32>,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosKeychainResult> {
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
    let mut keys = Vec::new();
    let mut process_rows = Vec::new();
    let mut scanned_maps = 0usize;
    let mut scanned_bytes = 0usize;
    let mut truncated = process_scan.truncated || region_scan.truncated;
    let mut seen = HashSet::new();

    for process in process_scan.processes.iter().filter(|process| {
        process.name == "securityd" && pid_filter.is_none_or(|pid| pid == process.pid)
    }) {
        let Some(regions) = region_scan.processes.iter().find(|row| {
            row.pid == process.pid && row.kernel_virtual_address == process.kernel_virtual_address
        }) else {
            process_rows.push(empty_process(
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
        let root = match process_user_root(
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
                    "Process page-table root was not validated: {error:#}"
                ));
                process_rows.push(row);
                continue;
            }
        };
        for region in &regions.regions {
            if region.start <= MIN_MAP_START
                || region.end >= MAX_MAP_END
                || region.size != KEY_MAP_SIZE
            {
                continue;
            }
            if scanned_maps >= MAX_MAPS
                || scanned_bytes.saturating_add(KEY_MAP_SIZE as usize) > MAX_TOTAL_BYTES
            {
                truncated = true;
                row.status = "incomplete";
                row.diagnostic = Some("The key-map or image-wide scan bound was reached.".into());
                break;
            }
            let (bytes, unreadable) = read_region(image, root, region.start, KEY_MAP_SIZE as usize);
            scanned_maps = scanned_maps.saturating_add(1);
            scanned_bytes = scanned_bytes.saturating_add(KEY_MAP_SIZE as usize);
            row.maps_scanned = row.maps_scanned.saturating_add(1);
            row.bytes_scanned = row.bytes_scanned.saturating_add(KEY_MAP_SIZE as usize);
            row.unreadable_pages = row.unreadable_pages.saturating_add(unreadable);
            if unreadable > 0 {
                row.status = "incomplete";
            }
            row.candidate_maps = row.candidate_maps.saturating_add(1);
            for offset in (0..bytes.len().saturating_sub(8)).step_by(8) {
                let Some(record_address) = region.start.checked_add(offset as u64) else {
                    continue;
                };
                let Some(record_bytes) = read_user_bytes(image, root, record_address, 16) else {
                    continue;
                };
                if read_u32(&record_bytes, 0) != Some(0x18) {
                    continue;
                }
                let Some(key_address) = read_u64(&record_bytes, 8) else {
                    continue;
                };
                let Some(map_end) = region.start.checked_add(KEY_MAP_SIZE) else {
                    continue;
                };
                if key_address < region.start
                    || key_address
                        .checked_add(KEY_BYTES as u64)
                        .is_none_or(|end| end > map_end)
                {
                    continue;
                }
                let Some(key_bytes) = read_user_bytes(image, root, key_address, KEY_BYTES) else {
                    continue;
                };
                if !seen.insert((process.pid, record_address, key_address)) {
                    continue;
                }
                if keys.len() >= max_results {
                    truncated = true;
                    row.status = "incomplete";
                    break;
                }
                keys.push(MacosKeychainKey {
                    pid: process.pid,
                    process_name: process.name.clone(),
                    map_start: region.start,
                    map_virtual_address: record_address,
                    key_virtual_address: key_address,
                    key_hex: key_bytes.iter().map(|byte| format!("{byte:02X}")).collect(),
                });
                row.candidates_found = row.candidates_found.saturating_add(1);
            }
            if keys.len() >= max_results {
                truncated = true;
                row.status = "incomplete";
                break;
            }
        }
        if row.maps_scanned == 0 && row.status == "complete" {
            row.status = "not_found";
        }
        process_rows.push(row);
        if keys.len() >= max_results || truncated {
            break;
        }
    }
    let mut diagnostics = Vec::new();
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
        diagnostics.push("The selected process, result, map, or byte limit was reached.".into());
    }
    let incomplete = truncated
        || process_scan.status != "complete"
        || region_scan.status != "complete"
        || process_rows
            .iter()
            .any(|row| row.status == "incomplete" || row.status == "unavailable");
    let status = if !keys.is_empty() {
        if incomplete { "incomplete" } else { "found" }
    } else if incomplete {
        "incomplete"
    } else {
        "not_found"
    };
    Ok(MacosKeychainResult {
        extractor: "macos_keychain",
        status,
        kernel_banner: process_scan.kernel_banner,
        symbol_source: Some(symbol_source),
        requested_pid: pid_filter,
        keys,
        processes: process_rows,
        result_limit: max_results,
        maps_scanned: scanned_maps,
        bytes_scanned: scanned_bytes,
        truncated,
        diagnostics,
        limitations: vec![
            "Supports exact-banner x86_64 macOS ISFs and securityd mappings with the legacy 1 MiB user-address range filter; other architectures and keychain layouts are not covered.".into(),
            "Uses Volatility's 0x18 signature and in-map pointer constraint, returning the following 24 bytes as a candidate key buffer. Candidate validation against a keychain file is not implemented; output is raw hex and may include false positives.".into(),
            "The current VM-map inventory does not expose backing paths. Unreadable pages, result bounds, and image comparison are reported as limitations.".into(),
        ],
    })
}

fn empty_process(
    process: &crate::macos_processes::MacosProcess,
    status: &'static str,
    diagnostic: &str,
) -> MacosKeychainProcess {
    MacosKeychainProcess {
        pid: process.pid,
        process_name: process.name.clone(),
        status,
        candidate_maps: 0,
        maps_scanned: 0,
        bytes_scanned: 0,
        unreadable_pages: 0,
        candidates_found: 0,
        diagnostic: (!diagnostic.is_empty()).then(|| diagnostic.to_string()),
    }
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset + 8)?.try_into().ok()?,
    ))
}

fn blocked(
    kernel_banner: Option<String>,
    symbol_source: Option<String>,
    pid_filter: Option<i32>,
    max_results: usize,
    diagnostic: &str,
) -> MacosKeychainResult {
    MacosKeychainResult {
        extractor: "macos_keychain",
        status: "blocked",
        kernel_banner,
        symbol_source,
        requested_pid: pid_filter,
        keys: Vec::new(),
        processes: Vec::new(),
        result_limit: max_results,
        maps_scanned: 0,
        bytes_scanned: 0,
        truncated: false,
        diagnostics: vec![diagnostic.into()],
        limitations: vec![
            "Requires an exact-banner macOS x86_64 ISF and captured process page tables.".into(),
        ],
    }
}
