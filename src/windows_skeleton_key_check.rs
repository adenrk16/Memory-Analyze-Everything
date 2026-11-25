use anyhow::Result;
use memchr::memmem;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::windows_memory_regions::{extract_windows_memory_regions, read_process_range};
use crate::windows_processes::{WindowsProcess, scan_windows_processes};

const ECRYPT_SIZE: usize = 128;
const RC4_SIGNATURE: &[u8] = b"\x17\0\0\0\x01\0\0\0";
const MAX_CRYPTDLL_BYTES: u64 = 128 * 1024 * 1024;
const MAX_FINDINGS: usize = 4096;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsSkeletonKeyFinding {
    pub pid: u64,
    pub process_name: String,
    pub cryptdll_base: u64,
    pub cryptdll_size: u64,
    pub structure_address: u64,
    pub encryption_type: u32,
    pub block_size: u32,
    pub initialize: u64,
    pub encrypt: u64,
    pub decrypt: u64,
    pub finish: u64,
    pub initialize_outside_cryptdll: bool,
    pub decrypt_outside_cryptdll: bool,
    pub hook_suspected: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsSkeletonKeyProcess {
    pub pid: u64,
    pub process_name: String,
    pub cryptdll_regions_scanned: usize,
    pub candidates: usize,
    pub status: &'static str,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsSkeletonKeyResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub findings: Vec<WindowsSkeletonKeyFinding>,
    pub processes: Vec<WindowsSkeletonKeyProcess>,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Search the LSASS cryptdll mapping for RC4-HMAC KERB_ECRYPT structures and
/// flag Initialize/Decrypt pointers that leave the cryptdll mapping.
pub fn scan_windows_skeleton_key_check(
    image: &MemoryImage,
    pid_filter: Option<u64>,
    max_results: usize,
) -> Result<WindowsSkeletonKeyResult> {
    let max_results = max_results.clamp(1, MAX_FINDINGS);
    let process_result = scan_windows_processes(image, 100_000)?;
    let Some(layout) = process_result.selected_layout else {
        return Ok(result(
            "blocked",
            None,
            Vec::new(),
            Vec::new(),
            false,
            vec!["Windows process layout could not be identified.".into()],
        ));
    };
    if !matches!(
        layout,
        "Windows 6.1.7601 x64" | "PDB-derived AMD64 EPROCESS"
    ) {
        return Ok(result(
            "blocked",
            Some(layout),
            Vec::new(),
            Vec::new(),
            false,
            vec!["Skeleton Key structure scanning currently supports Windows 7/PDB-derived AMD64 process VAD layouts only.".into()],
        ));
    }
    let regions = extract_windows_memory_regions(image, &process_result, pid_filter, 100_000)?;
    let lsass_processes: Vec<&WindowsProcess> = process_result
        .processes
        .iter()
        .filter(|process| process.active_list_member == Some(true))
        .filter(|process| process.image_name.eq_ignore_ascii_case("lsass.exe"))
        .filter(|process| pid_filter.is_none_or(|pid| process.pid == pid))
        .collect();
    let mut findings = Vec::new();
    let mut process_rows = Vec::new();
    let mut diagnostics = Vec::new();
    let mut truncated = regions.truncated;
    for process in lsass_processes {
        if findings.len() >= max_results {
            truncated = true;
            break;
        }
        let cryptdll_regions = regions.regions.iter().filter(|region| {
            region.pid == process.pid
                && region.process_object_file_offset == process.file_offset
                && region
                    .mapped_file_name
                    .as_deref()
                    .is_some_and(|path| path.to_ascii_lowercase().ends_with("cryptdll.dll"))
        });
        let mut scanned = 0usize;
        let mut process_findings = 0usize;
        let mut process_diagnostics = Vec::new();
        for region in cryptdll_regions {
            if region.size_bytes > MAX_CRYPTDLL_BYTES {
                process_diagnostics.push(format!(
                    "cryptdll VAD 0x{:x}-0x{:x} exceeds the {} byte scan limit",
                    region.start_address, region.end_address, MAX_CRYPTDLL_BYTES
                ));
                continue;
            }
            let Ok(size) = usize::try_from(region.size_bytes) else {
                process_diagnostics
                    .push("cryptdll VAD size does not fit host address space".into());
                continue;
            };
            let bytes =
                match read_process_range(image, process, true, region.start_address, size, None) {
                    Ok(bytes) => bytes,
                    Err(error) => {
                        process_diagnostics.push(format!(
                            "cryptdll VAD at 0x{:x} is not fully readable: {error:#}",
                            region.start_address
                        ));
                        continue;
                    }
                };
            scanned += 1;
            let mut search_from = 0usize;
            while let Some(relative) = memmem::find(&bytes[search_from..], RC4_SIGNATURE) {
                let signature_at = search_from + relative;
                let start = signature_at;
                if start + ECRYPT_SIZE <= bytes.len() {
                    let initialize = read_u64(&bytes, start + 40);
                    let encrypt = read_u64(&bytes, start + 48);
                    let decrypt = read_u64(&bytes, start + 56);
                    let finish = read_u64(&bytes, start + 64);
                    let region_end = region.start_address.saturating_add(region.size_bytes);
                    if in_range(encrypt, region.start_address, region_end)
                        && in_range(finish, region.start_address, region_end)
                    {
                        let initialize_outside_cryptdll =
                            !in_range(initialize, region.start_address, region_end);
                        let decrypt_outside_cryptdll =
                            !in_range(decrypt, region.start_address, region_end);
                        findings.push(WindowsSkeletonKeyFinding {
                            pid: process.pid,
                            process_name: process.image_name.clone(),
                            cryptdll_base: region.start_address,
                            cryptdll_size: region.size_bytes,
                            structure_address: region.start_address + start as u64,
                            encryption_type: 23,
                            block_size: 1,
                            initialize,
                            encrypt,
                            decrypt,
                            finish,
                            initialize_outside_cryptdll,
                            decrypt_outside_cryptdll,
                            hook_suspected: initialize_outside_cryptdll || decrypt_outside_cryptdll,
                        });
                        process_findings += 1;
                        if findings.len() >= max_results {
                            truncated = true;
                            break;
                        }
                    }
                }
                search_from = signature_at + 1;
            }
            if findings.len() >= max_results {
                break;
            }
        }
        if process_findings == 0 && scanned == 0 && process_diagnostics.is_empty() {
            process_diagnostics
                .push("No loader-backed cryptdll.dll VAD was recovered for LSASS.".into());
        }
        if !process_diagnostics.is_empty() {
            diagnostics.extend(
                process_diagnostics.iter().map(|detail| {
                    format!("PID {} ({}): {detail}", process.pid, process.image_name)
                }),
            );
        }
        process_rows.push(WindowsSkeletonKeyProcess {
            pid: process.pid,
            process_name: process.image_name.clone(),
            cryptdll_regions_scanned: scanned,
            candidates: process_findings,
            status: if process_diagnostics.is_empty() {
                "complete"
            } else {
                "incomplete"
            },
            diagnostic: (!process_diagnostics.is_empty()).then(|| process_diagnostics.join("; ")),
        });
    }
    if process_rows.is_empty() {
        diagnostics.push(match pid_filter {
            Some(pid) => format!("No active lsass.exe process was recovered for PID {pid}."),
            None => "No active lsass.exe process was recovered.".into(),
        });
    }
    diagnostics.extend(
        regions
            .processes
            .iter()
            .filter(|row| row.status == "incomplete")
            .filter_map(|row| {
                row.detail
                    .as_ref()
                    .map(|detail| format!("PID {} VAD walk: {detail}", row.pid))
            }),
    );
    if regions.truncated {
        diagnostics.push("Windows VAD enumeration was truncated.".into());
    }
    let incomplete = truncated
        || !diagnostics.is_empty()
        || process_rows
            .iter()
            .any(|process| process.status == "incomplete");
    let status = if incomplete {
        "incomplete"
    } else if findings.iter().any(|finding| finding.hook_suspected) {
        "suspicious"
    } else if findings.is_empty() {
        "not_found"
    } else {
        "found_unmodified_candidates"
    };
    Ok(result(
        status,
        Some(layout),
        findings,
        process_rows,
        truncated,
        diagnostics,
    ))
}

fn read_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap_or_default())
}

fn in_range(address: u64, start: u64, end: u64) -> bool {
    address > start && address < end
}

fn result(
    status: &'static str,
    layout: Option<&'static str>,
    findings: Vec<WindowsSkeletonKeyFinding>,
    processes: Vec<WindowsSkeletonKeyProcess>,
    truncated: bool,
    diagnostics: Vec<String>,
) -> WindowsSkeletonKeyResult {
    WindowsSkeletonKeyResult {
        extractor: "windows_skeleton_key_check",
        status,
        selected_layout: layout,
        findings,
        processes,
        truncated,
        diagnostics,
        limitations: vec![
            "Uses the Volatility RC4-HMAC KERB_ECRYPT heuristic: EncryptionType 23, BlockSize 1, and Encrypt/Finish pointers inside the cryptdll VAD. Initialize/Decrypt pointers outside that VAD are indicators, not confirmation of Skeleton Key malware.",
            "Only scans loader-listed cryptdll.dll VADs for active LSASS on Windows 7/PDB-derived AMD64 layouts. PDB expected-function validation, CDLocateCSystem disassembly fallback, XP/x86, other builds, and image comparison are not implemented.",
        ],
    }
}
