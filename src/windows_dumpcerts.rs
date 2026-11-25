use anyhow::{Context, Result, bail};
use serde::Serialize;
use sha2::Digest;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::image::MemoryImage;
use crate::windows_memory_regions::{
    extract_windows_memory_regions, pdb_vad_supported, read_process_range,
};
use crate::windows_processes::{
    WindowsProcess, WindowsProcessResult, is_windows_xp_x86_layout, scan_windows_processes,
};
use crate::windows_x86_paging::detect_xp_paging_mode;

const MAX_CERTIFICATES: usize = 100_000;
const MAX_DER_BODY: usize = 0x0fff;
const SCAN_OVERLAP: usize = MAX_DER_BODY + 4;
const MAX_VAD_REGION_BYTES: usize = 64 * 1024 * 1024;
const MAX_VAD_SCAN_BYTES: usize = 1024 * 1024 * 1024;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsDumpCertsEntry {
    pub pid: Option<u64>,
    pub process_name: Option<String>,
    pub virtual_address: Option<u64>,
    pub file_offset: Option<u64>,
    pub physical_address: Option<u64>,
    pub certificate_type: &'static str,
    pub length: usize,
    pub dump_path: Option<PathBuf>,
    pub sha256: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsDumpCertsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub entries: Vec<WindowsDumpCertsEntry>,
    pub scanned_bytes: u64,
    pub scan_mode: &'static str,
    pub result_limit: usize,
    pub truncated: bool,
    pub output_directory: Option<PathBuf>,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Scan mapped memory bytes for the DER prefixes used by Volatility 2's
/// DumpCerts plugin. Both certificate and private-key candidates are returned.
pub fn scan_windows_dumpcerts(
    image: &MemoryImage,
    pid_filter: Option<u64>,
    physical_scan: bool,
    max_results: usize,
    output_directory: Option<&Path>,
) -> Result<WindowsDumpCertsResult> {
    let max_results = max_results.clamp(1, MAX_CERTIFICATES);
    let output_directory = output_directory.map(Path::to_path_buf);
    if physical_scan && pid_filter.is_some() {
        bail!("--pid applies to process-VAD scanning and cannot be combined with --physical");
    }
    if let Some(directory) = &output_directory {
        if directory.exists() {
            bail!(
                "certificate dump directory already exists: {}",
                directory.display()
            );
        }
        fs::create_dir(directory).with_context(|| {
            format!(
                "creating certificate dump directory {}",
                directory.display()
            )
        })?;
    }

    if !physical_scan {
        let processes = scan_windows_processes(image, 100_000)?;
        return scan_process_vads(image, &processes, pid_filter, max_results, output_directory);
    }

    let mut entries = Vec::new();
    let mut scanned_bytes = 0u64;
    let mut truncated = false;
    image.scan_image_chunks_while(
        SCAN_OVERLAP,
        |physical_start, file_start, owned_len, bytes| {
            scanned_bytes = scanned_bytes.saturating_add(owned_len as u64);
            let found = scan_candidate_bytes(
                bytes,
                owned_len,
                Some(file_start),
                physical_start,
                None,
                None,
                &mut entries,
                max_results,
                output_directory.as_deref(),
            )?;
            truncated |= found;
            if truncated {
                return Ok(false);
            }
            Ok(true)
        },
    )?;

    let status = if truncated {
        "incomplete"
    } else if entries.is_empty() {
        "not_found"
    } else {
        "found"
    };
    Ok(WindowsDumpCertsResult {
        extractor: "windows_dumpcerts",
        status,
        entries,
        scanned_bytes,
        scan_mode: "physical",
        result_limit: max_results,
        truncated,
        output_directory,
        diagnostics: if truncated {
            vec![format!("scan stopped at the {max_results}-candidate result limit")]
        } else {
            Vec::new()
        },
        completed_checks: vec![
            "scanned mapped image bytes for the X.509 and PKCS DER prefixes used by Volatility 2 DumpCerts".into(),
            "validated bounded DER length fields and recorded candidate SHA-256 hashes".into(),
        ],
        limitations: vec![
            "Physical scanning is selected explicitly with --physical; default process mode scans supported VADs.",
            "DER prefix and length checks identify candidates but do not validate complete certificate or key structures.",
            "OpenSSL subject parsing and Volatility YARA scanner parity are pending.",
            "Candidates are capped at 4,099 bytes, matching Volatility 2's size check.",
        ],
    })
}

fn scan_process_vads(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    pid_filter: Option<u64>,
    max_results: usize,
    output_directory: Option<PathBuf>,
) -> Result<WindowsDumpCertsResult> {
    let Some(layout) = processes.selected_layout else {
        return Ok(blocked_result(
            max_results,
            output_directory,
            "Windows process layout is unavailable",
        ));
    };
    let x64 = layout == "Windows 6.1.7601 x64" || layout == "PDB-derived AMD64 EPROCESS";
    let pdb_supported = processes.vad_layout.as_ref().is_some_and(pdb_vad_supported);
    let xp_mode = if is_windows_xp_x86_layout(layout) {
        processes
            .processes
            .iter()
            .find(|process| process.pid == 4)
            .and_then(|process| detect_xp_paging_mode(image, process.directory_table_base).ok())
    } else {
        None
    };
    if (!x64 && !is_windows_xp_x86_layout(layout))
        || (layout == "PDB-derived AMD64 EPROCESS" && !pdb_supported)
        || (is_windows_xp_x86_layout(layout) && xp_mode.is_none())
    {
        return Ok(blocked_result(
            max_results,
            output_directory,
            "VAD scanning requires Windows 7/XP layouts or supported PDB-derived AMD64 VAD data; XP paging mode must validate uniquely",
        ));
    }
    let vad_result = extract_windows_memory_regions(image, processes, pid_filter, 100_000)?;
    let mut entries = Vec::new();
    let mut scanned_bytes = 0u64;
    let mut diagnostics = vad_result
        .processes
        .iter()
        .filter(|scan| scan.status != "complete")
        .filter_map(|scan| {
            scan.detail
                .as_ref()
                .map(|detail| format!("PID {} VAD walk: {detail}", scan.pid))
        })
        .collect::<Vec<_>>();
    let mut truncated = vad_result.truncated;
    let mut remaining_bytes = MAX_VAD_SCAN_BYTES;
    let mut stopped = false;
    for process in processes
        .processes
        .iter()
        .filter(|process| pid_filter.is_none_or(|pid| process.pid == pid))
    {
        for region in vad_result.regions.iter().filter(|region| {
            region.pid == process.pid && region.process_object_file_offset == process.file_offset
        }) {
            if entries.len() >= max_results {
                truncated = true;
                stopped = true;
                break;
            }
            if region.size_bytes > MAX_VAD_REGION_BYTES as u64 {
                diagnostics.push(format!(
                    "PID {} VAD 0x{:x}-0x{:x} exceeds the per-region scan limit",
                    process.pid, region.start_address, region.end_address
                ));
                continue;
            }
            let region_len = usize::try_from(region.size_bytes)
                .context("VAD size does not fit host address space")?;
            if region_len > remaining_bytes {
                diagnostics.push("image-wide VAD scan byte limit reached".into());
                truncated = true;
                stopped = true;
                break;
            }
            remaining_bytes -= region_len;
            let bytes = match read_process_range(
                image,
                process,
                x64,
                region.start_address,
                region_len,
                xp_mode,
            ) {
                Ok(bytes) => bytes,
                Err(error) => {
                    diagnostics.push(format!(
                        "PID {} VAD 0x{:x}-0x{:x} is not fully readable: {error:#}",
                        process.pid, region.start_address, region.end_address
                    ));
                    continue;
                }
            };
            scanned_bytes = scanned_bytes.saturating_add(region_len as u64);
            if scan_candidate_bytes(
                &bytes,
                bytes.len(),
                None,
                None,
                Some(process),
                Some(region.start_address),
                &mut entries,
                max_results,
                output_directory.as_deref(),
            )? {
                truncated = true;
                stopped = true;
                break;
            }
        }
        if stopped {
            break;
        }
    }
    let incomplete = truncated || !diagnostics.is_empty() || vad_result.status != "found";
    Ok(WindowsDumpCertsResult {
        extractor: "windows_dumpcerts",
        status: if incomplete { "incomplete" } else if entries.is_empty() { "not_found" } else { "found" },
        entries,
        scanned_bytes,
        scan_mode: "process_vads",
        result_limit: max_results,
        truncated,
        output_directory,
        diagnostics,
        completed_checks: vec![
            "walked supported Windows process VAD trees and scanned readable regions for Volatility 2 DumpCerts DER prefixes".into(),
            "validated bounded DER length fields and recorded candidate SHA-256 hashes".into(),
        ],
        limitations: vec![
            "Process mode scans fully readable VADs in supported Windows 7/XP and PDB-derived AMD64 layouts; use --physical for physical image scanning.",
            "Unreadable and oversized VADs are skipped with diagnostics; total scanning is bounded to 1 GiB.",
            "DER prefix and length checks identify candidates but do not validate complete certificate or key structures.",
            "OpenSSL subject parsing and image comparison are pending.",
        ],
    })
}

fn scan_candidate_bytes(
    bytes: &[u8],
    owned_len: usize,
    file_start: Option<u64>,
    physical_start: Option<u64>,
    process: Option<&WindowsProcess>,
    virtual_start: Option<u64>,
    entries: &mut Vec<WindowsDumpCertsEntry>,
    max_results: usize,
    output_directory: Option<&Path>,
) -> Result<bool> {
    let mut cursor = 0usize;
    while cursor + 8 <= bytes.len() && cursor < owned_len {
        let kind = if bytes[cursor] == 0x30
            && bytes[cursor + 1] == 0x82
            && bytes[cursor + 4] == 0x30
            && bytes[cursor + 5] == 0x82
        {
            Some("x509_public")
        } else if bytes[cursor] == 0x30
            && bytes[cursor + 1] == 0x82
            && bytes[cursor + 4..cursor + 7] == [0x02, 0x01, 0x00]
        {
            Some("pkcs_private")
        } else {
            None
        };
        let Some(certificate_type) = kind else {
            cursor += 1;
            continue;
        };
        let body_len = (usize::from(bytes[cursor + 2]) << 8) | usize::from(bytes[cursor + 3]);
        let total_len = body_len.saturating_add(4);
        if body_len == 0 || body_len >= MAX_DER_BODY || cursor + total_len > bytes.len() {
            cursor += 1;
            continue;
        }
        if entries.len() == max_results {
            return Ok(true);
        }
        let offset = cursor as u64;
        let file_offset = file_start.map(|base| base.saturating_add(offset));
        let physical_address = physical_start.map(|base| base.saturating_add(offset));
        let virtual_address = virtual_start.map(|base| base.saturating_add(offset));
        let candidate = &bytes[cursor..cursor + total_len];
        let sha256 = format!("{:x}", sha2::Sha256::digest(candidate));
        let dump_path = if let Some(directory) = output_directory {
            let extension = if certificate_type == "x509_public" {
                "crt"
            } else {
                "key"
            };
            let name = if let Some(process) = process {
                format!(
                    "pid-{}-va-{:x}.{extension}",
                    process.pid,
                    virtual_address.unwrap_or(0)
                )
            } else if let Some(address) = physical_address {
                format!("phys-{address:x}.{extension}")
            } else {
                format!("file-{:x}.{extension}", file_offset.unwrap_or(0))
            };
            let path = directory.join(name);
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
                .with_context(|| format!("creating certificate dump {}", path.display()))?;
            file.write_all(candidate)
                .with_context(|| format!("writing certificate dump {}", path.display()))?;
            Some(path)
        } else {
            None
        };
        entries.push(WindowsDumpCertsEntry {
            pid: process.map(|process| process.pid),
            process_name: process.map(|process| process.image_name.clone()),
            virtual_address,
            file_offset,
            physical_address,
            certificate_type,
            length: total_len,
            dump_path,
            sha256,
        });
        cursor += total_len;
    }
    Ok(false)
}

fn blocked_result(
    max_results: usize,
    output_directory: Option<PathBuf>,
    detail: &str,
) -> WindowsDumpCertsResult {
    WindowsDumpCertsResult {
        extractor: "windows_dumpcerts",
        status: "blocked",
        entries: Vec::new(),
        scanned_bytes: 0,
        scan_mode: "process_vads",
        result_limit: max_results,
        truncated: false,
        output_directory,
        diagnostics: vec![detail.to_string()],
        completed_checks: Vec::new(),
        limitations: vec!["VAD scanning requires supported Windows process and VAD layouts."],
    }
}
