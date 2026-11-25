use anyhow::{Context, Result, bail};
use serde::Serialize;
use sha2::Digest;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::image::MemoryImage;

const MAX_CERTIFICATES: usize = 100_000;
const MAX_DER_BODY: usize = 0x0fff;
const SCAN_OVERLAP: usize = MAX_DER_BODY + 4;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsDumpCertsEntry {
    pub file_offset: u64,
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
    max_results: usize,
    output_directory: Option<&Path>,
) -> Result<WindowsDumpCertsResult> {
    let max_results = max_results.clamp(1, MAX_CERTIFICATES);
    let output_directory = output_directory.map(Path::to_path_buf);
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

    let mut entries = Vec::new();
    let mut scanned_bytes = 0u64;
    let mut truncated = false;
    image.scan_image_chunks_while(
        SCAN_OVERLAP,
        |physical_start, file_start, owned_len, bytes| {
            scanned_bytes = scanned_bytes.saturating_add(owned_len as u64);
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
                // DER long-form length: 30 82 <length-high> <length-low>.
                let body_len =
                    (usize::from(bytes[cursor + 2]) << 8) | usize::from(bytes[cursor + 3]);
                let total_len = body_len.saturating_add(4);
                if body_len == 0 || body_len >= MAX_DER_BODY || cursor + total_len > bytes.len() {
                    cursor += 1;
                    continue;
                }
                let file_offset = file_start
                    .checked_add(cursor as u64)
                    .context("certificate file offset overflows")?;
                let physical_address = match physical_start {
                    Some(address) => Some(
                        address
                            .checked_add(cursor as u64)
                            .context("certificate physical address overflows")?,
                    ),
                    None => None,
                };
                let candidate = &bytes[cursor..cursor + total_len];
                if entries.len() == max_results {
                    truncated = true;
                    return Ok(false);
                }
                let sha256 = format!("{:x}", sha2::Sha256::digest(candidate));
                let dump_path = if let Some(directory) = &output_directory {
                    let extension = if certificate_type == "x509_public" {
                        "crt"
                    } else {
                        "key"
                    };
                    let name = if let Some(address) = physical_address {
                        format!("phys-{address:x}.{extension}")
                    } else {
                        format!("file-{file_offset:x}.{extension}")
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
                    file_offset,
                    physical_address,
                    certificate_type,
                    length: total_len,
                    dump_path,
                    sha256,
                });
                cursor += total_len;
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
            "Scans physical/image bytes only; process VAD scanning and PID attribution are pending.",
            "DER prefix and length checks identify candidates but do not validate complete certificate or key structures.",
            "OpenSSL subject parsing and Volatility YARA scanner parity are pending.",
            "Candidates are capped at 4,099 bytes, matching Volatility 2's size check.",
        ],
    })
}
