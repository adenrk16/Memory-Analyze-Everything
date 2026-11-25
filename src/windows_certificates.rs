use anyhow::Result;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use crate::image::MemoryImage;
use crate::windows_processes::scan_windows_processes;
use crate::windows_registry::extract_windows_registry_from_hives;
use crate::windows_registry_hives::scan_windows_registry_hives;

const CERTIFICATE_ROOTS: [&str; 2] = [
    "Microsoft\\SystemCertificates",
    "Software\\Microsoft\\SystemCertificates",
];
const MAX_RESULTS: usize = 100_000;
const MAX_CERTIFICATE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsCertificate {
    pub certificate_path: String,
    pub certificate_section: String,
    pub certificate_id: String,
    pub certificate_name: Option<String>,
    pub hive_name: Option<String>,
    pub hive_file_offset: u64,
    pub registry_value_name: String,
    pub certificate_size: Option<usize>,
    pub sha256: Option<String>,
    pub data_status: &'static str,
    pub dump_path: Option<String>,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsCertificatesResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub certificates: Vec<WindowsCertificate>,
    pub hives_status: &'static str,
    pub registry_status: &'static str,
    pub hives_considered: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

pub fn scan_windows_certificates(
    image: &MemoryImage,
    max_results: usize,
    output_directory: Option<&Path>,
) -> Result<WindowsCertificatesResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    let hives = scan_windows_registry_hives(image, 100_000)?;
    extract_windows_certificates(image, &processes, &hives, max_results, output_directory)
}

pub fn extract_windows_certificates(
    image: &MemoryImage,
    processes: &crate::windows_processes::WindowsProcessResult,
    hives: &crate::windows_registry_hives::WindowsRegistryHiveResult,
    max_results: usize,
    output_directory: Option<&Path>,
) -> Result<WindowsCertificatesResult> {
    let max_results = max_results.clamp(1, MAX_RESULTS);
    if let Some(directory) = output_directory {
        fs::create_dir_all(directory)?;
    }
    let mut certificates = Vec::new();
    let mut diagnostics = Vec::new();
    let mut registry_status = if hives.status == "found" && processes.status == "found" {
        "found"
    } else {
        "incomplete"
    };
    let mut truncated = hives.truncated || processes.truncated;
    for root in CERTIFICATE_ROOTS {
        let registry = extract_windows_registry_from_hives(
            image,
            processes,
            hives,
            None,
            Some(root),
            MAX_RESULTS,
            32,
        )?;
        if registry.status == "incomplete" || registry.status == "blocked" {
            registry_status = "incomplete";
        }
        truncated |= registry.truncated || registry.depth_limited;
        for key in &registry.keys {
            if key.values_status != "complete" || key.subkeys_status != "complete" {
                registry_status = "incomplete";
            }
            let Some((section, certificate_id)) = certificate_key_parts(&key.path, root) else {
                continue;
            };
            for value in &key.values {
                if value.value_type != 3 {
                    continue;
                }
                if certificates.len() >= max_results {
                    truncated = true;
                    break;
                }
                let Some(encoded) = value.data_hex.as_deref() else {
                    diagnostics.push(format!(
                        "certificate value {} at {} has status {} and no data",
                        value.name, key.path, value.data_status
                    ));
                    continue;
                };
                let Ok(data) = decode_hex(encoded) else {
                    diagnostics.push(format!(
                        "certificate value {} at {} contains invalid hex data",
                        value.name, key.path
                    ));
                    continue;
                };
                let (name, certificate_data, friendly_name_error) =
                    parse_certificate_metadata(&data);
                let mut diagnostic = friendly_name_error;
                let certificate_size = certificate_data.as_ref().map(Vec::len);
                let sha256 = certificate_data
                    .as_ref()
                    .map(|bytes| format!("{:x}", Sha256::digest(bytes)));
                let dump_path = if let (Some(directory), Some(certificate_data)) =
                    (output_directory, certificate_data.as_deref())
                {
                    match dump_certificate(
                        directory,
                        key.hive_file_offset,
                        &section,
                        &certificate_id,
                        &certificate_data,
                    ) {
                        Ok(path) => Some(path.to_string_lossy().to_string()),
                        Err(error) => {
                            diagnostic = Some(match diagnostic {
                                Some(existing) => {
                                    format!("{existing}; certificate dump failed: {error:#}")
                                }
                                None => format!("certificate dump failed: {error:#}"),
                            });
                            None
                        }
                    }
                } else {
                    None
                };
                certificates.push(WindowsCertificate {
                    certificate_path: root.to_string(),
                    certificate_section: section.clone(),
                    certificate_id: certificate_id.clone(),
                    certificate_name: name,
                    hive_name: key.hive_name.clone(),
                    hive_file_offset: key.hive_file_offset,
                    registry_value_name: value.name.clone(),
                    certificate_size,
                    sha256,
                    data_status: if value.data_status == "read" && diagnostic.is_none() {
                        "read"
                    } else {
                        "incomplete"
                    },
                    dump_path,
                    diagnostic,
                });
            }
        }
        diagnostics.extend(registry.hive_diagnostics.iter().cloned());
    }
    let status = if truncated || registry_status != "found" || !diagnostics.is_empty() {
        "incomplete"
    } else if certificates.is_empty() {
        "not_found"
    } else {
        "found"
    };
    Ok(WindowsCertificatesResult {
        extractor: "windows-certificates",
        status,
        selected_layout: processes.selected_layout,
        certificates,
        hives_status: hives.status,
        registry_status,
        hives_considered: hives.hives.len(),
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks: vec![
            "SYSTEM and SOFTWARE SystemCertificates registry trees were traversed with bounded registry-cell reads".into(),
            "REG_BINARY certificate records were decoded using the Windows certificate metadata envelope".into(),
            "SHA-256 hashes were calculated over recovered certificate blobs".into(),
        ],
        limitations: vec![
            "Certificate records are located only under Microsoft\\SystemCertificates in SYSTEM and SOFTWARE hives; user-specific stores and other registry paths are not included.",
            "The friendly name and DER blob are extracted from the Windows certificate metadata envelope; issuer, subject, validity, trust, and chain validation are not decoded.",
            "Registry values exceeding the registry reader's 64 KiB bound are unavailable; output files use exclusive creation and are never overwritten.",
            "The scan relies on the matching Windows hive layout and does not compare results with a Volatility run.",
        ],
    })
}

fn certificate_key_parts(key_path: &str, root: &str) -> Option<(String, String)> {
    let path_parts = key_path.split('\\').collect::<Vec<_>>();
    let root_parts = root.split('\\').collect::<Vec<_>>();
    let root_index = path_parts.windows(root_parts.len()).position(|parts| {
        parts
            .iter()
            .zip(&root_parts)
            .all(|(left, right)| left.eq_ignore_ascii_case(right))
    })?;
    let remainder = &path_parts[root_index + root_parts.len()..];
    if remainder.len() < 2 {
        return None;
    }
    Some((remainder[0].to_string(), remainder.last()?.to_string()))
}

fn parse_certificate_metadata(data: &[u8]) -> (Option<String>, Option<Vec<u8>>, Option<String>) {
    let mut cursor = 0usize;
    let mut name = None;
    let mut certificate_bytes = None;
    while data.len().saturating_sub(cursor) > 12 {
        let Some(kind) = read_u64(data, cursor) else {
            return (
                name,
                certificate_bytes,
                Some("certificate metadata header is truncated".into()),
            );
        };
        let Some(length) = read_u32(data, cursor + 8).map(|value| value as usize) else {
            return (
                name,
                certificate_bytes,
                Some("certificate metadata length is truncated".into()),
            );
        };
        let Some(end) = cursor
            .checked_add(12)
            .and_then(|start| start.checked_add(length))
        else {
            return (
                name,
                certificate_bytes,
                Some("certificate metadata length overflows".into()),
            );
        };
        if end > data.len() || length > MAX_CERTIFICATE_BYTES {
            return (
                name,
                certificate_bytes,
                Some("certificate metadata field exceeds the available bounded data".into()),
            );
        }
        let value = &data[cursor + 12..end];
        match kind {
            0x1000_0000b => {
                if value.len() % 2 != 0 {
                    return (
                        name,
                        certificate_bytes,
                        Some("certificate friendly name has an odd UTF-16 byte length".into()),
                    );
                }
                let units = value
                    .chunks_exact(2)
                    .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                    .collect::<Vec<_>>();
                name = Some(
                    String::from_utf16_lossy(&units)
                        .trim_matches('\0')
                        .to_string(),
                );
            }
            0x1000_00020 => certificate_bytes = Some(value.to_vec()),
            _ => {}
        }
        cursor = end;
    }
    if certificate_bytes.as_ref().is_none_or(Vec::is_empty) {
        (
            name,
            certificate_bytes,
            Some("certificate metadata does not contain a certificate data field".into()),
        )
    } else {
        (name, certificate_bytes, None)
    }
}

fn dump_certificate(
    directory: &Path,
    hive_offset: u64,
    section: &str,
    certificate_id: &str,
    data: &[u8],
) -> Result<std::path::PathBuf> {
    let section = safe_component(section);
    let certificate_id = safe_component(certificate_id);
    let path = directory.join(format!("{hive_offset:x}-{section}-{certificate_id}.crt"));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)?;
    file.write_all(data)?;
    Ok(path)
}

fn safe_component(value: &str) -> String {
    let safe = value
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
                ch
            } else {
                '_'
            }
        })
        .collect::<String>();
    if safe.is_empty() {
        "unknown".into()
    } else {
        safe
    }
}

fn decode_hex(encoded: &str) -> Result<Vec<u8>> {
    if encoded.len() % 2 != 0 {
        anyhow::bail!("hex string has an odd number of digits");
    }
    let mut bytes = Vec::with_capacity(encoded.len() / 2);
    for pair in encoded.as_bytes().chunks_exact(2) {
        let high = hex_digit(pair[0]).ok_or_else(|| anyhow::anyhow!("invalid hex digit"))?;
        let low = hex_digit(pair[1]).ok_or_else(|| anyhow::anyhow!("invalid hex digit"))?;
        bytes.push((high << 4) | low);
    }
    Ok(bytes)
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?,
    ))
}
