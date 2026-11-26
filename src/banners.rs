use anyhow::Result;
use serde::Serialize;
use std::path::Path;

use crate::image::MemoryImage;
use crate::search::{SearchEncoding, search_image};
use crate::windows_symbols::inspect_windows_symbols;

const MAX_BANNER_BYTES: usize = 0xFFF;
const VALID_BANNER_BYTES: &[u8] =
    b" #()+,;/- .0123456789:@ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz~";
const WINDOWS_KERNEL_PDBS: [&str; 4] = [
    "ntkrnlmp.pdb",
    "ntkrnlpa.pdb",
    "ntkrpamp.pdb",
    "ntoskrnl.pdb",
];

#[derive(Clone, Debug, Serialize)]
pub struct BannerRecord {
    pub platform: &'static str,
    pub file_offset: u64,
    pub physical_address: Option<u64>,
    pub banner: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct BannersResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub banners: Vec<BannerRecord>,
    pub banner_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<&'static str>,
    pub limitations: Vec<&'static str>,
}

/// Identify likely Linux, macOS, and Windows kernel banners in a memory image.
pub fn extract_banners(image: &MemoryImage, max_results: usize) -> Result<BannersResult> {
    let max_results = max_results.clamp(1, 10_000);
    let mut banners = Vec::new();
    let mut diagnostics = Vec::new();
    let mut truncated = false;

    for (platform, marker) in [
        ("Linux", "Linux version "),
        ("macOS", "Darwin Kernel Version "),
    ] {
        let search = search_image(image, marker, &[SearchEncoding::Ascii], max_results)?;
        truncated |= search.truncated;
        for hit in search.hits {
            let bytes = if let Some(physical_address) = hit.physical_address {
                let available = image
                    .memory_regions()
                    .iter()
                    .find_map(|region| {
                        let end = region.physical_start.checked_add(region.length)?;
                        (physical_address >= region.physical_start && physical_address < end)
                            .then(|| (end - physical_address).min(MAX_BANNER_BYTES as u64) as usize)
                    })
                    .unwrap_or(0);
                image.read_physical_range(physical_address, available)?
            } else {
                let available = usize::try_from(image.len().saturating_sub(hit.offset))
                    .unwrap_or(usize::MAX)
                    .min(MAX_BANNER_BYTES);
                image.read_file_range(hit.offset, available)?.to_vec()
            };
            let delimiter = bytes
                .iter()
                .position(|byte| *byte == 0 || *byte == b'\n' || *byte == b'\r');
            let text = delimiter.map_or(bytes.as_slice(), |end| &bytes[..end]);
            if !valid_version_banner(text, marker.as_bytes()) {
                continue;
            }
            let banner = String::from_utf8_lossy(text).trim().to_string();
            let banner_truncated = delimiter.is_none() && bytes.len() == MAX_BANNER_BYTES;
            if banner_truncated {
                diagnostics.push(format!(
                    "{platform} banner at file offset 0x{:x} reached the {MAX_BANNER_BYTES}-byte read bound",
                    hit.offset
                ));
                truncated = true;
            }
            banners.push(BannerRecord {
                platform,
                file_offset: hit.offset,
                physical_address: hit.physical_address,
                banner,
            });
        }
    }

    match inspect_windows_symbols(image, None) {
        Ok(symbols) => {
            truncated |= symbols.truncated;
            for record in symbols.records {
                let basename = Path::new(&record.pdb_path)
                    .file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or_default();
                if !WINDOWS_KERNEL_PDBS
                    .iter()
                    .any(|name| basename.eq_ignore_ascii_case(name))
                {
                    continue;
                }
                banners.push(BannerRecord {
                    platform: "Windows",
                    file_offset: record.file_offset,
                    physical_address: image.file_offset_to_physical(record.file_offset),
                    banner: format!("{basename}|{}|{}", record.guid, record.age),
                });
            }
        }
        Err(error) => {
            diagnostics.push(format!("Windows kernel PDB signature scan failed: {error}"))
        }
    }

    banners.sort_by_key(|banner| banner.file_offset);
    banners.dedup_by(|left, right| {
        left.file_offset == right.file_offset && left.banner == right.banner
    });
    if banners.len() > max_results {
        truncated = true;
        banners.truncate(max_results);
    }
    let status = if truncated || !diagnostics.is_empty() {
        "incomplete"
    } else if banners.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    Ok(BannersResult {
        extractor: "banners",
        status,
        banner_count: banners.len(),
        result_limit: max_results,
        truncated,
        banners,
        diagnostics,
        completed_checks: vec![
            "searched mapped memory for Linux and Darwin kernel version banners",
            "scanned CodeView records for known Windows kernel PDB identities",
        ],
        limitations: vec![
            "Linux and Darwin banners require readable ASCII version strings; other encodings and overwritten strings are not recovered.",
            "Windows results identify matching kernel PDB CodeView records, not the exact Windows product or build string.",
            "The result limit applies across operating systems; image comparison with Volatility remains pending.",
        ],
    })
}

fn valid_version_banner(bytes: &[u8], marker: &[u8]) -> bool {
    if !bytes.starts_with(marker) || bytes.iter().any(|byte| !VALID_BANNER_BYTES.contains(byte)) {
        return false;
    }
    let mut rest = &bytes[marker.len()..];
    for component in 0..3 {
        let digits = rest.iter().take_while(|byte| byte.is_ascii_digit()).count();
        if digits == 0 {
            return false;
        }
        rest = &rest[digits..];
        if component < 2 {
            let Some(tail) = rest.strip_prefix(b".") else {
                return false;
            };
            rest = tail;
        }
    }
    true
}
