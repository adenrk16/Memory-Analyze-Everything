use anyhow::{Result, bail};
use memchr::memmem;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::windows_processes::scan_windows_processes;

const WIN7_X64: &str = "Windows 6.1.7601 x64";
const XP_SP2_X86: &str = "Windows XP SP2 x86";
const XP_SP3_X86: &str = "Windows XP SP3 x86";
const MAX_TAGS: usize = 256;
const MAX_RESULTS: usize = 1_000_000;
const TAG_OFFSET: usize = 4;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsPoolCandidate {
    pub tag: String,
    pub tag_hex: String,
    pub known_object_type: Option<&'static str>,
    pub header_file_offset: u64,
    pub header_physical_address: Option<u64>,
    pub object_file_offset: u64,
    pub object_physical_address: Option<u64>,
    pub pool_index: u8,
    pub block_size_units: u8,
    pub allocation_size: u32,
    pub pool_type: u8,
    pub status: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsPoolScanResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub header_size: Option<usize>,
    pub alignment: Option<usize>,
    pub scanned_tags: usize,
    pub accepted_candidates: usize,
    pub rejected_candidates: usize,
    pub candidates: Vec<WindowsPoolCandidate>,
    pub tag_filter: Vec<String>,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Find tagged Windows pool allocations using the fixed Windows 7/XP headers.
/// The result is a pool-header candidate inventory, not object-type validation.
pub fn scan_windows_pool(
    image: &MemoryImage,
    tags: &[String],
    max_results: usize,
) -> Result<WindowsPoolScanResult> {
    scan_windows_pool_filtered(image, tags, max_results, None, None, None)
}

pub(crate) fn scan_windows_pool_filtered(
    image: &MemoryImage,
    tags: &[String],
    max_results: usize,
    min_size: Option<usize>,
    max_size: Option<usize>,
    paged_pool: Option<bool>,
) -> Result<WindowsPoolScanResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    let Some(layout) = processes.selected_layout else {
        return Ok(blocked(
            None,
            tags,
            "Windows build context could not be identified.",
        ));
    };
    let (header_size, alignment) = match layout {
        WIN7_X64 => (0x10usize, 16usize),
        XP_SP2_X86 | XP_SP3_X86 => (8usize, 8usize),
        _ => {
            return Ok(blocked(
                Some(layout),
                tags,
                "Generic pool-header parsing currently supports Windows 7 SP1 x64 and XP SP2/SP3 x86 layouts.",
            ));
        }
    };
    let tag_bytes = normalize_tags(tags)?;
    let max_results = max_results.clamp(1, MAX_RESULTS);
    let mut candidates = Vec::new();
    let mut scanned_tags = 0usize;
    let mut accepted = 0usize;
    let mut rejected = 0usize;
    let mut truncated = false;
    image.scan_image_chunks_while(0x2000, |physical_start, file_start, owned_len, bytes| {
        for tag in &tag_bytes {
            for tag_offset in memmem::find_iter(bytes, tag) {
                if tag_offset >= owned_len || tag_offset < TAG_OFFSET {
                    continue;
                }
                scanned_tags = scanned_tags.saturating_add(1);
                let header_offset = tag_offset - TAG_OFFSET;
                let Some(header_end) = header_offset.checked_add(header_size) else {
                    rejected = rejected.saturating_add(1);
                    continue;
                };
                let Some(header) = bytes.get(header_offset..header_end) else {
                    rejected = rejected.saturating_add(1);
                    continue;
                };
                let pool_index = header[1];
                let block_size_units = header[2];
                let pool_type = header[3];
                let allocation_size = usize::from(block_size_units).saturating_mul(alignment);
                if block_size_units == 0
                    || allocation_size < header_size
                    || allocation_size > 0x1000
                    || (alignment == 16 && pool_index > 15)
                {
                    rejected = rejected.saturating_add(1);
                    continue;
                }
                if min_size.is_some_and(|minimum| allocation_size < minimum)
                    || max_size.is_some_and(|maximum| allocation_size > maximum)
                    || paged_pool.is_some_and(|paged| {
                        if paged {
                            pool_type != 0 && pool_type % 2 == 0
                        } else {
                            pool_type % 2 == 1
                        }
                    })
                {
                    continue;
                }
                if candidates.len() >= max_results {
                    truncated = true;
                    return Ok(false);
                }
                accepted = accepted.saturating_add(1);
                let header_file_offset = file_start + header_offset as u64;
                let header_physical_address =
                    physical_start.map(|start| start + header_offset as u64);
                let object_file_offset = header_file_offset + header_size as u64;
                let object_physical_address =
                    header_physical_address.map(|address| address + header_size as u64);
                let tag_string = String::from_utf8_lossy(tag).into_owned();
                candidates.push(WindowsPoolCandidate {
                    known_object_type: known_type(tag),
                    tag_hex: tag.iter().map(|byte| format!("{byte:02x}")).collect(),
                    tag: tag_string,
                    header_file_offset,
                    header_physical_address,
                    object_file_offset,
                    object_physical_address,
                    pool_index,
                    block_size_units,
                    allocation_size: allocation_size as u32,
                    pool_type,
                    status: "pool_header_candidate",
                });
            }
        }
        Ok(true)
    })?;
    let status = if candidates.is_empty() {
        "not_found"
    } else {
        "found"
    };
    Ok(WindowsPoolScanResult {
        extractor: "windows_pool_scan",
        status,
        selected_layout: Some(layout),
        header_size: Some(header_size),
        alignment: Some(alignment),
        scanned_tags,
        accepted_candidates: accepted,
        rejected_candidates: rejected,
        candidates,
        tag_filter: tag_bytes
            .iter()
            .map(|tag| String::from_utf8_lossy(tag).into_owned())
            .collect(),
        truncated,
        diagnostics: vec![format!(
            "Scanned mapped physical-memory ranges; physical address source: {}",
            image.page_frame_source()
        )],
        limitations: vec![
            "Parses Windows 7 SP1 x64 and XP SP2/SP3 x86 fixed pool headers and validates nonzero bounded block sizes. It does not reproduce Volatility's PDB-selected pool header types, object-header type checks, free/paged/nonpaged classification, or virtual kernel-layer scan behavior.",
            "A matching four-byte tag and plausible header are only a candidate. The target object may be stale, freed, or an unrelated byte sequence; image comparison is pending.",
        ],
    })
}

fn normalize_tags(tags: &[String]) -> Result<Vec<[u8; 4]>> {
    let mut normalized = Vec::new();
    if tags.is_empty() {
        normalized.extend([
            *b"AtmT",
            *b"Pro\xe3",
            *b"Proc",
            *b"Thr\xe5",
            *b"Thre",
            *b"Fil\xe5",
            *b"File",
            *b"Mut\xe1",
            *b"Muta",
            *b"Dri\xf6",
            *b"Driv",
            *b"MmLd",
            *b"Sym\xe2",
            *b"Symb",
            *b"CM10",
        ]);
    } else {
        if tags.len() > MAX_TAGS {
            bail!("at most {MAX_TAGS} pool tags may be requested");
        }
        for tag in tags {
            if tag == "Proã" {
                normalized.push(*b"Pro\xe3");
                continue;
            }
            let bytes = tag.as_bytes();
            if bytes.len() != 4 {
                bail!("pool tags must contain exactly four UTF-8 bytes: {tag:?}");
            }
            normalized.push(bytes.try_into().expect("tag length was checked"));
        }
    }
    normalized.sort_unstable();
    normalized.dedup();
    Ok(normalized)
}

fn known_type(tag: &[u8; 4]) -> Option<&'static str> {
    match tag {
        b"AtmT" => Some("_RTL_ATOM_TABLE"),
        b"Pro\xe3" | b"Proc" => Some("_EPROCESS"),
        b"Thr\xe5" | b"Thre" => Some("_ETHREAD"),
        b"Fil\xe5" | b"File" => Some("_FILE_OBJECT"),
        b"Mut\xe1" | b"Muta" => Some("_KMUTANT"),
        b"Dri\xf6" | b"Driv" => Some("_DRIVER_OBJECT"),
        b"MmLd" => Some("_LDR_DATA_TABLE_ENTRY"),
        b"Sym\xe2" | b"Symb" => Some("_OBJECT_SYMBOLIC_LINK"),
        b"CM10" => Some("_CMHIVE"),
        _ => None,
    }
}

fn blocked(
    layout: Option<&'static str>,
    tags: &[String],
    diagnostic: &str,
) -> WindowsPoolScanResult {
    WindowsPoolScanResult {
        extractor: "windows_pool_scan",
        status: "blocked",
        selected_layout: layout,
        header_size: None,
        alignment: None,
        scanned_tags: 0,
        accepted_candidates: 0,
        rejected_candidates: 0,
        candidates: Vec::new(),
        tag_filter: tags.to_vec(),
        truncated: false,
        diagnostics: vec![diagnostic.to_string()],
        limitations: vec![
            "Supports only Windows 7 SP1 x64 and XP SP2/SP3 x86 fixed pool headers; PDB-selected layouts and image comparison remain pending.",
        ],
    }
}
