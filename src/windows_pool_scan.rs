use anyhow::{Result, bail};
use memchr::memmem;
use serde::Serialize;
use std::path::Path;

use crate::image::MemoryImage;
use crate::windows_files::read_pdb_bitfield;
use crate::windows_processes::{
    WindowsProcessResult, scan_windows_processes, scan_windows_processes_with_pdb,
};
use crate::windows_symbols::read_windows_pdb_type_layouts;

const WIN7_X64: &str = "Windows 6.1.7601 x64";
const XP_SP2_X86: &str = "Windows XP SP2 x86";
const XP_SP3_X86: &str = "Windows XP SP3 x86";
const MAX_TAGS: usize = 256;
const MAX_RESULTS: usize = 1_000_000;
const TAG_OFFSET: usize = 4;
const PDB_AMD64: &str = "PDB-derived AMD64 EPROCESS";

#[derive(Clone, Copy)]
struct PoolHeaderLayout {
    size: usize,
    tag_offset: usize,
    alignment: usize,
    fields: PoolHeaderFields,
}

#[derive(Clone, Copy)]
enum PoolHeaderFields {
    Fixed,
    Pdb {
        pool_index: (u64, u64, u64),
        block_size: (u64, u64, u64),
        pool_type: (u64, u64, u64),
    },
}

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

/// Scan with an optional identity-verified AMD64 kernel PDB.
pub fn scan_windows_pool_with_pdb(
    image: &MemoryImage,
    tags: &[String],
    max_results: usize,
    pdb_path: Option<&Path>,
) -> Result<WindowsPoolScanResult> {
    let processes = if let Some(path) = pdb_path {
        scan_windows_processes_with_pdb(image, 100_000, path)?
    } else {
        scan_windows_processes(image, 100_000)?
    };
    scan_windows_pool_from_process_result(image, tags, max_results, &processes)
}

pub(crate) fn scan_windows_pool_from_process_result(
    image: &MemoryImage,
    tags: &[String],
    max_results: usize,
    processes: &WindowsProcessResult,
) -> Result<WindowsPoolScanResult> {
    scan_windows_pool_filtered_from_process_result(
        image,
        tags,
        max_results,
        None,
        None,
        None,
        None,
        processes,
    )
}

pub(crate) fn scan_windows_pool_for_modscan_from_process_result(
    image: &MemoryImage,
    max_results: usize,
    processes: &WindowsProcessResult,
) -> Result<WindowsPoolScanResult> {
    let pool_index_limit =
        matches!(processes.selected_layout, Some(XP_SP2_X86 | XP_SP3_X86)).then_some(5);
    scan_windows_pool_filtered_from_process_result(
        image,
        &["MmLd".to_string()],
        max_results,
        Some(0x4c),
        None,
        Some(false),
        pool_index_limit,
        processes,
    )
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
    scan_windows_pool_filtered_from_process_result(
        image,
        tags,
        max_results,
        min_size,
        max_size,
        paged_pool,
        None,
        &processes,
    )
}

fn scan_windows_pool_filtered_from_process_result(
    image: &MemoryImage,
    tags: &[String],
    max_results: usize,
    min_size: Option<usize>,
    max_size: Option<usize>,
    paged_pool: Option<bool>,
    max_pool_index_exclusive: Option<u8>,
    processes: &WindowsProcessResult,
) -> Result<WindowsPoolScanResult> {
    let Some(layout) = processes.selected_layout else {
        return Ok(blocked(
            None,
            tags,
            "Windows build context could not be identified.",
        ));
    };
    let Some(pool_layout) = resolve_pool_header_layout(processes)? else {
        return Ok(blocked(
            Some(layout),
            tags,
            "Pool-header fields are unavailable for this Windows layout; a matching PDB must describe _POOL_HEADER PoolTag, PoolIndex, BlockSize, and PoolType.",
        ));
    };
    let PoolHeaderLayout {
        size: header_size,
        tag_offset: tag_field_offset,
        alignment,
        fields,
    } = pool_layout;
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
                if tag_offset >= owned_len || tag_offset < tag_field_offset {
                    continue;
                }
                scanned_tags = scanned_tags.saturating_add(1);
                let header_offset = tag_offset - tag_field_offset;
                let Some(header_end) = header_offset.checked_add(header_size) else {
                    rejected = rejected.saturating_add(1);
                    continue;
                };
                let Some(header) = bytes.get(header_offset..header_end) else {
                    rejected = rejected.saturating_add(1);
                    continue;
                };
                let (pool_index, block_size_units, pool_type) = match fields {
                    PoolHeaderFields::Fixed => (header[1], u64::from(header[2]), header[3]),
                    PoolHeaderFields::Pdb {
                        pool_index,
                        block_size,
                        pool_type,
                    } => {
                        let Some(index) = read_pdb_bitfield(header, pool_index)
                            .and_then(|value| u8::try_from(value).ok())
                        else {
                            rejected = rejected.saturating_add(1);
                            continue;
                        };
                        let Some(size) = read_pdb_bitfield(header, block_size) else {
                            rejected = rejected.saturating_add(1);
                            continue;
                        };
                        let Some(kind) = read_pdb_bitfield(header, pool_type)
                            .and_then(|value| u8::try_from(value).ok())
                        else {
                            rejected = rejected.saturating_add(1);
                            continue;
                        };
                        (index, size, kind)
                    }
                };
                let allocation_size = usize::try_from(block_size_units)
                    .unwrap_or(usize::MAX)
                    .saturating_mul(alignment);
                if block_size_units == 0
                    || allocation_size < header_size
                    || allocation_size > 0x100000
                    || (matches!(fields, PoolHeaderFields::Fixed)
                        && alignment == 16
                        && pool_index > 15)
                {
                    rejected = rejected.saturating_add(1);
                    continue;
                }
                if max_pool_index_exclusive.is_some_and(|limit| pool_index >= limit) {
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
                    block_size_units: u8::try_from(block_size_units).unwrap_or(u8::MAX),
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
            "Parses Windows 7 SP1 x64 and XP SP2/SP3 x86 fixed pool headers, or identity-matched AMD64 PDB-described _POOL_HEADER layouts when all required fields are available. It does not perform object-header type checks or reproduce Volatility's virtual kernel-layer scan behavior.",
            "A matching four-byte tag and plausible header are only a candidate. The target object may be stale, freed, or an unrelated byte sequence; image comparison is pending.",
        ],
    })
}

fn resolve_pool_header_layout(
    processes: &WindowsProcessResult,
) -> Result<Option<PoolHeaderLayout>> {
    match processes.selected_layout {
        Some(WIN7_X64) => Ok(Some(PoolHeaderLayout {
            size: 0x10,
            tag_offset: TAG_OFFSET,
            alignment: 16,
            fields: PoolHeaderFields::Fixed,
        })),
        Some(XP_SP2_X86 | XP_SP3_X86) => Ok(Some(PoolHeaderLayout {
            size: 8,
            tag_offset: TAG_OFFSET,
            alignment: 8,
            fields: PoolHeaderFields::Fixed,
        })),
        Some(PDB_AMD64) => {
            let Some(path) = processes.symbol_source.as_deref() else {
                return Ok(None);
            };
            let layouts = read_windows_pdb_type_layouts(Path::new(path), &["_POOL_HEADER"])?;
            let Some(pool) = layouts.get("_POOL_HEADER") else {
                return Ok(None);
            };
            let Some(size) = usize::try_from(pool.size).ok() else {
                return Ok(None);
            };
            let Some(tag_offset) = pool
                .members
                .get("PoolTag")
                .copied()
                .and_then(|offset| usize::try_from(offset).ok())
            else {
                return Ok(None);
            };
            let (Some(pool_index), Some(block_size), Some(pool_type)) = (
                pool.bitfields.get("PoolIndex").copied(),
                pool.bitfields.get("BlockSize").copied(),
                pool.bitfields.get("PoolType").copied(),
            ) else {
                return Ok(None);
            };
            if !(8..=0x1000).contains(&size)
                || tag_offset.checked_add(4).is_none_or(|end| end > size)
                || !pool_bitfield_fits(size, pool_index)
                || !pool_bitfield_fits(size, block_size)
                || !pool_bitfield_fits(size, pool_type)
                || pool_index.2 == 0
                || pool_index.2 > 8
                || block_size.2 == 0
                || block_size.2 > 8
                || pool_type.2 == 0
                || pool_type.2 > 8
            {
                return Ok(None);
            }
            Ok(Some(PoolHeaderLayout {
                size,
                tag_offset,
                alignment: 16,
                fields: PoolHeaderFields::Pdb {
                    pool_index,
                    block_size,
                    pool_type,
                },
            }))
        }
        _ => Ok(None),
    }
}

fn pool_bitfield_fits(size: usize, layout: (u64, u64, u64)) -> bool {
    let (offset, position, width) = layout;
    let Some(storage_bytes) = position
        .checked_add(width)
        .map(|end| end.div_ceil(8))
        .and_then(|bytes| usize::try_from(bytes).ok())
    else {
        return false;
    };
    usize::try_from(offset)
        .ok()
        .and_then(|offset| offset.checked_add(storage_bytes))
        .is_some_and(|end| end <= size)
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
            "Supports fixed Windows 7 SP1 x64 and XP SP2/SP3 x86 pool headers and AMD64 PDB-described pool headers when their required fields are present; image comparison remains pending.",
        ],
    }
}
