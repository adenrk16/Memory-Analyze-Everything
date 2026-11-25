use anyhow::{Context, Result, bail};
use serde::Serialize;

use crate::image::MemoryImage;
use crate::windows_pool_scan::{WindowsPoolCandidate, scan_windows_pool_filtered};

const MAX_CANDIDATES: usize = 100_000;
const MAX_PREVIEW_BYTES: usize = 4096;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsPoolPeekRow {
    pub candidate: WindowsPoolCandidate,
    pub pool_class: &'static str,
    pub preview_length: usize,
    pub hexdump: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsPoolPeekResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub tag: String,
    pub min_size: usize,
    pub max_size: usize,
    pub paged_pool: bool,
    pub preview_bytes: usize,
    pub rows: Vec<WindowsPoolPeekRow>,
    pub scanned_candidates: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

pub fn scan_windows_pool_peek(
    image: &MemoryImage,
    tag: &str,
    min_size: usize,
    max_size: usize,
    paged_pool: bool,
    preview_bytes: usize,
    max_results: usize,
) -> Result<WindowsPoolPeekResult> {
    if min_size > max_size {
        bail!("minimum pool size cannot exceed maximum pool size");
    }
    if max_size > 0x1000 {
        bail!("maximum pool size cannot exceed 4096 bytes on the supported layouts");
    }
    if preview_bytes > MAX_PREVIEW_BYTES {
        bail!("pool preview cannot exceed {MAX_PREVIEW_BYTES} bytes");
    }
    let tag_filter = vec![tag.to_string()];
    let max_results = max_results.clamp(1, MAX_CANDIDATES);
    let scan = scan_windows_pool_filtered(
        image,
        &tag_filter,
        max_results,
        Some(min_size),
        Some(max_size),
        Some(paged_pool),
    )?;
    let mut rows = Vec::new();
    let truncated = scan.truncated;
    let diagnostics = scan.diagnostics;
    for candidate in scan.candidates {
        let is_paged = candidate.pool_type != 0 && candidate.pool_type % 2 == 0;
        let length = preview_bytes.min(candidate.allocation_size as usize);
        let bytes = image
            .read_file_range(candidate.header_file_offset, length)
            .with_context(|| {
                format!(
                    "cannot read pool candidate at file offset 0x{:x}",
                    candidate.header_file_offset
                )
            })?;
        let base_address = candidate
            .header_physical_address
            .unwrap_or(candidate.header_file_offset);
        rows.push(WindowsPoolPeekRow {
            pool_class: if is_paged { "paged" } else { "nonpaged" },
            candidate,
            preview_length: length,
            hexdump: format_hexdump(bytes, base_address),
        });
    }
    let status = if scan.status == "blocked" {
        "blocked"
    } else if truncated {
        "incomplete"
    } else if rows.is_empty() {
        "not_found"
    } else {
        "found"
    };
    Ok(WindowsPoolPeekResult {
        extractor: "windows-pool-peek",
        status,
        selected_layout: scan.selected_layout,
        tag: tag.to_string(),
        min_size,
        max_size,
        paged_pool,
        preview_bytes,
        scanned_candidates: scan.accepted_candidates,
        rows,
        truncated,
        diagnostics,
        limitations: vec![
            "Windows 7 SP1 x64 and XP SP2/SP3 x86 fixed pool headers only; PDB-selected pool structures and virtual kernel-layer scanning remain pending.",
            "Pool type follows the legacy header parity check: odd values are nonpaged, positive even values are paged, and zero/free or unknown states are excluded. This does not validate allocation ownership or object type.",
            "Hexdump bytes start at the pool header and are bounded by the requested preview length and allocation size; image comparison remains pending.",
        ],
    })
}

fn format_hexdump(bytes: &[u8], base: u64) -> Vec<String> {
    bytes
        .chunks(16)
        .enumerate()
        .map(|(line, chunk)| {
            let offset = base.saturating_add((line * 16) as u64);
            let hex = chunk
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<Vec<_>>()
                .join(" ");
            let ascii = chunk
                .iter()
                .map(|byte| {
                    if byte.is_ascii_graphic() || *byte == b' ' {
                        char::from(*byte)
                    } else {
                        '.'
                    }
                })
                .collect::<String>();
            format!("{offset:016x}  {hex:<47}  {ascii}")
        })
        .collect()
}
