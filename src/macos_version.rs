use anyhow::Result;
use memchr::memmem;
use serde::Serialize;

use crate::image::MemoryImage;

const BANNER_PREFIX: &[u8] = b"Darwin Kernel Version ";
const MAX_BANNER_BYTES: usize = 256;
const MAX_RESULTS: usize = 100;

#[derive(Clone, Debug, Serialize)]
pub struct MacosKernelVersion {
    pub banner: String,
    pub image_offset: u64,
    pub physical_address: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosVersionResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub banners: Vec<MacosKernelVersion>,
    pub banner_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<&'static str>,
    pub limitations: Vec<&'static str>,
}

/// Recover Darwin kernel version strings without requiring symbols or page tables.
pub fn scan_macos_version(image: &MemoryImage, max_results: usize) -> Result<MacosVersionResult> {
    let max_results = max_results.clamp(1, MAX_RESULTS);
    let mut banners = Vec::new();
    let mut truncated = false;
    image.scan_image_chunks_while(
        MAX_BANNER_BYTES,
        |physical_start, image_start, owned_len, bytes| {
            for relative in memmem::find_iter(bytes, BANNER_PREFIX) {
                if relative >= owned_len {
                    continue;
                }
                let remaining = &bytes[relative..(relative + MAX_BANNER_BYTES).min(bytes.len())];
                let end = remaining
                    .iter()
                    .position(|byte| *byte == 0)
                    .unwrap_or(remaining.len());
                let raw = &remaining[..end];
                if !valid_banner(raw) {
                    continue;
                }
                let image_offset = image_start.saturating_add(relative as u64);
                if banners
                    .last()
                    .is_some_and(|last: &MacosKernelVersion| last.image_offset == image_offset)
                {
                    continue;
                }
                if banners.len() >= max_results {
                    truncated = true;
                    return Ok(false);
                }
                banners.push(MacosKernelVersion {
                    banner: String::from_utf8_lossy(raw).into_owned(),
                    image_offset,
                    physical_address: physical_start
                        .map(|start| start.saturating_add(relative as u64)),
                });
            }
            Ok(true)
        },
    )?;
    let banner_count = banners.len();
    Ok(MacosVersionResult {
        extractor: "macos-version",
        status: if truncated {
            "partial"
        } else if banner_count > 0 {
            "found"
        } else {
            "not_found_after_completed_checks"
        },
        banners,
        banner_count,
        result_limit: max_results,
        truncated,
        completed_checks: vec![
            "scanned mapped image bytes for printable Darwin Kernel Version banner strings",
        ],
        limitations: vec![
            "This recovers version strings embedded in image bytes; it does not validate a symbol profile or prove that a banner is the active kernel version.",
            "Repeated banners may come from copied kernel data, caches, or stale memory and are reported separately when their image offsets differ.",
        ],
    })
}

fn valid_banner(bytes: &[u8]) -> bool {
    bytes.starts_with(BANNER_PREFIX)
        && bytes.len() > BANNER_PREFIX.len()
        && bytes.iter().all(|byte| (0x20..=0x7e).contains(byte))
        && bytes.windows(1).any(|byte| byte[0] == b':')
}
