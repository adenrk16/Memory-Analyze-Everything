use anyhow::{Context, Result, bail};
use regex::bytes::RegexBuilder;
use serde::Serialize;
use std::fmt::Write as _;

use crate::image::MemoryImage;

const MAX_MATCHES: usize = 100_000;
const MAX_CONTEXT_BYTES: usize = 1024 * 1024;
const MAX_REGEX_SIZE: usize = 64 * 1024 * 1024;

#[derive(Clone, Debug, Serialize)]
pub struct RegexHit {
    pub file_offset: u64,
    pub physical_address: Option<u64>,
    pub match_length: usize,
    pub match_data_is_context: bool,
    pub text: String,
    pub bytes_hex: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct RegexScanResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub pattern: String,
    pub hit_count: usize,
    pub hits: Vec<RegexHit>,
    pub result_limit: usize,
    pub context_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Scan mapped image bytes with a compiled byte regular expression.
/// `context_limit` bounds the returned bytes at each match, matching
/// Volatility's regexscan context behavior.
pub fn regex_scan_image(
    image: &MemoryImage,
    pattern: &str,
    context_limit: usize,
    max_results: usize,
) -> Result<RegexScanResult> {
    if pattern.is_empty() {
        bail!("regular expression cannot be empty");
    }
    let context_limit = context_limit.clamp(1, MAX_CONTEXT_BYTES);
    let max_results = max_results.clamp(1, MAX_MATCHES);
    let regex = RegexBuilder::new(pattern)
        .size_limit(MAX_REGEX_SIZE)
        .dfa_size_limit(MAX_REGEX_SIZE)
        .build()
        .with_context(|| "invalid or excessively complex byte regular expression")?;
    if regex.is_match(b"") {
        bail!(
            "regular expression matches an empty input; zero-width scans on empty input are not supported"
        );
    }

    let mut hits = Vec::new();
    let mut truncated = false;
    if image.memory_regions().is_empty() {
        let bytes = image.bytes();
        for found in regex.find_iter(bytes) {
            if hits.len() == max_results {
                truncated = true;
                break;
            }
            hits.push(make_hit(
                found.start() as u64,
                None,
                &bytes[found.start()..found.end()],
                found.len(),
                context_limit,
            ));
        }
    } else {
        'regions: for region in image.memory_regions() {
            let region_length = usize::try_from(region.length)
                .context("memory region is too large for this host")?;
            let bytes = image.read_file_range(region.file_offset, region_length)?;
            for found in regex.find_iter(bytes) {
                if hits.len() == max_results {
                    truncated = true;
                    break 'regions;
                }
                let file_offset = region
                    .file_offset
                    .checked_add(found.start() as u64)
                    .context("regex hit file offset overflows")?;
                let physical_address = region
                    .physical_start
                    .checked_add(found.start() as u64)
                    .context("regex hit physical address overflows")?;
                hits.push(make_hit(
                    file_offset,
                    Some(physical_address),
                    &bytes[found.start()..found.end()],
                    found.len(),
                    context_limit,
                ));
            }
        }
    }
    let status = if truncated { "partial" } else { "complete" };
    let hit_count = hits.len();
    Ok(RegexScanResult {
        extractor: "regex_scan",
        status,
        pattern: pattern.to_string(),
        hit_count,
        hits,
        result_limit: max_results,
        context_limit,
        truncated,
        completed_checks: vec![
            "pattern compiled as a Rust bytes regular expression".into(),
            "mapped memory regions were scanned independently, excluding image container headers when a physical map is available".into(),
            "matches report both source-file and physical offsets when the image map provides them".into(),
        ],
        limitations: vec![
            "Rust regex syntax is used; look-around and backreferences are not supported.",
            "Returned match bytes are clipped to the configured context limit; match_length retains the full match length.",
            "Matches do not cross physical memory-region boundaries.",
        ],
    })
}

fn make_hit(
    file_offset: u64,
    physical_address: Option<u64>,
    matched: &[u8],
    match_length: usize,
    context_limit: usize,
) -> RegexHit {
    let context = &matched[..matched.len().min(context_limit)];
    let mut bytes_hex = String::with_capacity(context.len().saturating_mul(2));
    for byte in context {
        let _ = write!(&mut bytes_hex, "{byte:02x}");
    }
    RegexHit {
        file_offset,
        physical_address,
        match_length,
        match_data_is_context: match_length > context.len(),
        text: String::from_utf8_lossy(context).into_owned(),
        bytes_hex,
    }
}
