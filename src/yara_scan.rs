use anyhow::{Result, bail};
use serde::Serialize;
use std::time::Duration;
use yara_x::{Compiler, Scanner};

use crate::image::MemoryImage;

const MAX_OVERLAP: usize = 16 * 1024 * 1024;
const MAX_RESULTS: usize = 1_000_000;
const MAX_PATTERN_MATCHES_PER_CHUNK: usize = 100_000;
const MAX_RULE_SOURCE_BYTES: usize = 16 * 1024 * 1024;
const MAX_TIMEOUT_MS: u64 = 10 * 60 * 1000;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct YaraMatch {
    pub rule: String,
    pub namespace: String,
    pub pattern: Option<String>,
    pub image_offset: u64,
    pub physical_address: Option<u64>,
    pub match_length: Option<usize>,
}

#[derive(Clone, Debug, Serialize)]
pub struct YaraScanResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub rule_count: usize,
    pub image_size: u64,
    pub page_frame_source: &'static str,
    pub matches: Vec<YaraMatch>,
    pub match_count: usize,
    pub result_limit: usize,
    pub chunk_overlap: usize,
    pub timeout_per_chunk_ms: u64,
    pub timed_out: bool,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Compile YARA rules with YARA-X and scan mapped image-memory chunks.
pub fn scan_yara_image(
    image: &MemoryImage,
    source: &str,
    max_results: usize,
    overlap: usize,
    timeout_ms: u64,
) -> Result<YaraScanResult> {
    let max_results = max_results.clamp(1, MAX_RESULTS);
    let overlap = overlap.clamp(1, MAX_OVERLAP);
    let timeout_ms = timeout_ms.clamp(1, MAX_TIMEOUT_MS);
    if source.len() > MAX_RULE_SOURCE_BYTES {
        bail!("YARA rule source exceeds the 16 MiB safety bound");
    }
    let mut compiler = Compiler::new();
    compiler
        .add_source(source)
        .map_err(|error| anyhow::anyhow!("YARA rule compilation failed: {error}"))?;
    let rules = compiler.build();
    let rule_count = rules.iter().count();
    if rule_count == 0 {
        bail!("YARA source compiled without any rules");
    }
    let mut scanner = Scanner::new(&rules);
    scanner
        .set_timeout(Duration::from_millis(timeout_ms))
        .max_matches_per_pattern(MAX_PATTERN_MATCHES_PER_CHUNK);

    let mut matches = Vec::new();
    let mut truncated = false;
    let mut timed_out = false;
    let mut diagnostics = Vec::new();
    image.scan_image_chunks_while(overlap, |physical_start, image_start, owned_len, bytes| {
        let results = match scanner.scan(bytes) {
            Ok(results) => results,
            Err(error) => {
                let message = error.to_string();
                if matches!(error, yara_x::ScanError::Timeout) {
                    timed_out = true;
                    diagnostics.push(format!(
                        "YARA scan timed out in image chunk at 0x{image_start:x}"
                    ));
                    truncated = true;
                    return Ok(false);
                }
                diagnostics.push(format!(
                    "YARA scan failed in image chunk at 0x{image_start:x}: {message}"
                ));
                truncated = true;
                return Ok(false);
            }
        };
        for rule in results.matching_rules() {
            let mut found_pattern = false;
            let mut has_pattern = false;
            for pattern in rule.patterns().include_private(true) {
                has_pattern = true;
                let pattern_matches = pattern.matches();
                if pattern_matches.len() == MAX_PATTERN_MATCHES_PER_CHUNK {
                    truncated = true;
                }
                for found in pattern_matches {
                    let range = found.range();
                    if range.start >= owned_len {
                        continue;
                    }
                    if matches.len() >= max_results {
                        truncated = true;
                        return Ok(false);
                    }
                    matches.push(YaraMatch {
                        rule: rule.identifier().to_string(),
                        namespace: rule.namespace().to_string(),
                        pattern: Some(pattern.identifier().to_string()),
                        image_offset: image_start.saturating_add(range.start as u64),
                        physical_address: physical_start
                            .map(|start| start.saturating_add(range.start as u64)),
                        match_length: Some(range.end.saturating_sub(range.start)),
                    });
                    found_pattern = true;
                }
            }
            if !found_pattern && !has_pattern {
                if matches.len() >= max_results {
                    truncated = true;
                    return Ok(false);
                }
                matches.push(YaraMatch {
                    rule: rule.identifier().to_string(),
                    namespace: rule.namespace().to_string(),
                    pattern: None,
                    image_offset: image_start,
                    physical_address: physical_start,
                    match_length: None,
                });
            }
        }
        Ok(true)
    })?;

    Ok(YaraScanResult {
        extractor: "yara-scan",
        status: if truncated { "partial" } else { "complete" },
        rule_count,
        image_size: image.bytes().len() as u64,
        page_frame_source: image.page_frame_source(),
        match_count: matches.len(),
        matches,
        result_limit: max_results,
        chunk_overlap: overlap,
        timeout_per_chunk_ms: timeout_ms,
        timed_out,
        truncated,
        diagnostics,
        limitations: vec![
            "The scanner walks memory-image chunks and reports image offsets plus physical addresses when a memory map exists; it does not yet emulate each operating-system VMA or process address space.",
            "YARA-X implements a high-compatibility YARA dialect, but rules depending on features not supported by YARA-X may compile differently or fail.",
            "A match spanning a chunk boundary is detectable only when its required span fits within the configured overlap.",
            "The timeout is applied per chunk, so total runtime can exceed the configured timeout for a large image.",
        ],
    })
}
