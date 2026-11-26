use anyhow::{Result, bail};
use serde::Serialize;
use std::collections::HashMap;
use std::time::Duration;
use yara_x::{Compiler, Scanner};

use crate::image::MemoryImage;
use crate::linux_memory_regions::{LinuxMemoryRegionResult, scan_linux_memory_regions_for_yara};
use crate::linux_processes::LinuxProcessResult;

const MAX_RULE_SOURCE_BYTES: usize = 16 * 1024 * 1024;
const MAX_RESULTS: usize = 1_000_000;
const MAX_OVERLAP: usize = 16 * 1024 * 1024;
const CHUNK_BYTES: usize = 1024 * 1024;
const MAX_TIMEOUT_MS: u64 = 10 * 60 * 1000;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxVmaYaraHit {
    pub rule: String,
    pub namespace: String,
    pub pattern: String,
    pub virtual_address: u64,
    pub match_length: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxVmaYaraProcess {
    pub pid: u32,
    pub tgid: u32,
    pub comm: String,
    pub status: &'static str,
    pub vma_count: usize,
    pub scanned_vma_count: usize,
    pub bytes_scanned: u64,
    pub hits: Vec<LinuxVmaYaraHit>,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxVmaYaraResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub rule_count: usize,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub active_list_status: &'static str,
    pub active_list_count: Option<usize>,
    pub pid_filter: Option<u32>,
    pub processes: Vec<LinuxVmaYaraProcess>,
    pub hit_count: usize,
    pub result_limit: usize,
    pub chunk_overlap: usize,
    pub timeout_per_chunk_ms: u64,
    pub timed_out: bool,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Compile YARA rules and scan bounded, readable Linux process VMAs.
pub fn scan_linux_vma_yara(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    pid_filter: Option<u32>,
    source: &str,
    max_results: usize,
    overlap: usize,
    timeout_ms: u64,
) -> Result<LinuxVmaYaraResult> {
    if source.len() > MAX_RULE_SOURCE_BYTES {
        bail!("YARA rule source exceeds the 16 MiB safety bound");
    }
    let max_results = max_results.clamp(1, MAX_RESULTS);
    let overlap = overlap.clamp(1, MAX_OVERLAP);
    let timeout_ms = timeout_ms.clamp(1, MAX_TIMEOUT_MS);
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
        .max_matches_per_pattern(100_000);

    let mut hits_by_pid: HashMap<u32, Vec<LinuxVmaYaraHit>> = HashMap::new();
    let mut scanned_vma_starts: HashMap<u32, std::collections::HashSet<u64>> = HashMap::new();
    let mut bytes_scanned: HashMap<u32, u64> = HashMap::new();
    let mut diagnostics_by_pid: HashMap<u32, Vec<String>> = HashMap::new();
    let mut global_diagnostics = Vec::new();
    let mut hit_count = 0usize;
    let mut timed_out = false;
    let mut truncated = false;

    let mut scan_vma =
        |pid: u32, _tgid: u32, _comm: &str, vma_start: u64, run_start: u64, bytes: &[u8]| {
            scanned_vma_starts.entry(pid).or_default().insert(vma_start);
            *bytes_scanned.entry(pid).or_default() += bytes.len() as u64;
            let mut chunk_start = 0usize;
            while chunk_start < bytes.len() {
                let owned_end = chunk_start.saturating_add(CHUNK_BYTES).min(bytes.len());
                let window_start = chunk_start.saturating_sub(overlap);
                let window_end = owned_end.saturating_add(overlap).min(bytes.len());
                let owned_start_in_window = chunk_start - window_start;
                let window = &bytes[window_start..window_end];
                let results = match scanner.scan(window) {
                    Ok(results) => results,
                    Err(error) => {
                        let timed_out_here = matches!(error, yara_x::ScanError::Timeout);
                        timed_out |= timed_out_here;
                        truncated = true;
                        let message = if timed_out_here {
                            format!("YARA scan timed out in PID {pid} VMA at 0x{vma_start:x}")
                        } else {
                            format!("YARA scan failed in PID {pid} VMA at 0x{vma_start:x}: {error}")
                        };
                        diagnostics_by_pid
                            .entry(pid)
                            .or_default()
                            .push(message.clone());
                        global_diagnostics.push(message);
                        return false;
                    }
                };
                for rule in results.matching_rules() {
                    for pattern in rule.patterns().include_private(true) {
                        let pattern_matches = pattern.matches();
                        if pattern_matches.len() == 100_000 {
                            truncated = true;
                            let message = format!(
                                "YARA pattern {} in rule {} reached the per-chunk match limit",
                                pattern.identifier(),
                                rule.identifier()
                            );
                            diagnostics_by_pid
                                .entry(pid)
                                .or_default()
                                .push(message.clone());
                            global_diagnostics.push(message);
                            return false;
                        }
                        for found in pattern_matches {
                            let range = found.range();
                            if range.start < owned_start_in_window
                                || range.start >= owned_start_in_window + (owned_end - chunk_start)
                            {
                                continue;
                            }
                            if hit_count >= max_results {
                                truncated = true;
                                global_diagnostics.push(format!(
                                "YARA VMA scan reached the global {max_results}-hit result limit"
                            ));
                                return false;
                            }
                            hits_by_pid.entry(pid).or_default().push(LinuxVmaYaraHit {
                                rule: rule.identifier().to_string(),
                                namespace: rule.namespace().to_string(),
                                pattern: pattern.identifier().to_string(),
                                virtual_address: run_start
                                    .saturating_add(window_start as u64)
                                    .saturating_add(range.start as u64),
                                match_length: range.end.saturating_sub(range.start),
                            });
                            hit_count += 1;
                        }
                    }
                }
                chunk_start = owned_end;
            }
            true
        };

    let regions: LinuxMemoryRegionResult =
        scan_linux_memory_regions_for_yara(image, tasks, pid_filter, &mut scan_vma)?;
    drop(scan_vma);
    let mut processes = Vec::new();
    for process in regions.processes {
        let hits = hits_by_pid.remove(&process.pid).unwrap_or_default();
        let scanned_vma_count = scanned_vma_starts
            .remove(&process.pid)
            .map_or(0, |starts| starts.len());
        let bytes = bytes_scanned.remove(&process.pid).unwrap_or(0);
        let mut diagnostics = diagnostics_by_pid.remove(&process.pid).unwrap_or_default();
        if let Some(diagnostic) = process.diagnostic.as_ref() {
            diagnostics.push(diagnostic.clone());
        }
        processes.push(LinuxVmaYaraProcess {
            pid: process.pid,
            tgid: process.tgid,
            comm: process.comm,
            status: if process.status == "not_applicable" {
                "not_applicable"
            } else if process.status == "complete" && diagnostics.is_empty() {
                "complete"
            } else {
                "incomplete"
            },
            vma_count: process.regions.len(),
            scanned_vma_count,
            bytes_scanned: bytes,
            hits,
            diagnostic: (!diagnostics.is_empty()).then(|| diagnostics.join("; ")),
        });
    }
    let incomplete = regions.status != "found"
        || processes
            .iter()
            .any(|process| process.status == "incomplete");
    let status = if regions.status == "blocked" {
        "blocked"
    } else if truncated || incomplete {
        "partial"
    } else if hit_count > 0 {
        "found"
    } else {
        "not_found_after_completed_checks"
    };
    let mut diagnostics = if regions.status == "blocked" {
        regions.completed_checks.clone()
    } else {
        Vec::new()
    };
    diagnostics.extend(global_diagnostics);
    let mut limitations = vec![
        "Only VMAs recovered by the supported exact-profile process and memory-map walkers are scanned; hidden processes or unsupported VMA layouts are not covered.",
        "A VMA larger than 64 MiB remains incomplete and is skipped; unreadable pages split supported VMAs into readable runs that are scanned separately.",
        "Matches do not cross VMA boundaries. Matches crossing chunk boundaries require a span no larger than the configured overlap.",
        "Timeout applies per chunk, so total runtime can exceed the configured timeout for large address spaces.",
        "The Linux VMA path currently uses the x86/x86_64 page-table layouts supported by MAE; Volatility image comparison remains pending.",
    ];
    if regions.status == "blocked" {
        limitations.push("The exact kernel profile or process page-table layout could not be established; no absence conclusion is made.");
    }
    Ok(LinuxVmaYaraResult {
        extractor: "linux-vma-yara-scan",
        status,
        rule_count,
        kernel_release: regions.kernel_release,
        profile_source: regions.profile_source,
        active_list_status: regions.active_list_status,
        active_list_count: regions.active_list_count,
        pid_filter,
        processes,
        hit_count,
        result_limit: max_results,
        chunk_overlap: overlap,
        timeout_per_chunk_ms: timeout_ms,
        timed_out,
        truncated,
        diagnostics,
        completed_checks: vec![
            "recovered profile-described process VMAs and translated user pages through per-process page tables".into(),
            format!("compiled {rule_count} YARA rules and scanned {hit_count} process-VMA matches"),
        ],
        limitations,
    })
}
