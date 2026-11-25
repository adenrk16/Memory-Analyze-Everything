use anyhow::Result;
use serde::Serialize;
use serde_json::Value;
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_lsmod::scan_macos_lsmod_with_process_scan;
use crate::macos_memory_regions::scan_macos_memory_regions_with_process_scan;
use crate::macos_processes::{
    MacosProcessResult, load_isf, read_virtual_u64, scan_macos_processes,
};
use crate::macos_threads::{MacosThread, scan_macos_threads_with_process_scan};

const MAX_RESULTS: usize = 1_000_000;
const KERNEL_BASE: u64 = 0xffff_ff80_0000_0000;
const MAX_KERNEL_TEXT_SIZE: u64 = 0x4000_0000;

#[derive(Clone, Debug, Serialize)]
pub struct MacosOrphanThread {
    pub process_id: i32,
    pub process_name: String,
    pub thread_id: Option<u64>,
    pub thread_address: u64,
    pub continuation: u64,
    pub mapping: String,
    pub status: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosOrphanThreadsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub symbol_source: Option<String>,
    pub process_count: usize,
    pub checked_thread_count: usize,
    pub unknown_thread_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub threads: Vec<MacosOrphanThread>,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Classify active thread continuation addresses against kernel, kext, and process mappings.
pub fn scan_macos_orphan_threads(
    image: &MemoryImage,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosOrphanThreadsResult> {
    let max_results = max_results.clamp(1, MAX_RESULTS);
    let process_scan = scan_macos_processes(image, 100_000, symbols_path)?;
    let Some(symbol_source) = process_scan.symbol_source.as_deref() else {
        return Ok(blocked_result(&process_scan, max_results));
    };
    let Some(kernel_root) = process_scan.kernel_page_table_root else {
        return Ok(blocked_result(&process_scan, max_results));
    };
    let thread_report =
        scan_macos_threads_with_process_scan(image, &process_scan, None, max_results)?;
    let regions = scan_macos_memory_regions_with_process_scan(image, &process_scan, None, 100_000)?;
    let modules = scan_macos_lsmod_with_process_scan(image, &process_scan, 16_384)?;
    let isf = load_isf(Path::new(symbol_source))?;
    let bounds = kernel_text_bounds(image, kernel_root, &isf, process_scan.kaslr_slide);
    let mut diagnostics = Vec::new();
    if thread_report.status != "found" && thread_report.status != "not_found_after_completed_checks"
    {
        diagnostics.extend(thread_report.diagnostics.iter().take(30).cloned());
    }
    if regions.status != "complete" {
        diagnostics.push(format!("process vm_map coverage is {}", regions.status));
        for process in &regions.processes {
            if let Some(diagnostic) = &process.diagnostic {
                if diagnostics.len() >= 100 {
                    break;
                }
                diagnostics.push(format!("PID {}: {diagnostic}", process.pid));
            }
        }
    }
    if modules.status == "incomplete" || modules.status == "blocked" {
        diagnostics.push(format!("loaded-kext scan returned {}", modules.status));
        diagnostics.extend(modules.diagnostics.iter().take(20).cloned());
    }
    if bounds.is_none() {
        diagnostics.push(
            "exact-profile vm_kernel_stext/vm_kernel_etext bounds were unavailable or invalid"
                .into(),
        );
    }
    let mut threads = Vec::new();
    let mut unknown_thread_count = 0usize;
    let mut truncated = thread_report.truncated || regions.truncated || modules.truncated;
    for thread in &thread_report.threads {
        let Some(continuation) = thread.continuation.filter(|address| *address != 0) else {
            continue;
        };
        if threads.len() >= max_results {
            truncated = true;
            break;
        }
        let mapping = classify_mapping(
            thread,
            continuation,
            bounds,
            &modules.modules,
            &regions.processes,
        );
        let known = mapping != "UNKNOWN";
        if !known {
            unknown_thread_count += 1;
        }
        threads.push(MacosOrphanThread {
            process_id: thread.process_id,
            process_name: thread.process_name.clone(),
            thread_id: thread.thread_id,
            thread_address: thread.thread_address,
            continuation,
            mapping,
            status: if known { "OK" } else { "UNKNOWN" },
        });
    }
    let thread_count = threads.len();
    let status = if truncated || !diagnostics.is_empty() {
        "incomplete"
    } else if unknown_thread_count > 0 {
        "found"
    } else {
        "complete"
    };
    Ok(MacosOrphanThreadsResult {
        extractor: "macos_orphan_threads",
        status,
        kernel_banner: process_scan.kernel_banner.clone(),
        symbol_source: Some(symbol_source.to_owned()),
        process_count: regions.process_count,
        checked_thread_count: thread_count,
        unknown_thread_count,
        result_limit: max_results,
        truncated,
        threads,
        diagnostics,
        limitations: vec![
            "Checks non-null continuation addresses from threads linked to active allproc processes; detached or terminated threads are outside this view.",
            "Mapping labels use kernel core text, loaded-kext ranges, or process vm_map ranges. Process backing paths, thread names, other architectures, and image comparison are not included.",
            "Kernel mapping classification requires the exact-profile vm_kernel_stext and vm_kernel_etext globals; malformed or unreadable metadata produces incomplete status.",
        ],
    })
}

fn classify_mapping(
    thread: &MacosThread,
    address: u64,
    kernel_text: Option<(u64, u64)>,
    modules: &[crate::macos_lsmod::MacosKernelModule],
    processes: &[crate::macos_memory_regions::MacosProcessMemoryRegions],
) -> String {
    if kernel_text.is_some_and(|(start, end)| address >= start && address < end) {
        return "kernel core text".into();
    }
    if let Some(module) = modules.iter().find(|module| {
        module.module_address.is_some_and(|base| {
            base.checked_add(module.size)
                .is_some_and(|end| address >= base && address < end)
        })
    }) {
        return module.name.clone();
    }
    if processes
        .iter()
        .find(|process| process.pid == thread.process_id)
        .is_some_and(|process| {
            process
                .regions
                .iter()
                .any(|region| address >= region.start && address < region.end)
        })
    {
        return "process vm_map".into();
    }
    "UNKNOWN".into()
}

fn kernel_text_bounds(
    image: &MemoryImage,
    kernel_root: u64,
    isf: &Value,
    slide: Option<u64>,
) -> Option<(u64, u64)> {
    let slide = slide?;
    let start_symbol = isf
        .pointer("/symbols/vm_kernel_stext/address")
        .and_then(Value::as_u64)?;
    let end_symbol = isf
        .pointer("/symbols/vm_kernel_etext/address")
        .and_then(Value::as_u64)?;
    let start_slot = start_symbol.checked_add(slide)?;
    let end_slot = end_symbol.checked_add(slide)?;
    let start = read_virtual_u64(image, kernel_root, start_slot).ok()?;
    let end = read_virtual_u64(image, kernel_root, end_slot).ok()?;
    if start < KERNEL_BASE || end <= start || end - start > MAX_KERNEL_TEXT_SIZE {
        return None;
    }
    Some((start, end))
}

fn blocked_result(
    process_scan: &MacosProcessResult,
    max_results: usize,
) -> MacosOrphanThreadsResult {
    MacosOrphanThreadsResult {
        extractor: "macos_orphan_threads",
        status: process_scan.status,
        kernel_banner: process_scan.kernel_banner.clone(),
        symbol_source: process_scan.symbol_source.clone(),
        process_count: 0,
        checked_thread_count: 0,
        unknown_thread_count: 0,
        result_limit: max_results,
        truncated: process_scan.status != "complete",
        threads: Vec::new(),
        diagnostics: process_scan.limitations.clone(),
        limitations: vec!["Requires an exact-banner ISF and captured x86_64 kernel page tables."],
    }
}
