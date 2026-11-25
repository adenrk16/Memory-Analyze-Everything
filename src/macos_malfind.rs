use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::Value;
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_memory_regions::{MacosMemoryRegion, scan_macos_memory_regions};
use crate::macos_processes::{load_isf, read_virtual_u32, read_virtual_u64};
use crate::x86_paging::read_virtual_range_x86_64;

const MAX_PROCESSES: usize = 100_000;
const SAMPLE_BYTES: usize = 64;

#[derive(Clone, Debug, Serialize)]
pub struct MacosMalfindCandidate {
    pub process_id: i32,
    pub process_name: String,
    pub start: u64,
    pub end: u64,
    pub protection: String,
    pub classification: &'static str,
    pub sample_hex: Option<String>,
    pub sample_length: usize,
    pub sample_status: &'static str,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosMalfindProcess {
    pub process_id: i32,
    pub process_name: String,
    pub address_space_status: &'static str,
    pub diagnostic: Option<String>,
    pub candidate_count: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosMalfindResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub symbol_source: Option<String>,
    pub process_count: usize,
    pub candidates: Vec<MacosMalfindCandidate>,
    pub processes: Vec<MacosMalfindProcess>,
    pub candidate_count: usize,
    pub result_limit: usize,
    pub pid_filter: Option<i32>,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

/// Find writable executable mappings and other executable ranges requiring
/// backing-file review, with a 64-byte sample read through each task's CR3.
pub fn scan_macos_malfind(
    image: &MemoryImage,
    pid_filter: Option<i32>,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosMalfindResult> {
    let max_results = max_results.clamp(1, MAX_PROCESSES);
    let regions = scan_macos_memory_regions(image, pid_filter, MAX_PROCESSES, symbols_path)?;
    let Some(symbol_source) = regions.symbol_source.as_deref() else {
        return Ok(blocked_result(regions, max_results, pid_filter));
    };
    let Some(kernel_root) = regions.kernel_page_table_root else {
        return Ok(blocked_result(regions, max_results, pid_filter));
    };
    let isf = load_isf(Path::new(symbol_source))?;
    let proc_fields = type_fields(&isf, "proc")?;
    let task_offset = field_offset(proc_fields, "task")?;
    let task_fields = type_fields(&isf, "task")?;
    let task_map_offset = field_offset(task_fields, "map")?;
    let map_type = pointer_subtype_name(task_fields, "map")?;
    let map_fields = type_fields(&isf, &map_type)?;
    let map_pmap_offset = field_offset(map_fields, "pmap")?;
    let pmap_type = pointer_subtype_name(map_fields, "pmap")?;
    let pmap_fields = type_fields(&isf, &pmap_type)?;
    let cr3_offset = field_offset(pmap_fields, "pm_cr3")?;
    let task_map_mode_offset = field_offset(pmap_fields, "pm_task_map")?;
    let mode_enum = pmap_fields
        .pointer("/pm_task_map/type/name")
        .and_then(Value::as_str)
        .context("ISF does not define pmap.pm_task_map enum")?;
    let mode_64 = isf
        .pointer(&format!("/enums/{mode_enum}/constants/TASK_MAP_64BIT"))
        .and_then(Value::as_u64)
        .context("ISF has no TASK_MAP_64BIT value")? as u32;

    let selected = &regions.processes;
    let mut results = Vec::new();
    let mut candidate_count = 0usize;
    let mut process_results = Vec::new();
    let mut truncated = regions.truncated || selected.len() > max_results;
    let mut saw_partial = regions.status != "complete";
    'processes: for region_process in selected.iter().take(max_results) {
        let process = region_process;
        let user_root = match process_cr3(
            image,
            kernel_root,
            process.kernel_virtual_address,
            task_offset,
            task_map_offset,
            map_pmap_offset,
            cr3_offset,
            task_map_mode_offset,
            mode_64,
        ) {
            Ok(root) => root,
            Err(error) => {
                process_results.push(MacosMalfindProcess {
                    process_id: process.pid,
                    process_name: process.name.clone(),
                    address_space_status: "unavailable",
                    diagnostic: Some(format!("cannot establish process page tables: {error:#}")),
                    candidate_count: 0,
                });
                saw_partial = true;
                continue;
            }
        };
        let mut per_process_count = 0;
        let mut stop_after_process = false;
        for region in &region_process.regions {
            let Some(classification) = classify(region) else {
                continue;
            };
            if results.len() >= max_results {
                truncated = true;
                stop_after_process = true;
                break;
            }
            let sample_length = region
                .end
                .saturating_sub(region.start)
                .min(SAMPLE_BYTES as u64) as usize;
            let (sample_hex, sample_status, diagnostic) =
                match read_virtual_range_x86_64(image, user_root, region.start, sample_length) {
                    Ok(bytes) => (Some(hex(&bytes)), "readable", None),
                    Err(error) => (
                        None,
                        "unreadable",
                        Some(format!(
                            "process sample at 0x{:x} unavailable: {error:#}",
                            region.start
                        )),
                    ),
                };
            if sample_status != "readable" {
                saw_partial = true;
            }
            results.push(MacosMalfindCandidate {
                process_id: process.pid,
                process_name: process.name.clone(),
                start: region.start,
                end: region.end,
                protection: region.protection_text.clone(),
                classification,
                sample_hex,
                sample_length,
                sample_status,
                diagnostic,
            });
            per_process_count += 1;
            candidate_count += 1;
        }
        process_results.push(MacosMalfindProcess {
            process_id: process.pid,
            process_name: process.name.clone(),
            address_space_status: region_process.status,
            diagnostic: region_process.diagnostic.clone(),
            candidate_count: per_process_count,
        });
        if region_process.status != "complete" {
            saw_partial = true;
        }
        if stop_after_process {
            break 'processes;
        }
    }
    let status = if saw_partial || truncated {
        "partial"
    } else {
        "complete"
    };
    let mut limitations = vec![
        "The initial exact-symbol path supports the validated macOS Mavericks 10.9.3 x86_64 profile; other releases are not validated.".to_string(),
        "Executable anonymous backing is not resolved, so executable-only mappings are candidates for review rather than confirmed injection.".to_string(),
        "Samples are raw bytes; MAE does not currently emit Volatility's disassembly column.".to_string(),
        "Image-backed comparison against Volatility Malfind remains pending.".to_string(),
    ];
    if truncated {
        limitations.push(format!(
            "result limit {max_results} truncated candidate output"
        ));
    }
    Ok(MacosMalfindResult {
        extractor: "macos-malfind",
        status,
        kernel_banner: regions.kernel_banner,
        symbol_source: Some(symbol_source.to_string()),
        process_count: process_results.len(),
        candidates: results,
        processes: process_results,
        candidate_count,
        result_limit: max_results,
        pid_filter,
        truncated,
        completed_checks: vec![
            "selected active processes from the ISF-validated allproc list".into(),
            "used the ISF-described vm_map protections and region bounds".into(),
            "verified x86_64 process map mode and read samples through each process CR3".into(),
        ],
        limitations,
    })
}

fn classify(region: &MacosMemoryRegion) -> Option<&'static str> {
    match region.protection_text.as_str() {
        "rwx" => Some("writable_executable"),
        "r-x" => Some("executable_backing_unresolved"),
        "--x" => Some("execute_only_backing_unresolved"),
        _ => None,
    }
}

fn process_cr3(
    image: &MemoryImage,
    kernel_root: u64,
    process_address: u64,
    task_offset: u64,
    task_map_offset: u64,
    map_pmap_offset: u64,
    cr3_offset: u64,
    mode_offset: u64,
    mode_64: u32,
) -> Result<u64> {
    let task = read_virtual_u64(
        image,
        kernel_root,
        process_address
            .checked_add(task_offset)
            .context("proc.task address overflows")?,
    )?;
    if task == 0 {
        bail!("proc.task is null");
    }
    let map = read_virtual_u64(
        image,
        kernel_root,
        task.checked_add(task_map_offset)
            .context("task.map address overflows")?,
    )?;
    if map == 0 {
        bail!("task.map is null");
    }
    let pmap = read_virtual_u64(
        image,
        kernel_root,
        map.checked_add(map_pmap_offset)
            .context("vm_map.pmap address overflows")?,
    )?;
    if pmap == 0 {
        bail!("vm_map.pmap is null");
    }
    let map_mode = read_virtual_u32(
        image,
        kernel_root,
        pmap.checked_add(mode_offset)
            .context("pmap.pm_task_map address overflows")?,
    )?;
    if map_mode != mode_64 {
        bail!("unsupported process page-table mode {map_mode}");
    }
    let cr3 = read_virtual_u64(
        image,
        kernel_root,
        pmap.checked_add(cr3_offset)
            .context("pmap.pm_cr3 address overflows")?,
    )? & 0xffff_ffff_ffff_ffe0;
    if cr3 == 0 {
        bail!("pmap.pm_cr3 is zero");
    }
    Ok(cr3)
}

fn type_fields<'a>(isf: &'a Value, name: &str) -> Result<&'a Value> {
    isf.pointer(&format!("/user_types/{name}/fields"))
        .with_context(|| format!("ISF does not describe {name} fields"))
}
fn field_offset(fields: &Value, name: &str) -> Result<u64> {
    fields
        .pointer(&format!("/{name}/offset"))
        .and_then(Value::as_u64)
        .with_context(|| format!("ISF does not describe {name} offset"))
}
fn pointer_subtype_name(fields: &Value, name: &str) -> Result<String> {
    fields
        .pointer(&format!("/{name}/type/subtype/name"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .with_context(|| format!("ISF does not describe {name} pointer subtype"))
}
fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}
fn blocked_result(
    regions: crate::macos_memory_regions::MacosMemoryRegionsResult,
    max: usize,
    pid: Option<i32>,
) -> MacosMalfindResult {
    MacosMalfindResult {
        extractor: "macos-malfind",
        status: regions.status,
        kernel_banner: regions.kernel_banner,
        symbol_source: regions.symbol_source,
        process_count: 0,
        candidates: Vec::new(),
        processes: Vec::new(),
        candidate_count: 0,
        result_limit: max,
        pid_filter: pid,
        truncated: regions.truncated,
        completed_checks: Vec::new(),
        limitations: regions.limitations,
    }
}
