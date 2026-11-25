use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::image::MemoryImage;
use crate::macos_memory_regions::{
    MacosProcessMemoryRegions, scan_macos_memory_regions_with_process_scan,
};
use crate::macos_processes::{
    MacosProcessResult, load_isf, read_virtual_u32, read_virtual_u64, scan_macos_processes,
};
use crate::x86_paging::read_virtual_range_x86_64;

const MAX_PROCESSES: usize = 100_000;
const MAX_DUMP_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const PAGE_SIZE: u64 = 4096;

#[derive(Clone, Debug, Serialize)]
pub struct MacosMemdumpSegment {
    pub virtual_start: u64,
    pub virtual_end: u64,
    pub file_offset: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosProcessMemoryDump {
    pub pid: i32,
    pub process_name: String,
    pub output_path: PathBuf,
    pub bytes_written: u64,
    pub sha256: String,
    pub segments: Vec<MacosMemdumpSegment>,
    pub missing_ranges: Vec<(u64, u64)>,
    pub status: &'static str,
    pub diagnostics: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosMemdumpResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub symbol_source: Option<String>,
    pub pid_filter: Option<i32>,
    pub processes: Vec<MacosProcessMemoryDump>,
    pub process_count: usize,
    pub result_limit: usize,
    pub max_bytes_per_process: u64,
    pub truncated: bool,
    pub limitations: Vec<String>,
}

/// Export readable user virtual pages from selected macOS processes into contiguous files.
pub fn dump_macos_process_memory(
    image: &MemoryImage,
    pid_filter: Option<i32>,
    output_dir: &Path,
    max_processes: usize,
    max_bytes_per_process: u64,
    symbols_path: Option<&Path>,
) -> Result<MacosMemdumpResult> {
    anyhow::ensure!(
        output_dir.is_dir(),
        "output directory does not exist: {}",
        output_dir.display()
    );
    let max_processes = max_processes.clamp(1, MAX_PROCESSES);
    let max_bytes_per_process = max_bytes_per_process.clamp(1, MAX_DUMP_BYTES);
    let process_scan = scan_macos_processes(image, MAX_PROCESSES, symbols_path)?;
    let Some(symbol_source) = process_scan.symbol_source.as_deref() else {
        return Ok(blocked_result(
            process_scan,
            pid_filter,
            max_processes,
            max_bytes_per_process,
        ));
    };
    let Some(kernel_root) = process_scan.kernel_page_table_root else {
        return Ok(blocked_result(
            process_scan,
            pid_filter,
            max_processes,
            max_bytes_per_process,
        ));
    };
    let regions = scan_macos_memory_regions_with_process_scan(
        image,
        &process_scan,
        pid_filter,
        MAX_PROCESSES,
    )?;
    let isf = load_isf(Path::new(symbol_source))?;
    let (task_offset, map_offset, pmap_offset, mode_offset, cr3_offset, mode_64) =
        user_root_offsets(&isf)?;
    let selected: Vec<_> = regions
        .processes
        .iter()
        .filter(|process| pid_filter.is_none_or(|pid| process.pid == pid))
        .collect();
    let truncated = selected.len() > max_processes;
    let mut dumps = Vec::with_capacity(selected.len().min(max_processes));
    for process in selected.into_iter().take(max_processes) {
        match dump_one_process(
            image,
            kernel_root,
            process,
            task_offset,
            map_offset,
            pmap_offset,
            mode_offset,
            cr3_offset,
            mode_64,
            output_dir,
            max_bytes_per_process,
        ) {
            Ok(dump) => dumps.push(dump),
            Err(error) => dumps.push(MacosProcessMemoryDump {
                pid: process.pid,
                process_name: process.name.clone(),
                output_path: PathBuf::new(),
                bytes_written: 0,
                sha256: String::new(),
                segments: Vec::new(),
                missing_ranges: Vec::new(),
                status: "unavailable",
                diagnostics: vec![format!("process dump unavailable: {error:#}")],
            }),
        }
    }
    let mut limitations = regions.limitations;
    limitations.push("Readable user pages are concatenated in virtual-address order; segments map file offsets back to virtual addresses. Unreadable pages are omitted and listed instead of zero-filled, matching Volatility 2 mac_memdump's available-page output. This is a raw process address-space dump, not a reconstructed executable.".into());
    limitations.push(format!("Each process scan is capped at {max_bytes_per_process} virtual bytes; x86_64 task page tables and exact-banner ISFs are required."));
    if truncated {
        limitations.push(format!(
            "result limit {max_processes} truncated the selected process list"
        ));
    }
    let partial = dumps.iter().any(|dump| dump.status != "complete");
    let status = if dumps.is_empty() {
        "not_found"
    } else if truncated || partial || regions.status != "complete" {
        "incomplete"
    } else {
        "complete"
    };
    Ok(MacosMemdumpResult {
        extractor: "macos_memdump",
        status,
        kernel_banner: regions.kernel_banner,
        symbol_source: regions.symbol_source,
        pid_filter,
        process_count: dumps.len(),
        processes: dumps,
        result_limit: max_processes,
        max_bytes_per_process,
        truncated,
        limitations,
    })
}

#[allow(clippy::too_many_arguments)]
fn dump_one_process(
    image: &MemoryImage,
    kernel_root: u64,
    process: &MacosProcessMemoryRegions,
    task_offset: u64,
    map_offset: u64,
    pmap_offset: u64,
    mode_offset: u64,
    cr3_offset: u64,
    mode_64: u32,
    output_dir: &Path,
    max_bytes: u64,
) -> Result<MacosProcessMemoryDump> {
    let task = read_virtual_u64(
        image,
        kernel_root,
        process
            .kernel_virtual_address
            .checked_add(task_offset)
            .context("proc.task address overflows")?,
    )?;
    anyhow::ensure!(task != 0, "proc.task is null");
    let map = read_virtual_u64(
        image,
        kernel_root,
        task.checked_add(map_offset)
            .context("task.map address overflows")?,
    )?;
    anyhow::ensure!(map != 0, "task.map is null");
    let pmap = read_virtual_u64(
        image,
        kernel_root,
        map.checked_add(pmap_offset)
            .context("vm_map.pmap address overflows")?,
    )?;
    anyhow::ensure!(pmap != 0, "vm_map.pmap is null");
    let mode = read_virtual_u32(
        image,
        kernel_root,
        pmap.checked_add(mode_offset)
            .context("pmap.pm_task_map address overflows")?,
    )?;
    anyhow::ensure!(mode == mode_64, "unsupported task page-table mode {mode}");
    let user_root = read_virtual_u64(
        image,
        kernel_root,
        pmap.checked_add(cr3_offset)
            .context("pmap.pm_cr3 address overflows")?,
    )? & 0xffff_ffff_ffff_ffe0;
    anyhow::ensure!(user_root != 0, "pmap.pm_cr3 is zero");

    let filename = format!(
        "{:X}.{}.dmp",
        process.kernel_virtual_address,
        safe_name(&process.name)
    );
    let destination = output_dir.join(filename);
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&destination)
        .with_context(|| {
            format!(
                "cannot create output without overwriting: {}",
                destination.display()
            )
        })?;
    let mut digest = Sha256::new();
    let mut segments = Vec::<MacosMemdumpSegment>::new();
    let mut missing_ranges = Vec::new();
    let mut diagnostics = Vec::new();
    let mut bytes_written = 0u64;
    let mut virtual_bytes_scanned = 0u64;
    let mut truncated = false;
    let mut regions = process.regions.iter().collect::<Vec<_>>();
    regions.sort_by_key(|region| region.start);
    let export_result = (|| -> Result<()> {
        'regions: for region in regions {
            if region.end <= region.start {
                continue;
            }
            let mut address = region.start;
            while address < region.end {
                if virtual_bytes_scanned >= max_bytes {
                    truncated = true;
                    break 'regions;
                }
                let chunk = (PAGE_SIZE - address % PAGE_SIZE)
                    .min(region.end - address)
                    .min(max_bytes - virtual_bytes_scanned) as usize;
                if chunk == 0 {
                    break 'regions;
                }
                virtual_bytes_scanned += chunk as u64;
                match read_virtual_range_x86_64(image, user_root, address, chunk) {
                    Ok(bytes) => {
                        let file_offset = bytes_written;
                        output.write_all(&bytes)?;
                        digest.update(&bytes);
                        bytes_written += bytes.len() as u64;
                        if let Some(last) = segments.last_mut()
                            && last.virtual_end == address
                            && last.file_offset + (last.virtual_end - last.virtual_start)
                                == file_offset
                        {
                            last.virtual_end += bytes.len() as u64;
                        } else {
                            segments.push(MacosMemdumpSegment {
                                virtual_start: address,
                                virtual_end: address + bytes.len() as u64,
                                file_offset,
                            });
                        }
                    }
                    Err(_) => {
                        push_missing_range(&mut missing_ranges, address, address + chunk as u64)
                    }
                }
                address += chunk as u64;
            }
        }
        output.flush()?;
        Ok(())
    })();
    if let Err(error) = export_result {
        drop(output);
        let _ = fs::remove_file(&destination);
        return Err(error);
    }
    drop(output);
    if process.status != "complete" {
        diagnostics.push(
            process
                .diagnostic
                .clone()
                .unwrap_or_else(|| "process vm_map list is incomplete".into()),
        );
    }
    if truncated {
        diagnostics.push(format!(
            "virtual-memory scan reached the per-process {max_bytes}-byte bound"
        ));
    }
    let status = if diagnostics.is_empty() && missing_ranges.is_empty() {
        "complete"
    } else {
        "partial"
    };
    Ok(MacosProcessMemoryDump {
        pid: process.pid,
        process_name: process.name.clone(),
        output_path: destination,
        bytes_written,
        sha256: format!("{:x}", digest.finalize()),
        segments,
        missing_ranges,
        status,
        diagnostics,
    })
}

fn user_root_offsets(isf: &Value) -> Result<(u64, u64, u64, u64, u64, u32)> {
    let proc_fields = fields(isf, "proc")?;
    let task_offset = field_offset(proc_fields, "task")?;
    let task_fields = fields(isf, "task")?;
    let map_offset = field_offset(task_fields, "map")?;
    let map_name = pointer_subtype(task_fields, "map")?;
    let map_fields = fields(isf, &map_name)?;
    let pmap_offset = field_offset(map_fields, "pmap")?;
    let pmap_name = pointer_subtype(map_fields, "pmap")?;
    let pmap_fields = fields(isf, &pmap_name)?;
    let mode_offset = field_offset(pmap_fields, "pm_task_map")?;
    let cr3_offset = field_offset(pmap_fields, "pm_cr3")?;
    let enum_name = pmap_fields
        .pointer("/pm_task_map/type/name")
        .and_then(Value::as_str)
        .context("ISF pmap.pm_task_map has no enum type")?;
    let mode_64 = isf
        .pointer(&format!("/enums/{enum_name}/constants/TASK_MAP_64BIT"))
        .and_then(Value::as_u64)
        .context("ISF has no TASK_MAP_64BIT enum value")? as u32;
    Ok((
        task_offset,
        map_offset,
        pmap_offset,
        mode_offset,
        cr3_offset,
        mode_64,
    ))
}

fn fields<'a>(isf: &'a Value, name: &str) -> Result<&'a Value> {
    isf.pointer(&format!("/user_types/{name}/fields"))
        .with_context(|| format!("ISF does not describe {name}"))
}
fn field_offset(fields: &Value, name: &str) -> Result<u64> {
    fields
        .pointer(&format!("/{name}/offset"))
        .and_then(Value::as_u64)
        .with_context(|| format!("ISF does not describe {name} offset"))
}
fn pointer_subtype(fields: &Value, name: &str) -> Result<String> {
    fields
        .pointer(&format!("/{name}/type/subtype/name"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .with_context(|| format!("ISF does not describe {name} pointer subtype"))
}
fn safe_name(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect()
}
fn push_missing_range(ranges: &mut Vec<(u64, u64)>, start: u64, end: u64) {
    if let Some(last) = ranges.last_mut()
        && last.1 == start
    {
        last.1 = end;
    } else {
        ranges.push((start, end));
    }
}
fn blocked_result(
    scan: MacosProcessResult,
    pid: Option<i32>,
    max_processes: usize,
    max_bytes: u64,
) -> MacosMemdumpResult {
    MacosMemdumpResult {
        extractor: "macos_memdump",
        status: scan.status,
        kernel_banner: scan.kernel_banner,
        symbol_source: scan.symbol_source,
        pid_filter: pid,
        processes: Vec::new(),
        process_count: 0,
        result_limit: max_processes,
        max_bytes_per_process: max_bytes,
        truncated: false,
        limitations: scan.limitations,
    }
}
