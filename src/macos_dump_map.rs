use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::image::MemoryImage;
use crate::macos_memory_regions::scan_macos_memory_regions;
use crate::macos_processes::{load_isf, read_virtual_u32, read_virtual_u64, scan_macos_processes};
use crate::x86_paging::read_virtual_range_x86_64;

const MAX_DUMP_BYTES: u64 = 256 * 1024 * 1024;
const PAGE_SIZE: u64 = 4096;

#[derive(Clone, Debug, Serialize)]
pub struct MacosMemoryMapDumpResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub pid: i32,
    pub process_name: Option<String>,
    pub start: u64,
    pub end: Option<u64>,
    pub bytes_written: u64,
    pub destination: PathBuf,
    pub sha256: Option<String>,
    pub symbol_source: Option<String>,
    pub missing_ranges: Vec<(u64, u64)>,
    pub diagnostic: Option<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

/// Export one selected x86_64 process vm_map region, zero-filling unreadable pages.
pub fn dump_macos_memory_map(
    image: &MemoryImage,
    pid: i32,
    start: u64,
    destination: &Path,
    symbols_path: Option<&Path>,
) -> Result<MacosMemoryMapDumpResult> {
    let process_scan = scan_macos_processes(image, 100_000, symbols_path)?;
    let Some(kernel_root) = process_scan.kernel_page_table_root else {
        bail!(
            "macOS kernel page-table root is unavailable: {}",
            process_scan.status
        );
    };
    let process = process_scan
        .processes
        .iter()
        .find(|process| process.pid == pid)
        .with_context(|| format!("PID {pid} is not in the active process list"))?;
    let region_scan = scan_macos_memory_regions(image, Some(pid), 100_000, symbols_path)?;
    let process_regions = region_scan
        .processes
        .iter()
        .find(|record| record.pid == pid)
        .with_context(|| format!("no vm_map result was recovered for PID {pid}"))?;
    let region = process_regions
        .regions
        .iter()
        .find(|region| region.start == start)
        .with_context(|| format!("PID {pid} has no vm_map region starting at 0x{start:x}"))?;
    let process_regions_complete = process_regions.status == "complete";
    let size = region.end.saturating_sub(region.start);
    if size == 0 || size > MAX_DUMP_BYTES {
        bail!("selected region size {size} is zero or exceeds the 256 MiB export limit");
    }
    let symbol_source = process_scan
        .symbol_source
        .clone()
        .context("matching macOS ISF path is unavailable")?;
    let isf = load_isf(Path::new(&symbol_source))?;
    let proc_fields = fields(&isf, "proc")?;
    let task_offset = field_offset(proc_fields, "task")?;
    let task_fields = fields(&isf, "task")?;
    let map_offset = field_offset(task_fields, "map")?;
    let map_type = pointer_subtype_name(task_fields, "map")?;
    let map_fields = fields(&isf, &map_type)?;
    let pmap_offset = field_offset(map_fields, "pmap")?;
    let pmap_type = pointer_subtype_name(map_fields, "pmap")?;
    let pmap_fields = fields(&isf, &pmap_type)?;
    let cr3_offset = field_offset(pmap_fields, "pm_cr3")?;
    let mode_offset = field_offset(pmap_fields, "pm_task_map")?;
    let mode_enum = pmap_fields
        .pointer("/pm_task_map/type/name")
        .and_then(Value::as_str)
        .context("ISF has no pmap.pm_task_map enum")?;
    let mode_64 = isf
        .pointer(&format!("/enums/{mode_enum}/constants/TASK_MAP_64BIT"))
        .and_then(Value::as_u64)
        .context("ISF has no TASK_MAP_64BIT constant")? as u32;

    let task = read_virtual_u64(
        image,
        kernel_root,
        process.kernel_virtual_address + task_offset,
    )?;
    if task == 0 {
        bail!("proc.task is null for PID {pid}");
    }
    let map = read_virtual_u64(image, kernel_root, task + map_offset)?;
    if map == 0 {
        bail!("task.map is null for PID {pid}");
    }
    let pmap = read_virtual_u64(image, kernel_root, map + pmap_offset)?;
    if pmap == 0 {
        bail!("vm_map.pmap is null for PID {pid}");
    }
    let map_mode = read_virtual_u32(image, kernel_root, pmap + mode_offset)?;
    if map_mode != mode_64 {
        bail!("PID {pid} has unsupported page-table mode {map_mode}");
    }
    let user_root =
        read_virtual_u64(image, kernel_root, pmap + cr3_offset)? & 0xffff_ffff_ffff_ffe0;
    if user_root == 0 {
        bail!("pmap.pm_cr3 is zero for PID {pid}");
    }

    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)
        .with_context(|| {
            format!(
                "cannot create output {} without overwriting",
                destination.display()
            )
        })?;
    let mut digest = Sha256::new();
    let mut missing_ranges = Vec::<(u64, u64)>::new();
    let mut offset = 0u64;
    let export_result = (|| -> Result<()> {
        while offset < size {
            let address = start + offset;
            let chunk = (PAGE_SIZE - address % PAGE_SIZE).min(size - offset) as usize;
            match read_virtual_range_x86_64(image, user_root, address, chunk) {
                Ok(bytes) => {
                    output.write_all(&bytes)?;
                    digest.update(&bytes);
                }
                Err(_) => {
                    output.write_all(&vec![0; chunk])?;
                    digest.update(vec![0; chunk]);
                    push_missing_range(&mut missing_ranges, address, address + chunk as u64);
                }
            }
            offset += chunk as u64;
        }
        output.flush()?;
        Ok(())
    })();
    if let Err(error) = export_result {
        drop(output);
        let _ = fs::remove_file(destination);
        return Err(error);
    }
    drop(output);
    Ok(MacosMemoryMapDumpResult {
        extractor: "macos_dump_map",
        status: if missing_ranges.is_empty() && process_regions_complete {
            "complete"
        } else {
            "partial"
        },
        pid,
        process_name: Some(process.name.clone()),
        start,
        end: Some(region.end),
        bytes_written: size,
        destination: destination.to_path_buf(),
        sha256: Some(format!("{:x}", digest.finalize())),
        symbol_source: Some(symbol_source),
        missing_ranges,
        diagnostic: (!process_regions_complete).then(|| {
            "the process vm_map list was incomplete; exported the selected recovered region".into()
        }),
        completed_checks: vec![
            "selected a vm_map entry by exact PID and start address".into(),
            "validated process-specific x86_64 page tables and wrote the selected virtual range".into(),
        ],
        limitations: vec![
            "Exports one selected x86_64 vm_map region up to 256 MiB; automatic multi-region dumps and other page-table architectures are not supported.".into(),
            "Unreadable pages are zero-filled and listed in missing_ranges.".into(),
            "Image comparison with Volatility remains pending.".into(),
        ],
    })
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

fn fields<'a>(isf: &'a Value, name: &str) -> Result<&'a Value> {
    isf.pointer(&format!("/user_types/{name}/fields"))
        .with_context(|| format!("ISF does not describe {name} fields"))
}

fn field_offset(fields: &Value, name: &str) -> Result<u64> {
    fields
        .get(name)
        .and_then(|field| field.get("offset"))
        .and_then(Value::as_u64)
        .with_context(|| format!("ISF does not describe field {name}"))
}

fn pointer_subtype_name(fields: &Value, name: &str) -> Result<String> {
    fields
        .pointer(&format!("/{name}/type/subtype/name"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .with_context(|| format!("ISF field {name} has no pointer subtype"))
}
