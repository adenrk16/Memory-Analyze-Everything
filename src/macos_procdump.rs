use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::image::MemoryImage;
use crate::macos_dyld_maps::scan_macos_dyld_maps;
use crate::macos_processes::{load_isf, read_virtual_u32, read_virtual_u64};
use crate::x86_paging::read_virtual_range_x86_64;

const MAX_PROCESSES: usize = 100_000;
const MAX_SEGMENT_BYTES: u64 = 100_000_000;
const MAX_LINKEDIT_BYTES: u64 = 20_000_000;
const MAX_OUTPUT_BYTES_PER_PROCESS: u64 = 512 * 1024 * 1024;
const MH_MAGIC_64: u32 = 0xfeed_facf;
const LC_SEGMENT_64: u32 = 0x19;

#[derive(Clone, Debug, Serialize)]
pub struct MacosProcDump {
    pub pid: i32,
    pub process_name: String,
    pub image_load_address: u64,
    pub output_path: PathBuf,
    pub bytes_written: u64,
    pub sha256: String,
    pub missing_ranges: Vec<(u64, u64)>,
    pub status: &'static str,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosProcDumpResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub symbol_source: Option<String>,
    pub output_directory: PathBuf,
    pub requested_pid: Option<i32>,
    pub dumps: Vec<MacosProcDump>,
    pub process_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub limitations: Vec<String>,
}

/// Export the main dyld image's mapped Mach-O segments for selected processes.
pub fn dump_macos_process_executables(
    image: &MemoryImage,
    pid_filter: Option<i32>,
    output_directory: &Path,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosProcDumpResult> {
    fs::create_dir_all(output_directory).with_context(|| {
        format!(
            "cannot create output directory {}",
            output_directory.display()
        )
    })?;
    let max_results = max_results.clamp(1, MAX_PROCESSES);
    let dyld = scan_macos_dyld_maps(image, pid_filter, MAX_PROCESSES, symbols_path)?;
    let Some(symbol_source) = dyld.symbol_source.as_deref() else {
        return Ok(empty_result(
            dyld,
            output_directory,
            pid_filter,
            max_results,
        ));
    };
    let Some(kernel_root) = dyld_process_root(image, symbol_source)? else {
        return Ok(empty_result(
            dyld,
            output_directory,
            pid_filter,
            max_results,
        ));
    };
    let isf = load_isf(Path::new(symbol_source))?;
    let offsets = user_root_offsets(&isf)?;
    let selected = dyld
        .processes
        .iter()
        .filter(|p| pid_filter.is_none_or(|pid| pid == p.pid))
        .collect::<Vec<_>>();
    let truncated = selected.len() > max_results || dyld.truncated;
    let mut dumps = Vec::new();
    for process in selected.into_iter().take(max_results) {
        let Some(main_image) = process.images.first() else {
            dumps.push(MacosProcDump {
                pid: process.pid,
                process_name: process.name.clone(),
                image_load_address: 0,
                output_path: PathBuf::new(),
                bytes_written: 0,
                sha256: String::new(),
                missing_ranges: Vec::new(),
                status: "unavailable",
                diagnostic: Some(
                    process
                        .diagnostic
                        .clone()
                        .unwrap_or_else(|| "dyld reported no images".into()),
                ),
            });
            continue;
        };
        let result = process_user_root(image, kernel_root, process.kernel_virtual_address, offsets)
            .and_then(|root| {
                dump_one(
                    image,
                    root,
                    process.pid,
                    &process.name,
                    main_image.image_load_address,
                    output_directory,
                )
            });
        dumps.push(match result {
            Ok(dump) => dump,
            Err(error) => MacosProcDump {
                pid: process.pid,
                process_name: process.name.clone(),
                image_load_address: main_image.image_load_address,
                output_path: PathBuf::new(),
                bytes_written: 0,
                sha256: String::new(),
                missing_ranges: Vec::new(),
                status: "unavailable",
                diagnostic: Some(format!("executable dump unavailable: {error:#}")),
            },
        });
    }
    let partial = dumps.iter().any(|dump| dump.status != "complete");
    let status = if dumps.is_empty() {
        "not_found"
    } else if partial || truncated || dyld.status != "complete" {
        "incomplete"
    } else {
        "complete"
    };
    let mut limitations = dyld.limitations;
    limitations.push("The main image is selected as the first entry in the process's dyld image-info array, matching Volatility 2's fallback when proc.p_textvp does not identify a mapped vnode. Output concatenates mapped Mach-O segment memory; it is not a disk-layout executable.".into());
    limitations.push("Supports 64-bit little-endian Mach-O images and x86_64 process page tables; each output is capped at 512 MiB. Missing pages are zero-filled and recorded. Image comparison remains pending.".into());
    Ok(MacosProcDumpResult {
        extractor: "macos_procdump",
        status,
        kernel_banner: dyld.kernel_banner,
        symbol_source: dyld.symbol_source,
        output_directory: output_directory.to_path_buf(),
        requested_pid: pid_filter,
        process_count: dumps.len(),
        dumps,
        result_limit: max_results,
        truncated,
        limitations,
    })
}

pub(crate) fn dump_one(
    image: &MemoryImage,
    root: u64,
    pid: i32,
    name: &str,
    base: u64,
    dir: &Path,
) -> Result<MacosProcDump> {
    let header =
        read_virtual_range_x86_64(image, root, base, 32).context("cannot read Mach-O header")?;
    anyhow::ensure!(
        u32le(&header, 0)? == MH_MAGIC_64,
        "main dyld image has no supported 64-bit Mach-O header"
    );
    let ncmds = u32le(&header, 16)?;
    let sizeofcmds = u32le(&header, 20)? as usize;
    anyhow::ensure!(
        ncmds <= 100_000 && sizeofcmds <= 64 * 1024 * 1024,
        "Mach-O load-command table exceeds bounds"
    );
    let commands = read_virtual_range_x86_64(image, root, base + 32, sizeofcmds)?;
    let mut cursor = 0usize;
    let mut segments = Vec::<(String, u64, u64)>::new();
    for index in 0..ncmds {
        anyhow::ensure!(
            cursor + 8 <= commands.len(),
            "Mach-O load command {index} is truncated"
        );
        let command = u32le(&commands, cursor)?;
        let size = u32le(&commands, cursor + 4)? as usize;
        anyhow::ensure!(
            size >= 8
                && cursor
                    .checked_add(size)
                    .is_some_and(|end| end <= commands.len()),
            "Mach-O load command {index} has invalid size"
        );
        if command == LC_SEGMENT_64 {
            anyhow::ensure!(size >= 72, "LC_SEGMENT_64 command is truncated");
            let segname = String::from_utf8_lossy(&commands[cursor + 8..cursor + 24])
                .trim_end_matches('\0')
                .to_string();
            let vmaddr = u64le(&commands, cursor + 24)?;
            let vmsize = u64le(&commands, cursor + 32)?;
            if vmsize > 0
                && vmsize <= MAX_SEGMENT_BYTES
                && segname != "__PAGEZERO"
                && !(segname == "__LINKEDIT" && vmsize > MAX_LINKEDIT_BYTES)
            {
                segments.push((segname, vmaddr, vmsize));
            }
        }
        cursor += size;
    }
    anyhow::ensure!(
        !segments.is_empty(),
        "Mach-O has no bounded loadable segments"
    );
    let total_size = segments.iter().try_fold(0u64, |total, (_, _, size)| {
        total
            .checked_add(*size)
            .context("Mach-O segment sizes overflow")
    })?;
    anyhow::ensure!(
        total_size <= MAX_OUTPUT_BYTES_PER_PROCESS,
        "Mach-O mapped segments exceed the per-process 512 MiB output limit"
    );
    let text_vmaddr = segments
        .iter()
        .find(|(name, _, _)| name == "__TEXT")
        .map(|(_, addr, _)| *addr)
        .context("Mach-O has no __TEXT segment")?;
    let slide = base
        .checked_sub(text_vmaddr)
        .context("dyld image base is below __TEXT vmaddr")?;
    let filename = format!("task.{pid}.{base:#x}.dmp");
    let path = dir.join(filename);
    let mut out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .with_context(|| {
            format!(
                "cannot create output without overwriting: {}",
                path.display()
            )
        })?;
    let mut hash = Sha256::new();
    let mut missing = Vec::new();
    let mut bytes_written = 0u64;
    let result = (|| -> Result<()> {
        for (_, vmaddr, vmsize) in &segments {
            let start = vmaddr
                .checked_add(slide)
                .context("slid segment address overflows")?;
            let mut offset = 0u64;
            while offset < *vmsize {
                let size = ((*vmsize - offset).min(4096)) as usize;
                match read_virtual_range_x86_64(image, root, start + offset, size) {
                    Ok(bytes) => {
                        out.write_all(&bytes)?;
                        hash.update(&bytes);
                        bytes_written += bytes.len() as u64;
                    }
                    Err(_) => {
                        let zeroes = vec![0; size];
                        out.write_all(&zeroes)?;
                        hash.update(&zeroes);
                        bytes_written += size as u64;
                        push_missing(&mut missing, start + offset, start + offset + size as u64);
                    }
                }
                offset += size as u64;
            }
        }
        out.flush()?;
        Ok(())
    })();
    if let Err(e) = result {
        drop(out);
        let _ = fs::remove_file(&path);
        return Err(e);
    }
    Ok(MacosProcDump {
        pid,
        process_name: name.to_string(),
        image_load_address: base,
        output_path: path,
        bytes_written,
        sha256: format!("{:x}", hash.finalize()),
        missing_ranges: missing.clone(),
        status: if missing.is_empty() {
            "complete"
        } else {
            "partial"
        },
        diagnostic: (!missing.is_empty()).then(|| {
            format!(
                "{} mapped ranges were unreadable and zero-filled",
                missing.len()
            )
        }),
    })
}

pub(crate) fn dyld_process_root(image: &MemoryImage, source: &str) -> Result<Option<u64>> {
    Ok(
        crate::macos_processes::scan_macos_processes(
            image,
            MAX_PROCESSES,
            Some(Path::new(source)),
        )?
        .kernel_page_table_root,
    )
}

pub(crate) fn process_user_root(
    image: &MemoryImage,
    kernel_root: u64,
    proc: u64,
    o: (u64, u64, u64, u64, u64, u32),
) -> Result<u64> {
    let (task_off, map_off, pmap_off, mode_off, cr3_off, mode64) = o;
    let task = read_virtual_u64(image, kernel_root, proc + task_off)?;
    anyhow::ensure!(task != 0, "proc.task is null");
    let map = read_virtual_u64(image, kernel_root, task + map_off)?;
    anyhow::ensure!(map != 0, "task.map is null");
    let pmap = read_virtual_u64(image, kernel_root, map + pmap_off)?;
    anyhow::ensure!(pmap != 0, "vm_map.pmap is null");
    anyhow::ensure!(
        read_virtual_u32(image, kernel_root, pmap + mode_off)? == mode64,
        "unsupported process page-table mode"
    );
    let root = read_virtual_u64(image, kernel_root, pmap + cr3_off)? & 0xffff_ffff_ffff_ffe0;
    anyhow::ensure!(root != 0, "pmap.pm_cr3 is zero");
    Ok(root)
}

pub(crate) fn user_root_offsets(isf: &Value) -> Result<(u64, u64, u64, u64, u64, u32)> {
    let proc = isf
        .pointer("/user_types/proc/fields")
        .context("ISF has no proc fields")?;
    let task_off = field(proc, "task")?;
    let task_name = ptr(proc, "task")
        .ok()
        .filter(|name| isf.pointer(&format!("/user_types/{name}/fields")).is_some())
        .unwrap_or_else(|| "task".to_string());
    let task = isf
        .pointer(&format!("/user_types/{task_name}/fields"))
        .context("ISF has no task fields")?;
    let map_off = field(task, "map")?;
    let map_name = ptr(task, "map")?;
    let map = isf
        .pointer(&format!("/user_types/{map_name}/fields"))
        .context("ISF has no vm_map fields")?;
    let pmap_off = field(map, "pmap")?;
    let pmap_name = ptr(map, "pmap")?;
    let pmap = isf
        .pointer(&format!("/user_types/{pmap_name}/fields"))
        .context("ISF has no pmap fields")?;
    let mode_off = field(pmap, "pm_task_map")?;
    let cr3_off = field(pmap, "pm_cr3")?;
    let enum_name = pmap
        .pointer("/pm_task_map/type/name")
        .and_then(Value::as_str)
        .context("ISF has no task-map enum")?;
    let mode64 = isf
        .pointer(&format!("/enums/{enum_name}/constants/TASK_MAP_64BIT"))
        .and_then(Value::as_u64)
        .context("ISF has no TASK_MAP_64BIT")? as u32;
    Ok((task_off, map_off, pmap_off, mode_off, cr3_off, mode64))
}
fn field(fields: &Value, name: &str) -> Result<u64> {
    fields
        .pointer(&format!("/{name}/offset"))
        .and_then(Value::as_u64)
        .with_context(|| format!("ISF has no {name} field offset"))
}
fn ptr(fields: &Value, name: &str) -> Result<String> {
    fields
        .pointer(&format!("/{name}/type/subtype/name"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .with_context(|| format!("ISF has no {name} pointer type"))
}
fn u32le(b: &[u8], i: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        b.get(i..i + 4)
            .context("truncated Mach-O field")?
            .try_into()?,
    ))
}
fn u64le(b: &[u8], i: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(
        b.get(i..i + 8)
            .context("truncated Mach-O field")?
            .try_into()?,
    ))
}
fn push_missing(ranges: &mut Vec<(u64, u64)>, start: u64, end: u64) {
    if let Some(last) = ranges.last_mut() {
        if last.1 == start {
            last.1 = end;
            return;
        }
    }
    ranges.push((start, end));
}
fn empty_result(
    dyld: crate::macos_dyld_maps::MacosDyldMapsResult,
    dir: &Path,
    pid: Option<i32>,
    limit: usize,
) -> MacosProcDumpResult {
    MacosProcDumpResult {
        extractor: "macos_procdump",
        status: dyld.status,
        kernel_banner: dyld.kernel_banner,
        symbol_source: dyld.symbol_source,
        output_directory: dir.to_path_buf(),
        requested_pid: pid,
        dumps: Vec::new(),
        process_count: 0,
        result_limit: limit,
        truncated: dyld.truncated,
        limitations: dyld.limitations,
    }
}
