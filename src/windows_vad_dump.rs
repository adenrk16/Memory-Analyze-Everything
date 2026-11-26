use anyhow::{Context, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::image::MemoryImage;
use crate::windows_cache_files::{WindowsCachedSectionDump, dump_windows_cached_sections};
use crate::windows_memory_regions::{
    WindowsMemoryRegion, extract_windows_memory_regions, pdb_vad_supported,
};
use crate::windows_processes::{
    WindowsProcess, WindowsProcessResult, is_windows_xp_x86_layout, scan_windows_processes,
};
use crate::windows_x86_paging::{detect_xp_paging_mode, translate_xp_address};
use crate::x86_paging::translate_windows_x86_64;

const PAGE_SIZE: u64 = 4096;
const MAX_VAD_SIZE: u64 = 1024 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct WindowsVadDump {
    pub pid: u64,
    pub process_name: String,
    pub process_object_file_offset: u64,
    pub vad_node_virtual_address: u64,
    pub virtual_start: u64,
    pub virtual_end: u64,
    pub size_bytes: u64,
    pub mapped_file_name: Option<String>,
    pub output_file: PathBuf,
    pub sha256: String,
    pub missing_page_count: usize,
    pub missing_ranges: Vec<(u64, u64)>,
    pub status: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsDumpFilesResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub mapped_vad_count: usize,
    pub dump_count: usize,
    pub dumps: Vec<WindowsVadDump>,
    pub cache_section_status: &'static str,
    pub cache_sections_found: usize,
    pub cache_dump_count: usize,
    pub cache_dumps: Vec<WindowsCachedSectionDump>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsVadDumpResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub dumps: Vec<WindowsVadDump>,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

pub fn dump_windows_vad(
    image: &MemoryImage,
    pid: u64,
    vad_start: u64,
    output_directory: impl AsRef<Path>,
    max_vad_size: u64,
) -> Result<WindowsVadDumpResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    dump_windows_vad_from_processes(
        image,
        &processes,
        pid,
        vad_start,
        output_directory,
        max_vad_size,
    )
}

pub fn dump_windows_vad_from_processes(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    pid: u64,
    vad_start: u64,
    output_directory: impl AsRef<Path>,
    max_vad_size: u64,
) -> Result<WindowsVadDumpResult> {
    let Some(layout) = processes.selected_layout else {
        return Ok(empty(
            None,
            "blocked",
            "Windows process layout is unavailable",
        ));
    };
    let x64 = layout == "Windows 6.1.7601 x64" || layout == "PDB-derived AMD64 EPROCESS";
    let xp = is_windows_xp_x86_layout(layout);
    if !(x64 || xp)
        || (layout == "PDB-derived AMD64 EPROCESS"
            && !processes.vad_layout.as_ref().is_some_and(pdb_vad_supported))
    {
        return Ok(empty(
            Some(layout),
            "blocked",
            "VAD export requires a supported Windows 7/XP layout or supported PDB-derived AMD64 VAD data",
        ));
    }
    let Some(process) = processes
        .processes
        .iter()
        .find(|process| process.pid == pid)
    else {
        return Ok(empty(
            Some(layout),
            "not_found",
            &format!("PID {pid} was not recovered"),
        ));
    };
    let vad_scan = extract_windows_memory_regions(image, processes, Some(pid), 100_000)?;
    let Some(region) = vad_scan
        .regions
        .iter()
        .find(|region| region.pid == pid && region.start_address == vad_start)
    else {
        return Ok(empty(
            Some(layout),
            "not_found",
            &format!("no recovered VAD for PID {pid} starts at {vad_start:#x}"),
        ));
    };
    let dump = match write_vad_region(
        image,
        processes,
        process,
        region,
        output_directory.as_ref(),
        max_vad_size,
    ) {
        Ok(dump) => dump,
        Err(error) => {
            return Ok(empty(
                Some(layout),
                "blocked",
                &format!("VAD export failed: {error:#}"),
            ));
        }
    };
    let status = if dump.status == "complete" && vad_scan.status == "found" {
        "complete"
    } else {
        "incomplete"
    };
    Ok(WindowsVadDumpResult {
        extractor: "windows-vad-dump", status, selected_layout: Some(layout), dumps: vec![dump],
        diagnostics: Vec::new(),
        completed_checks: vec!["selected PID and VAD start address matched recovered VAD metadata".into(), "VAD virtual pages were translated through process page tables; unavailable pages were zero-filled and reported".into()],
        limitations: vec!["Supports Windows 7 SP1 x64, XP SP3 x86, and supported AMD64 PDB layouts.", "One VAD up to 1 GiB is exported per invocation; missing pages are zero-filled and listed.", "VAD membership does not prove that a process was active at capture time."],
    })
}

/// Export every committed, named file-backed process VAD in one VAD traversal.
/// This recovers resident mapped pages, not the independent Cache Manager views
/// used by Volatility's full DumpFiles implementations.
pub fn dump_windows_mapped_files(
    image: &MemoryImage,
    output_directory: impl AsRef<Path>,
    max_vads: usize,
    max_vad_size: u64,
) -> Result<WindowsDumpFilesResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    dump_windows_mapped_files_from_processes(
        image,
        &processes,
        output_directory,
        max_vads,
        max_vad_size,
    )
}

pub fn dump_windows_mapped_files_from_processes(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    output_directory: impl AsRef<Path>,
    max_vads: usize,
    max_vad_size: u64,
) -> Result<WindowsDumpFilesResult> {
    let max_vads = max_vads.clamp(1, 10_000);
    let Some(layout) = processes.selected_layout else {
        return Ok(empty_dump_files(
            None,
            "blocked",
            max_vads,
            "Windows process layout is unavailable",
        ));
    };
    let supported = layout == "Windows 6.1.7601 x64"
        || layout == "PDB-derived AMD64 EPROCESS"
        || is_windows_xp_x86_layout(layout);
    if !supported
        || (layout == "PDB-derived AMD64 EPROCESS"
            && !processes.vad_layout.as_ref().is_some_and(pdb_vad_supported))
    {
        return Ok(empty_dump_files(
            Some(layout),
            "blocked",
            max_vads,
            "Mapped-file export requires a supported Windows 7/XP layout or supported PDB-derived AMD64 VAD data",
        ));
    }
    let vad_scan = extract_windows_memory_regions(image, processes, None, 100_000)?;
    let candidates: Vec<_> = vad_scan
        .regions
        .iter()
        .filter(|region| {
            region.committed && !region.private_memory && region.mapped_file_name.is_some()
        })
        .collect();
    let mut dumps = Vec::new();
    let mut diagnostics = Vec::new();
    let truncated = vad_scan.truncated || candidates.len() > max_vads;
    for region in candidates.iter().take(max_vads) {
        let Some(process) = processes
            .processes
            .iter()
            .find(|process| process.pid == region.pid)
        else {
            diagnostics.push(format!(
                "mapped VAD PID {} is absent from the process scan",
                region.pid
            ));
            continue;
        };
        match write_vad_region(
            image,
            processes,
            process,
            region,
            output_directory.as_ref(),
            max_vad_size,
        ) {
            Ok(dump) => dumps.push(dump),
            Err(error) => diagnostics.push(format!(
                "PID {} VAD {:#x} export failed: {error:#}",
                region.pid, region.start_address
            )),
        }
    }
    if candidates.len() > max_vads {
        diagnostics.push(format!(
            "{} file-backed VADs exceeded the {max_vads} export bound",
            candidates.len()
        ));
    }
    let (cache_section_status, cache_sections_found, cache_dumps) =
        match dump_windows_cached_sections(
            image,
            processes,
            output_directory.as_ref(),
            max_vads,
            max_vad_size,
        ) {
            Ok(cache_report) => {
                diagnostics.extend(
                    cache_report
                        .diagnostics
                        .into_iter()
                        .map(|d| format!("Cache sections: {d}")),
                );
                (
                    cache_report.status,
                    cache_report.cache_sections_found,
                    cache_report.dumps,
                )
            }
            Err(error) => {
                diagnostics.push(format!("Cache-section extraction failed: {error:#}"));
                ("error", 0, Vec::new())
            }
        };
    let status = if truncated
        || !diagnostics.is_empty()
        || vad_scan.status != "found"
        || dumps.iter().any(|dump| dump.status != "complete")
        || matches!(cache_section_status, "blocked" | "incomplete" | "error")
        || cache_dumps.iter().any(|dump| dump.status != "complete")
    {
        "incomplete"
    } else if dumps.is_empty() {
        "not_found"
    } else {
        "found"
    };
    Ok(WindowsDumpFilesResult {
        extractor: "windows_dumpfiles",
        status,
        selected_layout: Some(layout),
        mapped_vad_count: candidates.len(),
        dump_count: dumps.len(),
        dumps,
        cache_section_status,
        cache_sections_found,
        cache_dump_count: cache_dumps.len(),
        cache_dumps,
        result_limit: max_vads,
        truncated,
        diagnostics,
        limitations: vec![
            "Exports committed named file-backed VAD pages through their owning process page tables, zero-filling and recording unavailable pages.",
            "PDB-derived AMD64 DataSectionObject/ImageSectionObject resident pages are also exported. SharedCacheMap/VACB views, x86/fixed layouts, and unmapped file content remain pending.",
            "Supports Windows 7 SP1 x64, XP SP3 x86, and supported PDB-derived AMD64 VAD layouts. Output is a memory-range dump, not reconstructed from original file offsets.",
        ],
    })
}

pub(crate) fn dump_windows_vad_region(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    process: &WindowsProcess,
    region: &WindowsMemoryRegion,
    directory: impl AsRef<Path>,
    max_vad_size: u64,
) -> Result<WindowsVadDump> {
    write_vad_region(
        image,
        processes,
        process,
        region,
        directory.as_ref(),
        max_vad_size,
    )
}

fn write_vad_region(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    process: &WindowsProcess,
    region: &WindowsMemoryRegion,
    directory: &Path,
    max_vad_size: u64,
) -> Result<WindowsVadDump> {
    let layout = processes
        .selected_layout
        .context("Windows process layout is unavailable")?;
    let x64 = layout == "Windows 6.1.7601 x64" || layout == "PDB-derived AMD64 EPROCESS";
    let size = region
        .end_address
        .checked_sub(region.start_address)
        .and_then(|n| n.checked_add(1))
        .filter(|n| *n > 0 && *n <= max_vad_size.min(MAX_VAD_SIZE))
        .context("VAD is invalid or exceeds the configured byte bound")?;
    let xp_mode = if x64 {
        None
    } else {
        let system = processes
            .processes
            .iter()
            .find(|p| p.pid == 4)
            .context("System process is missing for XP paging-mode detection")?;
        Some(detect_xp_paging_mode(image, system.directory_table_base)?)
    };
    fs::create_dir_all(directory)
        .with_context(|| format!("cannot create output directory {}", directory.display()))?;
    let output_file = directory.join(format!(
        "pid.{}.vad.{:#x}-{:#x}.dmp",
        process.pid, region.start_address, region.end_address
    ));
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&output_file)
        .with_context(|| {
            format!(
                "cannot create VAD dump {} without overwriting",
                output_file.display()
            )
        })?;
    let mut hasher = Sha256::new();
    let mut missing_ranges = Vec::new();
    let mut missing_page_count = 0usize;
    let mut cursor = region.start_address;
    let end_exclusive = region
        .end_address
        .checked_add(1)
        .context("VAD end address overflow")?;
    while cursor < end_exclusive {
        let page = cursor & !(PAGE_SIZE - 1);
        let page_offset = (cursor - page) as usize;
        let length =
            ((PAGE_SIZE as usize - page_offset) as u64).min(end_exclusive - cursor) as usize;
        let physical = if x64 {
            translate_windows_x86_64(image, process.directory_table_base, page)
                .ok()
                .flatten()
        } else {
            translate_xp_address(image, process.directory_table_base, xp_mode.unwrap(), page)
                .ok()
                .flatten()
        };
        if let Some(bytes) = physical
            .and_then(|address| address.checked_add(page_offset as u64))
            .and_then(|address| image.read_page_frame_range(address, length).ok())
        {
            output.write_all(&bytes)?;
            hasher.update(&bytes);
        } else {
            let zeros = [0u8; PAGE_SIZE as usize];
            output.write_all(&zeros[..length])?;
            hasher.update(&zeros[..length]);
            missing_page_count += 1;
            if missing_ranges.len() < 100_000 {
                missing_ranges.push((cursor, cursor + length as u64 - 1));
            }
        }
        cursor += length as u64;
    }
    output.sync_all()?;
    Ok(WindowsVadDump {
        pid: process.pid,
        process_name: process.image_name.clone(),
        process_object_file_offset: process.file_offset,
        vad_node_virtual_address: region.vad_node_virtual_address,
        virtual_start: region.start_address,
        virtual_end: region.end_address,
        size_bytes: size,
        mapped_file_name: region.mapped_file_name.clone(),
        output_file,
        sha256: format!("{:x}", hasher.finalize()),
        missing_page_count,
        missing_ranges,
        status: if missing_page_count == 0 {
            "complete"
        } else {
            "partial"
        },
    })
}

fn empty_dump_files(
    layout: Option<&'static str>,
    status: &'static str,
    limit: usize,
    diagnostic: &str,
) -> WindowsDumpFilesResult {
    WindowsDumpFilesResult {
        extractor: "windows_dumpfiles",
        status,
        selected_layout: layout,
        mapped_vad_count: 0,
        dump_count: 0,
        dumps: Vec::new(),
        cache_section_status: "not_attempted",
        cache_sections_found: 0,
        cache_dump_count: 0,
        cache_dumps: Vec::new(),
        result_limit: limit,
        truncated: false,
        diagnostics: vec![diagnostic.to_owned()],
        limitations: vec![
            "Exports mapped file-backed process VAD pages only; Cache Manager SharedCacheMap/private cache views and unmapped file content are not included.",
        ],
    }
}

fn empty(
    layout: Option<&'static str>,
    status: &'static str,
    diagnostic: &str,
) -> WindowsVadDumpResult {
    WindowsVadDumpResult {
        extractor: "windows-vad-dump",
        status,
        selected_layout: layout,
        dumps: Vec::new(),
        diagnostics: vec![diagnostic.into()],
        completed_checks: Vec::new(),
        limitations: vec![
            "Supports Windows 7 SP1 x64, XP SP3 x86, and supported AMD64 PDB layouts.",
            "One VAD up to 1 GiB is exported per invocation; missing pages are zero-filled and listed.",
            "VAD membership does not prove that a process was active at capture time.",
        ],
    }
}
