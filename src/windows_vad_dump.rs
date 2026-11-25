use anyhow::{Context, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::image::MemoryImage;
use crate::windows_memory_regions::{extract_windows_memory_regions, pdb_vad_supported};
use crate::windows_processes::{
    WindowsProcessResult, is_windows_xp_x86_layout, scan_windows_processes,
};
use crate::windows_x86_paging::{detect_xp_paging_mode, translate_xp_address};
use crate::x86_paging::translate_windows_x86_64;

const PAGE_SIZE: u64 = 4096;
const MAX_VAD_SIZE: u64 = 1024 * 1024 * 1024;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsVadDump {
    pub pid: u64,
    pub process_name: String,
    pub process_object_file_offset: u64,
    pub vad_node_virtual_address: u64,
    pub virtual_start: u64,
    pub virtual_end: u64,
    pub size_bytes: u64,
    pub output_file: PathBuf,
    pub sha256: String,
    pub missing_page_count: usize,
    pub missing_ranges: Vec<(u64, u64)>,
    pub status: &'static str,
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
    let size = region
        .end_address
        .checked_sub(region.start_address)
        .and_then(|n| n.checked_add(1));
    let Some(size) = size.filter(|n| *n > 0 && *n <= max_vad_size.min(MAX_VAD_SIZE)) else {
        return Ok(empty(
            Some(layout),
            "blocked",
            &format!(
                "VAD is invalid or exceeds the {} byte limit",
                max_vad_size.min(MAX_VAD_SIZE)
            ),
        ));
    };
    let xp_mode = if xp {
        processes
            .processes
            .iter()
            .find(|p| p.pid == 4)
            .and_then(|system| detect_xp_paging_mode(image, system.directory_table_base).ok())
    } else {
        None
    };
    if xp && xp_mode.is_none() {
        return Ok(empty(
            Some(layout),
            "blocked",
            "XP paging mode did not validate uniquely",
        ));
    }

    let directory = output_directory.as_ref();
    fs::create_dir_all(directory)
        .with_context(|| format!("cannot create output directory {}", directory.display()))?;
    let output_file = directory.join(format!(
        "pid.{pid}.vad.{:#x}-{:#x}.dmp",
        region.start_address, region.end_address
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
        let bytes = physical
            .and_then(|address| address.checked_add(page_offset as u64))
            .and_then(|address| image.read_page_frame_range(address, length).ok());
        if let Some(bytes) = bytes {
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
    let dump = WindowsVadDump {
        pid,
        process_name: process.image_name.clone(),
        process_object_file_offset: process.file_offset,
        vad_node_virtual_address: region.vad_node_virtual_address,
        virtual_start: region.start_address,
        virtual_end: region.end_address,
        size_bytes: size,
        output_file,
        sha256: format!("{:x}", hasher.finalize()),
        missing_page_count,
        missing_ranges,
        status: if missing_page_count == 0 {
            "complete"
        } else {
            "partial"
        },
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
