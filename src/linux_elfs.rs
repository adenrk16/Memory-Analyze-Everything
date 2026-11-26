use anyhow::Result;
use serde::Serialize;
use std::path::Path;

use crate::image::MemoryImage;
use crate::linux_memory_regions::{
    LinuxMemoryRegionResult, scan_linux_librarydump, scan_linux_memory_regions_for_elfs,
};
use crate::linux_processes::{LinuxProcessResult, scan_linux_processes};

#[derive(Clone, Debug, Serialize)]
pub struct LinuxElfMapping {
    pub pid: u32,
    pub tgid: u32,
    pub process: String,
    pub active_list_member: Option<bool>,
    /// PT_LOAD virtual extent, falling back to VMA bounds if unavailable.
    pub start: u64,
    pub end: u64,
    /// PT_LOAD virtual extent when program-header metadata is readable.
    pub load_start: Option<u64>,
    pub load_end: Option<u64>,
    /// VMA where the ELF header was found, matching Volatility's Start/End fields.
    pub vma_start: u64,
    pub vma_end: u64,
    pub path: Option<String>,
    pub soname: Option<String>,
    pub needed: Vec<String>,
    pub metadata_status: &'static str,
    pub diagnostic: Option<String>,
    pub file_output: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxElfsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub active_list_status: &'static str,
    pub active_list_count: Option<usize>,
    pub candidate_region_count: usize,
    pub unreadable_header_count: usize,
    pub metadata_error_count: usize,
    pub mappings: Vec<LinuxElfMapping>,
    pub mapping_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub dump_status: &'static str,
    pub dump_file_count: usize,
    pub dump_bytes_written: u64,
    pub dump_diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

/// List process VMAs whose starting bytes contain a valid ELF identification
/// header. This follows the core `linux.elfs` memory-map scan, without dumping.
pub fn scan_linux_elfs(
    image: &MemoryImage,
    pid_filter: Option<u32>,
    max_results: usize,
) -> Result<LinuxElfsResult> {
    scan_linux_elfs_with_dump(image, pid_filter, max_results, None)
}

/// List mapped ELF images and optionally reconstruct their PT_LOAD bytes.
pub fn scan_linux_elfs_with_dump(
    image: &MemoryImage,
    pid_filter: Option<u32>,
    max_results: usize,
    output_directory: Option<&Path>,
) -> Result<LinuxElfsResult> {
    let tasks = scan_linux_processes(image, 100_000)?;
    let mut result = scan_linux_elfs_with_tasks(image, &tasks, pid_filter, max_results)?;
    let Some(output_directory) = output_directory else {
        return Ok(result);
    };
    let dumps = scan_linux_librarydump(image, output_directory, pid_filter, max_results)?;
    result.dump_status = dumps.status;
    result.dump_file_count = dumps
        .files
        .iter()
        .filter(|file| file.destination.is_file())
        .count();
    result.dump_bytes_written = dumps.bytes_written;
    result.dump_diagnostics = dumps.diagnostics.clone();
    let mut failed = 0usize;
    for mapping in &mut result.mappings {
        if let Some(file) = dumps
            .files
            .iter()
            .find(|file| file.pid == mapping.pid && file.start == mapping.vma_start)
        {
            if file.status == "failed" || !file.destination.is_file() {
                mapping.file_output = "Error outputting file".into();
                failed += 1;
                if let Some(diagnostic) = &file.diagnostic {
                    mapping.diagnostic = Some(match mapping.diagnostic.take() {
                        Some(existing) => format!("{existing}; dump: {diagnostic}"),
                        None => format!("dump: {diagnostic}"),
                    });
                }
            } else {
                mapping.file_output = file.destination.display().to_string();
                if file.status != "complete" {
                    failed += 1;
                    if let Some(diagnostic) = &file.diagnostic {
                        mapping.diagnostic = Some(match mapping.diagnostic.take() {
                            Some(existing) => format!("{existing}; dump: {diagnostic}"),
                            None => format!("dump: {diagnostic}"),
                        });
                    }
                }
            }
        } else {
            mapping.file_output = "Error outputting file".into();
            failed += 1;
        }
    }
    if failed > 0 || (result.mapping_count > 0 && dumps.status != "found") {
        if result.status != "blocked" {
            result.status = "partial";
        }
        result.limitations.push(format!(
            "ELF dumping returned status {} with {failed} mapped image(s) missing or incomplete.",
            dumps.status
        ));
    }
    Ok(result)
}

pub(crate) fn scan_linux_elfs_with_tasks(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    pid_filter: Option<u32>,
    max_results: usize,
) -> Result<LinuxElfsResult> {
    let max_results = max_results.clamp(1, 100_000);
    let regions = scan_linux_memory_regions_for_elfs(image, tasks, pid_filter, max_results)?;
    Ok(elfs_from_regions(&regions, max_results))
}

pub(crate) fn elfs_from_regions(
    regions: &LinuxMemoryRegionResult,
    max_results: usize,
) -> LinuxElfsResult {
    let max_results = max_results.clamp(1, 100_000);
    let mut mappings = Vec::new();
    let mut candidate_region_count = 0usize;
    let mut unreadable_header_count = 0usize;
    let mut metadata_error_count = 0usize;
    let mut truncated = regions.truncated;
    for process in &regions.processes {
        for region in &process.regions {
            match region.elf_magic_valid {
                Some(true) => {
                    candidate_region_count += 1;
                    let metadata_status = region.elf_metadata_status.unwrap_or("unsupported");
                    if matches!(metadata_status, "incomplete" | "unsupported" | "partial") {
                        metadata_error_count += 1;
                    }
                    if mappings.len() == max_results {
                        truncated = true;
                        continue;
                    }
                    mappings.push(LinuxElfMapping {
                        pid: process.pid,
                        tgid: process.tgid,
                        process: process.comm.clone(),
                        active_list_member: process.active_list_member,
                        start: region.elf_load_start.unwrap_or(region.start),
                        end: region.elf_load_end.unwrap_or(region.end),
                        load_start: region.elf_load_start,
                        load_end: region.elf_load_end,
                        vma_start: region.start,
                        vma_end: region.end,
                        path: region.file_path.clone(),
                        soname: region.elf_soname.clone(),
                        needed: region.elf_needed.clone(),
                        metadata_status,
                        diagnostic: region.elf_metadata_diagnostic.clone(),
                        file_output: "Disabled".into(),
                    });
                }
                None => unreadable_header_count += 1,
                Some(false) => {}
            }
        }
    }
    let status = if regions.status == "blocked" {
        "blocked"
    } else if regions.status != "found"
        || regions.active_list_status != "complete"
        || unreadable_header_count > 0
        || metadata_error_count > 0
        || truncated
    {
        "partial"
    } else if mappings.is_empty() {
        "not_found"
    } else {
        "found"
    };
    let mut limitations = vec![
        "Every VMA with ELF magic at its start is emitted; stricter header, PT_LOAD, and dynamic metadata remain optional and expose per-image diagnostics.".into(),
        "start/end retain the PT_LOAD virtual-address extent when available and fall back to VMA bounds when metadata is unavailable; load_start/load_end expose the optional PT_LOAD extent, while vma_start/vma_end always identify the header mapping.".into(),
        "Mappings are deduplicated by process leader and VMA; per-thread duplicate rows are not emitted.".into(),
        "SONAME and DT_NEEDED values come from runtime dynamic tables. ELF dumping is disabled unless an output directory is provided.".into(),
        "The result has not yet been image-compared with pinned Volatility output.".into(),
    ];
    if unreadable_header_count > 0 {
        limitations.push(format!(
            "{unreadable_header_count} VMA start headers could not be read from captured user pages."
        ));
    }
    if metadata_error_count > 0 {
        limitations.push(format!(
            "{metadata_error_count} ELF candidates had incomplete or unsupported program/dynamic metadata."
        ));
    }
    if regions.status != "found" {
        limitations.push(format!(
            "The underlying memory-map traversal returned status {}.",
            regions.status
        ));
    }
    if regions.active_list_status != "complete" {
        limitations.push("Process coverage is limited by the incomplete active-task list.".into());
    }
    if truncated {
        limitations.push("VMA or ELF mapping results reached the configured bound.".into());
    }
    LinuxElfsResult {
        extractor: "linux_elfs",
        status,
        kernel_release: regions.kernel_release.clone(),
        profile_source: regions.profile_source.clone(),
        active_list_status: regions.active_list_status,
        active_list_count: regions.active_list_count,
        candidate_region_count,
        unreadable_header_count,
        metadata_error_count,
        mapping_count: mappings.len(),
        mappings,
        result_limit: max_results,
        truncated,
        dump_status: "disabled",
        dump_file_count: 0,
        dump_bytes_written: 0,
        dump_diagnostics: Vec::new(),
        completed_checks: vec![
            "task process mappings were traversed through profile-described VMAs or maple trees".into(),
            "ELF magic was checked at each readable VMA start, with class, byte order, version, and metadata validated when readable".into(),
        ],
        limitations,
    }
}
