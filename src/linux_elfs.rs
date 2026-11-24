use anyhow::Result;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::linux_memory_regions::{LinuxMemoryRegionResult, scan_linux_memory_regions_for_elfs};
use crate::linux_processes::{LinuxProcessResult, scan_linux_processes};

#[derive(Clone, Debug, Serialize)]
pub struct LinuxElfMapping {
    pub pid: u32,
    pub tgid: u32,
    pub process: String,
    pub active_list_member: Option<bool>,
    pub start: u64,
    pub end: u64,
    pub path: Option<String>,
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
    pub mappings: Vec<LinuxElfMapping>,
    pub mapping_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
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
    let tasks = scan_linux_processes(image, 100_000)?;
    scan_linux_elfs_with_tasks(image, &tasks, pid_filter, max_results)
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
    let mut truncated = regions.truncated;
    for process in &regions.processes {
        for region in &process.regions {
            match region.elf_header_valid {
                Some(true) => {
                    candidate_region_count += 1;
                    if mappings.len() == max_results {
                        truncated = true;
                        continue;
                    }
                    mappings.push(LinuxElfMapping {
                        pid: process.pid,
                        tgid: process.tgid,
                        process: process.comm.clone(),
                        active_list_member: process.active_list_member,
                        start: region.start,
                        end: region.end,
                        path: region.file_path.clone(),
                    });
                }
                None => unreadable_header_count += 1,
                Some(false) => {}
            }
        }
    }
    let status = if regions.status == "blocked" {
        "blocked"
    } else {
        "partial"
    };
    let mut limitations = vec![
        "An ELF is identified from its 16-byte ELF identification header at the VMA start; complete program-header validity is not established.".into(),
        "Mappings are deduplicated by process leader and VMA; per-thread duplicate rows are not emitted.".into(),
        "No mapped ELF bytes are dumped by this extractor.".into(),
        "The result has not yet been image-compared with pinned Volatility output.".into(),
    ];
    if unreadable_header_count > 0 {
        limitations.push(format!(
            "{unreadable_header_count} VMA start headers could not be read from captured user pages."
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
        mapping_count: mappings.len(),
        mappings,
        result_limit: max_results,
        truncated,
        completed_checks: vec![
            "task process mappings were traversed through profile-described VMAs or maple trees".into(),
            "ELF class, byte order, version, and magic bytes were checked at each readable VMA start".into(),
        ],
        limitations,
    }
}
