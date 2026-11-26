use anyhow::Result;
use serde::Serialize;
use std::collections::HashSet;

use crate::image::MemoryImage;
use crate::linux_memory_regions::{LinuxMemoryRegionResult, scan_linux_memory_regions};
use crate::linux_processes::{LinuxProcessResult, scan_linux_processes};

const MAX_ROWS: usize = 100_000;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxMapEntry {
    pub pid: u32,
    pub process: String,
    pub start: u64,
    pub end: u64,
    pub flags: u64,
    pub page_offset: u64,
    pub major: Option<u32>,
    pub minor: Option<u32>,
    pub inode_number: Option<u64>,
    pub path: Option<String>,
    pub file_output: &'static str,
    pub permissions: String,
    pub size: u64,
    pub inode_kernel_address: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxMapsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub active_list_status: &'static str,
    pub pid_filter: Option<u32>,
    pub address_filters: Vec<u64>,
    pub mapping_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub mappings: Vec<LinuxMapEntry>,
    pub process_diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

/// Produce Volatility 3 `linux.proc.Maps`-style VMA rows.
///
/// This view includes all VMA rows from MAE's profile-driven traversal and
/// supports the plugin's PID and in-VMA address filters. MAE does not yet
/// recover VMA inode numbers or device major/minor values in this traversal.
pub fn scan_linux_maps(
    image: &MemoryImage,
    pid_filter: Option<u32>,
    address_filters: &[u64],
    max_results: usize,
) -> Result<LinuxMapsResult> {
    let tasks = scan_linux_processes(image, MAX_ROWS)?;
    scan_linux_maps_with_tasks(image, &tasks, pid_filter, address_filters, max_results)
}

pub(crate) fn scan_linux_maps_with_tasks(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    pid_filter: Option<u32>,
    address_filters: &[u64],
    max_results: usize,
) -> Result<LinuxMapsResult> {
    let max_results = max_results.clamp(1, MAX_ROWS);
    let regions = scan_linux_memory_regions(image, tasks, pid_filter, MAX_ROWS)?;
    Ok(maps_from_regions(
        &regions,
        pid_filter,
        address_filters,
        max_results,
    ))
}

fn maps_from_regions(
    regions: &LinuxMemoryRegionResult,
    pid_filter: Option<u32>,
    address_filters: &[u64],
    max_results: usize,
) -> LinuxMapsResult {
    let selected_addresses = address_filters.iter().copied().collect::<HashSet<_>>();
    let mut mappings = Vec::new();
    let mut process_diagnostics = Vec::new();
    let mut truncated = regions.truncated;
    for process in &regions.processes {
        if process.status != "found" {
            if let Some(diagnostic) = &process.diagnostic {
                process_diagnostics.push(format!("PID {}: {diagnostic}", process.pid));
            }
        }
        for region in &process.regions {
            if !selected_addresses.is_empty()
                && !selected_addresses
                    .iter()
                    .any(|address| region.start <= *address && *address <= region.end)
            {
                continue;
            }
            if mappings.len() == max_results {
                truncated = true;
                break;
            }
            mappings.push(LinuxMapEntry {
                pid: process.pid,
                process: process.comm.clone(),
                start: region.start,
                end: region.end,
                flags: region.flags,
                page_offset: region.page_offset,
                major: None,
                minor: None,
                inode_number: None,
                path: region.file_path.clone(),
                file_output: "Disabled",
                permissions: region.permissions.clone(),
                size: region.size,
                inode_kernel_address: region.inode_kernel_address,
            });
        }
    }
    let status = if regions.status == "blocked" {
        "blocked"
    } else if regions.status != "found"
        || regions.active_list_status != "complete"
        || !process_diagnostics.is_empty()
        || truncated
    {
        "partial"
    } else if mappings.is_empty() {
        "not_found"
    } else {
        "found"
    };
    let mut limitations = vec![
        "Supports profile-described VMA linked lists, red-black trees, and x86_64 maple trees; unreadable per-process traversal remains partial.".into(),
        "The output dump option is not included in this listing view; use linux-dump-map or linux-dump-maps to export VMA bytes.".into(),
        "VMA inode numbers and device major/minor values are not yet resolved; inode kernel addresses, paths, flags, and page offsets are reported when available.".into(),
        "Image comparison with Volatility 3 is pending.".into(),
    ];
    if truncated {
        limitations.push(format!("Output reached the {max_results} VMA row limit."));
    }
    if regions.active_list_status != "complete" {
        limitations.push(format!(
            "The active process list was {}; Maps coverage may be incomplete.",
            regions.active_list_status
        ));
    }
    LinuxMapsResult {
        extractor: "linux_maps",
        status,
        kernel_release: regions.kernel_release.clone(),
        profile_source: regions.profile_source.clone(),
        active_list_status: regions.active_list_status,
        pid_filter,
        address_filters: address_filters.to_vec(),
        mapping_count: mappings.len(),
        result_limit: max_results,
        truncated,
        mappings,
        process_diagnostics,
        completed_checks: vec![
            "walked profile-described Linux process VMAs through supported list/tree/maple layouts".into(),
            "applied optional process PID and VMA address filters and returned Volatility Maps fields".into(),
        ],
        limitations,
    }
}
