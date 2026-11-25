use anyhow::Result;
use serde::Serialize;
use std::collections::BTreeMap;

use crate::image::MemoryImage;
use crate::linux_memory_regions::{LinuxMemoryRegionResult, scan_linux_loader_views};
use crate::linux_processes::{LinuxProcessResult, scan_linux_processes};

const MAX_ROWS: usize = 100_000;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxLoaderModuleRow {
    pub pid: u32,
    pub tgid: u32,
    pub comm: String,
    pub active_list_member: Option<bool>,
    pub load_address: u64,
    pub path: String,
    pub in_vma_view: bool,
    pub in_loader_view: bool,
    pub view_state: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxLoaderModuleProcess {
    pub pid: u32,
    pub tgid: u32,
    pub comm: String,
    pub active_list_member: Option<bool>,
    pub status: &'static str,
    pub rows: Vec<LinuxLoaderModuleRow>,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxLdrModulesResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub active_list_status: &'static str,
    pub active_list_count: Option<usize>,
    pub process_count: usize,
    pub row_count: usize,
    pub vma_only_count: usize,
    pub loader_only_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub processes: Vec<LinuxLoaderModuleProcess>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

pub fn scan_linux_ldrmodules(
    image: &MemoryImage,
    pid_filter: Option<u32>,
    max_results: usize,
) -> Result<LinuxLdrModulesResult> {
    let tasks = scan_linux_processes(image, 100_000)?;
    scan_linux_ldrmodules_with_tasks(image, &tasks, pid_filter, max_results)
}

pub(crate) fn scan_linux_ldrmodules_with_tasks(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    pid_filter: Option<u32>,
    max_results: usize,
) -> Result<LinuxLdrModulesResult> {
    let max_results = max_results.clamp(1, MAX_ROWS);
    let regions = scan_linux_loader_views(image, tasks, 100_000)?;
    Ok(ldrmodules_from_regions(&regions, pid_filter, max_results))
}

pub(crate) fn ldrmodules_from_regions(
    regions: &LinuxMemoryRegionResult,
    pid_filter: Option<u32>,
    max_results: usize,
) -> LinuxLdrModulesResult {
    let max_results = max_results.clamp(1, MAX_ROWS);
    let mut processes = Vec::new();
    let mut vma_only_count = 0usize;
    let mut loader_only_count = 0usize;
    let mut row_count = 0usize;
    let mut truncated = regions.truncated;
    let mut incomplete = regions.status != "found" || regions.active_list_status != "complete";
    for process in &regions.processes {
        if pid_filter.is_some_and(|pid| pid != process.pid) {
            continue;
        }
        let mut views = BTreeMap::<u64, (Option<String>, bool, bool)>::new();
        for region in &process.regions {
            if region.elf_header_valid != Some(true)
                || matches!(region.permissions.as_str(), "rw-" | "r--")
                || region.is_vdso
            {
                continue;
            }
            views
                .entry(region.start)
                .and_modify(|(path, in_vma, _)| {
                    *in_vma = true;
                    if path.is_none() {
                        *path = region.file_path.clone();
                    }
                })
                .or_insert((region.file_path.clone(), true, false));
        }
        for library in &process.library_maps {
            if library.load_address == 0 || library.path.is_empty() {
                continue;
            }
            views
                .entry(library.load_address)
                .and_modify(|(path, _, in_loader)| {
                    *in_loader = true;
                    if path.is_none() || path.as_deref().is_some_and(str::is_empty) {
                        *path = Some(library.path.clone());
                    }
                })
                .or_insert((Some(library.path.clone()), false, true));
        }
        let process_truncated = views.len() > max_results.saturating_sub(row_count);
        let mut rows = Vec::new();
        for (load_address, (path, in_vma_view, in_loader_view)) in views {
            if row_count >= max_results {
                truncated = true;
                break;
            }
            let view_state = match (in_vma_view, in_loader_view) {
                (true, true) => "present_in_both_views",
                (true, false) => {
                    vma_only_count += 1;
                    "vma_only_review_candidate"
                }
                (false, true) => {
                    loader_only_count += 1;
                    "loader_only_review_candidate"
                }
                (false, false) => continue,
            };
            rows.push(LinuxLoaderModuleRow {
                pid: process.pid,
                tgid: process.tgid,
                comm: process.comm.clone(),
                active_list_member: process.active_list_member,
                load_address,
                path: path.unwrap_or_default(),
                in_vma_view,
                in_loader_view,
                view_state,
            });
            row_count += 1;
        }
        let process_status = if process.status == "complete" && !process_truncated {
            "complete"
        } else {
            incomplete = true;
            "incomplete"
        };
        if process_truncated {
            truncated = true;
        }
        processes.push(LinuxLoaderModuleProcess {
            pid: process.pid,
            tgid: process.tgid,
            comm: process.comm.clone(),
            active_list_member: process.active_list_member,
            status: process_status,
            rows,
            diagnostic: process.diagnostic.clone(),
        });
        if truncated {
            break;
        }
    }
    if truncated {
        incomplete = true;
    }
    LinuxLdrModulesResult {
        extractor: "linux_ldrmodules",
        status: if incomplete { "incomplete" } else { "complete" },
        kernel_release: regions.kernel_release.clone(),
        profile_source: regions.profile_source.clone(),
        active_list_status: regions.active_list_status,
        active_list_count: regions.active_list_count,
        process_count: processes.len(),
        row_count,
        vma_only_count,
        loader_only_count,
        result_limit: max_results,
        truncated,
        processes,
        completed_checks: vec![
            "compared ELF-at-VMA-start mappings with the per-process dynamic-loader link_map".into(),
            "matched views by process and load address, preserving names and active-task evidence".into(),
        ],
        limitations: vec![
            "This compares readable ELF VMA starts with loader link_map entries; it does not reproduce Volatility's name columns or every proc_maps implementation.".into(),
            "VMA-only and loader-only rows are review leads; stale mappings, deleted files, namespaces, and incomplete captures can cause differences.".into(),
            "Page residency is not established by an ELF header or link_map entry.".into(),
            "Image comparison with Volatility remains pending.".into(),
        ],
    }
}
