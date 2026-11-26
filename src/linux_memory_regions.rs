use anyhow::Result;
use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind};
use regex::bytes::Regex;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::image::MemoryImage;
use crate::linux_banner::extract_linux_banners;
use crate::linux_process_memory::{
    dwarf_member_offset, dwarf_structure_size, infer_direct_map_base, isf_member_offset,
    isf_structure_size, read_pointer, read_user_range,
};
use crate::linux_processes::{
    LinuxProcessResult, LinuxProfile, LinuxTask, parse_task_layout_from_profile,
    scan_linux_processes, visit_linux_profiles_with,
};
use crate::linux_vmcoreinfo::vmcoreinfo_la57_enabled;
use crate::x86_paging::inspect_linux_page_mapping;

const MAX_VMAS_PER_PROCESS: usize = 100_000;
const MAPLE_NODE_SIZE: usize = 256;
const MAPLE_NODE_MASK: u64 = 0xff;
const MAX_MOUNT_DEPTH: usize = 32;
const MAX_DENTRY_DEPTH: usize = 128;
const MAX_NAME_BYTES: usize = 4096;
const MAX_REGEX_VMA_BYTES: usize = 64 * 1024 * 1024;
const MAX_DIRTY_PAGE_WALKS_PER_VMA: usize = 1_000_000;
const MALFIND_PREVIEW_BYTES: usize = 64;
const MAX_LIBRARY_DUMP_TOTAL_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_MEMMAP_ROWS: usize = 100_000;
const MAX_API_HOOK_ATTEMPTS: usize = 500_000;
const MAX_ELF_DYNAMIC_BYTES: usize = 1024 * 1024;
const MAX_ELF_NEEDED_COUNT: usize = 4096;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxMemoryMapDumpResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub pid: u32,
    pub comm: Option<String>,
    pub start: u64,
    pub end: Option<u64>,
    pub bytes_written: u64,
    pub missing_ranges: Vec<[u64; 2]>,
    pub destination: PathBuf,
    pub sha256: Option<String>,
    pub profile_source: Option<String>,
    pub diagnostic: Option<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxMemoryMapsDumpResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub pid: u32,
    pub comm: Option<String>,
    pub vma_count: usize,
    pub complete_count: usize,
    pub partial_count: usize,
    pub failed_count: usize,
    pub dumps: Vec<LinuxMemoryMapDumpResult>,
    pub result_limit: usize,
    pub truncated: bool,
    pub profile_source: Option<String>,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxPageMapping {
    pub pid: u32,
    pub comm: String,
    pub vma_start: u64,
    pub vma_end: u64,
    pub permissions: String,
    pub virtual_address: u64,
    pub physical_address: Option<u64>,
    pub page_size: u64,
    pub mapping_status: &'static str,
    pub captured: Option<bool>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxMemmapProcessScan {
    pub pid: u32,
    pub comm: String,
    pub status: &'static str,
    pub mappings: Vec<LinuxPageMapping>,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxMemmapResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub process_count: usize,
    pub mapping_count: usize,
    pub mapped_count: usize,
    pub captured_count: usize,
    pub unmapped_count: usize,
    pub processes: Vec<LinuxMemmapProcessScan>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxMemoryRegion {
    pub object_file_offset: Option<u64>,
    pub object_physical_address: Option<u64>,
    pub object_kernel_virtual_address: u64,
    pub start: u64,
    pub end: u64,
    pub size: u64,
    pub flags: u64,
    pub permissions: String,
    pub shared: bool,
    pub page_offset: u64,
    pub file_offset: u64,
    pub file_object: Option<u64>,
    pub inode_kernel_address: Option<u64>,
    pub inode_number: Option<u64>,
    pub device_major: Option<u32>,
    pub device_minor: Option<u32>,
    pub file_path: Option<String>,
    pub path_status: &'static str,
    #[serde(skip_serializing_if = "is_false")]
    pub is_vdso: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub malfind_preview_hex: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub dirty_pages: Vec<LinuxDirtyPage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elf_magic_valid: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elf_header_valid: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elf_load_start: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elf_load_end: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elf_soname: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub elf_needed: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elf_metadata_status: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elf_metadata_diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxDirtyPage {
    pub virtual_address: u64,
    pub page_size: u64,
    pub preview_hex: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxProcessRegionScan {
    pub pid: u32,
    pub tgid: u32,
    pub comm: String,
    pub active_list_member: Option<bool>,
    pub status: &'static str,
    pub expected_region_count: Option<usize>,
    pub regions: Vec<LinuxMemoryRegion>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub regex_hits: Vec<LinuxVmaRegexHit>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub library_maps: Vec<LinuxLibraryMap>,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxLibraryMap {
    pub load_address: u64,
    pub link_map_address: u64,
    pub path: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxLibraryProcessScan {
    pub pid: u32,
    pub tgid: u32,
    pub comm: String,
    pub status: &'static str,
    pub libraries: Vec<LinuxLibraryMap>,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxLibraryListResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub active_list_status: &'static str,
    pub active_list_count: Option<usize>,
    pub pid_filter: Option<u32>,
    pub processes: Vec<LinuxLibraryProcessScan>,
    pub library_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxPltHook {
    pub pid: u32,
    pub tgid: u32,
    pub comm: String,
    pub module_path: String,
    pub symbol: String,
    pub relocation_address: u64,
    pub target_address: Option<u64>,
    pub target_module: Option<String>,
    pub status: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxPltHookProcess {
    pub pid: u32,
    pub tgid: u32,
    pub comm: String,
    pub status: &'static str,
    pub relocations_checked: usize,
    pub hooks: Vec<LinuxPltHook>,
    pub api_hooks: Vec<LinuxApiHook>,
    pub api_hooks_truncated: bool,
    pub api_hooks_incomplete: bool,
    pub api_hook_diagnostic: Option<String>,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxApiHook {
    pub pid: u32,
    pub comm: String,
    pub hook_vma: String,
    pub symbol: String,
    pub hooked_address: u64,
    pub hook_type: String,
    pub hook_address: u64,
    pub hook_library: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxApiHooksResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub pid_filter: Option<u32>,
    pub process_count: usize,
    pub relocation_targets_checked: usize,
    pub hook_count: usize,
    pub processes: Vec<LinuxPltHookProcess>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxPltHookResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub pid_filter: Option<u32>,
    pub process_count: usize,
    pub relocations_checked: usize,
    pub hook_count: usize,
    pub processes: Vec<LinuxPltHookProcess>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Debug, Default)]
struct LinuxElfDependencyInfo {
    soname: Option<String>,
    needed: HashSet<String>,
}

#[derive(Clone, Debug)]
struct LinuxPltObservation {
    pid: u32,
    tgid: u32,
    comm: String,
    module_path: String,
    symbol: String,
    relocation_address: u64,
    target_address: u64,
    bitness: u32,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxLibraryDumpFile {
    pub pid: u32,
    pub comm: String,
    pub start: u64,
    pub end: u64,
    pub mapped_path: Option<String>,
    pub destination: PathBuf,
    pub bytes_written: u64,
    pub sha256: Option<String>,
    pub segments: Vec<LinuxLibraryDumpSegment>,
    pub missing_ranges: Vec<(u64, u64)>,
    pub status: &'static str,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxLibraryDumpSegment {
    pub start: u64,
    pub end: u64,
    pub bytes_written: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxLibraryDumpResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub pid_filter: Option<u32>,
    pub files: Vec<LinuxLibraryDumpFile>,
    pub file_count: usize,
    pub bytes_written: u64,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxVmaRegexHit {
    pub virtual_address: u64,
    pub match_length: usize,
    pub text: String,
    pub bytes_hex: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxVmaRegexScanResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub pattern: String,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub active_list_status: &'static str,
    pub active_list_count: Option<usize>,
    pub pid_filter: Option<u32>,
    pub processes: Vec<LinuxProcessRegexScan>,
    pub hit_count: usize,
    pub result_limit: usize,
    pub context_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxProcessRegexScan {
    pub pid: u32,
    pub tgid: u32,
    pub comm: String,
    pub status: &'static str,
    pub hits: Vec<LinuxVmaRegexHit>,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxMemoryRegionResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub pointer_width: Option<usize>,
    pub active_list_status: &'static str,
    pub active_list_count: Option<usize>,
    pub processes: Vec<LinuxProcessRegionScan>,
    pub total_regions: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RegionLayout {
    pointer_width: usize,
    task_mm: usize,
    mm_size: usize,
    mm_mmap: Option<usize>,
    mm_rb_node: Option<usize>,
    mm_mt: Option<usize>,
    maple_tree_size: Option<usize>,
    maple_root: Option<usize>,
    mm_map_count: Option<usize>,
    mm_start_code: Option<usize>,
    mm_start_brk: Option<usize>,
    mm_brk: Option<usize>,
    mm_start_stack: Option<usize>,
    mm_context_vdso: Option<usize>,
    mm_pgd: Option<usize>,
    vma_size: usize,
    vm_start: usize,
    vm_end: usize,
    vm_next: Option<usize>,
    vm_rb: Option<usize>,
    rb_node_size: Option<usize>,
    rb_left: Option<usize>,
    rb_right: Option<usize>,
    vm_flags: usize,
    vm_pgoff: usize,
    vm_file: usize,
    file_size: Option<usize>,
    file_mount: Option<usize>,
    file_dentry: Option<usize>,
    dentry_inode: Option<usize>,
    inode_size: Option<usize>,
    inode_number: Option<usize>,
    inode_superblock: Option<usize>,
    superblock_size: Option<usize>,
    superblock_device: Option<usize>,
    vfsmount_size: Option<usize>,
    vfsmount_parent: Option<usize>,
    vfsmount_mountpoint: Option<usize>,
    vfsmount_root: Option<usize>,
    mount_size: Option<usize>,
    mount_vfsmount: Option<usize>,
    mount_parent: Option<usize>,
    mount_mountpoint: Option<usize>,
    dentry_size: Option<usize>,
    dentry_parent: Option<usize>,
    dentry_name_len: Option<usize>,
    dentry_name: Option<usize>,
}

/// Traverse profile-described Linux VMA lists, red-black trees, or x86_64
/// maple trees and return process memory map metadata.
pub fn scan_linux_memory_regions(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    pid_filter: Option<u32>,
    max_results: usize,
) -> Result<LinuxMemoryRegionResult> {
    scan_linux_memory_regions_inner(
        image,
        tasks,
        pid_filter,
        max_results,
        false,
        false,
        None,
        false,
        None,
        None,
        false,
        false,
    )
}

/// Traverse the profile-described Linux VMA red-black tree without falling back to lists.
pub fn scan_linux_proc_maps_rb(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    pid_filter: Option<u32>,
    max_results: usize,
) -> Result<LinuxMemoryRegionResult> {
    scan_linux_memory_regions_inner(
        image,
        tasks,
        pid_filter,
        max_results,
        false,
        false,
        None,
        false,
        None,
        None,
        true,
        false,
    )
}

/// Traverse the profile-described legacy `mm_struct.mmap` linked list only.
pub fn scan_linux_proc_maps(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    pid_filter: Option<u32>,
    max_results: usize,
) -> Result<LinuxMemoryRegionResult> {
    scan_linux_memory_regions_inner(
        image,
        tasks,
        pid_filter,
        max_results,
        false,
        false,
        None,
        false,
        None,
        None,
        false,
        true,
    )
}

/// Enumerate profile-described VMA leaf mappings and their image residency.
pub fn scan_linux_memmap(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    pid_filter: Option<u32>,
    max_results: usize,
) -> Result<LinuxMemmapResult> {
    let max_results = max_results.clamp(1, MAX_MEMMAP_ROWS);
    let maps = scan_linux_memory_regions(image, tasks, pid_filter, 100_000)?;
    let Some(release) = tasks.kernel_release.as_deref() else {
        return Ok(empty_memmap(
            tasks,
            max_results,
            "blocked",
            "Linux kernel release is unavailable",
        ));
    };
    let banners = extract_linux_banners(image, 100)?;
    let Some(banner) = banners.banners.first() else {
        return Ok(empty_memmap(
            tasks,
            max_results,
            "blocked",
            "Linux kernel banner is unavailable",
        ));
    };
    let mut result = None;
    visit_linux_profiles_with(
        release,
        &banner.banner,
        parse_region_layout,
        |profile, layout| {
            if tasks.profile_source.as_deref() != Some(profile.source.as_str()) {
                return Ok(false);
            }
            let mut processes = Vec::new();
            let mut diagnostics = Vec::new();
            let mut truncated = false;
            let mut total = 0usize;
            let mut mapped = 0usize;
            let mut captured = 0usize;
            let mut unmapped = 0usize;
            for memory_process in &maps.processes {
                let Some(task) = tasks
                    .tasks
                    .iter()
                    .find(|task| task.pid == memory_process.pid && task.pid == task.tgid)
                else {
                    diagnostics.push(format!(
                        "PID {} has no matching task candidate",
                        memory_process.pid
                    ));
                    processes.push(LinuxMemmapProcessScan {
                        pid: memory_process.pid,
                        comm: memory_process.comm.clone(),
                        status: "incomplete",
                        mappings: Vec::new(),
                        diagnostic: Some("process task candidate was not found".into()),
                    });
                    continue;
                };
                if memory_process.status == "not_applicable" {
                    processes.push(LinuxMemmapProcessScan {
                        pid: task.pid,
                        comm: task.comm.clone(),
                        status: "not_applicable",
                        mappings: Vec::new(),
                        diagnostic: memory_process.diagnostic.clone(),
                    });
                    continue;
                }
                let Some((root, la57)) = process_user_page_table(image, tasks, task, &layout)
                else {
                    let diagnostic =
                        "process page-table root or paging mode could not be validated".to_string();
                    diagnostics.push(format!("PID {}: {diagnostic}", task.pid));
                    processes.push(LinuxMemmapProcessScan {
                        pid: task.pid,
                        comm: task.comm.clone(),
                        status: "incomplete",
                        mappings: Vec::new(),
                        diagnostic: Some(diagnostic),
                    });
                    continue;
                };
                let mut rows = Vec::new();
                let mut process_incomplete = memory_process.status != "complete";
                let mut process_diagnostic = memory_process.diagnostic.clone();
                'regions: for region in &memory_process.regions {
                    let mut cursor = region.start;
                    while cursor < region.end {
                        if total >= max_results {
                            truncated = true;
                            process_incomplete = true;
                            process_diagnostic.get_or_insert_with(|| {
                                "global page-mapping result limit reached".into()
                            });
                            break 'regions;
                        }
                        let item = match inspect_linux_page_mapping(
                            image,
                            root,
                            cursor,
                            layout.pointer_width,
                            la57,
                        ) {
                            Ok(Some(mapping)) => {
                                mapped += 1;
                                let present = image
                                    .read_page_frame_range(mapping.physical_address, 1)
                                    .is_ok();
                                if present {
                                    captured += 1;
                                }
                                LinuxPageMapping {
                                    pid: task.pid,
                                    comm: task.comm.clone(),
                                    vma_start: region.start,
                                    vma_end: region.end,
                                    permissions: region.permissions.clone(),
                                    virtual_address: cursor,
                                    physical_address: Some(mapping.physical_address),
                                    page_size: mapping.page_size,
                                    mapping_status: if present {
                                        "mapped_and_captured"
                                    } else {
                                        "mapped_not_captured"
                                    },
                                    captured: Some(present),
                                }
                            }
                            Ok(None) => {
                                unmapped += 1;
                                LinuxPageMapping {
                                    pid: task.pid,
                                    comm: task.comm.clone(),
                                    vma_start: region.start,
                                    vma_end: region.end,
                                    permissions: region.permissions.clone(),
                                    virtual_address: cursor,
                                    physical_address: None,
                                    page_size: 4096,
                                    mapping_status: "unmapped",
                                    captured: None,
                                }
                            }
                            Err(error) => {
                                let diagnostic = format!(
                                    "page-table walk failed at virtual address 0x{cursor:x}: {error}"
                                );
                                process_diagnostic.get_or_insert_with(|| diagnostic.clone());
                                diagnostics.push(format!("PID {}: {diagnostic}", task.pid));
                                process_incomplete = true;
                                rows.push(LinuxPageMapping {
                                    pid: task.pid,
                                    comm: task.comm.clone(),
                                    vma_start: region.start,
                                    vma_end: region.end,
                                    permissions: region.permissions.clone(),
                                    virtual_address: cursor,
                                    physical_address: None,
                                    page_size: 4096,
                                    mapping_status: "unreadable_page_tables",
                                    captured: None,
                                });
                                total += 1;
                                break 'regions;
                            }
                        };
                        let step = item.page_size.max(4096);
                        rows.push(item);
                        total += 1;
                        let next_boundary = (cursor / step)
                            .checked_add(1)
                            .and_then(|page| page.checked_mul(step));
                        let Some(next) = next_boundary.map(|boundary| boundary.min(region.end))
                        else {
                            process_diagnostic
                                .get_or_insert_with(|| "page-mapping address overflowed".into());
                            process_incomplete = true;
                            break 'regions;
                        };
                        if next <= cursor {
                            process_diagnostic.get_or_insert_with(|| {
                                "page-mapping walker did not advance".into()
                            });
                            process_incomplete = true;
                            break 'regions;
                        }
                        cursor = next;
                    }
                }
                processes.push(LinuxMemmapProcessScan {
                    pid: task.pid,
                    comm: task.comm.clone(),
                    status: if process_incomplete {
                        "incomplete"
                    } else {
                        "complete"
                    },
                    mappings: rows,
                    diagnostic: process_diagnostic,
                });
                if truncated {
                    break;
                }
            }
            let incomplete = maps.status != "found"
                || processes
                    .iter()
                    .any(|process| process.status == "incomplete");
            let status = if truncated || incomplete {
                "incomplete"
            } else if total == 0 {
                "not_found"
            } else {
                "complete"
            };
            result = Some(LinuxMemmapResult {
            extractor: "linux_memmap",
            status,
            kernel_release: tasks.kernel_release.clone(),
            profile_source: Some(profile.source.clone()),
            process_count: processes.len(),
            mapping_count: total,
            mapped_count: mapped,
            captured_count: captured,
            unmapped_count: unmapped,
            processes,
            result_limit: max_results,
            truncated,
            diagnostics,
            completed_checks: vec![
                "walked profile-described process VMAs and process page tables".into(),
                format!("returned {total} leaf mapping records; {mapped} mapped, {captured} physically captured, {unmapped} unmapped"),
            ],
            limitations: vec![
                "This reports one record per valid leaf page or huge-page mapping, plus one record per 4 KiB unmapped range; it does not dump page contents.".into(),
                "Only process mappings discovered by the supported exact-profile VMA walker are included; unsupported architectures and VMA layouts remain unavailable.".into(),
                "Physical addresses can be mapped but absent from the captured image; captured tests only whether the mapped physical byte at the reported virtual address is readable, not whether the full page is present.".into(),
                "Image comparison with Volatility is pending.".into(),
            ],
        });
            Ok(true)
        },
    )?;
    Ok(result.unwrap_or_else(|| {
        empty_memmap(
            tasks,
            max_results,
            "unsupported",
            "selected profile lacks a supported VMA and process page-table layout",
        )
    }))
}

/// Dump one fully readable, bounded Linux process VMA to a new output file.
/// Existing destination paths are never overwritten.
pub fn dump_linux_memory_map(
    image: &MemoryImage,
    pid: u32,
    start: u64,
    destination: impl AsRef<Path>,
) -> Result<LinuxMemoryMapDumpResult> {
    let destination = destination.as_ref().to_path_buf();
    if destination.exists() {
        anyhow::bail!("destination already exists: {}", destination.display());
    }
    let tasks = scan_linux_processes(image, 100_000)?;
    let Some(task) = tasks
        .tasks
        .iter()
        .find(|task| task.pid == pid && task.pid == task.tgid)
    else {
        return Ok(map_dump_result(
            pid,
            None,
            start,
            None,
            destination,
            tasks.profile_source,
            "incomplete",
            "PID was not recovered as a process leader; absence is not established",
        ));
    };
    let comm = task.comm.clone();
    let maps = scan_linux_memory_regions(image, &tasks, Some(pid), 100_000)?;
    let region = maps
        .processes
        .iter()
        .find(|process| process.pid == pid)
        .and_then(|process| process.regions.iter().find(|region| region.start == start));
    let Some(region) = region else {
        return Ok(map_dump_result(
            pid,
            Some(comm),
            start,
            None,
            destination,
            maps.profile_source,
            "incomplete",
            "no VMA with the requested start address was recovered",
        ));
    };
    let end = region.end;
    if usize::try_from(region.size)
        .ok()
        .filter(|length| *length > 0)
        .is_none()
    {
        return Ok(map_dump_result(
            pid,
            Some(comm),
            start,
            Some(end),
            destination,
            maps.profile_source,
            "incomplete",
            "VMA size is zero or cannot be represented on this host",
        ));
    }
    let banners = extract_linux_banners(image, 100)?;
    let Some(banner) = banners.banners.first() else {
        return Ok(map_dump_result(
            pid,
            Some(comm),
            start,
            Some(end),
            destination,
            maps.profile_source,
            "blocked",
            "Linux kernel banner is unavailable for exact-profile matching",
        ));
    };
    let Some(release) = tasks.kernel_release.as_deref() else {
        return Ok(map_dump_result(
            pid,
            Some(comm),
            start,
            Some(end),
            destination,
            maps.profile_source,
            "blocked",
            "Linux kernel release is unavailable",
        ));
    };
    let mut result = None;
    visit_linux_profiles_with(
        release,
        &banner.banner,
        parse_region_layout,
        |profile, layout| {
            if tasks.profile_source.as_deref() != Some(profile.source.as_str()) {
                return Ok(false);
            }
            result = Some(dump_map_with_profile(
                image,
                &tasks,
                task,
                &layout,
                &profile.source,
                start,
                end,
                destination.clone(),
            ));
            Ok(true)
        },
    )?;
    Ok(result.unwrap_or_else(|| {
        map_dump_result(
            pid,
            Some(comm),
            start,
            Some(end),
            destination,
            maps.profile_source,
            "unsupported",
            "the selected profile does not expose a compatible process page-table layout",
        )
    }))
}

/// Export every recovered VMA for one Linux process to separate files.
pub fn dump_linux_process_maps(
    image: &MemoryImage,
    pid: u32,
    output_directory: impl AsRef<Path>,
    max_results: usize,
) -> Result<LinuxMemoryMapsDumpResult> {
    let result_limit = max_results.clamp(1, MAX_VMAS_PER_PROCESS);
    let output_directory = output_directory.as_ref().to_path_buf();
    let tasks = scan_linux_processes(image, 100_000)?;
    let task = tasks
        .tasks
        .iter()
        .find(|task| task.pid == pid && task.pid == task.tgid);
    let comm = task.map(|task| task.comm.clone());
    let mut diagnostics = Vec::new();
    let Some(_) = task else {
        return Ok(LinuxMemoryMapsDumpResult {
            extractor: "linux_dump_maps",
            status: "incomplete",
            pid,
            comm,
            vma_count: 0,
            complete_count: 0,
            partial_count: 0,
            failed_count: 0,
            dumps: Vec::new(),
            result_limit,
            truncated: false,
            profile_source: tasks.profile_source,
            diagnostics: vec![
                "PID was not recovered as a process leader; absence is not established".into(),
            ],
            completed_checks: Vec::new(),
            limitations: vec![
                "Only mappings exposed by the selected exact-profile VMA traversal can be exported.".into(),
                "Mappings are streamed in page-sized chunks; unavailable pages are zero-filled and reported.".into(),
                "Image comparison with Volatility is pending.".into(),
            ],
        });
    };
    let maps = scan_linux_memory_regions(image, &tasks, Some(pid), MAX_VMAS_PER_PROCESS)?;
    let process_maps = maps.processes.iter().find(|process| process.pid == pid);
    let Some(process_maps) = process_maps else {
        diagnostics.push(format!("VMA traversal status is {}", maps.status));
        diagnostics.extend(maps.completed_checks.iter().cloned());
        diagnostics.push(format!(
            "VMA traversal did not return PID {pid}; process absence is not established"
        ));
        return Ok(LinuxMemoryMapsDumpResult {
            extractor: "linux_dump_maps",
            status: "incomplete",
            pid,
            comm,
            vma_count: 0,
            complete_count: 0,
            partial_count: 0,
            failed_count: 0,
            dumps: Vec::new(),
            result_limit,
            truncated: false,
            profile_source: maps.profile_source,
            diagnostics,
            completed_checks: Vec::new(),
            limitations: vec![
                "Only mappings exposed by the selected exact-profile VMA traversal can be exported.".into(),
                "Image comparison with Volatility is pending.".into(),
            ],
        });
    };
    let walk_incomplete = process_maps.status != "complete" || maps.truncated;
    if walk_incomplete {
        diagnostics.push(format!(
            "selected process VMA traversal status is {}; image scan truncated={}",
            process_maps.status, maps.truncated
        ));
    }
    if let Some(diagnostic) = &process_maps.diagnostic {
        diagnostics.push(diagnostic.clone());
    }
    let vma_count = process_maps.regions.len();
    let truncated = vma_count > result_limit;
    let ranges = process_maps
        .regions
        .iter()
        .take(result_limit)
        .map(|region| (pid, region.start, region.end))
        .collect::<Vec<_>>();
    if ranges.is_empty() {
        if let Err(error) = std::fs::create_dir_all(&output_directory) {
            diagnostics.push(format!("cannot create output directory: {error}"));
        }
    }
    let dumps = dump_linux_memory_ranges(image, &tasks, &ranges, &output_directory)?;
    let complete_count = dumps
        .iter()
        .filter(|dump| dump.status == "complete")
        .count();
    let partial_count = dumps.iter().filter(|dump| dump.status == "partial").count();
    let failed_count = dumps.len() - complete_count - partial_count;
    if truncated {
        diagnostics.push(format!(
            "VMA output reached the {result_limit}-mapping limit; {vma_count} mappings were recovered"
        ));
    }
    if failed_count > 0 {
        diagnostics.push(format!(
            "{failed_count} VMA files could not be fully exported"
        ));
    }
    let successful_count = complete_count + partial_count;
    let output_directory_error = diagnostics
        .iter()
        .any(|diagnostic| diagnostic.starts_with("cannot create output directory:"));
    let status = if vma_count == 0 || output_directory_error {
        "incomplete"
    } else if !walk_incomplete && !truncated && failed_count == 0 && partial_count == 0 {
        "complete"
    } else if successful_count > 0 {
        "partial"
    } else {
        "incomplete"
    };
    Ok(LinuxMemoryMapsDumpResult {
        extractor: "linux_dump_maps",
        status,
        pid,
        comm,
        vma_count,
        complete_count,
        partial_count,
        failed_count,
        dumps,
        result_limit,
        truncated,
        profile_source: maps.profile_source,
        diagnostics,
        completed_checks: vec![
            format!("recovered {vma_count} process VMAs; attempted {} exports", ranges.len()),
            format!("exported {complete_count} complete and {partial_count} zero-filled partial mappings"),
            format!("wrote per-mapping files under {}", output_directory.display()),
        ],
        limitations: vec![
            "Only mappings exposed by the selected exact-profile VMA traversal can be exported; incomplete VMA walks remain incomplete.".into(),
            "Mappings are streamed in page-sized chunks; unavailable pages are zero-filled and reported in each dump result.".into(),
            "Image comparison with Volatility is pending.".into(),
        ],
    })
}

/// Export Linux process-memory ranges with one profile resolution. Each output
/// is a new file, and unavailable pages are zero-filled and reported.
pub fn dump_linux_memory_ranges(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    ranges: &[(u32, u64, u64)],
    output_directory: impl AsRef<Path>,
) -> Result<Vec<LinuxMemoryMapDumpResult>> {
    if ranges.is_empty() {
        return Ok(Vec::new());
    }
    let output_directory = output_directory.as_ref().to_path_buf();
    let destination_for = |pid: u32, start: u64, end: u64| {
        output_directory.join(format!("pid.{pid}.vma.{start:x}-{end:x}.dmp"))
    };
    if let Err(error) = std::fs::create_dir_all(&output_directory) {
        return Ok(ranges
            .iter()
            .map(|(pid, start, end)| {
                map_dump_result(
                    *pid,
                    tasks
                        .tasks
                        .iter()
                        .find(|task| task.pid == *pid && task.pid == task.tgid)
                        .map(|task| task.comm.clone()),
                    *start,
                    Some(*end),
                    destination_for(*pid, *start, *end),
                    tasks.profile_source.clone(),
                    "incomplete",
                    &format!("cannot create output directory: {error}"),
                )
            })
            .collect());
    }
    let Some(release) = tasks.kernel_release.as_deref() else {
        return Ok(ranges
            .iter()
            .map(|(pid, start, end)| {
                map_dump_result(
                    *pid,
                    None,
                    *start,
                    Some(*end),
                    destination_for(*pid, *start, *end),
                    tasks.profile_source.clone(),
                    "blocked",
                    "Linux kernel release is unavailable",
                )
            })
            .collect());
    };
    let banners = extract_linux_banners(image, 100)?;
    let Some(banner) = banners.banners.first() else {
        return Ok(ranges
            .iter()
            .map(|(pid, start, end)| {
                map_dump_result(
                    *pid,
                    None,
                    *start,
                    Some(*end),
                    destination_for(*pid, *start, *end),
                    tasks.profile_source.clone(),
                    "blocked",
                    "Linux kernel banner is unavailable",
                )
            })
            .collect());
    };
    let mut results = None;
    visit_linux_profiles_with(
        release,
        &banner.banner,
        parse_region_layout,
        |profile, layout| {
            if tasks.profile_source.as_deref() != Some(profile.source.as_str()) {
                return Ok(false);
            }
            let mut reports = Vec::with_capacity(ranges.len());
            for (pid, start, end) in ranges {
                let destination = destination_for(*pid, *start, *end);
                let Some(task) = tasks
                    .tasks
                    .iter()
                    .find(|task| task.pid == *pid && task.pid == task.tgid)
                else {
                    reports.push(map_dump_result(
                        *pid,
                        None,
                        *start,
                        Some(*end),
                        destination,
                        Some(profile.source.clone()),
                        "incomplete",
                        "process leader was not recovered",
                    ));
                    continue;
                };
                let length = end
                    .checked_sub(*start)
                    .and_then(|n| usize::try_from(n).ok());
                if length.is_none_or(|length| length == 0) {
                    reports.push(map_dump_result(
                        *pid,
                        Some(task.comm.clone()),
                        *start,
                        Some(*end),
                        destination,
                        Some(profile.source.clone()),
                        "incomplete",
                        "suspicious range is invalid or cannot be represented on this host",
                    ));
                    continue;
                }
                reports.push(dump_map_with_profile(
                    image,
                    tasks,
                    task,
                    &layout,
                    &profile.source,
                    *start,
                    *end,
                    destination,
                ));
            }
            results = Some(reports);
            Ok(true)
        },
    )?;
    Ok(results.unwrap_or_else(|| {
        ranges
            .iter()
            .map(|(pid, start, end)| {
                map_dump_result(
                    *pid,
                    None,
                    *start,
                    Some(*end),
                    destination_for(*pid, *start, *end),
                    tasks.profile_source.clone(),
                    "unsupported",
                    "the selected profile does not expose a compatible process page-table layout",
                )
            })
            .collect()
    }))
}

fn dump_map_with_profile(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    task: &LinuxTask,
    layout: &RegionLayout,
    profile_source: &str,
    start: u64,
    end: u64,
    destination: PathBuf,
) -> LinuxMemoryMapDumpResult {
    let fail = |status, diagnostic: &str| {
        map_dump_result(
            task.pid,
            Some(task.comm.clone()),
            start,
            Some(end),
            destination.clone(),
            Some(profile_source.to_string()),
            status,
            diagnostic,
        )
    };
    let Some(direct_map) = infer_direct_map_base(&tasks.tasks) else {
        return fail("incomplete", "kernel direct-map base could not be inferred");
    };
    let Some(task_physical) = task
        .physical_address
        .or_else(|| task.kernel_virtual_address?.checked_sub(direct_map))
    else {
        return fail(
            "incomplete",
            "process task_struct physical address is unavailable",
        );
    };
    let Some(mm_field_end) = layout.task_mm.checked_add(layout.pointer_width) else {
        return fail("unsupported", "task_struct.mm field offset overflows");
    };
    let Ok(task_bytes) = image.read_page_frame_range(task_physical, mm_field_end) else {
        return fail("incomplete", "process task_struct.mm bytes are unavailable");
    };
    let Some(mm) = read_pointer(&task_bytes, layout.task_mm, layout.pointer_width)
        .filter(|pointer| *pointer != 0)
    else {
        return fail("incomplete", "process mm_struct pointer is unavailable");
    };
    let Some(mm_physical) = mm.checked_sub(direct_map) else {
        return fail(
            "incomplete",
            "mm_struct pointer is outside the inferred direct map",
        );
    };
    let Ok(mm_bytes) = image.read_page_frame_range(mm_physical, layout.mm_size) else {
        return fail("incomplete", "mm_struct bytes are unavailable");
    };
    let Some(pgd_offset) = layout.mm_pgd else {
        return fail("unsupported", "profile does not describe mm_struct.pgd");
    };
    let Some(pgd) =
        read_pointer(&mm_bytes, pgd_offset, layout.pointer_width).filter(|pointer| *pointer != 0)
    else {
        return fail("incomplete", "process page-table root is unavailable");
    };
    let Some(root) = pgd.checked_sub(direct_map) else {
        return fail(
            "incomplete",
            "process page-table root is outside the inferred direct map",
        );
    };
    let Some(length) = usize::try_from(end.checked_sub(start).unwrap_or(0)).ok() else {
        return fail("incomplete", "VMA byte range is invalid");
    };
    let known_kernel_mapping = task.kernel_virtual_address.zip(Some(task_physical));
    let mut output = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&destination)
    {
        Ok(file) => file,
        Err(error) => {
            return fail(
                "incomplete",
                &format!("could not create destination file: {error}"),
            );
        }
    };
    let mut hasher = Sha256::new();
    let mut missing_ranges: Vec<[u64; 2]> = Vec::new();
    let mut current = start;
    while current < end {
        let page_remaining = 0x1000 - (current & 0xfff);
        let chunk_end = end.min(current.saturating_add(page_remaining));
        let chunk_length = (chunk_end - current) as usize;
        let bytes = read_user_range(
            image,
            root,
            layout.pointer_width,
            current,
            chunk_end,
            chunk_length,
            known_kernel_mapping,
        )
        .filter(|bytes| bytes.len() == chunk_length);
        let chunk = if let Some(bytes) = bytes {
            bytes
        } else {
            if let Some(last) = missing_ranges.last_mut()
                && last[1] == current
            {
                last[1] = chunk_end;
            } else {
                missing_ranges.push([current, chunk_end]);
            }
            vec![0; chunk_length]
        };
        if let Err(error) = output.write_all(&chunk) {
            drop(output);
            let _ = std::fs::remove_file(&destination);
            return fail("incomplete", &format!("could not write VMA bytes: {error}"));
        }
        hasher.update(&chunk);
        current = chunk_end;
    }
    if let Err(error) = output.flush() {
        drop(output);
        let _ = std::fs::remove_file(&destination);
        return fail(
            "incomplete",
            &format!("could not flush VMA output: {error}"),
        );
    }
    let sha256 = format!("{:x}", hasher.finalize());
    let status = if missing_ranges.is_empty() {
        "complete"
    } else {
        "partial"
    };
    LinuxMemoryMapDumpResult {
        extractor: "linux_dump_map",
        status,
        pid: task.pid,
        comm: Some(task.comm.clone()),
        start,
        end: Some(end),
        bytes_written: length as u64,
        missing_ranges,
        destination,
        sha256: Some(sha256),
        profile_source: Some(profile_source.to_string()),
        diagnostic: None,
        completed_checks: vec![
            "selected VMA from the exact-profile process memory map".into(),
            "translated captured VMA pages and zero-filled unavailable pages".into(),
            "created a new output file and calculated its SHA-256 digest over the exported bytes".into(),
        ],
        limitations: vec![
            "Unavailable pages are zero-filled and listed in missing_ranges; zero bytes in the dump may represent missing capture data.".into(),
            "VMA bytes are streamed in page-sized chunks; output file size is limited by the host filesystem and available storage.".into(),
            "The output contains the selected mapped bytes and is not a reconstructed executable or proof that the mapping was executed.".into(),
            "Image comparison with Volatility is pending.".into(),
        ],
    }
}

fn map_dump_result(
    pid: u32,
    comm: Option<String>,
    start: u64,
    end: Option<u64>,
    destination: PathBuf,
    profile_source: Option<String>,
    status: &'static str,
    diagnostic: &str,
) -> LinuxMemoryMapDumpResult {
    LinuxMemoryMapDumpResult {
        extractor: "linux_dump_map",
        status,
        pid,
        comm,
        start,
        end,
        bytes_written: 0,
        missing_ranges: Vec::new(),
        destination,
        sha256: None,
        profile_source,
        diagnostic: Some(diagnostic.to_string()),
        completed_checks: Vec::new(),
        limitations: vec![
            "No output file is written unless its address range and process page-table context are valid.".into(),
            "VMA bytes are streamed in page-sized chunks; output file size is limited by the host filesystem and available storage.".into(),
        ],
    }
}

pub(crate) fn scan_linux_memory_regions_for_malfind(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    pid_filter: Option<u32>,
    max_results: usize,
) -> Result<LinuxMemoryRegionResult> {
    scan_linux_memory_regions_inner(
        image,
        tasks,
        pid_filter,
        max_results,
        false,
        false,
        None,
        true,
        None,
        None,
        false,
        false,
    )
}

pub(crate) fn scan_linux_memory_regions_for_elfs(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    pid_filter: Option<u32>,
    max_results: usize,
) -> Result<LinuxMemoryRegionResult> {
    scan_linux_memory_regions_inner(
        image,
        tasks,
        pid_filter,
        max_results,
        true,
        false,
        None,
        false,
        None,
        None,
        false,
        false,
    )
}

pub(crate) fn scan_linux_memory_regions_for_yara(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    pid_filter: Option<u32>,
    scan_vma: &mut dyn FnMut(u32, u32, &str, u64, u64, &[u8]) -> bool,
) -> Result<LinuxMemoryRegionResult> {
    scan_linux_memory_regions_for_yara_filtered(image, tasks, pid_filter, None, scan_vma)
}

pub(crate) fn scan_linux_memory_regions_for_yara_filtered(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    pid_filter: Option<u32>,
    scan_filter: Option<&dyn Fn(u32, u64, u64) -> bool>,
    scan_vma: &mut dyn FnMut(u32, u32, &str, u64, u64, &[u8]) -> bool,
) -> Result<LinuxMemoryRegionResult> {
    let scan_vma = RefCell::new(scan_vma);
    scan_linux_memory_regions_inner(
        image,
        tasks,
        pid_filter,
        100_000,
        false,
        false,
        None,
        false,
        Some(&scan_vma),
        scan_filter,
        false,
        false,
    )
}

fn read_user_range_runs(
    image: &MemoryImage,
    root: u64,
    pointer_width: usize,
    start: u64,
    end: u64,
    known_kernel_mapping: Option<(u64, u64)>,
) -> (Vec<(u64, Vec<u8>)>, usize) {
    const PAGE_BYTES: usize = 4096;
    let Some(length) = end
        .checked_sub(start)
        .and_then(|length| usize::try_from(length).ok())
    else {
        return (Vec::new(), 0);
    };
    let mut runs = Vec::new();
    let mut run_start = None;
    let mut run_bytes = Vec::new();
    let mut unreadable_pages = 0usize;
    let mut offset = 0usize;
    while offset < length {
        let Some(address) = start.checked_add(offset as u64) else {
            unreadable_pages = unreadable_pages.saturating_add(1);
            break;
        };
        let page_remaining = PAGE_BYTES - (address as usize & (PAGE_BYTES - 1));
        let amount = (length - offset).min(page_remaining);
        let page_end = address.checked_add(amount as u64);
        let bytes = page_end.and_then(|page_end| {
            read_user_range(
                image,
                root,
                pointer_width,
                address,
                page_end,
                amount,
                known_kernel_mapping,
            )
        });
        if let Some(bytes) = bytes {
            if run_start.is_none() {
                run_start = Some(address);
            }
            run_bytes.extend_from_slice(&bytes);
        } else {
            unreadable_pages = unreadable_pages.saturating_add(1);
            if let Some(start) = run_start.take() {
                runs.push((start, std::mem::take(&mut run_bytes)));
            }
        }
        offset += amount;
    }
    if let Some(start) = run_start {
        runs.push((start, run_bytes));
    }
    (runs, unreadable_pages)
}

/// Walk VMAs once while collecting both ELF-at-start and loader link-map views.
pub(crate) fn scan_linux_loader_views(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    max_results: usize,
) -> Result<LinuxMemoryRegionResult> {
    scan_linux_memory_regions_inner(
        image,
        tasks,
        None,
        max_results,
        true,
        true,
        None,
        false,
        None,
        None,
        false,
        false,
    )
}

/// Recover dynamic-loader link maps from ELF program headers at Linux VMA
/// starts. This follows the same GOT-to-link_map method as Volatility 3.
pub fn scan_linux_library_list(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    pid_filter: Option<u32>,
    max_results: usize,
) -> Result<LinuxLibraryListResult> {
    let max_results = max_results.clamp(1, 100_000);
    let mut regions = scan_linux_memory_regions_inner(
        image, tasks, pid_filter, 100_000, false, true, None, false, None, None, false, false,
    )?;
    let mut remaining = max_results;
    let mut truncated = false;
    let mut processes = Vec::new();
    for process in regions.processes.drain(..) {
        let mut libraries = Vec::new();
        for library in process.library_maps {
            if remaining == 0 {
                truncated = true;
                break;
            }
            remaining -= 1;
            libraries.push(library);
        }
        processes.push(LinuxLibraryProcessScan {
            pid: process.pid,
            tgid: process.tgid,
            comm: process.comm,
            status: process.status,
            libraries,
            diagnostic: process.diagnostic,
        });
        if remaining == 0 {
            truncated = true;
            break;
        }
    }
    let library_count = processes
        .iter()
        .map(|process| process.libraries.len())
        .sum();
    if truncated {
        regions.status = "incomplete";
    }
    let mut limitations = vec![
        "Loader link maps report runtime linker state; they do not prove every library page is resident or executable.".into(),
        "Only ELF images whose headers and dynamic tables are readable at recovered VMA starts can seed the link-map walk.".into(),
        "The implementation follows Volatility's DT_PLTGOT second-entry method and has not yet been image-compared with Volatility.".into(),
    ];
    if regions.status != "found" {
        limitations.push(format!(
            "The underlying process memory-map scan returned status {}.",
            regions.status
        ));
    }
    if truncated {
        limitations.push(format!(
            "The library result limit {max_results} was reached."
        ));
    }
    let status = if truncated {
        "partial"
    } else if regions.status == "found" && library_count == 0 {
        "not_found"
    } else {
        regions.status
    };
    let mut completed_checks = vec![
        "traversed profile-described Linux process VMAs and user page tables".into(),
        "validated ELF headers, read PT_DYNAMIC entries, and followed unique loader link maps"
            .into(),
    ];
    if library_count == 0 && status == "not_found" {
        completed_checks.push(
            "no nonzero loader link-map entries with readable library names were recovered".into(),
        );
    }
    Ok(LinuxLibraryListResult {
        extractor: "linux_library_list",
        status,
        kernel_release: regions.kernel_release,
        profile_source: regions.profile_source,
        active_list_status: regions.active_list_status,
        active_list_count: regions.active_list_count,
        pid_filter,
        processes,
        library_count,
        result_limit: max_results,
        truncated,
        completed_checks,
        limitations,
    })
}

/// Inspect x86_64 ELF PLT relocations and flag resolved GOT targets that do
/// not land inside any executable VMA of the same process.
pub fn scan_linux_plthook(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    pid_filter: Option<u32>,
    max_results: usize,
) -> Result<LinuxPltHookResult> {
    scan_linux_plthook_internal(image, tasks, pid_filter, max_results, false)
}

fn scan_linux_plthook_internal(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    pid_filter: Option<u32>,
    max_results: usize,
    include_api_hooks: bool,
) -> Result<LinuxPltHookResult> {
    const MAX_RELOCATIONS_PER_IMAGE: usize = 1_000_000;
    const MAX_HOOKS: usize = 100_000;
    const MAX_DYNAMIC_BYTES: usize = 1024 * 1024;
    let max_results = max_results.clamp(1, MAX_HOOKS);
    let maps = scan_linux_memory_regions(image, tasks, pid_filter, 100_000)?;
    let mut output = None;
    let Some(release) = tasks.kernel_release.as_deref() else {
        return Ok(empty_linux_plthook(
            tasks,
            pid_filter,
            max_results,
            "blocked",
            "Linux kernel release is unavailable",
        ));
    };
    let banners = extract_linux_banners(image, 100)?;
    let Some(banner) = banners.banners.first() else {
        return Ok(empty_linux_plthook(
            tasks,
            pid_filter,
            max_results,
            "blocked",
            "Linux kernel banner is unavailable",
        ));
    };
    visit_linux_profiles_with(
        release,
        &banner.banner,
        parse_region_layout,
        |profile, layout| {
            if tasks.profile_source.as_deref() != Some(profile.source.as_str()) {
                return Ok(false);
            }
            let mut processes = Vec::new();
            let mut diagnostics = Vec::new();
            let mut total_checked = 0usize;
            let mut total_hooks = 0usize;
            let mut api_hook_attempts = 0usize;
            let mut truncated = maps.truncated;
            for process in &maps.processes {
                if pid_filter.is_some_and(|pid| pid != process.pid) {
                    continue;
                }
                if processes.len() >= max_results {
                    truncated = true;
                    break;
                }
                let Some(task) = tasks
                    .tasks
                    .iter()
                    .find(|task| task.pid == process.pid && task.pid == task.tgid)
                else {
                    processes.push(LinuxPltHookProcess {
                        pid: process.pid,
                        tgid: process.tgid,
                        comm: process.comm.clone(),
                        status: "incomplete",
                        relocations_checked: 0,
                        hooks: Vec::new(),
                        api_hooks: Vec::new(),
                        api_hooks_truncated: false,
                        api_hooks_incomplete: true,
                        api_hook_diagnostic: Some(
                            "process leader task candidate is unavailable".into(),
                        ),
                        diagnostic: Some("process leader task candidate is unavailable".into()),
                    });
                    continue;
                };
                let Some((root, _la57)) = process_user_page_table(image, tasks, task, &layout)
                else {
                    processes.push(LinuxPltHookProcess {
                        pid: process.pid,
                        tgid: process.tgid,
                        comm: process.comm.clone(),
                        status: "incomplete",
                        relocations_checked: 0,
                        hooks: Vec::new(),
                        api_hooks: Vec::new(),
                        api_hooks_truncated: false,
                        api_hooks_incomplete: true,
                        api_hook_diagnostic: Some(
                            "process page-table root could not be validated".into(),
                        ),
                        diagnostic: Some("process page-table root could not be validated".into()),
                    });
                    continue;
                };
                let executable = process
                    .regions
                    .iter()
                    .filter(|region| region.permissions.contains('x'))
                    .collect::<Vec<_>>();
                let main_elf_paths = process
                    .regions
                    .iter()
                    .filter(|region| {
                        region.elf_header_valid == Some(true)
                            && region
                                .file_path
                                .as_deref()
                                .is_some_and(|path| !path.is_empty())
                    })
                    .filter_map(|region| {
                        let end = region.start.checked_add(18)?;
                        let header = read_user_range(
                            image,
                            root,
                            layout.pointer_width,
                            region.start,
                            end,
                            18,
                            None,
                        )?;
                        let path = region.file_path.as_deref()?;
                        let elf_type = read_u16(&header, 16)?;
                        (elf_type == 2
                            || (elf_type == 3 && elf_path_basename(path) == process.comm))
                            .then(|| path.to_string())
                    })
                    .collect::<HashSet<_>>();
                let mut hooks = Vec::new();
                let mut api_hooks = Vec::new();
                let mut api_hooks_truncated = false;
                let mut api_hooks_incomplete = false;
                let mut api_hook_diagnostic = None;
                let mut relocations_checked = 0usize;
                let mut incomplete = process.status != "complete";
                let mut process_diagnostics = Vec::new();
                let mut dependencies_by_path = HashMap::<String, LinuxElfDependencyInfo>::new();
                let mut observations = Vec::new();
                for module in process.regions.iter().filter(|region| {
                    region.elf_header_valid == Some(true)
                        && region
                            .file_path
                            .as_deref()
                            .is_some_and(|path| !path.is_empty())
                }) {
                    let module_path = module.file_path.as_deref().unwrap_or_default();
                    let Some(header) = module.start.checked_add(0x40).and_then(|end| {
                        read_user_range(
                            image,
                            root,
                            layout.pointer_width,
                            module.start,
                            end,
                            0x40,
                            None,
                        )
                    }) else {
                        incomplete = true;
                        process_diagnostics
                            .push(format!("ELF header at 0x{:x} is unreadable", module.start));
                        continue;
                    };
                    let elf_width = match (header.get(4), header.get(5)) {
                        (Some(1), Some(1)) => 4usize,
                        (Some(2), Some(1)) => 8usize,
                        _ => {
                            incomplete = true;
                            if process_diagnostics.is_empty() {
                                process_diagnostics.push(format!(
                                    "ELF at 0x{:x} has an unsupported class or byte order",
                                    module.start
                                ));
                            }
                            continue;
                        }
                    };
                    let Some(elf_type) = read_u16(&header, 16) else {
                        continue;
                    };
                    let (phoff_offset, phentsize_offset, phnum_offset) = if elf_width == 8 {
                        (32, 54, 56)
                    } else {
                        (28, 42, 44)
                    };
                    let Some(phoff) = read_integer(&header, phoff_offset, elf_width) else {
                        continue;
                    };
                    let Some(phentsize) = read_u16(&header, phentsize_offset).map(usize::from)
                    else {
                        continue;
                    };
                    let Some(phnum) = read_u16(&header, phnum_offset).map(usize::from) else {
                        continue;
                    };
                    let min_phentsize = if elf_width == 8 { 56 } else { 32 };
                    if !matches!(elf_type, 2 | 3)
                        || phentsize < min_phentsize
                        || phnum == 0
                        || phnum > 4096
                    {
                        continue;
                    }
                    let Some(table_start) = module.start.checked_add(phoff) else {
                        continue;
                    };
                    let Some(table_len) = phentsize.checked_mul(phnum) else {
                        continue;
                    };
                    let Some(table_end) = table_start.checked_add(table_len as u64) else {
                        continue;
                    };
                    let Some(headers) = read_user_range(
                        image,
                        root,
                        layout.pointer_width,
                        table_start,
                        table_end,
                        1024 * 1024,
                        None,
                    ) else {
                        incomplete = true;
                        process_diagnostics.push(format!(
                            "ELF program headers at 0x{table_start:x} are unreadable"
                        ));
                        continue;
                    };
                    let min_vaddr = (0..phnum)
                        .filter_map(|index| {
                            let offset = index * phentsize;
                            (read_u32(&headers, offset) == Some(1))
                                .then(|| {
                                    read_integer(
                                        &headers,
                                        offset + if elf_width == 8 { 16 } else { 8 },
                                        elf_width,
                                    )
                                    .map(|value| value & !0xfff)
                                })
                                .flatten()
                        })
                        .min()
                        .unwrap_or(0);
                    let Some(load_bias) = module.start.checked_sub(min_vaddr) else {
                        continue;
                    };
                    let Some((dynamic_vaddr, dynamic_size)) = (0..phnum).find_map(|index| {
                        let offset = index * phentsize;
                        (read_u32(&headers, offset) == Some(2))
                            .then(|| {
                                Some((
                                    read_integer(
                                        &headers,
                                        offset + if elf_width == 8 { 16 } else { 8 },
                                        elf_width,
                                    )?,
                                    read_integer(
                                        &headers,
                                        offset + if elf_width == 8 { 40 } else { 20 },
                                        elf_width,
                                    )?,
                                ))
                            })
                            .flatten()
                    }) else {
                        continue;
                    };
                    let Some(dynamic_address) = load_bias.checked_add(dynamic_vaddr) else {
                        continue;
                    };
                    let Some(dynamic_len) = usize::try_from(dynamic_size)
                        .ok()
                        .filter(|length| *length >= elf_width * 2)
                        .map(|length| {
                            length.min(MAX_DYNAMIC_BYTES) / (elf_width * 2) * (elf_width * 2)
                        })
                    else {
                        continue;
                    };
                    if dynamic_size as u128 > MAX_DYNAMIC_BYTES as u128 {
                        incomplete = true;
                        process_diagnostics.push(format!(
                            "PT_DYNAMIC at 0x{dynamic_address:x} exceeded the 1 MiB scan bound"
                        ));
                    }
                    let Some(dynamic_end) = dynamic_address.checked_add(dynamic_len as u64) else {
                        continue;
                    };
                    let Some(dynamic) = read_user_range(
                        image,
                        root,
                        layout.pointer_width,
                        dynamic_address,
                        dynamic_end,
                        dynamic_len,
                        None,
                    ) else {
                        incomplete = true;
                        process_diagnostics
                            .push(format!("PT_DYNAMIC at 0x{dynamic_address:x} is unreadable"));
                        continue;
                    };
                    let mut tags = HashMap::<u64, u64>::new();
                    let mut needed_offsets = Vec::new();
                    for entry in dynamic.chunks_exact(elf_width * 2) {
                        let Some(tag) = read_integer(entry, 0, elf_width) else {
                            break;
                        };
                        if tag == 0 {
                            break;
                        }
                        if let Some(value) = read_integer(entry, elf_width, elf_width) {
                            if tag == 1 {
                                needed_offsets.push(value);
                            } else {
                                tags.insert(tag, value);
                            }
                        }
                    }
                    let Some(strtab) = tags.get(&5).copied().and_then(|value| {
                        relocate_elf_dynamic_address(value, load_bias, &process.regions)
                    }) else {
                        incomplete = true;
                        process_diagnostics.push(format!(
                            "dynamic string table for {module_path} is unavailable"
                        ));
                        continue;
                    };
                    let mut needed_names = HashSet::new();
                    let mut needed_names_read = 0usize;
                    for offset in &needed_offsets {
                        let Some(address) = strtab.checked_add(*offset) else {
                            continue;
                        };
                        if let Some(name) =
                            read_user_c_string(image, root, layout.pointer_width, address, None)
                        {
                            needed_names_read += 1;
                            needed_names.insert(name);
                        }
                    }
                    if needed_names_read < needed_offsets.len() {
                        incomplete = true;
                        process_diagnostics.push(format!(
                            "one or more DT_NEEDED names for {module_path} are unreadable"
                        ));
                    }
                    let soname = tags.get(&14).and_then(|offset| {
                        let address = strtab.checked_add(*offset)?;
                        read_user_c_string(image, root, layout.pointer_width, address, None)
                    });
                    if tags.contains_key(&14) && soname.is_none() {
                        incomplete = true;
                        process_diagnostics
                            .push(format!("DT_SONAME for {module_path} is unreadable"));
                    }
                    dependencies_by_path.insert(
                        module_path.to_string(),
                        LinuxElfDependencyInfo {
                            soname,
                            needed: needed_names,
                        },
                    );
                    let Some(reloc_address) = tags.get(&23).copied() else {
                        continue;
                    }; // DT_JMPREL
                    let Some(reloc_size) = tags
                        .get(&2)
                        .copied()
                        .and_then(|size| usize::try_from(size).ok())
                    else {
                        continue;
                    }; // DT_PLTRELSZ
                    let Some(reloc_kind) = tags.get(&20).copied() else {
                        continue;
                    }; // DT_PLTREL
                    let entry_size = match (elf_width, reloc_kind) {
                        (8, 7) => 24usize,  // ELF64 RELA
                        (8, 17) => 16usize, // ELF64 REL
                        (4, 7) => 12usize,  // ELF32 RELA
                        (4, 17) => 8usize,  // ELF32 REL
                        _ => continue,
                    };
                    let byte_limit_count = MAX_DYNAMIC_BYTES / entry_size;
                    let count = (reloc_size / entry_size)
                        .min(MAX_RELOCATIONS_PER_IMAGE)
                        .min(byte_limit_count);
                    if reloc_size / entry_size > count {
                        incomplete = true;
                        process_diagnostics.push(format!(
                            "{} PLT relocation entries exceeded the per-image scan bound",
                            module_path
                        ));
                    }
                    let Some(reloc_runtime) =
                        relocate_elf_dynamic_address(reloc_address, load_bias, &process.regions)
                    else {
                        continue;
                    };
                    let Some(reloc_len) = count.checked_mul(entry_size) else {
                        continue;
                    };
                    let Some(reloc_end) = reloc_runtime.checked_add(reloc_len as u64) else {
                        continue;
                    };
                    let Some(relocs) = read_user_range(
                        image,
                        root,
                        layout.pointer_width,
                        reloc_runtime,
                        reloc_end,
                        MAX_DYNAMIC_BYTES,
                        None,
                    ) else {
                        incomplete = true;
                        process_diagnostics.push(format!(
                            "PLT relocation table for {module_path} is unreadable"
                        ));
                        continue;
                    };
                    let Some(symtab) = tags.get(&6).copied().and_then(|value| {
                        relocate_elf_dynamic_address(value, load_bias, &process.regions)
                    }) else {
                        continue;
                    };
                    let Some(syment) = tags
                        .get(&11)
                        .copied()
                        .and_then(|value| usize::try_from(value).ok())
                        .filter(|size| {
                            *size >= if elf_width == 8 { 24 } else { 16 } && *size <= 256
                        })
                    else {
                        continue;
                    };
                    let mut string_cache = HashMap::<u32, String>::new();
                    for reloc in relocs.chunks_exact(entry_size) {
                        let Some(slot_offset) = read_integer(reloc, 0, elf_width) else {
                            continue;
                        };
                        let Some(info) = read_integer(reloc, elf_width, elf_width) else {
                            continue;
                        };
                        let (symbol_index, relocation_type) = if elf_width == 8 {
                            ((info >> 32) as u32, info as u32)
                        } else {
                            ((info >> 8) as u32, (info & 0xff) as u32)
                        };
                        if relocation_type != 7 {
                            continue;
                        } // R_X86_64_JUMP_SLOT or R_386_JMP_SLOT
                        let Some(slot) = load_bias.checked_add(slot_offset) else {
                            continue;
                        };
                        let Some(slot_end) = slot.checked_add(elf_width as u64) else {
                            continue;
                        };
                        let Some(pointer_bytes) = read_user_range(
                            image,
                            root,
                            layout.pointer_width,
                            slot,
                            slot_end,
                            elf_width,
                            None,
                        ) else {
                            incomplete = true;
                            if process_diagnostics.is_empty() {
                                process_diagnostics.push(format!(
                                    "PLT relocation target at 0x{slot:x} is unreadable"
                                ));
                            }
                            continue;
                        };
                        let Some(target) = read_integer(&pointer_bytes, 0, elf_width) else {
                            continue;
                        };
                        if target == 0 {
                            // An unresolved slot is not evidence of a hook.
                            continue;
                        }
                        let Some(symbol_offset) = usize::try_from(symbol_index)
                            .ok()
                            .and_then(|index| index.checked_mul(syment))
                        else {
                            continue;
                        };
                        let Some(symbol_address) = symtab.checked_add(symbol_offset as u64) else {
                            continue;
                        };
                        let Some(symbol_end) = symbol_address.checked_add(syment as u64) else {
                            continue;
                        };
                        let Some(symbol_bytes) = read_user_range(
                            image,
                            root,
                            layout.pointer_width,
                            symbol_address,
                            symbol_end,
                            256,
                            None,
                        ) else {
                            incomplete = true;
                            if process_diagnostics.is_empty() {
                                process_diagnostics.push(format!(
                                "symbol table entry for PLT relocation at 0x{slot:x} is unreadable"
                            ));
                            }
                            continue;
                        };
                        let Some(name_offset) = read_u32(&symbol_bytes, 0) else {
                            continue;
                        };
                        let symbol = string_cache
                            .entry(name_offset)
                            .or_insert_with(|| {
                                let Some(name_start) = strtab.checked_add(u64::from(name_offset))
                                else {
                                    return String::new();
                                };
                                read_user_c_string(
                                    image,
                                    root,
                                    layout.pointer_width,
                                    name_start,
                                    None,
                                )
                                .unwrap_or_default()
                            })
                            .clone();
                        if name_offset == 0 || symbol.is_empty() {
                            continue;
                        }
                        relocations_checked += 1;
                        total_checked += 1;
                        observations.push(LinuxPltObservation {
                            pid: process.pid,
                            tgid: process.tgid,
                            comm: process.comm.clone(),
                            module_path: module_path.to_string(),
                            symbol,
                            relocation_address: slot,
                            target_address: target,
                            bitness: if elf_width == 4 { 32 } else { 64 },
                        });
                    }
                    if truncated {
                        break;
                    }
                }
                if !process_diagnostics.is_empty() {
                    diagnostics.extend(
                        process_diagnostics
                            .iter()
                            .map(|message| format!("PID {}: {message}", process.pid)),
                    );
                }
                let mut modules_by_alias = HashMap::<String, Vec<String>>::new();
                for (path, info) in &dependencies_by_path {
                    for alias in elf_module_aliases(path, info) {
                        modules_by_alias
                            .entry(alias)
                            .or_default()
                            .push(path.clone());
                    }
                }
                for observation in observations {
                    if include_api_hooks {
                        if api_hook_attempts >= MAX_API_HOOK_ATTEMPTS {
                            api_hooks_truncated = true;
                            continue;
                        }
                        api_hook_attempts += 1;
                    }
                    let source_info = dependencies_by_path.get(&observation.module_path);
                    let mut allowed = HashSet::from([observation.module_path.clone()]);
                    allowed.insert(elf_path_basename(&observation.module_path).to_string());
                    if let Some(info) = source_info {
                        if let Some(soname) = info.soname.as_ref() {
                            allowed.insert(soname.clone());
                        }
                    }
                    for main_path in &main_elf_paths {
                        allowed.insert(main_path.clone());
                        allowed.insert(elf_path_basename(main_path).to_string());
                        if let Some(info) = dependencies_by_path.get(main_path) {
                            if let Some(soname) = info.soname.as_ref() {
                                allowed.insert(soname.clone());
                            }
                        }
                    }
                    let mut pending = source_info
                        .map(|info| info.needed.iter().cloned().collect::<Vec<_>>())
                        .unwrap_or_default();
                    let mut expanded = HashSet::new();
                    while let Some(dependency) = pending.pop() {
                        if !expanded.insert(dependency.clone()) {
                            continue;
                        }
                        allowed.insert(dependency.clone());
                        for dependency_path in
                            modules_by_alias.get(&dependency).into_iter().flatten()
                        {
                            allowed.insert(dependency_path.clone());
                            let dependency_info = &dependencies_by_path[dependency_path];
                            for alias in elf_module_aliases(dependency_path, dependency_info) {
                                allowed.insert(alias);
                            }
                            pending.extend(dependency_info.needed.iter().cloned());
                        }
                    }
                    let target_vma = process.regions.iter().find(|region| {
                        observation.target_address >= region.start
                            && observation.target_address < region.end
                    });
                    if include_api_hooks {
                        let target_bytes = read_user_range(
                            image,
                            root,
                            layout.pointer_width,
                            observation.target_address,
                            observation.target_address.saturating_add(24),
                            24,
                            None,
                        );
                        let target_unreadable = target_bytes.is_none();
                        if let Some(bytes) = target_bytes
                            && let Some((hook_type, hook_address)) = detect_user_api_redirect(
                                &bytes,
                                observation.target_address,
                                observation.bitness,
                            )
                        {
                            let hook_vma = target_vma
                                .map(|region| describe_user_mapping(region))
                                .unwrap_or_else(|| "<Unknown mapping>".into());
                            let hook_region = process.regions.iter().find(|region| {
                                hook_address >= region.start && hook_address < region.end
                            });
                            let hook_library = hook_region
                                .map(|region| describe_user_mapping(region))
                                .unwrap_or_else(|| "<Unknown mapping>".into());
                            let same_mapping =
                                target_vma
                                    .zip(hook_region)
                                    .is_some_and(|(source, destination)| {
                                        source.start == destination.start
                                    });
                            if !same_mapping {
                                if api_hooks.len() < max_results {
                                    api_hooks.push(LinuxApiHook {
                                        pid: observation.pid,
                                        comm: observation.comm.clone(),
                                        hook_vma,
                                        symbol: observation.symbol.clone(),
                                        hooked_address: observation.target_address,
                                        hook_type,
                                        hook_address,
                                        hook_library,
                                    });
                                } else {
                                    api_hooks_truncated = true;
                                }
                            }
                        }
                        if target_unreadable {
                            api_hooks_incomplete = true;
                            api_hook_diagnostic.get_or_insert_with(|| {
                                "one or more resolved PLT target prologues were unreadable".into()
                            });
                        }
                    }
                    let target_executable = executable.iter().any(|region| {
                        observation.target_address >= region.start
                            && observation.target_address < region.end
                    });
                    let target_path = target_vma.and_then(|region| region.file_path.as_deref());
                    let target_info = target_path.and_then(|path| dependencies_by_path.get(path));
                    let target_expected = target_executable
                        && target_path.is_some_and(|path| {
                            allowed.contains(path)
                                || allowed.contains(elf_path_basename(path))
                                || target_info
                                    .and_then(|info| info.soname.as_deref())
                                    .is_some_and(|soname| allowed.contains(soname))
                        });
                    if !target_expected {
                        total_hooks += 1;
                        if total_hooks > max_results {
                            truncated = true;
                            break;
                        }
                        hooks.push(LinuxPltHook {
                            pid: observation.pid,
                            tgid: observation.tgid,
                            comm: observation.comm,
                            module_path: observation.module_path,
                            symbol: observation.symbol,
                            relocation_address: observation.relocation_address,
                            target_address: Some(observation.target_address),
                            target_module: target_path.map(str::to_string),
                            status: if !target_executable {
                                "target_outside_executable_mappings"
                            } else {
                                "target_not_in_declared_dependency_closure"
                            },
                        });
                    }
                }
                processes.push(LinuxPltHookProcess {
                    pid: process.pid,
                    tgid: process.tgid,
                    comm: process.comm.clone(),
                    status: if incomplete {
                        "incomplete"
                    } else if hooks.is_empty() {
                        "not_found"
                    } else {
                        "found"
                    },
                    relocations_checked,
                    hooks,
                    api_hooks,
                    api_hooks_truncated,
                    api_hooks_incomplete,
                    api_hook_diagnostic,
                    diagnostic: (!process_diagnostics.is_empty())
                        .then(|| process_diagnostics.join("; ")),
                });
                if truncated {
                    break;
                }
            }
            let status = if truncated
                || maps.status != "found"
                || processes
                    .iter()
                    .any(|process| process.status == "incomplete")
            {
                "incomplete"
            } else if total_hooks > 0 {
                "found"
            } else if total_checked > 0 {
                "not_found_after_completed_checks"
            } else {
                "incomplete"
            };
            if total_checked == 0 {
                diagnostics.push("no x86_64 PLT jump-slot relocation could be checked".into());
            }
            output = Some(LinuxPltHookResult {
            extractor: "linux_plthook",
            status,
            kernel_release: maps.kernel_release.clone(),
            profile_source: maps.profile_source.clone(),
            pid_filter,
            process_count: processes.len(),
            relocations_checked: total_checked,
            hook_count: total_hooks.min(max_results),
            processes,
            result_limit: max_results,
            truncated,
            diagnostics,
            limitations: vec![
                "Supports little-endian ELF32/ELF64 R_386_JMP_SLOT/R_X86_64_JUMP_SLOT relocations only; other architectures and relocation formats are not checked.".into(),
                "Targets outside the same ELF, main executable, and loaded transitive DT_NEEDED closure are review leads; unresolved dependency names, incomplete maps, IFUNC resolution, JIT code, and legitimate trampolines can affect the result.".into(),
                "Image comparison with Volatility remains pending.".into(),
            ],
        });
            Ok(true)
        },
    )?;
    Ok(output.unwrap_or_else(|| {
        empty_linux_plthook(
            tasks,
            pid_filter,
            max_results,
            "blocked",
            "no matching Linux profile was available",
        )
    }))
}

pub fn scan_linux_apihooks(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    pid_filter: Option<u32>,
    max_results: usize,
) -> Result<LinuxApiHooksResult> {
    const MAX_HOOKS: usize = 100_000;
    let max_results = max_results.clamp(1, MAX_HOOKS);
    let mut plthook = scan_linux_plthook_internal(image, tasks, pid_filter, max_results, true)?;
    let observed_hook_count = plthook
        .processes
        .iter()
        .map(|process| process.api_hooks.len())
        .sum::<usize>();
    let mut remaining = max_results;
    for process in &mut plthook.processes {
        if process.api_hooks.len() > remaining {
            process.api_hooks.truncate(remaining);
            process.api_hooks_truncated = true;
        }
        remaining = remaining.saturating_sub(process.api_hooks.len());
    }
    let hook_count = observed_hook_count.min(max_results);
    let api_incomplete = plthook
        .processes
        .iter()
        .any(|process| process.api_hooks_incomplete);
    for process in &plthook.processes {
        if let Some(diagnostic) = &process.api_hook_diagnostic {
            plthook
                .diagnostics
                .push(format!("PID {}: {diagnostic}", process.pid));
        }
    }
    let truncated = plthook.truncated
        || observed_hook_count > max_results
        || plthook
            .processes
            .iter()
            .any(|process| process.api_hooks_truncated);
    let status = if matches!(plthook.status, "blocked" | "unsupported") {
        plthook.status
    } else if plthook.status == "incomplete" || api_incomplete || truncated {
        "incomplete"
    } else if hook_count > 0 {
        "found"
    } else if plthook.relocations_checked > 0 {
        "not_found_after_completed_checks"
    } else {
        "incomplete"
    };
    Ok(LinuxApiHooksResult {
        extractor: "linux_apihooks",
        status,
        kernel_release: plthook.kernel_release,
        profile_source: plthook.profile_source,
        pid_filter,
        process_count: plthook.process_count,
        relocation_targets_checked: plthook.relocations_checked,
        hook_count,
        processes: plthook.processes,
        result_limit: max_results,
        truncated,
        diagnostics: plthook.diagnostics,
        completed_checks: vec![
            format!(
                "inspected {} resolved x86/x86_64 PLT targets",
                plthook.relocations_checked
            ),
            "decoded up to four instructions from each readable target entry and compared branch destinations with process mappings".into(),
        ],
        limitations: vec![
            "Checks x86_64 and x86 PLT jump-slot targets for direct JMP/CALL, MOV-immediate/JMP, and PUSH/RET redirects into a different process mapping. Other instruction forms and symbol sources are not covered.".into(),
            "PLT target resolution depends on exact-profile process mappings and readable user pages; missing dynamic metadata or mappings can leave coverage incomplete.".into(),
            "Image comparison with Volatility remains pending.".into(),
        ],
    })
}

fn detect_user_api_redirect(bytes: &[u8], address: u64, bitness: u32) -> Option<(String, u64)> {
    let mut decoder = Decoder::with_ip(bitness, bytes, address, DecoderOptions::NONE);
    let mut previous: Option<Instruction> = None;
    let mut decoded = 0usize;
    while decoder.can_decode() && decoded < 4 {
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            break;
        }
        decoded += 1;
        let near = matches!(
            instruction.op0_kind(),
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
        );
        if instruction.flow_control() == FlowControl::UnconditionalBranch && near {
            return Some(("JMP".into(), instruction.near_branch_target()));
        }
        if instruction.flow_control() == FlowControl::Call && near {
            return Some(("CALL".into(), instruction.near_branch_target()));
        }
        if instruction.mnemonic() == Mnemonic::Jmp
            && instruction.op0_kind() == OpKind::Register
            && let Some(previous_instruction) = previous
            && previous_instruction.mnemonic() == Mnemonic::Mov
            && previous_instruction.op0_kind() == OpKind::Register
            && previous_instruction.op_register(0) == instruction.op_register(0)
            && is_immediate_operand(previous_instruction.op1_kind())
        {
            return Some(("MOV/JMP".into(), previous_instruction.immediate(1)));
        }
        if instruction.mnemonic() == Mnemonic::Ret
            && let Some(previous_instruction) = previous
            && previous_instruction.mnemonic() == Mnemonic::Push
            && is_immediate_operand(previous_instruction.op0_kind())
        {
            return Some(("PUSH/RET".into(), previous_instruction.immediate(0)));
        }
        previous = Some(instruction);
    }
    None
}

fn is_immediate_operand(kind: OpKind) -> bool {
    matches!(
        kind,
        OpKind::Immediate8
            | OpKind::Immediate8_2nd
            | OpKind::Immediate16
            | OpKind::Immediate32
            | OpKind::Immediate64
            | OpKind::Immediate8to16
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate32to64
    )
}

fn describe_user_mapping(region: &LinuxMemoryRegion) -> String {
    region
        .file_path
        .clone()
        .filter(|path| !path.is_empty())
        .unwrap_or_else(|| {
            format!(
                "[{:x}-{:x},{}]",
                region.start, region.end, region.permissions
            )
        })
}

fn empty_linux_plthook(
    tasks: &LinuxProcessResult,
    pid_filter: Option<u32>,
    max_results: usize,
    status: &'static str,
    diagnostic: &str,
) -> LinuxPltHookResult {
    LinuxPltHookResult {
        extractor: "linux_plthook",
        status,
        kernel_release: tasks.kernel_release.clone(),
        profile_source: tasks.profile_source.clone(),
        pid_filter,
        process_count: 0,
        relocations_checked: 0,
        hook_count: 0,
        processes: Vec::new(),
        result_limit: max_results,
        truncated: false,
        diagnostics: vec![diagnostic.into()],
        limitations: vec!["Supports little-endian ELF32/ELF64 PLT jump-slot relocations and transitive DT_NEEDED/SONAME matching; image comparison is pending.".into()],
    }
}

struct ElfReconstructionReport {
    destination: PathBuf,
    bytes_written: u64,
    sha256: Option<String>,
    segments: Vec<LinuxLibraryDumpSegment>,
    missing_ranges: Vec<(u64, u64)>,
    status: &'static str,
    diagnostic: Option<String>,
}

fn read_process_mm_start_code(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    task: &LinuxTask,
    layout: &RegionLayout,
) -> Option<u64> {
    let direct_map = infer_direct_map_base(&tasks.tasks)?;
    let task_physical = task
        .physical_address
        .or_else(|| task.kernel_virtual_address?.checked_sub(direct_map))?;
    let mm_end = layout.task_mm.checked_add(layout.pointer_width)?;
    let task_bytes = image.read_page_frame_range(task_physical, mm_end).ok()?;
    let mm = read_pointer(&task_bytes, layout.task_mm, layout.pointer_width)
        .filter(|pointer| *pointer != 0)?;
    let mm_physical = mm.checked_sub(direct_map)?;
    let mm_bytes = image
        .read_page_frame_range(mm_physical, layout.mm_size)
        .ok()?;
    let offset = layout.mm_start_code?;
    read_integer(&mm_bytes, offset, layout.pointer_width)
}

fn reconstruct_elf_with_profile(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    task: &LinuxTask,
    layout: &RegionLayout,
    profile_source: &str,
    elf_address: u64,
    max_bytes: u64,
    destination: PathBuf,
) -> ElfReconstructionReport {
    let fail = |diagnostic: String| ElfReconstructionReport {
        destination: destination.clone(),
        bytes_written: 0,
        sha256: None,
        segments: Vec::new(),
        missing_ranges: Vec::new(),
        status: "incomplete",
        diagnostic: Some(diagnostic),
    };
    let Some(direct_map) = infer_direct_map_base(&tasks.tasks) else {
        return fail("kernel direct-map base could not be inferred".into());
    };
    let Some(task_physical) = task
        .physical_address
        .or_else(|| task.kernel_virtual_address?.checked_sub(direct_map))
    else {
        return fail("process task_struct physical address is unavailable".into());
    };
    let Some(mm_field_end) = layout.task_mm.checked_add(layout.pointer_width) else {
        return fail("task_struct.mm field offset overflows".into());
    };
    let Ok(task_bytes) = image.read_page_frame_range(task_physical, mm_field_end) else {
        return fail("process task_struct.mm bytes are unavailable".into());
    };
    let Some(mm) = read_pointer(&task_bytes, layout.task_mm, layout.pointer_width)
        .filter(|pointer| *pointer != 0)
    else {
        return fail("process mm_struct pointer is unavailable".into());
    };
    let Some(mm_physical) = mm.checked_sub(direct_map) else {
        return fail("mm_struct pointer is outside the inferred direct map".into());
    };
    let Ok(mm_bytes) = image.read_page_frame_range(mm_physical, layout.mm_size) else {
        return fail("mm_struct bytes are unavailable".into());
    };
    let Some(pgd_offset) = layout.mm_pgd else {
        return fail("profile does not describe mm_struct.pgd".into());
    };
    let Some(pgd) =
        read_pointer(&mm_bytes, pgd_offset, layout.pointer_width).filter(|pointer| *pointer != 0)
    else {
        return fail("process page-table root is unavailable".into());
    };
    let Some(root) = pgd.checked_sub(direct_map) else {
        return fail("process page-table root is outside the inferred direct map".into());
    };
    let known_kernel_mapping = task.kernel_virtual_address.zip(Some(task_physical));
    let Some(ident_end) = elf_address.checked_add(16) else {
        return fail("ELF identification range overflows".into());
    };
    let Some(ident) = read_user_range(
        image,
        root,
        layout.pointer_width,
        elf_address,
        ident_end,
        16,
        known_kernel_mapping,
    ) else {
        return fail("ELF identification bytes are unavailable".into());
    };
    if ident.get(..4) != Some(b"\x7fELF") || ident.get(5) != Some(&1) {
        return fail("only little-endian ELF images can be reconstructed".into());
    }
    let is_64 = match ident.get(4) {
        Some(1) => false,
        Some(2) => true,
        _ => return fail("ELF class is unsupported".into()),
    };
    let header_size = if is_64 { 64usize } else { 52usize };
    let Some(header_end) = elf_address.checked_add(header_size as u64) else {
        return fail("ELF header range overflows".into());
    };
    let Some(header) = read_user_range(
        image,
        root,
        layout.pointer_width,
        elf_address,
        header_end,
        header_size,
        known_kernel_mapping,
    ) else {
        return fail("ELF header bytes are unavailable".into());
    };
    let Some(elf_type) = read_u16(&header, 16) else {
        return fail("ELF type is unavailable".into());
    };
    if !matches!(elf_type, 2 | 3) {
        return fail(format!(
            "ELF type {elf_type} is not a loaded executable or shared object"
        ));
    }
    let (phoff, phentsize, phnum) = if is_64 {
        (
            read_u64(&header, 32),
            read_u16(&header, 54).map(usize::from),
            read_u16(&header, 56).map(usize::from),
        )
    } else {
        (
            read_u32(&header, 28).map(u64::from),
            read_u16(&header, 42).map(usize::from),
            read_u16(&header, 44).map(usize::from),
        )
    };
    let (Some(phoff), Some(phentsize), Some(phnum)) = (phoff, phentsize, phnum) else {
        return fail("ELF program-header metadata is unavailable".into());
    };
    let minimum_phentsize = if is_64 { 56 } else { 32 };
    if phnum == 0 || phnum > 4096 || phentsize < minimum_phentsize {
        return fail("ELF program-header count or size is outside supported bounds".into());
    }
    let Some(ph_address) = elf_address.checked_add(phoff) else {
        return fail("ELF program-header address overflows".into());
    };
    let Some(ph_length) = phentsize.checked_mul(phnum) else {
        return fail("ELF program-header table size overflows".into());
    };
    let Some(ph_end) = ph_address.checked_add(ph_length as u64) else {
        return fail("ELF program-header table end overflows".into());
    };
    let Some(phdrs) = read_user_range(
        image,
        root,
        layout.pointer_width,
        ph_address,
        ph_end,
        ph_length,
        known_kernel_mapping,
    ) else {
        return fail("ELF program-header table is unavailable".into());
    };
    let mut raw_segments = Vec::new();
    for index in 0..phnum {
        let offset = index * phentsize;
        if read_u32(&phdrs, offset) != Some(1) {
            continue;
        }
        let (vaddr, memsz) = if is_64 {
            (read_u64(&phdrs, offset + 16), read_u64(&phdrs, offset + 40))
        } else {
            (
                read_u32(&phdrs, offset + 8).map(u64::from),
                read_u32(&phdrs, offset + 20).map(u64::from),
            )
        };
        let (Some(vaddr), Some(memsz)) = (vaddr, memsz) else {
            continue;
        };
        if memsz == 0 {
            continue;
        }
        let Some(segment_end) = vaddr.checked_add(memsz) else {
            return fail("ELF PT_LOAD address range overflows".into());
        };
        let start = vaddr & !0xfff;
        let Some(end_unaligned) = segment_end.checked_add(0xfff) else {
            return fail("ELF PT_LOAD page range overflows".into());
        };
        let end = end_unaligned & !0xfff;
        raw_segments.push((start, end));
    }
    if raw_segments.is_empty() {
        return fail("ELF has no non-empty PT_LOAD segments".into());
    }
    raw_segments.sort_unstable();
    let min_vaddr = raw_segments[0].0;
    let Some(load_bias) = elf_address.checked_sub(min_vaddr) else {
        return fail("ELF runtime load bias could not be derived from its header mapping".into());
    };
    let mut segments = Vec::new();
    let mut total = 0u64;
    for (start, end) in raw_segments {
        let Some(runtime_start) = start.checked_add(load_bias) else {
            return fail("PT_LOAD runtime address overflows".into());
        };
        let Some(runtime_end) = end.checked_add(load_bias) else {
            return fail("PT_LOAD runtime end overflows".into());
        };
        let length = runtime_end - runtime_start;
        if length > 100_000_000 || total.saturating_add(length) > max_bytes {
            return fail("PT_LOAD image exceeds the bounded reconstruction size".into());
        }
        total += length;
        segments.push(LinuxLibraryDumpSegment {
            start: runtime_start,
            end: runtime_end,
            bytes_written: length,
        });
    }
    let mut output = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&destination)
    {
        Ok(file) => file,
        Err(error) => return fail(format!("could not create destination file: {error}")),
    };
    let mut hasher = Sha256::new();
    let mut missing_ranges: Vec<(u64, u64)> = Vec::new();
    for segment in &segments {
        let mut address = segment.start;
        while address < segment.end {
            let chunk_end = address.saturating_add(4096).min(segment.end);
            let length = (chunk_end - address) as usize;
            let data = read_user_range(
                image,
                root,
                layout.pointer_width,
                address,
                chunk_end,
                length,
                known_kernel_mapping,
            );
            if let Some(bytes) = data {
                if let Err(error) = output.write_all(&bytes) {
                    let _ = std::fs::remove_file(&destination);
                    return fail(format!("could not write reconstructed ELF: {error}"));
                }
                hasher.update(&bytes);
            } else {
                let zeros = vec![0u8; length];
                if let Err(error) = output.write_all(&zeros) {
                    let _ = std::fs::remove_file(&destination);
                    return fail(format!(
                        "could not write zero-filled PT_LOAD bytes: {error}"
                    ));
                }
                hasher.update(&zeros);
                if let Some(last) = missing_ranges.last_mut().filter(|(_, end)| *end == address) {
                    last.1 = chunk_end;
                } else {
                    missing_ranges.push((address, chunk_end));
                }
            }
            address = chunk_end;
        }
    }
    if let Err(error) = output.flush() {
        let _ = std::fs::remove_file(&destination);
        return fail(format!("could not flush reconstructed ELF: {error}"));
    }
    let status = if missing_ranges.is_empty() {
        "complete"
    } else {
        "incomplete"
    };
    let diagnostic = (!missing_ranges.is_empty()).then(|| format!("{} PT_LOAD memory range(s) were unreadable and zero-filled (profile: {profile_source})", missing_ranges.len()));
    ElfReconstructionReport {
        destination,
        bytes_written: total,
        sha256: Some(format!("{:x}", hasher.finalize())),
        segments,
        missing_ranges,
        status,
        diagnostic,
    }
}

/// Rebuild each loaded ELF image from its process PT_LOAD mappings.
pub fn scan_linux_librarydump(
    image: &MemoryImage,
    output_directory: impl AsRef<Path>,
    pid_filter: Option<u32>,
    max_results: usize,
) -> Result<LinuxLibraryDumpResult> {
    scan_linux_elfdump(
        image,
        output_directory,
        pid_filter,
        None,
        max_results,
        false,
    )
}

/// Rebuild each active process executable using `mm_struct.start_code`.
pub fn scan_linux_procdump(
    image: &MemoryImage,
    output_directory: impl AsRef<Path>,
    pid_filter: Option<u32>,
    max_results: usize,
) -> Result<LinuxLibraryDumpResult> {
    scan_linux_elfdump(image, output_directory, pid_filter, None, max_results, true)
}

/// Rebuild selected active process executables in one bounded scan.
pub fn scan_linux_procdump_for_pids(
    image: &MemoryImage,
    output_directory: impl AsRef<Path>,
    pids: &[u32],
    max_results: usize,
) -> Result<LinuxLibraryDumpResult> {
    scan_linux_elfdump(image, output_directory, None, Some(pids), max_results, true)
}

fn scan_linux_elfdump(
    image: &MemoryImage,
    output_directory: impl AsRef<Path>,
    pid_filter: Option<u32>,
    pid_filters: Option<&[u32]>,
    max_results: usize,
    main_executable_only: bool,
) -> Result<LinuxLibraryDumpResult> {
    let output_directory = output_directory.as_ref();
    let max_results = max_results.clamp(1, 100_000);
    if !output_directory.is_dir() {
        anyhow::bail!(
            "output directory does not exist or is not a directory: {}",
            output_directory.display()
        );
    }
    let tasks = scan_linux_processes(image, 100_000)?;
    let maps = scan_linux_memory_regions_inner(
        image, &tasks, pid_filter, 100_000, true, false, None, false, None, None, false, false,
    )?;
    let Some(release) = tasks.kernel_release.as_deref() else {
        let mut empty = librarydump_empty(
            &tasks,
            &maps,
            pid_filter,
            max_results,
            "blocked",
            "Linux kernel release is unavailable",
        );
        if main_executable_only {
            empty.extractor = "linux_procdump";
        }
        return Ok(empty);
    };
    let banners = extract_linux_banners(image, 100)?;
    let Some(banner) = banners.banners.first() else {
        let mut empty = librarydump_empty(
            &tasks,
            &maps,
            pid_filter,
            max_results,
            "blocked",
            "Linux kernel banner is unavailable",
        );
        if main_executable_only {
            empty.extractor = "linux_procdump";
        }
        return Ok(empty);
    };
    let mut files = Vec::new();
    let mut diagnostics = maps
        .processes
        .iter()
        .filter_map(|process| {
            process
                .diagnostic
                .as_ref()
                .map(|message| format!("PID {}: {message}", process.pid))
        })
        .collect::<Vec<_>>();
    if maps.status == "incomplete" {
        diagnostics.push("Underlying process VMA enumeration was incomplete.".into());
    }
    let mut bytes_written = 0u64;
    let mut truncated = maps.truncated;
    let mut matched_profile = false;
    visit_linux_profiles_with(
        release,
        &banner.banner,
        parse_region_layout,
        |profile, layout| {
            if tasks.profile_source.as_deref() != Some(profile.source.as_str()) {
                return Ok(false);
            }
            matched_profile = true;
            'processes: for process in &maps.processes {
                if pid_filters.is_some_and(|filters| !filters.contains(&process.pid)) {
                    continue;
                }
                let Some(task) = tasks
                    .tasks
                    .iter()
                    .find(|task| task.pid == process.pid && task.pid == task.tgid)
                else {
                    diagnostics.push(format!(
                        "PID {} has no matching task for ELF VMA export",
                        process.pid
                    ));
                    continue;
                };
                let main_start = if main_executable_only {
                    let value = read_process_mm_start_code(image, &tasks, task, &layout);
                    if value.is_none() {
                        diagnostics.push(format!(
                            "PID {} mm_struct.start_code could not be recovered",
                            task.pid
                        ));
                        continue;
                    }
                    value
                } else {
                    None
                };
                let main_path = main_start.and_then(|start| {
                    process
                        .regions
                        .iter()
                        .find(|region| region.start <= start && start < region.end)
                        .and_then(|region| region.file_path.as_deref())
                });
                let selected_regions = process
                    .regions
                    .iter()
                    .filter(|region| {
                        region.elf_header_valid == Some(true)
                            && (!main_executable_only
                                || main_path.map_or_else(
                                    || main_start == Some(region.start),
                                    |path| region.file_path.as_deref() == Some(path),
                                ))
                    })
                    .collect::<Vec<_>>();
                let selected_regions = if main_executable_only {
                    selected_regions.into_iter().take(1).collect::<Vec<_>>()
                } else {
                    selected_regions
                };
                if main_executable_only && selected_regions.is_empty() {
                    diagnostics.push(format!(
                        "PID {} start_code VMA is absent or does not contain a valid ELF header",
                        task.pid
                    ));
                    continue;
                }
                for region in selected_regions {
                    if files.len() >= max_results {
                        truncated = true;
                        break 'processes;
                    }
                    if bytes_written >= MAX_LIBRARY_DUMP_TOTAL_BYTES {
                        truncated = true;
                        break 'processes;
                    }
                    let destination = output_directory.join(format!(
                        "{}_{}_0x{:x}.elf.bin",
                        if main_executable_only {
                            "process"
                        } else {
                            "library"
                        },
                        task.pid,
                        region.start
                    ));
                    let report = reconstruct_elf_with_profile(
                        image,
                        &tasks,
                        task,
                        &layout,
                        &profile.source,
                        region.start,
                        MAX_LIBRARY_DUMP_TOTAL_BYTES.saturating_sub(bytes_written),
                        destination,
                    );
                    bytes_written = bytes_written.saturating_add(report.bytes_written);
                    if let Some(message) = report.diagnostic.as_ref() {
                        diagnostics.push(format!(
                            "PID {} VMA 0x{:x}: {message}",
                            task.pid, region.start
                        ));
                    }
                    files.push(LinuxLibraryDumpFile {
                        pid: task.pid,
                        comm: task.comm.clone(),
                        start: region.start,
                        end: region.end,
                        mapped_path: region.file_path.clone(),
                        destination: report.destination,
                        bytes_written: report.bytes_written,
                        sha256: report.sha256,
                        segments: report.segments,
                        missing_ranges: report.missing_ranges,
                        status: report.status,
                        diagnostic: report.diagnostic,
                    });
                }
            }
            Ok(true)
        },
    )?;
    if !matched_profile {
        diagnostics
            .push("No compatible exact-release profile matched the process memory map.".into());
    }
    let file_count = files
        .iter()
        .filter(|file| file.status == "complete")
        .count();
    let status = if truncated
        || !diagnostics.is_empty()
        || files.iter().any(|file| file.status != "complete")
    {
        "incomplete"
    } else if file_count == 0 {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    Ok(LinuxLibraryDumpResult {
        extractor: if main_executable_only {
            "linux_procdump"
        } else {
            "linux_librarydump"
        },
        status,
        kernel_release: maps.kernel_release,
        profile_source: maps.profile_source,
        pid_filter,
        files,
        file_count,
        bytes_written,
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks: vec![
            if main_executable_only {
                "selected the main executable VMA using mm_struct.start_code and validated its ELF header".into()
            } else {
                "scanned profile-described process VMAs and validated ELF headers at VMA starts".into()
            },
            "rebuilt PT_LOAD segments from process memory, zero-filled unreadable chunks, and calculated SHA-256".into(),
        ],
        limitations: vec![
            "PT_LOAD segment memory is concatenated in virtual-address order; file offsets, ELF section layout, and relocation reconstruction are not restored.".into(),
            "ELF output segments are capped at 100 MB each; unreadable 4 KiB chunks are zero-filled and listed in missing_ranges.".into(),
            "The total export size is capped at 1 GiB per invocation.".into(),
            "Freed processes, unsupported page-table layouts, and Volatility image comparison remain pending.".into(),
        ],
    })
}

fn librarydump_empty(
    tasks: &LinuxProcessResult,
    maps: &LinuxMemoryRegionResult,
    pid_filter: Option<u32>,
    max_results: usize,
    status: &'static str,
    diagnostic: &str,
) -> LinuxLibraryDumpResult {
    LinuxLibraryDumpResult {
        extractor: "linux_librarydump",
        status,
        kernel_release: tasks.kernel_release.clone(),
        profile_source: maps.profile_source.clone(),
        pid_filter,
        files: Vec::new(),
        file_count: 0,
        bytes_written: 0,
        result_limit: max_results,
        truncated: false,
        diagnostics: vec![diagnostic.into()],
        completed_checks: Vec::new(),
        limitations: vec![
            "Requires exact-profile process VMA layouts and readable user pages.".into(),
        ],
    }
}

/// Scan each recovered process VMA for a byte regular expression using the
/// process page tables. A VMA is read only when its full contents fit the
/// bounded per-VMA scan size, so omitted ranges are reported incomplete.
pub fn scan_linux_vma_regex(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    pid_filter: Option<u32>,
    pattern: &str,
    context_limit: usize,
    max_results: usize,
) -> Result<LinuxVmaRegexScanResult> {
    use anyhow::{Context, bail};
    if pattern.is_empty() {
        bail!("regular expression cannot be empty");
    }
    let regex = regex::bytes::RegexBuilder::new(pattern)
        .size_limit(64 * 1024 * 1024)
        .dfa_size_limit(64 * 1024 * 1024)
        .build()
        .with_context(|| "invalid or excessively complex byte regular expression")?;
    if regex.is_match(b"") {
        bail!("regular expression matching an empty input is not supported");
    }
    let context_limit = context_limit.clamp(1, 1024 * 1024);
    let max_results = max_results.clamp(1, 100_000);
    let mut result = scan_linux_memory_regions_inner(
        image,
        tasks,
        pid_filter,
        100_000,
        false,
        false,
        Some((&regex, context_limit, max_results)),
        false,
        None,
        None,
        false,
        false,
    )?;
    let mut remaining = max_results;
    let mut truncated = false;
    let mut processes = Vec::new();
    for process in result.processes.drain(..) {
        let mut hits = process.regex_hits;
        if hits.len() > remaining {
            hits.truncate(remaining);
            truncated = true;
        }
        remaining = remaining.saturating_sub(hits.len());
        let status = process.status;
        let diagnostic = process.diagnostic;
        processes.push(LinuxProcessRegexScan {
            pid: process.pid,
            tgid: process.tgid,
            comm: process.comm,
            status,
            hits,
            diagnostic,
        });
        if remaining == 0 {
            truncated = true;
            break;
        }
    }
    let hit_count = processes.iter().map(|process| process.hits.len()).sum();
    if truncated {
        result.status = "incomplete";
    }
    Ok(LinuxVmaRegexScanResult {
        extractor: "linux_vma_regex_scan",
        status: if truncated { "partial" } else { result.status },
        pattern: pattern.to_string(),
        kernel_release: result.kernel_release,
        profile_source: result.profile_source,
        active_list_status: result.active_list_status,
        active_list_count: result.active_list_count,
        pid_filter,
        processes,
        hit_count,
        result_limit: max_results,
        context_limit,
        truncated,
        completed_checks: vec![
            "recovered per-process VMAs and translated user pages through the process page tables"
                .into(),
            "scanned each fully readable VMA independently with a Rust byte regular expression"
                .into(),
        ],
        limitations: vec![
            "Rust regex syntax is used; look-around and backreferences are not supported.",
            "A VMA larger than 64 MiB is not scanned; unreadable or oversized ranges are reported incomplete.",
            "Matches do not cross VMA boundaries, and context is clipped to the configured byte limit.",
            "The current implementation supports x86 and x86_64 user page tables; image comparison with Volatility is pending.",
        ],
    })
}

fn scan_linux_memory_regions_inner(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    pid_filter: Option<u32>,
    max_results: usize,
    inspect_elf_headers: bool,
    inspect_library_maps: bool,
    regex_scan: Option<(&Regex, usize, usize)>,
    inspect_malfind: bool,
    scan_vma: Option<&RefCell<&mut dyn FnMut(u32, u32, &str, u64, u64, &[u8]) -> bool>>,
    scan_vma_filter: Option<&dyn Fn(u32, u64, u64) -> bool>,
    force_rb_tree: bool,
    force_legacy_list: bool,
) -> Result<LinuxMemoryRegionResult> {
    let max_results = max_results.clamp(1, 100_000);
    let Some(release) = tasks.kernel_release.as_deref() else {
        return Ok(blocked_result(
            max_results,
            None,
            None,
            tasks,
            "Linux kernel release is unavailable",
        ));
    };
    if tasks.profile_source.is_none() {
        return Ok(blocked_result(
            max_results,
            Some(release.to_string()),
            None,
            tasks,
            "Linux process scan did not resolve a compatible profile",
        ));
    }
    let banner = extract_linux_banners(image, 100)?;
    let Some(banner) = banner.banners.first() else {
        return Ok(blocked_result(
            max_results,
            Some(release.to_string()),
            None,
            tasks,
            "Linux kernel banner is unavailable",
        ));
    };

    let mut last_result = None;
    let mut attempts = 0usize;
    let mut attempt_history = Vec::new();
    visit_linux_profiles_with(
        release,
        &banner.banner,
        parse_region_layout,
        |profile, layout| {
            attempts += 1;
            let direct_map_base = infer_direct_map_base(&tasks.tasks);
            let mut scans = Vec::new();
            let mut seen_pids = HashSet::new();
            let mut truncated = false;
            let mut total_regions = 0usize;
            let mut remaining_regex_hits = regex_scan.map(|(_, _, limit)| limit);
            let process_limit = max_results.min(tasks.tasks.len().max(1));
            for task in tasks.tasks.iter().filter(|task| {
                task.pid == task.tgid
                    && (!inspect_malfind || task.active_list_member == Some(true))
                    && pid_filter.is_none_or(|pid| task.pid == pid)
            }) {
                if !seen_pids.insert(task.tgid) {
                    continue;
                }
                if scans.len() == process_limit {
                    truncated = true;
                    break;
                }
                let remaining = max_results.saturating_sub(total_regions).max(1);
                let mut scan = scan_process_regions(
                    image,
                    task,
                    &layout,
                    direct_map_base,
                    remaining.min(MAX_VMAS_PER_PROCESS),
                    inspect_elf_headers,
                    inspect_library_maps,
                    regex_scan.map(|(regex, context, _)| (regex, context)),
                    &mut remaining_regex_hits,
                    inspect_malfind,
                    scan_vma,
                    scan_vma_filter,
                    force_rb_tree,
                    force_legacy_list,
                );
                total_regions = total_regions.saturating_add(scan.regions.len());
                if total_regions >= max_results {
                    truncated = true;
                    scan.diagnostic
                        .get_or_insert_with(|| "global memory-region result limit reached".into());
                }
                scans.push(scan);
                if total_regions >= max_results {
                    break;
                }
            }
            let incomplete = scans.iter().any(|scan| scan.status == "incomplete");
            let any_regions = total_regions > 0;
            let status = if truncated || incomplete || !any_regions {
                "incomplete"
            } else {
                "found"
            };
            let process_count = scans.len();
            let region_count = total_regions;
            attempt_history.push(format!(
                "memory-region profile scan source={} processes={} regions={} truncated={}",
                profile.source, process_count, region_count, truncated
            ));
            last_result = Some(LinuxMemoryRegionResult {
                extractor: if force_rb_tree {
                    "linux_proc_maps_rb"
                } else if force_legacy_list {
                    "linux_proc_maps"
                } else {
                    "linux_memory_regions"
                },
                status,
                kernel_release: Some(release.to_string()),
                profile_source: Some(profile.source),
                pointer_width: Some(layout.pointer_width),
                active_list_status: tasks.active_list_status,
                active_list_count: tasks.active_list_count,
                processes: scans,
                total_regions: region_count,
                result_limit: max_results,
                truncated,
                completed_checks: vec![
                    "Linux task_struct.mm and mm_struct offsets loaded from an exact-release DWARF profile or exact-banner ISF".into(),
                    if force_rb_tree {
                        "forced profile-described VMA red-black tree traversal and checked map_count where available".into()
                    } else if force_legacy_list {
                        "forced profile-described mm_struct.mmap linked-list traversal and checked map_count where available".into()
                    } else {
                        "walked legacy VMA lists, bounded VMA red-black trees, or bounded x86_64 maple trees and checked map_count where available".into()
                    },
                    format!("traversed memory maps for {process_count} process leaders and recovered {region_count} regions"),
                ],
                limitations: vec![
                    "Maple-tree traversal currently supports the 64-bit node layout; 32-bit maple trees and unknown node layouts are reported unsupported.",
                    "Mapped paths follow profile-described dentry and mount chains when available; missing mount metadata falls back to a dentry-only path that may omit bind-mount prefixes.",
                    "VMA metadata does not prove that the mapped pages are resident in the capture or that their contents were recovered.",
                    "Per-process traversal is capped at 100,000 regions and the caller's global result limit.",
                ],
            });
            Ok(any_regions)
        },
    )?;

    if let Some(mut result) = last_result {
        if attempts > 1 {
            result.completed_checks.push(format!(
                "retried {attempts} extractor-compatible profile layouts after earlier scans recovered no VMAs"
            ));
        }
        result.completed_checks.extend(attempt_history);
        if result.total_regions == 0 && !result.truncated {
            result.completed_checks.push(format!(
                "no VMAs recovered across {attempts} compatible profile layout scans; absence is not established"
            ));
        }
        return Ok(result);
    }
    Ok(blocked_result(
        max_results,
        Some(release.to_string()),
        None,
        tasks,
        "no exact-compatible profile exposed a supported Linux VMA list, red-black tree, or maple-tree layout",
    ))
}

fn blocked_result(
    result_limit: usize,
    kernel_release: Option<String>,
    profile_source: Option<String>,
    tasks: &LinuxProcessResult,
    diagnostic: &'static str,
) -> LinuxMemoryRegionResult {
    LinuxMemoryRegionResult {
        extractor: "linux_memory_regions",
        status: "blocked",
        kernel_release,
        profile_source,
        pointer_width: None,
        active_list_status: tasks.active_list_status,
        active_list_count: tasks.active_list_count,
        processes: Vec::new(),
        total_regions: 0,
        result_limit,
        truncated: false,
        completed_checks: vec![diagnostic.into()],
        limitations: vec![
            "Memory-map absence is not established when symbols or a supported mapping layout are unavailable.",
        ],
    }
}

fn collect_legacy_vma_addresses(
    image: &MemoryImage,
    mut current: u64,
    next_offset: usize,
    layout: &RegionLayout,
    direct_map_base: u64,
) -> (Vec<u64>, Option<String>) {
    let mut addresses = Vec::new();
    let mut visited = HashSet::new();
    while current != 0 {
        if addresses.len() >= MAX_VMAS_PER_PROCESS || !visited.insert(current) {
            return (
                addresses,
                Some("VMA list cycled or exceeded its safety bound".into()),
            );
        }
        addresses.push(current);
        let Some(next_address) = current.checked_add(next_offset as u64) else {
            return (
                addresses,
                Some("VMA next pointer address overflowed".into()),
            );
        };
        let Some(next) =
            read_kernel_pointer(image, next_address, layout.pointer_width, direct_map_base)
        else {
            return (
                addresses,
                Some(format!("VMA next pointer at 0x{current:x} is unreadable")),
            );
        };
        current = next;
    }
    (addresses, None)
}

fn collect_maple_vma_addresses(
    image: &MemoryImage,
    root: u64,
    layout: &RegionLayout,
    direct_map_base: u64,
) -> (Vec<u64>, Option<String>) {
    if root < 4096 {
        return (Vec::new(), None);
    }
    // MAPLE_ROOT_NODE marks a node root. A non-node root is the sole VMA entry.
    if root & 0x2 == 0 {
        return (vec![root], None);
    }
    let mut addresses = Vec::new();
    let mut pending = vec![root];
    let mut visited_nodes = HashSet::new();
    while let Some(encoded_node) = pending.pop() {
        if visited_nodes.len() >= MAX_VMAS_PER_PROCESS
            || !visited_nodes.insert(encoded_node & !MAPLE_NODE_MASK)
        {
            return (
                addresses,
                Some("maple tree repeated a node or exceeded its safety bound".into()),
            );
        }
        let node_type = ((encoded_node >> 3) & 0x0f) as u8;
        let (slots_offset, slot_count, is_leaf) = match node_type {
            // maple_dense: parent pointer followed by 31 direct slots.
            0 => (8usize, 31usize, true),
            // maple_leaf_64 and maple_range_64 share the 16-slot range layout.
            1 => (128usize, 16usize, true),
            2 => (128usize, 16usize, false),
            // maple_arange_64: parent, nine pivots, then ten slots.
            3 => (80usize, 10usize, false),
            other => {
                return (
                    addresses,
                    Some(format!("maple tree uses unsupported node type {other}")),
                );
            }
        };
        let node_address = encoded_node & !MAPLE_NODE_MASK;
        let Some(node_offset) = node_address.checked_sub(direct_map_base) else {
            return (
                addresses,
                Some(format!(
                    "maple node 0x{node_address:x} is outside the inferred direct map"
                )),
            );
        };
        let Ok(node) = image.read_page_frame_range(node_offset, MAPLE_NODE_SIZE) else {
            return (
                addresses,
                Some(format!(
                    "maple node at 0x{node_address:x} is absent from the image"
                )),
            );
        };
        let mut entries = Vec::new();
        for slot in 0..slot_count {
            let Some(entry) = read_pointer(
                &node,
                slots_offset + slot * layout.pointer_width,
                layout.pointer_width,
            ) else {
                return (
                    addresses,
                    Some(format!(
                        "maple node at 0x{node_address:x} has unreadable slots"
                    )),
                );
            };
            if entry != 0 {
                entries.push(entry);
            }
        }
        if is_leaf {
            // Maple trees reserve low XArray-style values for internal markers;
            // a VMA kernel pointer cannot be in this range.
            addresses.extend(entries.into_iter().filter(|entry| *entry >= 4096));
            if addresses.len() > MAX_VMAS_PER_PROCESS {
                addresses.truncate(MAX_VMAS_PER_PROCESS);
                return (
                    addresses,
                    Some("maple tree exceeded its VMA safety bound".into()),
                );
            }
        } else {
            // Slots in range nodes point to lower-level nodes; reverse the push
            // order so a stack walk emits mappings in ascending address order.
            pending.extend(entries.into_iter().rev());
        }
    }
    (addresses, None)
}

fn collect_rb_vma_addresses(
    image: &MemoryImage,
    root: u64,
    layout: &RegionLayout,
    direct_map_base: u64,
) -> (Vec<u64>, Option<String>) {
    let (Some(vm_rb), Some(rb_node_size), Some(left_offset), Some(right_offset)) = (
        layout.vm_rb,
        layout.rb_node_size,
        layout.rb_left,
        layout.rb_right,
    ) else {
        return (
            Vec::new(),
            Some("profile has an incomplete VMA red-black tree layout".into()),
        );
    };
    if root < 4096 {
        return (Vec::new(), None);
    }

    // In-order traversal emits nodes by vm_start for the kernel's VMA tree.
    let mut addresses = Vec::new();
    let mut pending = Vec::new();
    let mut current = root;
    let mut visited = HashSet::new();
    while current >= 4096 || !pending.is_empty() {
        while current >= 4096 {
            if visited.len() >= MAX_VMAS_PER_PROCESS || !visited.insert(current) {
                return (
                    addresses,
                    Some("VMA red-black tree repeated a node or exceeded its safety bound".into()),
                );
            }
            pending.push(current);
            let Some(address) = current.checked_sub(direct_map_base) else {
                return (
                    addresses,
                    Some("VMA red-black node is outside the inferred direct map".into()),
                );
            };
            let Ok(node) = image.read_page_frame_range(address, rb_node_size) else {
                return (
                    addresses,
                    Some(format!(
                        "VMA red-black node at 0x{current:x} is absent from the image"
                    )),
                );
            };
            let Some(left) = read_pointer(&node, left_offset, layout.pointer_width) else {
                return (
                    addresses,
                    Some("VMA red-black node has an unreadable left pointer".into()),
                );
            };
            current = left;
        }

        let Some(node_address) = pending.pop() else {
            break;
        };
        let Some(vma_address) = node_address.checked_sub(vm_rb as u64) else {
            return (
                addresses,
                Some("VMA red-black container offset underflowed".into()),
            );
        };
        addresses.push(vma_address);
        let Some(address) = node_address.checked_sub(direct_map_base) else {
            return (
                addresses,
                Some("VMA red-black node is outside the inferred direct map".into()),
            );
        };
        let Ok(node) = image.read_page_frame_range(address, rb_node_size) else {
            return (
                addresses,
                Some(format!(
                    "VMA red-black node at 0x{node_address:x} is absent from the image"
                )),
            );
        };
        let Some(right) = read_pointer(&node, right_offset, layout.pointer_width) else {
            return (
                addresses,
                Some("VMA red-black node has an unreadable right pointer".into()),
            );
        };
        current = right;
    }
    (addresses, None)
}

fn scan_process_regions(
    image: &MemoryImage,
    task: &LinuxTask,
    layout: &RegionLayout,
    direct_map_base: Option<u64>,
    max_regions: usize,
    inspect_elf_headers: bool,
    inspect_library_maps: bool,
    regex_scan: Option<(&Regex, usize)>,
    remaining_regex_hits: &mut Option<usize>,
    inspect_malfind: bool,
    scan_vma: Option<&RefCell<&mut dyn FnMut(u32, u32, &str, u64, u64, &[u8]) -> bool>>,
    scan_vma_filter: Option<&dyn Fn(u32, u64, u64) -> bool>,
    force_rb_tree: bool,
    force_legacy_list: bool,
) -> LinuxProcessRegionScan {
    let empty = |status, expected_region_count, diagnostic| LinuxProcessRegionScan {
        pid: task.pid,
        tgid: task.tgid,
        comm: task.comm.clone(),
        active_list_member: task.active_list_member,
        status,
        expected_region_count,
        regions: Vec::new(),
        regex_hits: Vec::new(),
        library_maps: Vec::new(),
        diagnostic,
    };
    let Some(direct_map_base) = direct_map_base else {
        return empty(
            "incomplete",
            None,
            Some("kernel direct-map translation could not be inferred from a verified task".into()),
        );
    };
    let Some(mm) = read_pointer_at_file(
        image,
        task.file_offset + layout.task_mm as u64,
        layout.pointer_width,
    ) else {
        return empty(
            "incomplete",
            None,
            Some("task_struct.mm is not readable".into()),
        );
    };
    if mm == 0 {
        return empty(
            "not_applicable",
            None,
            Some("kernel thread has no user mm_struct".into()),
        );
    }
    let Some(mm_offset) = mm.checked_sub(direct_map_base) else {
        return empty(
            "incomplete",
            None,
            Some("mm_struct pointer is outside the inferred direct map".into()),
        );
    };
    let Ok(mm_bytes) = image.read_page_frame_range(mm_offset, layout.mm_size) else {
        return empty(
            "incomplete",
            None,
            Some("mm_struct bytes are absent from the image".into()),
        );
    };
    let expected_count = layout
        .mm_map_count
        .and_then(|offset| read_i32(&mm_bytes, offset))
        .and_then(|value| usize::try_from(value).ok())
        .filter(|value| *value <= MAX_VMAS_PER_PROCESS);
    let user_root =
        if inspect_elf_headers || inspect_library_maps || inspect_malfind || scan_vma.is_some() {
            layout
                .mm_pgd
                .and_then(|offset| read_pointer(&mm_bytes, offset, layout.pointer_width))
                .and_then(|root| root.checked_sub(direct_map_base))
        } else {
            regex_scan.and_then(|_| {
                layout
                    .mm_pgd
                    .and_then(|offset| read_pointer(&mm_bytes, offset, layout.pointer_width))
                    .and_then(|root| root.checked_sub(direct_map_base))
            })
        };
    let vdso = layout
        .mm_context_vdso
        .and_then(|offset| read_pointer(&mm_bytes, offset, layout.pointer_width));
    let user_la57 = if inspect_malfind {
        user_root.and_then(|root| resolve_linux_la57(image, root, layout.pointer_width, task))
    } else {
        None
    };
    let (mut vma_addresses, mut diagnostic) = if force_rb_tree {
        if let Some(root_offset) = layout.mm_rb_node.filter(|_| supports_rb_vma_layout(layout)) {
            let Some(root) = read_pointer(&mm_bytes, root_offset, layout.pointer_width) else {
                return empty(
                    "incomplete",
                    expected_count,
                    Some("mm_struct.mm_rb.rb_node is unreadable".into()),
                );
            };
            collect_rb_vma_addresses(image, root, layout, direct_map_base)
        } else {
            return empty(
                "incomplete",
                expected_count,
                Some("profile has no supported VMA red-black tree layout".into()),
            );
        }
    } else if force_legacy_list {
        if let (Some(mmap_offset), Some(next_offset)) = (layout.mm_mmap, layout.vm_next) {
            let Some(head) = read_pointer(&mm_bytes, mmap_offset, layout.pointer_width) else {
                return empty(
                    "incomplete",
                    expected_count,
                    Some("mm_struct.mmap is unreadable".into()),
                );
            };
            collect_legacy_vma_addresses(image, head, next_offset, layout, direct_map_base)
        } else {
            return empty(
                "incomplete",
                expected_count,
                Some("profile has no supported legacy mmap linked-list layout".into()),
            );
        }
    } else if let (Some(mmap_offset), Some(next_offset)) = (layout.mm_mmap, layout.vm_next) {
        let Some(head) = read_pointer(&mm_bytes, mmap_offset, layout.pointer_width) else {
            return empty(
                "incomplete",
                expected_count,
                Some("mm_struct.mmap is unreadable".into()),
            );
        };
        collect_legacy_vma_addresses(image, head, next_offset, layout, direct_map_base)
    } else if let Some(root_offset) = layout.mm_rb_node.filter(|_| supports_rb_vma_layout(layout)) {
        let Some(root) = read_pointer(&mm_bytes, root_offset, layout.pointer_width) else {
            return empty(
                "incomplete",
                expected_count,
                Some("mm_struct.mm_rb.rb_node is unreadable".into()),
            );
        };
        collect_rb_vma_addresses(image, root, layout, direct_map_base)
    } else if let (Some(tree_offset), Some(root_offset)) = (layout.mm_mt, layout.maple_root) {
        let Some(root_field) = tree_offset.checked_add(root_offset) else {
            return empty(
                "incomplete",
                expected_count,
                Some("mm_struct.mm_mt.ma_root offset overflowed".into()),
            );
        };
        let Some(root) = read_pointer(&mm_bytes, root_field, layout.pointer_width) else {
            return empty(
                "incomplete",
                expected_count,
                Some("mm_struct.mm_mt.ma_root is unreadable".into()),
            );
        };
        collect_maple_vma_addresses(image, root, layout, direct_map_base)
    } else {
        return empty(
                "incomplete",
                expected_count,
                Some("profile has neither a VMA list, a supported red-black tree, nor a supported maple tree layout".into()),
            );
    };
    if vma_addresses.len() > max_regions {
        vma_addresses.truncate(max_regions);
        diagnostic.get_or_insert_with(|| "per-process memory-region result limit reached".into());
    }
    if vma_addresses.is_empty() && expected_count.is_some_and(|count| count > 0) {
        diagnostic
            .get_or_insert_with(|| "mm_struct reports VMAs but its tree/list is empty".into());
    }
    let mut regions = Vec::new();
    let mut regex_hits = Vec::new();
    let mut library_maps = Vec::new();
    let mut seen_library_loads = HashSet::new();
    let mut visited = HashSet::new();
    let mut previous_end = 0u64;
    for current in vma_addresses {
        if regex_scan.is_some() && *remaining_regex_hits == Some(0) {
            diagnostic.get_or_insert_with(|| {
                "regex result limit reached while walking process VMAs".into()
            });
            break;
        }
        if regions.len() == max_regions {
            diagnostic = Some("per-process memory-region result limit reached".into());
            break;
        }
        if regions.len() >= MAX_VMAS_PER_PROCESS || !visited.insert(current) {
            diagnostic = Some("VMA list cycled or exceeded its safety bound".into());
            break;
        }
        let Some(vma_offset) = current.checked_sub(direct_map_base) else {
            diagnostic = Some(format!(
                "VMA pointer 0x{current:x} is outside the inferred direct map"
            ));
            break;
        };
        let Ok(vma) = image.read_page_frame_range(vma_offset, layout.vma_size) else {
            diagnostic = Some(format!("VMA at 0x{current:x} is absent from the image"));
            break;
        };
        let (Some(start), Some(end), Some(flags), Some(page_offset), Some(file_pointer)) = (
            read_pointer(&vma, layout.vm_start, layout.pointer_width),
            read_pointer(&vma, layout.vm_end, layout.pointer_width),
            read_pointer(&vma, layout.vm_flags, layout.pointer_width),
            read_pointer(&vma, layout.vm_pgoff, layout.pointer_width),
            read_pointer(&vma, layout.vm_file, layout.pointer_width),
        ) else {
            diagnostic = Some(format!("VMA at 0x{current:x} has unreadable fields"));
            break;
        };
        let max_user = if layout.pointer_width == 8 {
            0x0000_8000_0000_0000
        } else {
            0xc000_0000
        };
        if start >= end
            || end > max_user
            || end - start > 0x1000_0000_0000
            || (!regions.is_empty() && start < previous_end)
        {
            diagnostic = Some(format!(
                "VMA 0x{start:x}-0x{end:x} failed bounds or ordering checks"
            ));
            break;
        }
        previous_end = end;
        let dentry = layout.file_dentry.and_then(|offset| {
            (file_pointer != 0)
                .then(|| file_pointer.checked_add(offset as u64))
                .flatten()
                .and_then(|address| {
                    read_kernel_pointer(image, address, layout.pointer_width, direct_map_base)
                })
        });
        let inode_kernel_address = dentry.and_then(|dentry| {
            let address = dentry.checked_add(layout.dentry_inode? as u64)?;
            read_kernel_pointer(image, address, layout.pointer_width, direct_map_base)
                .filter(|inode| *inode != 0)
        });
        let (inode_number, device_major, device_minor) = inode_kernel_address
            .and_then(|inode_address| {
                let inode_size = layout
                    .inode_size
                    .filter(|size| (1..=1024 * 1024).contains(size))?;
                let inode_physical = inode_address.checked_sub(direct_map_base)?;
                let inode = image
                    .read_page_frame_range(inode_physical, inode_size)
                    .ok()?;
                let inode_number = layout
                    .inode_number
                    .and_then(|offset| read_pointer(&inode, offset, layout.pointer_width));
                let device = layout
                    .inode_superblock
                    .and_then(|offset| read_pointer(&inode, offset, layout.pointer_width))
                    .filter(|address| *address != 0)
                    .and_then(|address| address.checked_sub(direct_map_base))
                    .zip(
                        layout
                            .superblock_size
                            .filter(|size| (1..=1024 * 1024).contains(size)),
                    )
                    .and_then(|(physical, size)| image.read_page_frame_range(physical, size).ok())
                    .and_then(|superblock| {
                        layout
                            .superblock_device
                            .and_then(|offset| read_u32(&superblock, offset))
                    });
                Some((
                    inode_number,
                    device.map(|device| device >> 20),
                    device.map(|device| device & 0x000f_ffff),
                ))
            })
            .unwrap_or((None, None, None));
        let (file_path, mount_path_available) = if file_pointer == 0 {
            (None, false)
        } else {
            let mount = layout.file_mount.and_then(|offset| {
                file_pointer.checked_add(offset as u64).and_then(|address| {
                    read_kernel_pointer(image, address, layout.pointer_width, direct_map_base)
                })
            });
            dentry
                .map(|dentry| read_dentry_path(image, dentry, mount, layout, direct_map_base))
                .unwrap_or((None, false))
        };
        let (permissions, shared) = decode_vm_flags(flags);
        let is_vdso = vdso == Some(start);
        let malfind_preview_hex = if inspect_malfind
            && !is_vdso
            && (permissions == "rwx" || permissions == "r-x" && file_pointer == 0)
        {
            user_root
                .and_then(|root| {
                    let preview_end = start.checked_add(MALFIND_PREVIEW_BYTES as u64)?.min(end);
                    read_user_range(
                        image,
                        root,
                        layout.pointer_width,
                        start,
                        preview_end,
                        MALFIND_PREVIEW_BYTES,
                        task.kernel_virtual_address.zip(task.physical_address),
                    )
                })
                .map(|bytes| encode_hex(&bytes))
        } else {
            None
        };
        let dirty_pages = if inspect_malfind
            && !is_vdso
            && permissions.contains('x')
            && permissions != "rwx"
            && !(permissions == "r-x" && file_pointer == 0)
        {
            match (user_root, user_la57) {
                (Some(root), Some(la57)) => {
                    let scan = scan_dirty_pages(
                        image,
                        root,
                        layout.pointer_width,
                        la57,
                        start,
                        end,
                        task.kernel_virtual_address.zip(task.physical_address),
                    );
                    if let Some(message) = scan.diagnostic {
                        diagnostic.get_or_insert(message);
                    }
                    scan.pages
                }
                _ => {
                    diagnostic.get_or_insert_with(|| {
                        "runtime process paging mode or mm_struct.pgd is unavailable for executable-page dirty checks".into()
                    });
                    Vec::new()
                }
            }
        } else {
            Vec::new()
        };
        let elf_magic_valid = if inspect_elf_headers {
            user_root.and_then(|root| {
                let end = start.checked_add(4)?;
                read_user_range(
                    image,
                    root,
                    layout.pointer_width,
                    start,
                    end,
                    4,
                    task.kernel_virtual_address.zip(task.physical_address),
                )
                .map(|header| header.as_slice() == b"\x7fELF")
            })
        } else {
            None
        };
        let elf_header_valid = if inspect_elf_headers {
            user_root.and_then(|root| {
                let end = start.checked_add(16)?;
                read_user_range(
                    image,
                    root,
                    layout.pointer_width,
                    start,
                    end,
                    16,
                    task.kernel_virtual_address.zip(task.physical_address),
                )
                .map(|header| {
                    header.get(..4) == Some(b"\x7fELF")
                        && header.get(4).is_some_and(|class| matches!(*class, 1 | 2))
                        && header.get(5).is_some_and(|endian| matches!(*endian, 1 | 2))
                        && header.get(6) == Some(&1)
                })
            })
        } else {
            None
        };
        let elf_metadata = if elf_header_valid == Some(true) {
            match user_root {
                Some(root) => Some(inspect_elf_runtime_metadata(
                    image,
                    root,
                    layout.pointer_width,
                    start,
                    end,
                    task.kernel_virtual_address.zip(task.physical_address),
                )),
                None => Some(ElfRuntimeMetadata {
                    status: "unsupported",
                    diagnostic: Some("process page-table root is unavailable".into()),
                    ..ElfRuntimeMetadata::default()
                }),
            }
        } else {
            None
        };
        if inspect_library_maps && user_root.is_none() {
            diagnostic.get_or_insert_with(|| {
                "process page-table root mm_struct.pgd is unavailable".into()
            });
        }
        if inspect_library_maps {
            match elf_header_validity_at_start(
                image,
                user_root,
                layout.pointer_width,
                start,
                task.kernel_virtual_address.zip(task.physical_address),
            ) {
                Some(true) => {
                    if let Some(root) = user_root {
                        let (maps, library_diagnostic) = recover_elf_link_maps(
                            image,
                            root,
                            layout.pointer_width,
                            start,
                            task.kernel_virtual_address.zip(task.physical_address),
                            &mut seen_library_loads,
                        );
                        library_maps.extend(maps);
                        if let Some(message) = library_diagnostic {
                            diagnostic.get_or_insert(message);
                        }
                    }
                }
                Some(false) => {}
                None => {
                    diagnostic.get_or_insert_with(|| {
                        format!("ELF header at VMA start 0x{start:x} is unreadable")
                    });
                }
            }
        }
        let file_offset = if file_pointer == 0 {
            0
        } else {
            page_offset.saturating_mul(4096)
        };
        let mut mapping_name = file_path.clone();
        if mapping_name.is_none() && file_pointer == 0 {
            mapping_name = anonymous_mapping_name(&mm_bytes, layout, start, end);
        }
        if let (Some((regex, context_limit)), Some(root), Some(remaining)) =
            (regex_scan, user_root, *remaining_regex_hits)
            && remaining > 0
        {
            let size = usize::try_from(end - start).ok();
            match size
                .filter(|size| *size <= MAX_REGEX_VMA_BYTES)
                .and_then(|size| {
                    read_user_range(
                        image,
                        root,
                        layout.pointer_width,
                        start,
                        end,
                        size,
                        task.kernel_virtual_address.zip(task.physical_address),
                    )
                }) {
                Some(bytes) => {
                    for found in regex.find_iter(&bytes) {
                        if *remaining_regex_hits == Some(0) {
                            break;
                        }
                        let context_end =
                            found.start().saturating_add(context_limit).min(bytes.len());
                        let context = &bytes[found.start()..context_end];
                        let mut bytes_hex = String::with_capacity(context.len().saturating_mul(2));
                        for byte in context {
                            let _ = write!(&mut bytes_hex, "{byte:02x}");
                        }
                        regex_hits.push(LinuxVmaRegexHit {
                            virtual_address: start.saturating_add(found.start() as u64),
                            match_length: found.len(),
                            text: String::from_utf8_lossy(context).into_owned(),
                            bytes_hex,
                        });
                        if let Some(left) = remaining_regex_hits.as_mut() {
                            *left = left.saturating_sub(1);
                        }
                    }
                }
                None => {
                    diagnostic.get_or_insert_with(|| {
                        format!("VMA 0x{start:x}-0x{end:x} is unreadable or exceeds the 64 MiB regex scan bound")
                    });
                }
            }
        }
        if scan_vma.is_some() && scan_vma_filter.is_none_or(|filter| filter(task.pid, start, end)) {
            let Some(root) = user_root else {
                diagnostic.get_or_insert_with(|| {
                    format!("process page-table root is unavailable for VMA 0x{start:x}-0x{end:x}")
                });
                continue;
            };
            let size = usize::try_from(end - start).ok();
            let Some(size) = size.filter(|size| *size <= MAX_REGEX_VMA_BYTES) else {
                diagnostic.get_or_insert_with(|| {
                    format!("VMA 0x{start:x}-0x{end:x} exceeds the 64 MiB YARA scan bound")
                });
                continue;
            };
            let full_range = read_user_range(
                image,
                root,
                layout.pointer_width,
                start,
                end,
                size,
                task.kernel_virtual_address.zip(task.physical_address),
            );
            let (runs, unreadable_pages) = if let Some(bytes) = full_range {
                (vec![(start, bytes)], 0)
            } else if scan_vma_filter.is_some() {
                diagnostic.get_or_insert_with(|| {
                    format!("VMA 0x{start:x}-0x{end:x} is not fully readable for the selected-range analysis")
                });
                continue;
            } else {
                read_user_range_runs(
                    image,
                    root,
                    layout.pointer_width,
                    start,
                    end,
                    task.kernel_virtual_address.zip(task.physical_address),
                )
            };
            if unreadable_pages > 0 {
                diagnostic.get_or_insert_with(|| {
                    format!("VMA 0x{start:x}-0x{end:x} has {unreadable_pages} unreadable pages; readable runs were scanned separately")
                });
            }
            if runs.is_empty() {
                diagnostic.get_or_insert_with(|| {
                    format!("VMA 0x{start:x}-0x{end:x} has no readable pages")
                });
            }
            let mut stop_scan = false;
            for (run_start, bytes) in runs {
                if !scan_vma.is_some_and(|callback| {
                    (callback.borrow_mut())(
                        task.pid, task.tgid, &task.comm, start, run_start, &bytes,
                    )
                }) {
                    stop_scan = true;
                    break;
                }
            }
            if stop_scan {
                diagnostic.get_or_insert_with(|| {
                    "YARA scan stopped at its result or timeout bound".into()
                });
                break;
            }
        }
        regions.push(LinuxMemoryRegion {
            object_file_offset: image.page_frame_to_file_offset(vma_offset),
            object_physical_address: image
                .physical_to_file_offset(vma_offset)
                .map(|_| vma_offset),
            object_kernel_virtual_address: current,
            start,
            end,
            size: end - start,
            flags,
            permissions,
            shared,
            page_offset,
            file_offset,
            file_object: (file_pointer != 0).then_some(file_pointer),
            inode_kernel_address,
            inode_number,
            device_major,
            device_minor,
            file_path: mapping_name,
            path_status: if file_pointer == 0 {
                "anonymous_mapping"
            } else if file_path.is_some() && mount_path_available {
                "dentry_and_mount_chain"
            } else if file_path.is_some() {
                "dentry_chain"
            } else {
                "unavailable"
            },
            is_vdso,
            malfind_preview_hex,
            dirty_pages,
            elf_magic_valid,
            elf_header_valid,
            elf_load_start: elf_metadata
                .as_ref()
                .and_then(|metadata| metadata.load_start),
            elf_load_end: elf_metadata.as_ref().and_then(|metadata| metadata.load_end),
            elf_soname: elf_metadata
                .as_ref()
                .and_then(|metadata| metadata.soname.clone()),
            elf_needed: elf_metadata
                .as_ref()
                .map(|metadata| metadata.needed.clone())
                .unwrap_or_default(),
            elf_metadata_status: elf_metadata.as_ref().map(|metadata| metadata.status),
            elf_metadata_diagnostic: elf_metadata
                .as_ref()
                .and_then(|metadata| metadata.diagnostic.clone()),
        });
    }
    if diagnostic.is_none()
        && let Some(expected) = expected_count
        && regions.len() != expected
    {
        diagnostic = Some(format!(
            "walked {} VMAs but mm_struct.map_count reports {expected}",
            regions.len()
        ));
    }
    LinuxProcessRegionScan {
        pid: task.pid,
        tgid: task.tgid,
        comm: task.comm.clone(),
        active_list_member: task.active_list_member,
        status: if diagnostic.is_some() {
            "incomplete"
        } else {
            "complete"
        },
        expected_region_count: expected_count,
        regions,
        regex_hits,
        library_maps,
        diagnostic,
    }
}

struct DirtyPageScan {
    pages: Vec<LinuxDirtyPage>,
    diagnostic: Option<String>,
}

fn resolve_linux_la57(
    image: &MemoryImage,
    root: u64,
    pointer_width: usize,
    task: &LinuxTask,
) -> Option<bool> {
    if pointer_width == 4 {
        return Some(false);
    }
    if let Some(enabled) = vmcoreinfo_la57_enabled(image) {
        return Some(enabled);
    }
    let (Some(kernel_virtual), Some(physical)) =
        (task.kernel_virtual_address, task.physical_address)
    else {
        return None;
    };
    let maps_to_known_page = |la57| {
        inspect_linux_page_mapping(image, root, kernel_virtual, pointer_width, la57)
            .ok()
            .flatten()
            .is_some_and(|mapping| mapping.physical_address == physical)
    };
    match (maps_to_known_page(false), maps_to_known_page(true)) {
        (true, false) => Some(false),
        (false, true) => Some(true),
        _ => None,
    }
}

fn process_user_page_table(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    task: &LinuxTask,
    layout: &RegionLayout,
) -> Option<(u64, bool)> {
    let direct_map = infer_direct_map_base(&tasks.tasks)?;
    let task_physical = task
        .physical_address
        .or_else(|| task.kernel_virtual_address?.checked_sub(direct_map))?;
    let task_field_end = layout.task_mm.checked_add(layout.pointer_width)?;
    let task_bytes = image
        .read_page_frame_range(task_physical, task_field_end)
        .ok()?;
    let mm = read_pointer(&task_bytes, layout.task_mm, layout.pointer_width)?;
    if mm == 0 {
        return None;
    }
    let mm_physical = mm.checked_sub(direct_map)?;
    let mm_bytes = image
        .read_page_frame_range(mm_physical, layout.mm_size)
        .ok()?;
    let pgd_offset = layout.mm_pgd?;
    let pgd = read_pointer(&mm_bytes, pgd_offset, layout.pointer_width)?;
    let root = pgd.checked_sub(direct_map)?;
    let la57 = resolve_linux_la57(image, root, layout.pointer_width, task)?;
    Some((root, la57))
}

fn empty_memmap(
    tasks: &LinuxProcessResult,
    result_limit: usize,
    status: &'static str,
    diagnostic: &str,
) -> LinuxMemmapResult {
    LinuxMemmapResult {
        extractor: "linux_memmap",
        status,
        kernel_release: tasks.kernel_release.clone(),
        profile_source: tasks.profile_source.clone(),
        process_count: 0,
        mapping_count: 0,
        mapped_count: 0,
        captured_count: 0,
        unmapped_count: 0,
        processes: Vec::new(),
        result_limit,
        truncated: false,
        diagnostics: vec![diagnostic.into()],
        completed_checks: Vec::new(),
        limitations: vec!["No page-mapping conclusion is made unless the profile, VMA layout, and process page tables validate.".into()],
    }
}

fn scan_dirty_pages(
    image: &MemoryImage,
    root: u64,
    pointer_width: usize,
    la57: bool,
    start: u64,
    end: u64,
    known_kernel_mapping: Option<(u64, u64)>,
) -> DirtyPageScan {
    let mut pages = Vec::new();
    let mut diagnostic = None;
    let mut address = start;
    let mut walked = 0usize;
    while address < end {
        if walked == MAX_DIRTY_PAGE_WALKS_PER_VMA {
            diagnostic = Some(format!(
                "executable VMA 0x{start:x}-0x{end:x} exceeded the dirty-page walk limit"
            ));
            break;
        }
        walked += 1;
        let mapping = match inspect_linux_page_mapping(image, root, address, pointer_width, la57) {
            Ok(mapping) => mapping,
            Err(error) => {
                diagnostic.get_or_insert_with(|| {
                    format!("page-table read failed at virtual address 0x{address:x}: {error}")
                });
                None
            }
        };
        if let Some(mapping) = mapping {
            if mapping.dirty {
                let page_remaining = mapping
                    .page_size
                    .saturating_sub(address % mapping.page_size)
                    .max(1);
                let preview_len = MALFIND_PREVIEW_BYTES
                    .min(usize::try_from(page_remaining).unwrap_or(usize::MAX))
                    .min(usize::try_from(end.saturating_sub(address)).unwrap_or(usize::MAX));
                let preview_hex = address
                    .checked_add(preview_len as u64)
                    .and_then(|preview_end| {
                        read_user_range(
                            image,
                            root,
                            pointer_width,
                            address,
                            preview_end,
                            MALFIND_PREVIEW_BYTES,
                            known_kernel_mapping,
                        )
                    })
                    .map(|bytes| encode_hex(&bytes));
                pages.push(LinuxDirtyPage {
                    virtual_address: address,
                    page_size: mapping.page_size.min(end - address),
                    preview_hex,
                });
                // Volatility's default reports the first dirty executable page.
                break;
            }
            address = address.saturating_add(mapping.page_size.max(0x1000));
        } else {
            address = address.saturating_add(0x1000);
        }
    }
    DirtyPageScan { pages, diagnostic }
}

fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut output, byte| {
        let _ = write!(output, "{byte:02x}");
        output
    })
}

fn is_false(value: &bool) -> bool {
    !value
}

fn elf_header_validity_at_start(
    image: &MemoryImage,
    root: Option<u64>,
    pointer_width: usize,
    start: u64,
    known_kernel_mapping: Option<(u64, u64)>,
) -> Option<bool> {
    let header = read_user_range(
        image,
        root?,
        pointer_width,
        start,
        start.checked_add(16)?,
        16,
        known_kernel_mapping,
    )?;
    Some(
        header.get(..4) == Some(b"\x7fELF")
            && header.get(4).is_some_and(|class| matches!(*class, 1 | 2))
            && header.get(5).is_some_and(|endian| matches!(*endian, 1 | 2))
            && header.get(6) == Some(&1),
    )
}

#[derive(Default)]
struct ElfRuntimeMetadata {
    load_start: Option<u64>,
    load_end: Option<u64>,
    soname: Option<String>,
    needed: Vec<String>,
    status: &'static str,
    diagnostic: Option<String>,
}

fn inspect_elf_runtime_metadata(
    image: &MemoryImage,
    root: u64,
    pointer_width: usize,
    elf_address: u64,
    _vma_end: u64,
    known_kernel_mapping: Option<(u64, u64)>,
) -> ElfRuntimeMetadata {
    let fail = |status, diagnostic: String| ElfRuntimeMetadata {
        status,
        diagnostic: Some(diagnostic),
        ..ElfRuntimeMetadata::default()
    };
    let Some(ident_end) = elf_address.checked_add(16) else {
        return fail("unsupported", "ELF identification address overflows".into());
    };
    let Some(ident) = read_user_range(
        image,
        root,
        pointer_width,
        elf_address,
        ident_end,
        16,
        known_kernel_mapping,
    ) else {
        return fail(
            "incomplete",
            "ELF identification bytes are unreadable".into(),
        );
    };
    let elf_width = match (ident.get(4), ident.get(5)) {
        (Some(1), Some(1)) => 4usize,
        (Some(2), Some(1)) => 8usize,
        (Some(1 | 2), Some(_)) => {
            return fail(
                "unsupported",
                "big-endian ELF dynamic metadata is not supported".into(),
            );
        }
        _ => return fail("unsupported", "ELF class or byte order is invalid".into()),
    };
    let header_size = if elf_width == 8 { 64 } else { 52 };
    let Some(header_end) = elf_address.checked_add(header_size as u64) else {
        return fail("unsupported", "ELF header address overflows".into());
    };
    let Some(header) = read_user_range(
        image,
        root,
        pointer_width,
        elf_address,
        header_end,
        header_size,
        known_kernel_mapping,
    ) else {
        return fail("incomplete", "ELF header bytes are unreadable".into());
    };
    let Some(elf_type) = read_u16(&header, 16) else {
        return fail("unsupported", "ELF type is unreadable".into());
    };
    if !matches!(elf_type, 2 | 3) {
        return fail(
            "unsupported",
            format!("ELF type {elf_type} is not a loaded executable or shared object"),
        );
    }
    let (phoff, phentsize, phnum) = if elf_width == 8 {
        (
            read_u64(&header, 32),
            read_u16(&header, 54).map(usize::from),
            read_u16(&header, 56).map(usize::from),
        )
    } else {
        (
            read_u32(&header, 28).map(u64::from),
            read_u16(&header, 42).map(usize::from),
            read_u16(&header, 44).map(usize::from),
        )
    };
    let (Some(phoff), Some(phentsize), Some(phnum)) = (phoff, phentsize, phnum) else {
        return fail(
            "unsupported",
            "ELF program-header metadata is unreadable".into(),
        );
    };
    let minimum_phentsize = if elf_width == 8 { 56 } else { 32 };
    if phentsize < minimum_phentsize || phnum == 0 || phnum > 4096 {
        return fail(
            "unsupported",
            "ELF program-header count or entry size is outside supported bounds".into(),
        );
    }
    let Some(table_length) = phentsize.checked_mul(phnum) else {
        return fail(
            "unsupported",
            "ELF program-header table size overflows".into(),
        );
    };
    if table_length > MAX_ELF_DYNAMIC_BYTES {
        return fail(
            "unsupported",
            "ELF program-header table exceeds the 1 MiB safety bound".into(),
        );
    }
    let Some(table_start) = elf_address.checked_add(phoff) else {
        return fail("unsupported", "ELF program-header address overflows".into());
    };
    let mut diagnostic = None;
    let mut load_ranges = Vec::new();
    let mut dynamic_segment = None;
    for index in 0..phnum {
        let Some(offset) = index.checked_mul(phentsize) else {
            continue;
        };
        let Some(entry_start) = table_start.checked_add(offset as u64) else {
            diagnostic.get_or_insert_with(|| "ELF program-header address overflows".into());
            continue;
        };
        let Some(entry_end) = entry_start.checked_add(phentsize as u64) else {
            diagnostic.get_or_insert_with(|| "ELF program-header end overflows".into());
            continue;
        };
        let Some(program_header) = read_user_range(
            image,
            root,
            pointer_width,
            entry_start,
            entry_end,
            phentsize,
            known_kernel_mapping,
        ) else {
            diagnostic.get_or_insert_with(|| {
                "one or more ELF program-header entries are unreadable".into()
            });
            continue;
        };
        let Some(kind) = read_u32(&program_header, 0) else {
            diagnostic.get_or_insert_with(|| "ELF program-header type is unreadable".into());
            continue;
        };
        let (virtual_offset, memory_size_offset) = if elf_width == 8 { (16, 40) } else { (8, 20) };
        let (Some(virtual_address), Some(memory_size)) = (
            read_integer(&program_header, virtual_offset, elf_width),
            read_integer(&program_header, memory_size_offset, elf_width),
        ) else {
            diagnostic.get_or_insert_with(|| "ELF program-header fields are unreadable".into());
            continue;
        };
        if kind == 1 {
            if let Some(end) = virtual_address.checked_add(memory_size)
                && end > virtual_address
            {
                load_ranges.push((virtual_address, end));
            }
        } else if kind == 2 && dynamic_segment.is_none() {
            dynamic_segment = Some((virtual_address, memory_size));
        }
    }
    let Some(min_load) = load_ranges.iter().map(|(start, _)| *start).min() else {
        return fail("unsupported", "ELF has no valid PT_LOAD ranges".into());
    };
    let Some(max_load) = load_ranges.iter().map(|(_, end)| *end).max() else {
        return fail("unsupported", "ELF has no valid PT_LOAD ranges".into());
    };
    let page_aligned_min = min_load & !0xfff;
    let Some(load_bias) = elf_address.checked_sub(page_aligned_min) else {
        return fail("unsupported", "ELF load bias underflows".into());
    };
    let Some((dynamic_vaddr, dynamic_size)) = dynamic_segment else {
        return ElfRuntimeMetadata {
            load_start: Some(min_load),
            load_end: Some(max_load),
            status: "not_found",
            diagnostic: Some("ELF has no PT_DYNAMIC segment".into()),
            ..ElfRuntimeMetadata::default()
        };
    };
    let Some(dynamic_address) = load_bias.checked_add(dynamic_vaddr) else {
        return fail("unsupported", "PT_DYNAMIC address overflows".into());
    };
    let entry_size = elf_width * 2;
    let Some(dynamic_length) = usize::try_from(dynamic_size)
        .ok()
        .filter(|length| *length >= entry_size)
        .map(|length| length.min(MAX_ELF_DYNAMIC_BYTES) / entry_size * entry_size)
    else {
        return fail("unsupported", "PT_DYNAMIC size is invalid".into());
    };
    if dynamic_size > MAX_ELF_DYNAMIC_BYTES as u64 {
        diagnostic.get_or_insert_with(|| "PT_DYNAMIC scan was truncated at 1 MiB".into());
    }
    let mut string_table = None;
    let mut string_table_size = None;
    let mut soname_offset = None;
    let mut needed_offsets = Vec::new();
    let mut terminated = false;
    let entry_count = dynamic_length / entry_size;
    let mut index = 0usize;
    'dynamic: while index < entry_count {
        let Some(address) = dynamic_address.checked_add((index * entry_size) as u64) else {
            diagnostic.get_or_insert_with(|| "PT_DYNAMIC entry address overflows".into());
            break;
        };
        let page_remaining = 0x1000usize - (address as usize & 0xfff);
        let entries_in_chunk = (page_remaining / entry_size)
            .max(1)
            .min(entry_count - index);
        let chunk_length = entries_in_chunk * entry_size;
        let Some(chunk_end) = address.checked_add(chunk_length as u64) else {
            diagnostic.get_or_insert_with(|| "PT_DYNAMIC chunk end overflows".into());
            break;
        };
        let Some(dynamic) = read_user_range(
            image,
            root,
            pointer_width,
            address,
            chunk_end,
            chunk_length,
            known_kernel_mapping,
        ) else {
            diagnostic.get_or_insert_with(|| "one or more PT_DYNAMIC pages are unreadable".into());
            index += entries_in_chunk;
            continue;
        };
        for entry in dynamic.chunks_exact(entry_size) {
            let Some(tag) = read_integer(entry, 0, elf_width) else {
                diagnostic.get_or_insert_with(|| "PT_DYNAMIC tag is unreadable".into());
                continue;
            };
            if tag == 0 {
                terminated = true;
                break 'dynamic;
            }
            let Some(value) = read_integer(entry, elf_width, elf_width) else {
                diagnostic.get_or_insert_with(|| "PT_DYNAMIC value is unreadable".into());
                continue;
            };
            match tag {
                1 => needed_offsets.push(value),
                5 => string_table = Some(value),
                10 => string_table_size = Some(value),
                14 => soname_offset = Some(value),
                _ => {}
            }
        }
        index += entries_in_chunk;
    }
    if !terminated && diagnostic.is_none() {
        diagnostic = Some("PT_DYNAMIC has no DT_NULL terminator within the scan bound".into());
    }
    let Some(string_table_value) = string_table else {
        return ElfRuntimeMetadata {
            load_start: Some(min_load),
            load_end: Some(max_load),
            status: "incomplete",
            diagnostic: Some("DT_STRTAB is absent from PT_DYNAMIC".into()),
            ..ElfRuntimeMetadata::default()
        };
    };
    if needed_offsets.is_empty() {
        return ElfRuntimeMetadata {
            load_start: Some(min_load),
            load_end: Some(max_load),
            status: "not_found",
            diagnostic: Some("ELF has no DT_NEEDED entries".into()),
            ..ElfRuntimeMetadata::default()
        };
    }
    if needed_offsets.len() > MAX_ELF_NEEDED_COUNT {
        needed_offsets.truncate(MAX_ELF_NEEDED_COUNT);
        diagnostic.get_or_insert_with(|| {
            format!("DT_NEEDED list was capped at {MAX_ELF_NEEDED_COUNT} entries")
        });
    }
    let read_dynamic_string = |offset: u64| {
        if string_table_size.is_some_and(|size| offset >= size) {
            return None;
        }
        let offset = usize::try_from(offset).ok()?;
        if string_table_size.is_some_and(|size| {
            size.checked_sub(offset as u64)
                .is_none_or(|remaining| remaining == 0)
        }) {
            return None;
        }
        let direct_table = string_table_value;
        let relocated_table = load_bias.checked_add(string_table_value);
        [Some(direct_table), relocated_table]
            .into_iter()
            .flatten()
            .find_map(|table| {
                let address = table.checked_add(offset as u64)?;
                read_user_c_string(image, root, pointer_width, address, known_kernel_mapping)
                    .filter(|name| !name.is_empty())
            })
    };
    let mut needed = Vec::new();
    let mut missed_needed = 0usize;
    for offset in needed_offsets {
        if let Some(name) = read_dynamic_string(offset).filter(|name| !name.is_empty()) {
            needed.push(name);
        } else {
            missed_needed += 1;
        }
    }
    let soname = soname_offset
        .and_then(read_dynamic_string)
        .filter(|name| !name.is_empty());
    if missed_needed > 0 {
        diagnostic.get_or_insert_with(|| format!("{missed_needed} DT_NEEDED names are unreadable"));
    }
    if soname_offset.is_some() && soname.is_none() {
        diagnostic.get_or_insert_with(|| "DT_SONAME name is unreadable".into());
    }
    if needed.is_empty() {
        return ElfRuntimeMetadata {
            load_start: Some(min_load),
            load_end: Some(max_load),
            soname,
            status: "incomplete",
            diagnostic: diagnostic.or_else(|| Some("DT_NEEDED names were not recovered".into())),
            ..ElfRuntimeMetadata::default()
        };
    }
    ElfRuntimeMetadata {
        load_start: Some(min_load),
        load_end: Some(max_load),
        soname,
        needed,
        status: if diagnostic.is_some() {
            "partial"
        } else {
            "complete"
        },
        diagnostic,
    }
}

fn recover_elf_link_maps(
    image: &MemoryImage,
    root: u64,
    pointer_width: usize,
    elf_address: u64,
    known_kernel_mapping: Option<(u64, u64)>,
    seen_load_addresses: &mut HashSet<u64>,
) -> (Vec<LinuxLibraryMap>, Option<String>) {
    if !matches!(pointer_width, 4 | 8) {
        return (
            Vec::new(),
            Some("unsupported page-table pointer width for ELF link maps".into()),
        );
    }
    let Some(ident_end) = elf_address.checked_add(16) else {
        return (
            Vec::new(),
            Some("ELF identification address overflowed".into()),
        );
    };
    let Some(ident) = read_user_range(
        image,
        root,
        pointer_width,
        elf_address,
        ident_end,
        16,
        known_kernel_mapping,
    ) else {
        return (
            Vec::new(),
            Some(format!("ELF header at 0x{elf_address:x} is unreadable")),
        );
    };
    let elf_width = match ident.get(4) {
        Some(1) => 4,
        Some(2) => 8,
        _ => return (Vec::new(), Some("ELF class is unsupported".into())),
    };
    if ident.get(5) != Some(&1) {
        return (
            Vec::new(),
            Some("big-endian ELF link maps are not supported by this x86/x86_64 reader".into()),
        );
    }
    let is_64 = elf_width == 8;
    let header_size = if is_64 { 64usize } else { 52usize };
    let Some(header_end) = elf_address.checked_add(header_size as u64) else {
        return (Vec::new(), Some("ELF header address overflowed".into()));
    };
    let Some(header) = read_user_range(
        image,
        root,
        pointer_width,
        elf_address,
        header_end,
        header_size,
        known_kernel_mapping,
    ) else {
        return (
            Vec::new(),
            Some(format!("ELF header at 0x{elf_address:x} is unreadable")),
        );
    };
    let Some(elf_type) = read_u16(&header, 16) else {
        return (Vec::new(), Some("ELF type is unreadable".into()));
    };
    if !matches!(elf_type, 2 | 3) {
        return (
            Vec::new(),
            Some(format!(
                "ELF type {elf_type} is not a loaded executable or shared object"
            )),
        );
    }
    let (phoff, phentsize, phnum) = if is_64 {
        (
            read_u64(&header, 32),
            read_u16(&header, 54).map(usize::from),
            read_u16(&header, 56).map(usize::from),
        )
    } else {
        (
            read_u32(&header, 28).map(u64::from),
            read_u16(&header, 42).map(usize::from),
            read_u16(&header, 44).map(usize::from),
        )
    };
    let (Some(phoff), Some(phentsize), Some(phnum)) = (phoff, phentsize, phnum) else {
        return (
            Vec::new(),
            Some("ELF program-header metadata is unreadable".into()),
        );
    };
    let expected_phdr_size = if is_64 { 56 } else { 32 };
    if phentsize < expected_phdr_size || phnum == 0 || phnum > 4096 {
        return (
            Vec::new(),
            Some("ELF program-header count or size is outside supported bounds".into()),
        );
    }
    let Some(table_address) = elf_address.checked_add(phoff) else {
        return (
            Vec::new(),
            Some("ELF program-header address overflowed".into()),
        );
    };
    let Some(table_length) = phentsize.checked_mul(phnum) else {
        return (
            Vec::new(),
            Some("ELF program-header table length overflowed".into()),
        );
    };
    let Some(table_end) = table_address.checked_add(table_length as u64) else {
        return (
            Vec::new(),
            Some("ELF program-header table end overflowed".into()),
        );
    };
    let Some(program_headers) = read_user_range(
        image,
        root,
        pointer_width,
        table_address,
        table_end,
        1024 * 1024,
        known_kernel_mapping,
    ) else {
        return (
            Vec::new(),
            Some("ELF program-header table is unreadable".into()),
        );
    };
    let mut result = Vec::new();
    let mut seen_link_maps = HashSet::new();
    for index in 0..phnum {
        let offset = index * phentsize;
        if read_u32(&program_headers, offset) != Some(2) {
            continue;
        }
        let (virtual_address, memory_size) = if is_64 {
            (
                read_u64(&program_headers, offset + 16),
                read_u64(&program_headers, offset + 40),
            )
        } else {
            (
                read_u32(&program_headers, offset + 8).map(u64::from),
                read_u32(&program_headers, offset + 20).map(u64::from),
            )
        };
        let (Some(mut dynamic_address), Some(memory_size)) = (virtual_address, memory_size) else {
            continue;
        };
        if elf_type == 3 {
            let Some(relocated) = elf_address.checked_add(dynamic_address) else {
                continue;
            };
            dynamic_address = relocated;
        }
        let max_dynamic_size = (if is_64 { 16usize } else { 8usize }) * 4096;
        let dynamic_length = usize::try_from(memory_size)
            .ok()
            .filter(|length| *length > 0)
            .map(|length| length.min(max_dynamic_size))
            .unwrap_or(0);
        if dynamic_length < if is_64 { 16 } else { 8 } {
            continue;
        }
        let Some(dynamic_end) = dynamic_address.checked_add(dynamic_length as u64) else {
            continue;
        };
        let Some(dynamic) = read_user_range(
            image,
            root,
            pointer_width,
            dynamic_address,
            dynamic_end,
            max_dynamic_size,
            known_kernel_mapping,
        ) else {
            continue;
        };
        let entry_size = if is_64 { 16 } else { 8 };
        for entry in dynamic.chunks_exact(entry_size) {
            let Some(tag) = read_integer(entry, 0, elf_width) else {
                break;
            };
            if tag == 0 {
                break;
            }
            if tag != 3 {
                continue;
            }
            let Some(got_address) = read_integer(entry, elf_width, elf_width) else {
                continue;
            };
            let Some(link_pointer_address) = got_address.checked_add(elf_width as u64) else {
                continue;
            };
            let Some(link_map_address) = read_user_pointer(
                image,
                root,
                pointer_width,
                elf_width,
                link_pointer_address,
                known_kernel_mapping,
            ) else {
                continue;
            };
            let link_map_size = elf_width * 5;
            let mut current = link_map_address;
            for _ in 0..4096 {
                if current == 0 || !seen_link_maps.insert(current) {
                    break;
                }
                let Some(link_map) = read_user_range(
                    image,
                    root,
                    pointer_width,
                    current,
                    current.saturating_add(link_map_size as u64),
                    link_map_size,
                    known_kernel_mapping,
                ) else {
                    break;
                };
                let Some(load_address) = read_integer(&link_map, 0, elf_width) else {
                    break;
                };
                let Some(name_pointer) = read_integer(&link_map, elf_width, elf_width) else {
                    break;
                };
                let Some(next) = read_integer(&link_map, elf_width * 3, elf_width) else {
                    break;
                };
                if load_address != 0
                    && name_pointer != 0
                    && seen_load_addresses.insert(load_address)
                {
                    if let Some(path) = read_user_c_string(
                        image,
                        root,
                        pointer_width,
                        name_pointer,
                        known_kernel_mapping,
                    ) {
                        if !path.is_empty() {
                            result.push(LinuxLibraryMap {
                                load_address,
                                link_map_address: current,
                                path,
                            });
                        }
                    }
                }
                current = next;
            }
        }
    }
    (result, None)
}

fn read_user_pointer(
    image: &MemoryImage,
    root: u64,
    page_table_width: usize,
    value_width: usize,
    address: u64,
    known_kernel_mapping: Option<(u64, u64)>,
) -> Option<u64> {
    let end = address.checked_add(value_width as u64)?;
    let bytes = read_user_range(
        image,
        root,
        page_table_width,
        address,
        end,
        value_width,
        known_kernel_mapping,
    )?;
    read_integer(&bytes, 0, value_width)
}

fn read_user_c_string(
    image: &MemoryImage,
    root: u64,
    pointer_width: usize,
    address: u64,
    known_kernel_mapping: Option<(u64, u64)>,
) -> Option<String> {
    let mut bytes = Vec::with_capacity(256);
    while bytes.len() < 256 {
        let current = address.checked_add(bytes.len() as u64)?;
        let page_remaining = 0x1000usize - (current as usize & 0xfff);
        let chunk_len = page_remaining.min(256 - bytes.len());
        let chunk_end = current.checked_add(chunk_len as u64)?;
        let chunk = read_user_range(
            image,
            root,
            pointer_width,
            current,
            chunk_end,
            chunk_len,
            known_kernel_mapping,
        )?;
        if let Some(nul) = chunk.iter().position(|byte| *byte == 0) {
            bytes.extend_from_slice(&chunk[..nul]);
            return Some(String::from_utf8_lossy(&bytes).into_owned());
        }
        bytes.extend_from_slice(&chunk);
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

fn read_integer(bytes: &[u8], offset: usize, width: usize) -> Option<u64> {
    match width {
        4 => read_u32(bytes, offset).map(u64::from),
        8 => read_u64(bytes, offset),
        _ => None,
    }
}

fn relocate_elf_dynamic_address(
    value: u64,
    load_bias: u64,
    regions: &[LinuxMemoryRegion],
) -> Option<u64> {
    if regions
        .iter()
        .any(|region| value >= region.start && value < region.end)
    {
        Some(value)
    } else {
        load_bias.checked_add(value)
    }
}

fn elf_path_basename(path: &str) -> &str {
    path.trim_end_matches(" (deleted)")
        .rsplit('/')
        .next()
        .unwrap_or(path)
}

fn elf_module_aliases(path: &str, info: &LinuxElfDependencyInfo) -> HashSet<String> {
    let mut aliases = HashSet::from([path.to_string(), elf_path_basename(path).to_string()]);
    if let Some(soname) = info.soname.as_ref() {
        aliases.insert(soname.clone());
    }
    aliases
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?,
    ))
}

fn supports_rb_vma_layout(layout: &RegionLayout) -> bool {
    let (Some(root), Some(vm_rb), Some(node_size), Some(left), Some(right)) = (
        layout.mm_rb_node,
        layout.vm_rb,
        layout.rb_node_size,
        layout.rb_left,
        layout.rb_right,
    ) else {
        return false;
    };
    root.checked_add(layout.pointer_width)
        .is_some_and(|end| end <= layout.mm_size)
        && node_size > 0
        && node_size <= 4096
        && vm_rb
            .checked_add(node_size)
            .is_some_and(|end| end <= layout.vma_size)
        && [left, right].into_iter().all(|offset| {
            offset
                .checked_add(layout.pointer_width)
                .is_some_and(|end| end <= node_size)
        })
}

fn parse_region_layout(profile: &LinuxProfile) -> Option<RegionLayout> {
    let task = parse_task_layout_from_profile(profile)?;
    let get = |structure: &str, member: &str| {
        profile
            .isf
            .as_ref()
            .and_then(|isf| isf_member_offset(isf, structure, member))
            .or_else(|| dwarf_member_offset(&profile.dwarf, structure, member))
    };
    let size = |structure: &str| {
        profile
            .isf
            .as_ref()
            .and_then(|isf| isf_structure_size(isf, structure))
            .or_else(|| dwarf_structure_size(&profile.dwarf, structure))
    };
    let file_size = size("file");
    let file_path = get("file", "f_path");
    let file_dentry = get("file", "dentry")
        .or_else(|| get("file", "f_dentry"))
        .or_else(|| {
            file_path
                .zip(get("path", "dentry"))
                .and_then(|(path, dentry)| path.checked_add(dentry))
        });
    let file_mount = get("file", "mnt").or_else(|| {
        file_path
            .zip(get("path", "mnt"))
            .and_then(|(path, mount)| path.checked_add(mount))
    });
    let dentry_size = size("dentry");
    let layout = RegionLayout {
        pointer_width: task.pointer_width,
        task_mm: get("task_struct", "mm")?,
        mm_size: size("mm_struct")?,
        mm_mmap: get("mm_struct", "mmap"),
        mm_rb_node: get("mm_struct", "mm_rb")
            .zip(get("rb_root", "rb_node"))
            .and_then(|(root, node)| root.checked_add(node)),
        mm_mt: get("mm_struct", "mm_mt"),
        maple_tree_size: size("maple_tree"),
        maple_root: get("maple_tree", "ma_root"),
        mm_map_count: get("mm_struct", "map_count"),
        mm_start_code: get("mm_struct", "start_code"),
        mm_start_brk: get("mm_struct", "start_brk"),
        mm_brk: get("mm_struct", "brk"),
        mm_start_stack: get("mm_struct", "start_stack"),
        mm_context_vdso: get("mm_struct", "context")
            .zip(get("mm_context_t", "vdso"))
            .and_then(|(context, vdso)| context.checked_add(vdso)),
        mm_pgd: get("mm_struct", "pgd"),
        vma_size: size("vm_area_struct")?,
        vm_start: get("vm_area_struct", "vm_start")?,
        vm_end: get("vm_area_struct", "vm_end")?,
        vm_next: get("vm_area_struct", "vm_next"),
        vm_rb: get("vm_area_struct", "vm_rb"),
        rb_node_size: size("rb_node"),
        rb_left: get("rb_node", "rb_left"),
        rb_right: get("rb_node", "rb_right"),
        vm_flags: get("vm_area_struct", "vm_flags")?,
        vm_pgoff: get("vm_area_struct", "vm_pgoff")?,
        vm_file: get("vm_area_struct", "vm_file")?,
        file_size,
        file_mount,
        file_dentry,
        dentry_inode: get("dentry", "d_inode"),
        inode_size: size("inode"),
        inode_number: get("inode", "i_ino"),
        inode_superblock: get("inode", "i_sb"),
        superblock_size: size("super_block"),
        superblock_device: get("super_block", "s_dev"),
        vfsmount_size: size("vfsmount"),
        vfsmount_parent: get("vfsmount", "mnt_parent"),
        vfsmount_mountpoint: get("vfsmount", "mnt_mountpoint"),
        vfsmount_root: get("vfsmount", "mnt_root"),
        mount_size: size("mount"),
        mount_vfsmount: get("mount", "mnt"),
        mount_parent: get("mount", "mnt_parent"),
        mount_mountpoint: get("mount", "mnt_mountpoint"),
        dentry_size,
        dentry_parent: get("dentry", "d_parent"),
        dentry_name_len: get("dentry", "d_name")
            .and_then(|offset| get("qstr", "len").and_then(|name| offset.checked_add(name))),
        dentry_name: get("dentry", "d_name")
            .and_then(|offset| get("qstr", "name").and_then(|name| offset.checked_add(name))),
    };
    let rb_layout_valid = supports_rb_vma_layout(&layout);
    if !matches!(layout.pointer_width, 4 | 8)
        || layout.mm_size == 0
        || layout.mm_size > 1024 * 1024
        || layout.vma_size < 32
        || layout.vma_size > 1024 * 1024
        || layout
            .task_mm
            .checked_add(layout.pointer_width)
            .is_none_or(|end| end > task.size)
        || [layout.mm_mmap, layout.mm_rb_node, layout.mm_mt]
            .into_iter()
            .flatten()
            .any(|offset| {
                offset
                    .checked_add(layout.pointer_width)
                    .is_none_or(|end| end > layout.mm_size)
            })
        || layout
            .mm_mt
            .zip(layout.maple_tree_size)
            .is_some_and(|(offset, size)| {
                offset
                    .checked_add(size)
                    .is_none_or(|end| end > layout.mm_size)
            })
        || (layout.mm_mmap.is_some()
            && layout.vm_next.is_none()
            && layout.mm_rb_node.is_none()
            && layout.mm_mt.is_none())
        || (layout.mm_mmap.is_none()
            && layout.mm_rb_node.is_none()
            && (layout.pointer_width != 8
                || layout.mm_mt.is_none()
                || layout.maple_tree_size.is_none()
                || layout.maple_root.is_none_or(|offset| {
                    offset
                        .checked_add(layout.pointer_width)
                        .is_none_or(|end| end > layout.maple_tree_size.unwrap_or(0))
                })))
        || (layout.mm_mmap.is_none()
            && layout.mm_mt.is_none()
            && layout.mm_rb_node.is_some()
            && !rb_layout_valid)
        || [
            Some(layout.vm_start),
            Some(layout.vm_end),
            layout.vm_next,
            Some(layout.vm_flags),
            Some(layout.vm_pgoff),
            Some(layout.vm_file),
        ]
        .into_iter()
        .flatten()
        .any(|offset| {
            offset
                .checked_add(layout.pointer_width)
                .is_none_or(|end| end > layout.vma_size)
        })
        || layout
            .file_dentry
            .zip(layout.file_size)
            .is_some_and(|(offset, size)| {
                offset
                    .checked_add(layout.pointer_width)
                    .is_none_or(|end| end > size)
            })
        || layout
            .file_mount
            .zip(layout.file_size)
            .is_some_and(|(offset, size)| {
                offset
                    .checked_add(layout.pointer_width)
                    .is_none_or(|end| end > size)
            })
        || layout
            .dentry_inode
            .zip(layout.dentry_size)
            .is_some_and(|(offset, size)| {
                offset
                    .checked_add(layout.pointer_width)
                    .is_none_or(|end| end > size)
            })
    {
        return None;
    }
    Some(layout)
}

fn decode_vm_flags(flags: u64) -> (String, bool) {
    let mut permissions = String::with_capacity(3);
    permissions.push(if flags & 1 != 0 { 'r' } else { '-' });
    permissions.push(if flags & 2 != 0 { 'w' } else { '-' });
    permissions.push(if flags & 4 != 0 { 'x' } else { '-' });
    (permissions, flags & 8 != 0)
}

fn anonymous_mapping_name(
    mm: &[u8],
    layout: &RegionLayout,
    start: u64,
    end: u64,
) -> Option<String> {
    if let (Some(start_brk), Some(brk)) = (layout.mm_start_brk, layout.mm_brk)
        && read_pointer(mm, start_brk, layout.pointer_width)
            .zip(read_pointer(mm, brk, layout.pointer_width))
            .is_some_and(|(heap_start, heap_end)| {
                start <= heap_start && end >= heap_end && heap_end > heap_start
            })
    {
        return Some("[heap]".into());
    }
    if let Some(stack_offset) = layout.mm_start_stack
        && read_pointer(mm, stack_offset, layout.pointer_width)
            .is_some_and(|stack| start <= stack && stack < end)
    {
        return Some("[stack]".into());
    }
    Some("[anonymous]".into())
}

fn read_dentry_path(
    image: &MemoryImage,
    dentry: u64,
    mount: Option<u64>,
    layout: &RegionLayout,
    direct_map_base: u64,
) -> (Option<String>, bool) {
    let dentry_layout = match dentry_path_layout(layout) {
        Some(layout) => layout,
        None => return (None, false),
    };
    let mounted = read_mounted_dentry_path(
        image,
        dentry,
        mount,
        layout,
        direct_map_base,
        &dentry_layout,
    );
    let mount_succeeded = mounted.is_some();
    (
        mounted.or_else(|| read_dentry_chain(image, dentry, &dentry_layout, direct_map_base)),
        mount_succeeded,
    )
}

pub(crate) fn recover_mount_cache_path(
    image: &MemoryImage,
    profile: &LinuxProfile,
    direct_map_base: u64,
    mount_address: u64,
    superblock_root: u64,
) -> Option<String> {
    let layout = parse_region_layout(profile)?;
    let dentry_layout = dentry_path_layout(&layout)?;
    read_mounted_dentry_path(
        image,
        superblock_root,
        Some(mount_address),
        &layout,
        direct_map_base,
        &dentry_layout,
    )
}

#[derive(Clone, Copy)]
struct DentryPathLayout {
    pointer_width: usize,
    size: usize,
    parent: usize,
    name_len: usize,
    name: usize,
}

fn dentry_path_layout(layout: &RegionLayout) -> Option<DentryPathLayout> {
    let (Some(size), Some(parent_offset), Some(name_len_offset), Some(name_pointer_offset)) = (
        layout.dentry_size,
        layout.dentry_parent,
        layout.dentry_name_len,
        layout.dentry_name,
    ) else {
        return None;
    };
    Some(DentryPathLayout {
        pointer_width: layout.pointer_width,
        size,
        parent: parent_offset,
        name_len: name_len_offset,
        name: name_pointer_offset,
    })
}

fn read_mounted_dentry_path(
    image: &MemoryImage,
    mut dentry: u64,
    mount: Option<u64>,
    layout: &RegionLayout,
    direct_map_base: u64,
    dentry_layout: &DentryPathLayout,
) -> Option<String> {
    let (Some(mut current_mount), Some(vfsmount_size), Some(vfsmount_root)) =
        (mount, layout.vfsmount_size, layout.vfsmount_root)
    else {
        return None;
    };
    let embedded_offset =
        if layout.vfsmount_parent.is_none() || layout.vfsmount_mountpoint.is_none() {
            Some(layout.mount_vfsmount? as u64)
        } else {
            None
        };
    let mut names = Vec::new();
    let mut seen_mounts = HashSet::new();
    for _ in 0..MAX_MOUNT_DEPTH {
        if !seen_mounts.insert(current_mount) {
            return None;
        }
        let physical = current_mount.checked_sub(direct_map_base)?;
        let vfsmount = image.read_page_frame_range(physical, vfsmount_size).ok()?;
        let (parent_mount, mountpoint, current_container) =
            if let (Some(parent), Some(mountpoint)) =
                (layout.vfsmount_parent, layout.vfsmount_mountpoint)
            {
                (
                    read_pointer(&vfsmount, parent, layout.pointer_width)?,
                    read_pointer(&vfsmount, mountpoint, layout.pointer_width)?,
                    current_mount,
                )
            } else {
                let container_address = current_mount.checked_sub(embedded_offset?)?;
                let container_physical = container_address.checked_sub(direct_map_base)?;
                let container = image
                    .read_page_frame_range(container_physical, layout.mount_size?)
                    .ok()?;
                (
                    read_pointer(&container, layout.mount_parent?, layout.pointer_width)?,
                    read_pointer(&container, layout.mount_mountpoint?, layout.pointer_width)?,
                    container_address,
                )
            };
        let root_dentry = read_pointer(&vfsmount, vfsmount_root, layout.pointer_width)?;
        if parent_mount == 0 || mountpoint == 0 || root_dentry == 0 {
            return None;
        }
        if !append_dentries_until(
            image,
            &mut dentry,
            root_dentry,
            &mut names,
            direct_map_base,
            dentry_layout,
        ) {
            return None;
        }
        if parent_mount == current_container {
            names.reverse();
            return Some(format!("/{}", names.join("/")));
        }
        dentry = mountpoint;
        current_mount = match embedded_offset {
            Some(offset) => parent_mount.checked_add(offset)?,
            None => parent_mount,
        };
    }
    None
}

fn read_dentry_chain(
    image: &MemoryImage,
    mut dentry: u64,
    layout: &DentryPathLayout,
    direct_map_base: u64,
) -> Option<String> {
    let mut names = Vec::new();
    let mut visited = HashSet::new();
    for _ in 0..MAX_DENTRY_DEPTH {
        if !visited.insert(dentry) {
            return None;
        }
        let physical = dentry.checked_sub(direct_map_base)?;
        let bytes = image.read_page_frame_range(physical, layout.size).ok()?;
        let parent = read_pointer(&bytes, layout.parent, layout.pointer_width)?;
        let len = read_u32(&bytes, layout.name_len)? as usize;
        let name_pointer = read_pointer(&bytes, layout.name, layout.pointer_width)?;
        if len > MAX_NAME_BYTES {
            return None;
        }
        if len > 0 {
            let name_address = name_pointer.checked_sub(direct_map_base)?;
            let name = image.read_page_frame_range(name_address, len).ok()?;
            if parent == dentry && name.as_slice() == b"/" {
                break;
            }
            if name.iter().any(|byte| *byte == 0 || *byte == b'/') {
                return None;
            }
            names.push(String::from_utf8_lossy(&name).into_owned());
        }
        if parent == dentry {
            break;
        }
        dentry = parent;
    }
    if names.is_empty() {
        return Some("/".into());
    }
    names.reverse();
    Some(format!("/{}", names.join("/")))
}

fn append_dentries_until(
    image: &MemoryImage,
    dentry: &mut u64,
    stop: u64,
    names: &mut Vec<String>,
    direct_map_base: u64,
    layout: &DentryPathLayout,
) -> bool {
    let mut visited = HashSet::new();
    for _ in 0..MAX_DENTRY_DEPTH {
        if *dentry == stop {
            return true;
        }
        if !visited.insert(*dentry) {
            return false;
        }
        let Some(physical) = dentry.checked_sub(direct_map_base) else {
            return false;
        };
        let Ok(bytes) = image.read_page_frame_range(physical, layout.size) else {
            return false;
        };
        let (Some(parent), Some(len), Some(name_pointer)) = (
            read_pointer(&bytes, layout.parent, layout.pointer_width),
            read_u32(&bytes, layout.name_len).map(|value| value as usize),
            read_pointer(&bytes, layout.name, layout.pointer_width),
        ) else {
            return false;
        };
        if len > MAX_NAME_BYTES {
            return false;
        }
        if len > 0 {
            let Some(name_address) = name_pointer.checked_sub(direct_map_base) else {
                return false;
            };
            let Ok(name) = image.read_page_frame_range(name_address, len) else {
                return false;
            };
            if name.iter().any(|byte| *byte == 0 || *byte == b'/') {
                return false;
            }
            names.push(String::from_utf8_lossy(&name).into_owned());
        }
        if parent == *dentry {
            return false;
        }
        *dentry = parent;
    }
    false
}

fn read_kernel_pointer(
    image: &MemoryImage,
    address: u64,
    width: usize,
    direct_map_base: u64,
) -> Option<u64> {
    let physical = address.checked_sub(direct_map_base)?;
    let bytes = image.read_page_frame_range(physical, width).ok()?;
    read_pointer(&bytes, 0, width)
}

fn read_pointer_at_file(image: &MemoryImage, offset: u64, width: usize) -> Option<u64> {
    let bytes = image.read_file_range(offset, width).ok()?;
    read_pointer(bytes, 0, width)
}

fn read_i32(bytes: &[u8], offset: usize) -> Option<i32> {
    Some(i32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[test]
    fn decodes_linux_vma_permissions_and_shared_flag() {
        assert_eq!(decode_vm_flags(0x1 | 0x4), ("r-x".into(), false));
        assert_eq!(decode_vm_flags(0x1 | 0x2 | 0x8), ("rw-".into(), true));
    }

    #[test]
    fn walks_x86_64_maple_range_node_to_leaf_vmas() {
        static NEXT_IMAGE: AtomicU64 = AtomicU64::new(0);
        let image_path = std::env::temp_dir().join(format!(
            "mae-maple-test-{}-{}.raw",
            std::process::id(),
            NEXT_IMAGE.fetch_add(1, Ordering::Relaxed)
        ));
        let mut bytes = vec![0u8; 0x4000];
        let root_node = 0x1000usize;
        let leaf_node = 0x2000usize;
        let put_u64 = |bytes: &mut [u8], offset: usize, value: u64| {
            bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        };
        // maple_range_64 internal root, with one maple_leaf_64 child.
        put_u64(
            &mut bytes,
            root_node + 128,
            (leaf_node as u64) | (1 << 3) | 4,
        );
        put_u64(&mut bytes, leaf_node + 128, 0xffff_8880_1000_0000);
        put_u64(&mut bytes, leaf_node + 136, 0xffff_8880_2000_0000);
        // Low XArray-style internal markers are not VMA pointers.
        put_u64(&mut bytes, leaf_node + 144, 0x0d);
        fs::write(&image_path, bytes).unwrap();
        let image = MemoryImage::open(&image_path).unwrap();
        let layout = RegionLayout {
            pointer_width: 8,
            task_mm: 0,
            mm_size: 0,
            mm_mmap: None,
            mm_rb_node: None,
            mm_mt: None,
            maple_tree_size: None,
            maple_root: None,
            mm_map_count: None,
            mm_start_code: None,
            mm_start_brk: None,
            mm_brk: None,
            mm_start_stack: None,
            mm_pgd: None,
            vma_size: 0,
            vm_start: 0,
            vm_end: 8,
            vm_next: None,
            vm_rb: None,
            rb_node_size: None,
            rb_left: None,
            rb_right: None,
            vm_flags: 16,
            vm_pgoff: 24,
            vm_file: 32,
            file_size: None,
            file_mount: None,
            file_dentry: None,
            dentry_inode: None,
            inode_size: None,
            inode_number: None,
            inode_superblock: None,
            superblock_size: None,
            superblock_device: None,
            vfsmount_size: None,
            vfsmount_parent: None,
            vfsmount_mountpoint: None,
            vfsmount_root: None,
            mount_size: None,
            mount_vfsmount: None,
            mount_parent: None,
            mount_mountpoint: None,
            dentry_size: None,
            dentry_parent: None,
            dentry_name_len: None,
            dentry_name: None,
        };
        let root = (root_node as u64) | (2 << 3) | 4 | 2;
        let (vmas, diagnostic) = collect_maple_vma_addresses(&image, root, &layout, 0);
        drop(image);
        fs::remove_file(image_path).unwrap();
        assert_eq!(diagnostic, None);
        assert_eq!(vmas, [0xffff_8880_1000_0000, 0xffff_8880_2000_0000]);
    }
}
