use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_dyld_maps::scan_macos_dyld_maps;
use crate::macos_malfind::resolve_region_backing;
use crate::macos_memory_regions::scan_macos_memory_regions;
use crate::macos_processes::{load_isf, read_virtual_u32, read_virtual_u64};
use crate::x86_paging::read_virtual_range_x86_64;

const MAX_PROCESSES: usize = 100_000;
const MAX_REGIONS_PER_PROCESS: usize = 100_000;
const MH_MAGIC: &[u8] = &[0xce, 0xfa, 0xed, 0xfe];
const MH_MAGIC_64: &[u8] = &[0xcf, 0xfa, 0xed, 0xfe];

#[derive(Clone, Debug, Serialize)]
pub struct MacosLoaderModuleRow {
    pub start: u64,
    pub image_file_path: Option<String>,
    pub in_vm_map: bool,
    pub in_dyld: bool,
    pub backing_status: &'static str,
    pub backing_diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosLoaderModuleProcess {
    pub pid: i32,
    pub name: String,
    pub rows: Vec<MacosLoaderModuleRow>,
    pub unreadable_mapping_count: usize,
    pub status: &'static str,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosLdrModulesResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub symbol_source: Option<String>,
    pub processes: Vec<MacosLoaderModuleProcess>,
    pub process_count: usize,
    pub row_count: usize,
    pub partial_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

/// Compare Mach-O mappings found in process vm_map ranges with dyld's image list.
pub fn scan_macos_ldrmodules(
    image: &MemoryImage,
    pid_filter: Option<i32>,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosLdrModulesResult> {
    let max_results = max_results.clamp(1, MAX_PROCESSES);
    let regions = scan_macos_memory_regions(image, pid_filter, MAX_PROCESSES, symbols_path)?;
    let Some(symbol_source) = regions.symbol_source.clone() else {
        return Ok(empty_result(regions, max_results));
    };
    let Some(kernel_root) = regions.kernel_page_table_root else {
        return Ok(empty_result(regions, max_results));
    };
    let Some(slide) = regions.kaslr_slide else {
        return Ok(empty_result(regions, max_results));
    };
    let dyld = scan_macos_dyld_maps(
        image,
        pid_filter,
        MAX_PROCESSES,
        Some(Path::new(&symbol_source)),
    )?;
    let isf = load_isf(Path::new(&symbol_source))?;
    let proc_fields = fields(&isf, "proc")?;
    let task_offset = field_offset(proc_fields, "task")?;
    let task_fields = fields(&isf, "task")?;
    let task_map_offset = field_offset(task_fields, "map")?;
    let map_fields = fields(&isf, &pointer_subtype(task_fields, "map")?)?;
    let map_pmap_offset = field_offset(map_fields, "pmap")?;
    let pmap_fields = fields(&isf, &pointer_subtype(map_fields, "pmap")?)?;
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

    let dyld_by_pid: HashMap<i32, HashMap<u64, Option<String>>> = dyld
        .processes
        .into_iter()
        .map(|p| {
            let images = p
                .images
                .into_iter()
                .map(|i| (i.image_load_address, i.image_file_path))
                .collect();
            (p.pid, images)
        })
        .collect();
    let selected: Vec<_> = regions
        .processes
        .iter()
        .filter(|p| pid_filter.is_none_or(|pid| p.pid == pid))
        .collect();
    let truncated = selected.len() > max_results;
    let mut processes = Vec::with_capacity(selected.len().min(max_results));
    for process in selected.into_iter().take(max_results) {
        let mut rows: BTreeMap<u64, MacosLoaderModuleRow> = BTreeMap::new();
        let mut diagnostic = process.diagnostic.clone();
        let user_root = match process_user_root(
            image,
            kernel_root,
            process.kernel_virtual_address,
            task_offset,
            task_map_offset,
            map_pmap_offset,
            cr3_offset,
            mode_offset,
            mode_64,
        ) {
            Ok(root) => Some(root),
            Err(error) => {
                diagnostic = Some(format!("cannot read process address space: {error:#}"));
                None
            }
        };
        let mut status = if user_root.is_some() && process.status == "complete" {
            "complete"
        } else {
            "incomplete"
        };
        let mut unreadable_mapping_count = 0usize;
        if let Some(root) = user_root {
            for region in process.regions.iter().take(MAX_REGIONS_PER_PROCESS) {
                if region.start <= 0x1000 || region.end <= region.start {
                    continue;
                }
                if matches!(region.protection_text.as_str(), "rw-" | "r--") {
                    continue;
                }
                match read_virtual_range_x86_64(image, root, region.start, 4) {
                    Ok(bytes)
                        if bytes.as_slice() == MH_MAGIC || bytes.as_slice() == MH_MAGIC_64 =>
                    {
                        rows.insert(
                            region.start,
                            MacosLoaderModuleRow {
                                start: region.start,
                                image_file_path: None,
                                in_vm_map: true,
                                in_dyld: false,
                                backing_status: "unresolved",
                                backing_diagnostic: None,
                            },
                        );
                    }
                    Ok(_) => {}
                    Err(_) => unreadable_mapping_count += 1,
                }
            }
        }
        if unreadable_mapping_count > 0 {
            status = "incomplete";
            diagnostic = Some(format!(
                "could not read the first four bytes of {unreadable_mapping_count} eligible vm_map ranges"
            ));
        }
        for region in process.regions.iter().take(MAX_REGIONS_PER_PROCESS) {
            let Some(row) = rows.get_mut(&region.start) else {
                continue;
            };
            match resolve_region_backing(
                image,
                kernel_root,
                region.entry_address,
                region.sub_map,
                &isf,
                slide,
            ) {
                Ok(backing) => {
                    row.image_file_path = backing.path;
                    row.backing_status = backing.status;
                    row.backing_diagnostic = backing.diagnostic;
                    if row.backing_diagnostic.is_some() {
                        status = "incomplete";
                    }
                }
                Err(error) => {
                    row.backing_status = "unavailable";
                    row.backing_diagnostic =
                        Some(format!("cannot resolve mapping backing: {error:#}"));
                    status = "incomplete";
                }
            }
        }
        if process.regions.len() > MAX_REGIONS_PER_PROCESS {
            status = "incomplete";
            diagnostic = Some(format!(
                "vm_map scan exceeded {MAX_REGIONS_PER_PROCESS} region inspection limit"
            ));
        }
        if let Some(images) = dyld_by_pid.get(&process.pid) {
            for (address, path) in images {
                let row = rows.entry(*address).or_insert(MacosLoaderModuleRow {
                    start: *address,
                    image_file_path: path.clone(),
                    in_vm_map: false,
                    in_dyld: false,
                    backing_status: "not_in_vm_map",
                    backing_diagnostic: None,
                });
                row.in_dyld = true;
                if row.image_file_path.is_none() {
                    row.image_file_path = path.clone();
                }
            }
        } else {
            status = "incomplete";
        }
        processes.push(MacosLoaderModuleProcess {
            pid: process.pid,
            name: process.name.clone(),
            rows: rows.into_values().collect(),
            unreadable_mapping_count,
            status,
            diagnostic,
        });
    }
    let row_count = processes.iter().map(|p| p.rows.len()).sum();
    let partial_count = processes.iter().filter(|p| p.status != "complete").count();
    let mut limitations = regions.limitations;
    limitations.push("Only vnode-pager backing paths are resolved for vm_map-only Mach-O rows; anonymous and other pager mappings have no file path. Only Mach-O headers at the first four bytes of a mapping are detected, matching Volatility 2's basic header check.".into());
    limitations.push("Only the exact matched Mavericks 10.9.3 x64 profile path has been implemented and image comparison remains pending.".into());
    if truncated {
        limitations.push(format!(
            "result limit {max_results} truncated the process list"
        ));
    }
    let status = if partial_count == 0 && !truncated && dyld.status == "complete" {
        "complete"
    } else {
        "incomplete"
    };
    Ok(MacosLdrModulesResult { extractor: "macos_ldrmodules", status, kernel_banner: regions.kernel_banner, symbol_source: Some(symbol_source), process_count: processes.len(), processes, row_count, partial_count, result_limit: max_results, truncated, completed_checks: vec!["read each bounded vm_map region start through the process x86_64 page table and identified Mach-O magic".into(), "joined mapping starts with dyld image load addresses by PID".into()], limitations })
}

fn process_user_root(
    image: &MemoryImage,
    kernel_root: u64,
    proc: u64,
    task_offset: u64,
    task_map_offset: u64,
    map_pmap_offset: u64,
    cr3_offset: u64,
    mode_offset: u64,
    mode_64: u32,
) -> Result<u64> {
    let task = read_virtual_u64(
        image,
        kernel_root,
        proc.checked_add(task_offset)
            .context("proc.task overflow")?,
    )?;
    anyhow::ensure!(task != 0, "proc.task is null");
    let map = read_virtual_u64(
        image,
        kernel_root,
        task.checked_add(task_map_offset)
            .context("task.map overflow")?,
    )?;
    anyhow::ensure!(map != 0, "task.map is null");
    let pmap = read_virtual_u64(
        image,
        kernel_root,
        map.checked_add(map_pmap_offset)
            .context("vm_map.pmap overflow")?,
    )?;
    anyhow::ensure!(pmap != 0, "vm_map.pmap is null");
    let mode = read_virtual_u32(
        image,
        kernel_root,
        pmap.checked_add(mode_offset)
            .context("pmap.pm_task_map overflow")?,
    )?;
    anyhow::ensure!(
        mode == mode_64,
        "unsupported process page table mode {mode}"
    );
    let root = read_virtual_u64(
        image,
        kernel_root,
        pmap.checked_add(cr3_offset)
            .context("pmap.pm_cr3 overflow")?,
    )? & 0xffff_ffff_ffff_ffe0;
    anyhow::ensure!(root != 0, "pmap.pm_cr3 is zero");
    Ok(root)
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
fn empty_result(
    regions: crate::macos_memory_regions::MacosMemoryRegionsResult,
    max_results: usize,
) -> MacosLdrModulesResult {
    MacosLdrModulesResult {
        extractor: "macos_ldrmodules",
        status: regions.status,
        kernel_banner: regions.kernel_banner,
        symbol_source: regions.symbol_source,
        processes: Vec::new(),
        process_count: 0,
        row_count: 0,
        partial_count: 0,
        result_limit: max_results,
        truncated: false,
        completed_checks: Vec::new(),
        limitations: regions.limitations,
    }
}
