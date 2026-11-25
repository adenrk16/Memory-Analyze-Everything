use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashSet;
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_list_zones::scan_macos_list_zones_with_process_scan;
use crate::macos_processes::{
    MacosProcessResult, load_isf, read_virtual_bytes, read_virtual_u64, scan_macos_processes,
};

const MAX_PROCESSES: usize = 100_000;
const MAX_FREE_PROCS_PER_ZONE: usize = 100_000;
const MAX_RESULTS: usize = 1_000_000;
const MAX_PROC_BYTES: u64 = 16 * 1024;
const KERNEL_BASE: u64 = 0xffff_ff80_0000_0000;

#[derive(Clone, Debug, Serialize)]
pub struct MacosDeadProcess {
    pub zone_address: u64,
    pub object_address: u64,
    pub free_list_index: usize,
    pub pid: Option<i32>,
    pub parent_pid: Option<i32>,
    pub process_group_id: Option<i32>,
    pub user_id: Option<u32>,
    pub group_id: Option<u32>,
    pub process_name: Option<String>,
    pub state_code: Option<u8>,
    pub active_process_address: bool,
    pub status: &'static str,
    pub diagnostics: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosDeadProcessesResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub symbol_source: Option<String>,
    pub zone_count: usize,
    pub process_count: usize,
    pub processes: Vec<MacosDeadProcess>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<String>,
}

/// Recover candidate proc objects from the free-element list of the `proc` zone.
pub fn scan_macos_dead_processes(
    image: &MemoryImage,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosDeadProcessesResult> {
    let process_scan = scan_macos_processes(image, MAX_PROCESSES, symbols_path)?;
    scan_macos_dead_processes_with_process_scan(image, &process_scan, max_results)
}

pub(crate) fn scan_macos_dead_processes_with_process_scan(
    image: &MemoryImage,
    process_scan: &MacosProcessResult,
    max_results: usize,
) -> Result<MacosDeadProcessesResult> {
    let max_results = max_results.clamp(1, MAX_RESULTS);
    let (Some(source), Some(root)) = (
        process_scan.symbol_source.as_deref(),
        process_scan.kernel_page_table_root,
    ) else {
        return Ok(blocked(process_scan, max_results));
    };
    let zone_scan = scan_macos_list_zones_with_process_scan(image, process_scan, 4096)?;
    if zone_scan.zones.is_empty() {
        return Ok(MacosDeadProcessesResult {
            extractor: "macos_dead_procs",
            status: zone_scan.status,
            kernel_banner: process_scan.kernel_banner.clone(),
            symbol_source: process_scan.symbol_source.clone(),
            zone_count: 0,
            process_count: 0,
            processes: Vec::new(),
            result_limit: max_results,
            truncated: zone_scan.truncated,
            diagnostics: zone_scan.diagnostics,
            limitations: vec![
                "The matched profile did not yield an allocator zone list or a `proc` zone.".into(),
            ],
        });
    }
    let isf = load_isf(Path::new(source))?;
    let zone_fields = fields(&isf, "zone")?;
    let free_head_offset = field(zone_fields, "free_elements")?;
    let free_element_fields = fields(&isf, "zone_free_element")?;
    let next_offset = field(free_element_fields, "next")?;
    let proc_fields = fields(&isf, "proc")?;
    let proc_size = structure_size(&isf, "proc")?;
    let pid_offset = field(proc_fields, "p_pid")?;
    let ppid_offset = field(proc_fields, "p_ppid")?;
    let pgrp_offset = field(proc_fields, "p_pgrpid")?;
    let uid_offset = field(proc_fields, "p_uid")?;
    let gid_offset = field(proc_fields, "p_gid")?;
    let name_offset = field(proc_fields, "p_comm")?;
    let stat_offset = field(proc_fields, "p_stat")?;
    let name_length = proc_fields
        .pointer("/p_comm/type/count")
        .and_then(Value::as_u64)
        .and_then(|length| usize::try_from(length).ok())
        .context("ISF proc.p_comm array length is missing")?
        .clamp(1, 256);
    for (field_name, offset, width) in [
        ("p_pid", pid_offset, 4),
        ("p_ppid", ppid_offset, 4),
        ("p_pgrpid", pgrp_offset, 4),
        ("p_uid", uid_offset, 4),
        ("p_gid", gid_offset, 4),
        ("p_comm", name_offset, name_length as u64),
        ("p_stat", stat_offset, 1),
    ] {
        anyhow::ensure!(
            offset
                .checked_add(width)
                .is_some_and(|end| end <= proc_size),
            "ISF proc.{field_name} exceeds the proc structure"
        );
    }
    anyhow::ensure!(
        proc_size <= MAX_PROC_BYTES,
        "ISF proc structure exceeds supported size"
    );
    let free_element_size = structure_size(&isf, "zone_free_element")?;
    anyhow::ensure!(
        next_offset
            .checked_add(8)
            .is_some_and(|end| end <= free_element_size),
        "ISF zone_free_element.next exceeds its structure"
    );

    let active_addresses = process_scan
        .processes
        .iter()
        .map(|process| process.kernel_virtual_address)
        .collect::<HashSet<_>>();
    let proc_zones = zone_scan
        .zones
        .iter()
        .filter(|zone| zone.name.as_deref() == Some("proc"))
        .collect::<Vec<_>>();
    let mut processes = Vec::new();
    let mut diagnostics = zone_scan.diagnostics.clone();
    let mut truncated = zone_scan.truncated;
    let mut all_addresses = HashSet::new();
    'zones: for zone in &proc_zones {
        if zone.element_size < proc_size {
            diagnostics.push(format!("proc zone at 0x{:x} element size {} is smaller than proc structure size {proc_size}", zone.kernel_virtual_address, zone.element_size));
            continue;
        }
        let head_address = match zone.kernel_virtual_address.checked_add(free_head_offset) {
            Some(address) => address,
            None => {
                diagnostics.push(format!(
                    "proc zone at 0x{:x} free-list address overflows",
                    zone.kernel_virtual_address
                ));
                continue;
            }
        };
        let mut current = match read_virtual_u64(image, root, head_address) {
            Ok(address) => address,
            Err(error) => {
                diagnostics.push(format!("proc zone free-list head is unreadable: {error:#}"));
                continue;
            }
        };
        let mut seen = HashSet::new();
        let mut index = 0usize;
        while current != 0 {
            if processes.len() >= max_results {
                truncated = true;
                break 'zones;
            }
            if index >= MAX_FREE_PROCS_PER_ZONE || !kernel_pointer(current) || !seen.insert(current)
            {
                diagnostics.push(format!("proc zone free-element chain is cyclic, invalid, or exceeded its {MAX_FREE_PROCS_PER_ZONE}-entry bound at 0x{current:x}"));
                break;
            }
            let next_address = match current.checked_add(next_offset) {
                Some(address) => address,
                None => {
                    diagnostics.push(format!(
                        "free proc object 0x{current:x} next pointer overflows"
                    ));
                    break;
                }
            };
            let next = match read_virtual_u64(image, root, next_address) {
                Ok(address) => address,
                Err(error) => {
                    diagnostics.push(format!(
                        "free proc object 0x{current:x} next pointer is unreadable: {error:#}"
                    ));
                    break;
                }
            };
            let duplicate = !all_addresses.insert(current);
            if !duplicate {
                processes.push(read_free_process(
                    image,
                    root,
                    zone.kernel_virtual_address,
                    current,
                    index,
                    pid_offset,
                    ppid_offset,
                    pgrp_offset,
                    uid_offset,
                    gid_offset,
                    name_offset,
                    name_length,
                    stat_offset,
                    &active_addresses,
                ));
            } else {
                diagnostics.push(format!(
                    "free proc object 0x{current:x} appears in multiple free lists"
                ));
            }
            current = next;
            index += 1;
        }
    }
    let partial = processes.iter().any(|process| process.status != "complete");
    let status = if truncated
        || !diagnostics.is_empty()
        || partial
        || zone_scan.status != "complete"
        || process_scan.status != "complete"
    {
        "incomplete"
    } else if proc_zones.is_empty() {
        "not_found"
    } else {
        "complete"
    };
    let mut limitations = zone_scan.limitations;
    limitations.push("Entries are proc-sized objects linked from the allocator's free-elements list; fields may be stale, overwritten, reused, or partially unreadable. They are candidates for terminated processes, not proof of a complete historical process record.".into());
    limitations.push("Requires exact-banner macOS symbols and captured x86_64 kernel page tables. The initial profile path covers Mavericks 10.9.3 x64; broader releases and image comparison remain pending.".into());
    Ok(MacosDeadProcessesResult {
        extractor: "macos_dead_procs",
        status,
        kernel_banner: process_scan.kernel_banner.clone(),
        symbol_source: process_scan.symbol_source.clone(),
        zone_count: proc_zones.len(),
        process_count: processes.len(),
        processes,
        result_limit: max_results,
        truncated,
        diagnostics,
        limitations,
    })
}

#[allow(clippy::too_many_arguments)]
fn read_free_process(
    image: &MemoryImage,
    root: u64,
    zone_address: u64,
    address: u64,
    index: usize,
    pid_offset: u64,
    ppid_offset: u64,
    pgrp_offset: u64,
    uid_offset: u64,
    gid_offset: u64,
    name_offset: u64,
    name_length: usize,
    stat_offset: u64,
    active_addresses: &HashSet<u64>,
) -> MacosDeadProcess {
    let mut diagnostics = Vec::new();
    let pid = read_integer(
        image,
        root,
        address,
        pid_offset,
        4,
        "p_pid",
        &mut diagnostics,
    )
    .map(|n| n as u32 as i32);
    let parent_pid = read_integer(
        image,
        root,
        address,
        ppid_offset,
        4,
        "p_ppid",
        &mut diagnostics,
    )
    .map(|n| n as u32 as i32);
    let process_group_id = read_integer(
        image,
        root,
        address,
        pgrp_offset,
        4,
        "p_pgrpid",
        &mut diagnostics,
    )
    .map(|n| n as u32 as i32);
    let user_id = read_integer(
        image,
        root,
        address,
        uid_offset,
        4,
        "p_uid",
        &mut diagnostics,
    )
    .map(|n| n as u32);
    let group_id = read_integer(
        image,
        root,
        address,
        gid_offset,
        4,
        "p_gid",
        &mut diagnostics,
    )
    .map(|n| n as u32);
    let process_name = match read_virtual_bytes(
        image,
        root,
        address.saturating_add(name_offset),
        name_length,
    ) {
        Ok(bytes) => {
            let end = bytes
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(bytes.len());
            let text = String::from_utf8_lossy(&bytes[..end])
                .chars()
                .filter(|ch| !ch.is_control())
                .collect::<String>();
            Some(text)
        }
        Err(error) => {
            diagnostics.push(format!("p_comm is unreadable: {error:#}"));
            None
        }
    };
    let state_code = match read_virtual_bytes(image, root, address.saturating_add(stat_offset), 1) {
        Ok(bytes) => bytes.first().copied(),
        Err(error) => {
            diagnostics.push(format!("p_stat is unreadable: {error:#}"));
            None
        }
    };
    MacosDeadProcess {
        zone_address,
        object_address: address,
        free_list_index: index,
        pid,
        parent_pid,
        process_group_id,
        user_id,
        group_id,
        process_name,
        state_code,
        active_process_address: active_addresses.contains(&address),
        status: if diagnostics.is_empty() {
            "complete"
        } else {
            "partial"
        },
        diagnostics,
    }
}

fn read_integer(
    image: &MemoryImage,
    root: u64,
    base: u64,
    offset: u64,
    width: usize,
    label: &str,
    diagnostics: &mut Vec<String>,
) -> Option<u64> {
    let Some(address) = base.checked_add(offset) else {
        diagnostics.push(format!("{label} address overflows"));
        return None;
    };
    match read_virtual_bytes(image, root, address, width) {
        Ok(bytes) if width == 4 => Some(u64::from(u32::from_le_bytes(bytes[..4].try_into().ok()?))),
        Ok(bytes) => {
            diagnostics.push(format!("{label} has unsupported width {}", bytes.len()));
            None
        }
        Err(error) => {
            diagnostics.push(format!("{label} is unreadable: {error:#}"));
            None
        }
    }
}

fn fields<'a>(isf: &'a Value, name: &str) -> Result<&'a Value> {
    isf.pointer(&format!("/user_types/{name}/fields"))
        .with_context(|| format!("ISF does not describe {name}"))
}
fn structure_size(isf: &Value, name: &str) -> Result<u64> {
    isf.pointer(&format!("/user_types/{name}/size"))
        .and_then(Value::as_u64)
        .with_context(|| format!("ISF {name} structure size is missing"))
}
fn field(fields: &Value, name: &str) -> Result<u64> {
    fields
        .pointer(&format!("/{name}/offset"))
        .and_then(Value::as_u64)
        .with_context(|| format!("ISF field {name} offset is missing"))
}
fn kernel_pointer(address: u64) -> bool {
    (KERNEL_BASE..0xffff_ffff_ffff_f000).contains(&address)
}
fn blocked(process_scan: &MacosProcessResult, max_results: usize) -> MacosDeadProcessesResult {
    MacosDeadProcessesResult {
        extractor: "macos_dead_procs",
        status: process_scan.status,
        kernel_banner: process_scan.kernel_banner.clone(),
        symbol_source: process_scan.symbol_source.clone(),
        zone_count: 0,
        process_count: 0,
        processes: Vec::new(),
        result_limit: max_results,
        truncated: false,
        diagnostics: process_scan.limitations.clone(),
        limitations: vec![
            "Requires matching macOS zone/proc layouts and captured x86_64 kernel page tables."
                .into(),
        ],
    }
}
