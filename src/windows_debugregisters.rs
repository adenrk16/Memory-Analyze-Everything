use anyhow::Result;
use serde::Serialize;
use std::collections::HashMap;

use crate::image::MemoryImage;
use crate::windows_memory_regions::{WindowsMemoryRegion, extract_windows_memory_regions};
use crate::windows_processes::{WindowsProcessResult, scan_windows_processes};
use crate::windows_threads::{
    WindowsThreadCandidate, WindowsThreadResult, extract_windows_threads,
};
use crate::x86_paging::read_virtual_range_x86_64;

const MAX_RESULTS: usize = 100_000;
const MAX_TRAP_FRAME_SIZE: u64 = 0x2000;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsDebugRegisterMapping {
    pub register: &'static str,
    pub address: u64,
    pub vad_start_address: u64,
    pub vad_end_address: u64,
    pub vad_protection: String,
    pub mapped_file_name: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsDebugRegisterThread {
    pub process_id: u64,
    pub process_name: String,
    pub thread_id: u64,
    pub thread_file_offset: u64,
    pub thread_state: u8,
    pub dr7: u64,
    pub dr0: u64,
    pub dr1: u64,
    pub dr2: u64,
    pub dr3: u64,
    pub file_backed_mappings: Vec<WindowsDebugRegisterMapping>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsDebugRegistersResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub rows: Vec<WindowsDebugRegisterThread>,
    pub active_thread_count: usize,
    pub vad_count: usize,
    pub unreadable_thread_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

pub fn scan_windows_debugregisters(
    image: &MemoryImage,
    pid_filter: Option<u64>,
    max_results: usize,
) -> Result<WindowsDebugRegistersResult> {
    let processes = scan_windows_processes(image, MAX_RESULTS)?;
    let regions = extract_windows_memory_regions(image, &processes, pid_filter, MAX_RESULTS)?;
    let threads = extract_windows_threads(image, &processes, MAX_RESULTS)?;
    extract_windows_debugregisters(
        image,
        &processes,
        &regions,
        &threads,
        pid_filter,
        max_results,
    )
}

pub fn extract_windows_debugregisters(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    regions: &crate::windows_memory_regions::WindowsMemoryRegionResult,
    threads: &WindowsThreadResult,
    pid_filter: Option<u64>,
    max_results: usize,
) -> Result<WindowsDebugRegistersResult> {
    let max_results = max_results.clamp(1, MAX_RESULTS);
    let Some(layout) = processes.selected_layout else {
        return Ok(empty(
            None,
            max_results,
            "Windows process layout is unavailable",
        ));
    };
    if layout != "PDB-derived AMD64 EPROCESS" {
        return Ok(empty(
            Some(layout),
            max_results,
            "Debug-register extraction requires matching AMD64 PDB offsets",
        ));
    }
    let Some(thread_layout) = processes.thread_layout.as_ref() else {
        return Ok(empty(
            Some(layout),
            max_results,
            "matching PDB lacks an ETHREAD layout",
        ));
    };
    let (Some(trap_frame_offset), Some(state_offset)) =
        (thread_layout.trap_frame, thread_layout.thread_state)
    else {
        return Ok(empty(
            Some(layout),
            max_results,
            "matching PDB lacks nested _KTHREAD.TrapFrame or State offsets",
        ));
    };
    let register_names = ["Dr0", "Dr1", "Dr2", "Dr3", "Dr7"];
    if thread_layout.trap_frame_size == 0 || thread_layout.trap_frame_size > MAX_TRAP_FRAME_SIZE {
        return Ok(empty(
            Some(layout),
            max_results,
            "PDB trap-frame size is outside supported bounds",
        ));
    }
    let Some(register_offsets) = thread_layout
        .debug_registers
        .iter()
        .copied()
        .collect::<Option<Vec<_>>>()
    else {
        return Ok(empty(
            Some(layout),
            max_results,
            "matching PDB lacks one or more _KTRAP_FRAME debug-register offsets",
        ));
    };
    if register_offsets.iter().any(|offset| {
        offset
            .checked_add(8)
            .is_none_or(|end| end > thread_layout.trap_frame_size)
    }) {
        return Ok(empty(
            Some(layout),
            max_results,
            "PDB debug-register offsets exceed trap-frame size",
        ));
    }
    let Some(system) = processes.processes.iter().find(|process| process.pid == 4) else {
        return Ok(empty(
            Some(layout),
            max_results,
            "PID 4 System page table was not recovered",
        ));
    };
    let process_by_pid = processes
        .processes
        .iter()
        .filter(|process| pid_filter.is_none_or(|pid| process.pid == pid))
        .map(|process| (process.pid, process))
        .collect::<HashMap<_, _>>();
    let mut vads_by_process: HashMap<(u64, u64), Vec<&WindowsMemoryRegion>> = HashMap::new();
    for vad in &regions.regions {
        if process_by_pid
            .get(&vad.pid)
            .is_some_and(|process| process.file_offset == vad.process_object_file_offset)
        {
            vads_by_process
                .entry((vad.pid, vad.process_object_file_offset))
                .or_default()
                .push(vad);
        }
    }
    let active_threads = threads
        .threads
        .iter()
        .filter(|thread| {
            thread.active_process_thread_list_member == Some(true)
                && thread.exit_time_filetime == 0
                && process_by_pid.contains_key(&thread.process_id)
        })
        .collect::<Vec<_>>();
    let mut rows = Vec::new();
    let mut unreadable = 0usize;
    let mut truncated = false;
    for thread in &active_threads {
        let Some((state, values)) = read_thread_registers(
            image,
            system.directory_table_base,
            thread,
            trap_frame_offset,
            state_offset,
            thread_layout.trap_frame_size,
            &register_offsets,
        ) else {
            unreadable += 1;
            continue;
        };
        if state == 4 {
            continue;
        }
        let [dr0, dr1, dr2, dr3, dr7] = values;
        if dr7 == 0 || [dr0, dr1, dr2, dr3].iter().all(|value| *value == 0) {
            continue;
        }
        let Some(process) = process_by_pid.get(&thread.process_id) else {
            continue;
        };
        let vads = vads_by_process.get(&(thread.process_id, process.file_offset));
        let mut mappings = Vec::new();
        for (name, address) in register_names[..4].iter().zip([dr0, dr1, dr2, dr3]) {
            if address == 0 {
                continue;
            }
            if let Some(vad) = vads.and_then(|vads| {
                vads.iter().find(|vad| {
                    address >= vad.start_address
                        && address < vad.end_address
                        && vad.mapped_file_name.is_some()
                })
            }) {
                mappings.push(WindowsDebugRegisterMapping {
                    register: name,
                    address,
                    vad_start_address: vad.start_address,
                    vad_end_address: vad.end_address,
                    vad_protection: vad.protection.clone(),
                    mapped_file_name: vad.mapped_file_name.clone().unwrap_or_default(),
                });
            }
        }
        if mappings.is_empty() {
            continue;
        }
        if rows.len() == max_results {
            truncated = true;
            break;
        }
        rows.push(WindowsDebugRegisterThread {
            process_id: thread.process_id,
            process_name: process.image_name.clone(),
            thread_id: thread.thread_id,
            thread_file_offset: thread.file_offset,
            thread_state: state,
            dr7,
            dr0,
            dr1,
            dr2,
            dr3,
            file_backed_mappings: mappings,
        });
    }
    rows.sort_unstable_by_key(|row| (row.process_id, row.thread_id));
    let truncated = truncated || processes.truncated || regions.truncated || threads.truncated;
    let complete = processes.status == "found"
        && !processes.truncated
        && regions.status == "found"
        && !regions.truncated
        && matches!(threads.status, "found" | "not_found_after_completed_checks")
        && threads.list_status == "complete"
        && !threads.truncated
        && unreadable == 0
        && !truncated;
    let status = if complete {
        if rows.is_empty() {
            "not_found_after_completed_checks"
        } else {
            "found"
        }
    } else {
        "incomplete"
    };
    let diagnostics = if complete {
        Vec::new()
    } else {
        vec![format!(
            "coverage incomplete: process={}, VAD={}, thread-list={}, unreadable threads={unreadable}",
            processes.status, regions.status, threads.list_status
        )]
    };
    Ok(WindowsDebugRegistersResult {
        extractor: "windows-debugregisters",
        status,
        selected_layout: Some(layout),
        rows,
        active_thread_count: active_threads.len(),
        vad_count: regions.regions.len(),
        unreadable_thread_count: unreadable,
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks: vec![
            "matching PDB offsets were used to read AMD64 trap-frame debug registers".into(),
            "nonzero DR0-DR3 values were matched against file-backed VADs in the owning process"
                .into(),
        ],
        limitations: vec![
            "Matching PDB-derived AMD64 layouts only; fixed Windows 7 and XP layouts are not included.",
            "Module and symbol attribution for mapped addresses is pending.",
            "Debug-register values and file-backed mappings are triage evidence, not proof of malicious activity.",
        ],
    })
}

fn read_thread_registers(
    image: &MemoryImage,
    dtb: u64,
    thread: &WindowsThreadCandidate,
    trap_frame_offset: u64,
    state_offset: u64,
    trap_frame_size: u64,
    register_offsets: &[u64],
) -> Option<(u8, [u64; 5])> {
    let thread_va = thread.thread_virtual_address?;
    let state_address = thread_va.checked_add(state_offset)?;
    let state = read_virtual_range_x86_64(image, dtb, state_address, 1)
        .ok()?
        .first()
        .copied()?;
    let pointer_address = thread_va.checked_add(trap_frame_offset)?;
    let trap_frame = u64::from_le_bytes(
        read_virtual_range_x86_64(image, dtb, pointer_address, 8)
            .ok()?
            .try_into()
            .ok()?,
    );
    if trap_frame == 0 || !is_canonical_x64(trap_frame) {
        return None;
    }
    let mut registers = [0u64; 5];
    for (target, offset) in registers.iter_mut().zip(register_offsets) {
        if offset.checked_add(8)? > trap_frame_size {
            return None;
        }
        let address = trap_frame.checked_add(*offset)?;
        *target = u64::from_le_bytes(
            read_virtual_range_x86_64(image, dtb, address, 8)
                .ok()?
                .try_into()
                .ok()?,
        );
    }
    Some((state, registers))
}

fn is_canonical_x64(address: u64) -> bool {
    let high = address >> 48;
    let sign = (address >> 47) & 1;
    high == if sign == 0 { 0 } else { 0xffff }
}

fn empty(
    layout: Option<&'static str>,
    result_limit: usize,
    diagnostic: &str,
) -> WindowsDebugRegistersResult {
    WindowsDebugRegistersResult {
        extractor: "windows-debugregisters",
        status: "blocked",
        selected_layout: layout,
        rows: Vec::new(),
        active_thread_count: 0,
        vad_count: 0,
        unreadable_thread_count: 0,
        result_limit,
        truncated: false,
        diagnostics: vec![diagnostic.into()],
        completed_checks: Vec::new(),
        limitations: vec![
            "Matching PDB-derived AMD64 layouts only; fixed Windows 7 and XP layouts are not included.",
            "Module and symbol attribution for mapped addresses is pending.",
            "Debug-register values and file-backed mappings are triage evidence, not proof of malicious activity.",
        ],
    }
}
