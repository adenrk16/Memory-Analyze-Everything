use anyhow::Result;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::windows_processes::{WindowsProcessResult, scan_windows_processes};
use crate::x86_paging::read_virtual_range_x86_64;

const MAX_RESULTS: usize = 100_000;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsProcessGhostingFinding {
    pub process_id: u64,
    pub process_name: String,
    pub process_file_offset: u64,
    pub process_virtual_address: u64,
    pub section_base_address: Option<u64>,
    pub image_file_pointer: u64,
    pub delete_pending: Option<u8>,
    pub reason: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsProcessGhostingResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub rows: Vec<WindowsProcessGhostingFinding>,
    pub process_count: usize,
    pub unreadable_process_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

pub fn scan_windows_processghosting(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsProcessGhostingResult> {
    let processes = scan_windows_processes(image, MAX_RESULTS)?;
    extract_windows_processghosting(image, &processes, max_results)
}

pub fn extract_windows_processghosting(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    max_results: usize,
) -> Result<WindowsProcessGhostingResult> {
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
            "Process ghosting checks require matching AMD64 PDB-derived process and FILE_OBJECT field offsets",
        ));
    }
    let Some(vad_layout) = processes.vad_layout.as_ref() else {
        return Ok(empty(
            Some(layout),
            max_results,
            "matching PDB did not provide Windows structure layouts",
        ));
    };
    let (Some(image_file_pointer_offset), Some(delete_pending_offset)) = (
        vad_layout.eprocess_image_file_pointer,
        vad_layout.file_object_delete_pending,
    ) else {
        return Ok(empty(
            Some(layout),
            max_results,
            "matching PDB lacks _EPROCESS.ImageFilePointer or _FILE_OBJECT.DeletePending",
        ));
    };
    let Some(system) = processes.processes.iter().find(|process| process.pid == 4) else {
        return Ok(empty(
            Some(layout),
            max_results,
            "PID 4 System page table was not recovered",
        ));
    };
    let active_processes = processes
        .processes
        .iter()
        .filter(|process| process.active_list_member == Some(true))
        .collect::<Vec<_>>();
    let mut rows = Vec::new();
    let mut unreadable = 0usize;
    let mut truncated = false;
    for process in &active_processes {
        let Some(process_va) = process.kernel_virtual_address else {
            unreadable += 1;
            continue;
        };
        let Some(pointer_address) = process_va.checked_add(image_file_pointer_offset) else {
            unreadable += 1;
            continue;
        };
        let Ok(pointer_bytes) =
            read_virtual_range_x86_64(image, system.directory_table_base, pointer_address, 8)
        else {
            unreadable += 1;
            continue;
        };
        let image_file_pointer =
            u64::from_le_bytes(pointer_bytes.try_into().expect("8-byte pointer"));
        let section_base_address = vad_layout
            .eprocess_section_base_address
            .and_then(|offset| process_va.checked_add(offset))
            .and_then(|address| {
                read_virtual_range_x86_64(image, system.directory_table_base, address, 8)
                    .ok()
                    .and_then(|bytes| bytes.try_into().ok())
                    .map(u64::from_le_bytes)
            });
        let mut delete_pending = None;
        let reason = if image_file_pointer == 0 {
            Some("EPROCESS.ImageFilePointer is null")
        } else if !is_kernel_pointer(image_file_pointer) {
            unreadable += 1;
            None
        } else {
            let Some(delete_pending_address) =
                image_file_pointer.checked_add(delete_pending_offset)
            else {
                unreadable += 1;
                continue;
            };
            let Ok(bytes) = read_virtual_range_x86_64(
                image,
                system.directory_table_base,
                delete_pending_address,
                1,
            ) else {
                unreadable += 1;
                continue;
            };
            let flag = bytes[0];
            if flag > 1 {
                unreadable += 1;
                None
            } else {
                delete_pending = Some(flag);
                (flag == 1).then_some("process image FILE_OBJECT has DeletePending set")
            }
        };
        let Some(reason) = reason else { continue };
        if rows.len() == max_results {
            truncated = true;
            break;
        }
        rows.push(WindowsProcessGhostingFinding {
            process_id: process.pid,
            process_name: process.image_name.clone(),
            process_file_offset: process.file_offset,
            process_virtual_address: process_va,
            section_base_address,
            image_file_pointer,
            delete_pending,
            reason,
        });
    }
    rows.sort_unstable_by_key(|row| (row.process_id, row.process_file_offset));
    let truncated = truncated || processes.truncated;
    let complete =
        processes.status == "found" && !processes.truncated && unreadable == 0 && !truncated;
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
            "coverage incomplete: process scan={}, unreadable process/file records={unreadable}",
            processes.status
        )]
    };
    Ok(WindowsProcessGhostingResult {
        extractor: "windows-processghosting",
        status,
        selected_layout: Some(layout),
        rows,
        process_count: active_processes.len(),
        unreadable_process_count: unreadable,
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks: vec![
            "active AMD64 EPROCESS records were checked through PID 4 page tables".into(),
            "matching PDB offsets were used to inspect ImageFilePointer and FILE_OBJECT.DeletePending".into(),
            "null image-file pointers and DeletePending=1 FILE_OBJECT records were reported".into(),
        ],
        limitations: vec![
            "Matching AMD64 PDB layouts only; fixed Windows layouts are not included.",
            "VAD ControlArea.FilePointer DeletePending and DeleteOnClose checks are not yet implemented.",
            "A ghosting indicator is a triage lead and may also arise from file replacement or stale process metadata.",
            "Image comparison with Volatility is pending.",
        ],
    })
}

fn is_kernel_pointer(address: u64) -> bool {
    address >= 0xffff_8000_0000_0000 && address & 7 == 0
}

fn empty(
    layout: Option<&'static str>,
    result_limit: usize,
    diagnostic: &str,
) -> WindowsProcessGhostingResult {
    WindowsProcessGhostingResult {
        extractor: "windows-processghosting",
        status: "blocked",
        selected_layout: layout,
        rows: Vec::new(),
        process_count: 0,
        unreadable_process_count: 0,
        result_limit,
        truncated: false,
        diagnostics: vec![diagnostic.into()],
        completed_checks: Vec::new(),
        limitations: vec![
            "Matching AMD64 PDB layouts only; fixed Windows layouts are not included.",
            "VAD ControlArea.FilePointer DeletePending and DeleteOnClose checks are not yet implemented.",
            "A ghosting indicator is a triage lead and may also arise from file replacement or stale process metadata.",
            "Image comparison with Volatility is pending.",
        ],
    }
}
