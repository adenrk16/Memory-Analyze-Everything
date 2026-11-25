use anyhow::Result;
use serde::Serialize;
use std::collections::HashMap;

use crate::image::MemoryImage;
use crate::windows_memory_regions::{
    WindowsMemoryRegion, WindowsMemoryRegionResult, extract_windows_memory_regions,
};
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
    pub file_object_address: Option<u64>,
    pub delete_pending: Option<u8>,
    pub delete_on_close: Option<bool>,
    pub vad_start_address: Option<u64>,
    pub mapped_file_name: Option<String>,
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
    pub unreadable_vad_count: usize,
    pub vad_count: usize,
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
    let regions = extract_windows_memory_regions(image, &processes, None, MAX_RESULTS)?;
    extract_windows_processghosting(image, &processes, &regions, max_results)
}

pub fn extract_windows_processghosting(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    regions: &WindowsMemoryRegionResult,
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
    let active_by_object = active_processes
        .iter()
        .map(|process| ((process.pid, process.file_offset), *process))
        .collect::<HashMap<_, _>>();
    let mut rows = Vec::new();
    let mut unreadable = 0usize;
    let mut unreadable_vads = 0usize;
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
            file_object_address: (image_file_pointer != 0).then_some(image_file_pointer),
            delete_pending,
            delete_on_close: None,
            vad_start_address: None,
            mapped_file_name: None,
            reason,
        });
    }

    let vad_offsets = (
        vad_layout.subsection,
        vad_layout.subsection_control_area,
        vad_layout.control_area_file_pointer,
        vad_layout.control_area_delete_on_close,
    );
    let vad_check_supported = vad_offsets.0.is_some()
        && vad_offsets.1.is_some()
        && vad_offsets.2.is_some()
        && vad_offsets.3.is_some();
    if vad_check_supported {
        for vad in &regions.regions {
            if vad.private_memory || vad.mapped_file_name.is_none() {
                continue;
            }
            let Some(process) = active_by_object.get(&(vad.pid, vad.process_object_file_offset))
            else {
                continue;
            };
            let Some(control_area) = read_vad_control_area(
                image,
                system.directory_table_base,
                vad,
                vad_offsets.0.unwrap(),
                vad_offsets.1.unwrap(),
            ) else {
                unreadable_vads += 1;
                continue;
            };
            let Some(file_object) = read_control_area_file_object(
                image,
                system.directory_table_base,
                control_area,
                vad_offsets.2.unwrap(),
            ) else {
                unreadable_vads += 1;
                continue;
            };
            let (flags_offset, delete_on_close_bit, delete_on_close_width) = vad_offsets.3.unwrap();
            if delete_on_close_width == 0 || delete_on_close_bit + delete_on_close_width > 32 {
                unreadable_vads += 1;
                continue;
            }
            let Some(flags_address) = control_area.checked_add(flags_offset) else {
                unreadable_vads += 1;
                continue;
            };
            let Ok(flag_bytes) =
                read_virtual_range_x86_64(image, system.directory_table_base, flags_address, 4)
            else {
                unreadable_vads += 1;
                continue;
            };
            let control_flags = u32::from_le_bytes(flag_bytes.try_into().expect("4-byte flags"));
            let delete_on_close =
                ((control_flags >> delete_on_close_bit) & bit_mask(delete_on_close_width)) != 0;
            let Some(delete_pending_address) = file_object.checked_add(delete_pending_offset)
            else {
                unreadable_vads += 1;
                continue;
            };
            let Ok(delete_bytes) = read_virtual_range_x86_64(
                image,
                system.directory_table_base,
                delete_pending_address,
                1,
            ) else {
                unreadable_vads += 1;
                continue;
            };
            let delete_pending = delete_bytes[0];
            if delete_pending > 1 {
                unreadable_vads += 1;
                continue;
            }
            let delete_on_close_executable = delete_on_close
                && vad.mapped_file_name.as_ref().is_some_and(|path| {
                    let path = path.to_ascii_lowercase();
                    path.ends_with(".exe") || path.ends_with(".dll")
                });
            if delete_pending != 1 && !delete_on_close_executable {
                continue;
            }
            if rows.len() == max_results {
                truncated = true;
                break;
            }
            rows.push(WindowsProcessGhostingFinding {
                process_id: process.pid,
                process_name: process.image_name.clone(),
                process_file_offset: process.file_offset,
                process_virtual_address: process.kernel_virtual_address.unwrap_or_default(),
                section_base_address: None,
                image_file_pointer: 0,
                file_object_address: Some(file_object),
                delete_pending: Some(delete_pending),
                delete_on_close: Some(delete_on_close),
                vad_start_address: Some(vad.start_address),
                mapped_file_name: vad.mapped_file_name.clone(),
                reason: if delete_pending == 1 {
                    "VAD control-area FILE_OBJECT has DeletePending set"
                } else {
                    "executable VAD control area has DeleteOnClose set"
                },
            });
        }
    }
    rows.sort_unstable_by_key(|row| (row.process_id, row.process_file_offset));
    let truncated = truncated || processes.truncated || regions.truncated;
    let active_region_scan_complete = active_processes.iter().all(|process| {
        let scans = regions
            .processes
            .iter()
            .filter(|scan| scan.pid == process.pid && scan.process_image_name == process.image_name)
            .collect::<Vec<_>>();
        !scans.is_empty() && scans.iter().all(|scan| scan.status == "complete")
    });
    let complete = processes.status == "found"
        && !processes.truncated
        && unreadable == 0
        && unreadable_vads == 0
        && vad_check_supported
        && regions.status == "found"
        && active_region_scan_complete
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
            "coverage incomplete: process scan={}, VAD scan={}, unreadable process records={unreadable}, unreadable VAD records={unreadable_vads}, active VAD coverage complete={active_region_scan_complete}",
            processes.status, regions.status
        )]
    };
    Ok(WindowsProcessGhostingResult {
        extractor: "windows-processghosting",
        status,
        selected_layout: Some(layout),
        rows,
        process_count: active_processes.len(),
        unreadable_process_count: unreadable,
        unreadable_vad_count: unreadable_vads,
        vad_count: regions.regions.len(),
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks: vec![
            "active AMD64 EPROCESS records were checked through PID 4 page tables".into(),
            "matching PDB offsets were used to inspect ImageFilePointer and FILE_OBJECT.DeletePending".into(),
            "null image-file pointers and DeletePending=1 FILE_OBJECT records were reported".into(),
            "file-backed non-private VADs were checked for ControlArea.FilePointer DeletePending and executable DeleteOnClose".into(),
        ],
        limitations: vec![
            "Matching AMD64 PDB layouts only; fixed Windows layouts are not included.",
            "Only VADs with a recovered mapped-file name and supported Subsection/ControlArea offsets are checked.",
            "A ghosting indicator is a triage lead and may also arise from file replacement or stale process metadata.",
            "Image comparison with Volatility is pending.",
        ],
    })
}

fn read_vad_control_area(
    image: &MemoryImage,
    system_dtb: u64,
    vad: &WindowsMemoryRegion,
    subsection_offset: u64,
    subsection_control_area_offset: u64,
) -> Option<u64> {
    let subsection_address = vad
        .vad_node_virtual_address
        .checked_add(subsection_offset)?;
    let subsection = read_u64_virtual(image, system_dtb, subsection_address)?;
    if !is_kernel_pointer(subsection) {
        return None;
    }
    let control_area_address = subsection.checked_add(subsection_control_area_offset)?;
    let control_area = read_u64_virtual(image, system_dtb, control_area_address)?;
    is_kernel_pointer(control_area).then_some(control_area)
}

fn read_control_area_file_object(
    image: &MemoryImage,
    system_dtb: u64,
    control_area: u64,
    file_pointer_offset: u64,
) -> Option<u64> {
    let pointer_address = control_area.checked_add(file_pointer_offset)?;
    let encoded_pointer = read_u64_virtual(image, system_dtb, pointer_address)?;
    let file_object = encoded_pointer & !0xf;
    is_kernel_pointer(file_object).then_some(file_object)
}

fn read_u64_virtual(image: &MemoryImage, dtb: u64, address: u64) -> Option<u64> {
    read_virtual_range_x86_64(image, dtb, address, 8)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .map(u64::from_le_bytes)
}

fn bit_mask(width: u64) -> u32 {
    if width >= 32 {
        u32::MAX
    } else {
        (1u32 << width) - 1
    }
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
        unreadable_vad_count: 0,
        vad_count: 0,
        result_limit,
        truncated: false,
        diagnostics: vec![diagnostic.into()],
        completed_checks: Vec::new(),
        limitations: vec![
            "Matching AMD64 PDB layouts only; fixed Windows layouts are not included.",
            "Only VADs with a recovered mapped-file name and supported Subsection/ControlArea offsets are checked.",
            "A ghosting indicator is a triage lead and may also arise from file replacement or stale process metadata.",
            "Image comparison with Volatility is pending.",
        ],
    }
}
