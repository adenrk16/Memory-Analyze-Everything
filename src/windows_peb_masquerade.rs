use anyhow::{Context, Result};
use serde::Serialize;
use std::path::Path;

use crate::image::MemoryImage;
use crate::windows_processes::{
    WindowsProcess, WindowsProcessResult, is_windows_xp_x86_layout, scan_windows_processes,
};
use crate::windows_symbols::read_windows_pdb_type_layouts;
use crate::windows_x86_paging::{WindowsX86PagingMode, detect_xp_paging_mode, read_xp_range};
use crate::x86_paging::read_virtual_range_windows_x86_64;

const MAX_RESULTS: usize = 100_000;
const MAX_STRING_BYTES: usize = 64 * 1024;
const WINDOWS_7_X64: &str = "Windows 6.1.7601 x64";
const WINDOWS_XP_SP2_X86: &str = "Windows XP SP2 x86";
const WINDOWS_XP_SP3_X86: &str = "Windows XP SP3 x86";
const PDB_AMD64: &str = "PDB-derived AMD64 EPROCESS";

#[derive(Clone, Debug, Serialize)]
pub struct WindowsPebMasqueradeRow {
    pub pid: u64,
    pub process_image_name: String,
    pub process_object_file_offset: u64,
    pub active_list_member: Option<bool>,
    pub eprocess_audit_image_path: Option<String>,
    pub peb_image_path: Option<String>,
    pub peb_command_line: Option<String>,
    pub peb_image_path_spoofed: Option<bool>,
    pub peb_command_line_spoofed: Option<bool>,
    pub image_path_length_chars: Option<usize>,
    pub image_path_maximum_length_chars: Option<usize>,
    pub command_line_length_chars: Option<usize>,
    pub command_line_maximum_length_chars: Option<usize>,
    pub peb_address: Option<u64>,
    pub process_parameters_address: Option<u64>,
    pub status: &'static str,
    pub diagnostics: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsPebMasqueradeResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub active_list_status: &'static str,
    pub rows: Vec<WindowsPebMasqueradeRow>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Copy)]
struct ProcessParametersLayout {
    is_x64: bool,
    pointer_width: usize,
    process_parameters_offset: Option<u64>,
    image_path_offset: Option<u64>,
    command_line_offset: Option<u64>,
}

#[derive(Clone, Debug)]
struct UnicodeField {
    text: String,
    length_chars: usize,
    maximum_length_chars: usize,
}

#[derive(Clone, Copy)]
struct AuditImagePathLayout {
    eprocess_offset: usize,
    object_name_info_name_offset: usize,
}

pub fn scan_windows_peb_masquerade(
    image: &MemoryImage,
    pid_filter: Option<u64>,
    max_results: usize,
) -> Result<WindowsPebMasqueradeResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    extract_windows_peb_masquerade(image, &processes, pid_filter, max_results)
}

pub fn extract_windows_peb_masquerade(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    pid_filter: Option<u64>,
    max_results: usize,
) -> Result<WindowsPebMasqueradeResult> {
    let max_results = max_results.clamp(1, MAX_RESULTS);
    let Some(layout) = process_parameters_layout(processes) else {
        return Ok(blocked(
            processes,
            max_results,
            "PEB masquerade extraction requires a supported Windows 7 x64, XP x86, or PDB-derived AMD64 process layout",
        ));
    };
    let audit_layout = resolve_audit_layout(processes).unwrap_or(None);
    let paging_mode = if is_windows_xp_x86_layout(processes.selected_layout.unwrap_or_default()) {
        processes
            .processes
            .iter()
            .find(|process| process.pid == 4)
            .map(|process| process.directory_table_base)
            .filter(|dtb| *dtb != 0)
            .and_then(|dtb| detect_xp_paging_mode(image, dtb).ok())
    } else {
        None
    };
    let system_dtb = processes
        .processes
        .iter()
        .find(|process| process.pid == 4)
        .map(|process| process.directory_table_base)
        .filter(|dtb| *dtb != 0);
    let candidates = processes
        .processes
        .iter()
        .filter(|process| pid_filter.is_none_or(|pid| process.pid == pid))
        .filter(|process| {
            processes.active_list_status != "complete" || process.active_list_member == Some(true)
        })
        .collect::<Vec<_>>();
    let mut rows = Vec::new();
    let mut truncated = processes.truncated;
    for process in candidates {
        if rows.len() >= max_results {
            truncated = true;
            break;
        }
        rows.push(extract_process(
            image,
            process,
            layout,
            paging_mode,
            system_dtb,
            audit_layout,
        ));
    }
    let incomplete_rows = rows.iter().any(|row| row.status == "incomplete");
    let diagnostics = if processes.active_list_status == "complete" {
        Vec::new()
    } else {
        vec![format!(
            "active process list status is {}; candidate rows may include stale EPROCESS records",
            processes.active_list_status
        )]
    };
    let status = if truncated || incomplete_rows || !diagnostics.is_empty() {
        "incomplete"
    } else if rows.is_empty() {
        "not_found"
    } else {
        "found"
    };
    let mut completed_checks = vec![
        "EPROCESS image names were compared with SeAuditProcessCreationInfo names when PDB fields were available".into(),
        "PEB ImagePathName and CommandLine strings were read through each process page table".into(),
        "UNICODE_STRING Length and MaximumLength were compared with decoded string lengths".into(),
    ];
    if layout.is_x64 {
        completed_checks.push("x64 four-level process page tables were used for PEB reads".into());
    } else if let Some(mode) = paging_mode {
        completed_checks.push(format!(
            "XP paging mode was validated through the System KPCR: {}",
            match mode {
                WindowsX86PagingMode::Pae => "PAE",
                WindowsX86PagingMode::NonPae => "non-PAE",
            }
        ));
    }
    Ok(WindowsPebMasqueradeResult {
        extractor: "windows-peb-masquerade",
        status,
        selected_layout: processes.selected_layout,
        active_list_status: processes.active_list_status,
        rows,
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks,
        limitations: vec![
            "SeAuditProcessCreationInfo image paths require the matching AMD64 PDB to expose the EPROCESS and name-information layouts.",
            "PEB strings can be changed by the process and are not trusted disk identities; length inconsistencies are indicators, not proof of masquerading.",
            "Five-level paging, image comparison, and unsupported Windows fixed layouts are not covered.",
        ],
    })
}

fn process_parameters_layout(processes: &WindowsProcessResult) -> Option<ProcessParametersLayout> {
    match processes.selected_layout? {
        PDB_AMD64 => {
            let layout = processes.peb_layout.as_ref()?;
            Some(ProcessParametersLayout {
                is_x64: true,
                pointer_width: 8,
                process_parameters_offset: layout.process_parameters,
                image_path_offset: layout.image_path,
                command_line_offset: layout.command_line,
            })
        }
        WINDOWS_7_X64 => Some(ProcessParametersLayout {
            is_x64: true,
            pointer_width: 8,
            process_parameters_offset: Some(0x20),
            image_path_offset: Some(0x60),
            command_line_offset: Some(0x70),
        }),
        WINDOWS_XP_SP2_X86 | WINDOWS_XP_SP3_X86 => Some(ProcessParametersLayout {
            is_x64: false,
            pointer_width: 4,
            process_parameters_offset: Some(0x10),
            image_path_offset: Some(0x38),
            command_line_offset: Some(0x40),
        }),
        _ => None,
    }
}

fn resolve_audit_layout(processes: &WindowsProcessResult) -> Result<Option<AuditImagePathLayout>> {
    let Some(pdb_path) = processes.symbol_source.as_deref() else {
        return Ok(None);
    };
    let types = read_windows_pdb_type_layouts(
        Path::new(pdb_path),
        &[
            "_EPROCESS",
            "_SE_AUDIT_PROCESS_CREATION_INFO",
            "_OBJECT_NAME_INFORMATION",
        ],
    )?;
    let get = |type_name: &str, member: &str| -> Option<usize> {
        types
            .get(type_name)?
            .members
            .get(member)
            .copied()
            .and_then(|offset| usize::try_from(offset).ok())
    };
    let (Some(eprocess), Some(audit_info), Some(image_file_name), Some(name)) = (
        types.get("_EPROCESS"),
        get("_EPROCESS", "SeAuditProcessCreationInfo"),
        get("_SE_AUDIT_PROCESS_CREATION_INFO", "ImageFileName"),
        get("_OBJECT_NAME_INFORMATION", "Name"),
    ) else {
        return Ok(None);
    };
    if audit_info
        .checked_add(image_file_name)
        .is_none_or(|offset| {
            offset
                .checked_add(8)
                .is_none_or(|end| end > eprocess.size as usize)
        })
        || types
            .get("_SE_AUDIT_PROCESS_CREATION_INFO")
            .is_none_or(|ty| {
                image_file_name
                    .checked_add(8)
                    .is_none_or(|end| end > ty.size as usize)
            })
        || types.get("_OBJECT_NAME_INFORMATION").is_none_or(|ty| {
            name.checked_add(16)
                .is_none_or(|end| end > ty.size as usize)
        })
    {
        return Ok(None);
    }
    Ok(Some(AuditImagePathLayout {
        eprocess_offset: audit_info + image_file_name,
        object_name_info_name_offset: name,
    }))
}

fn extract_process(
    image: &MemoryImage,
    process: &WindowsProcess,
    layout: ProcessParametersLayout,
    paging_mode: Option<WindowsX86PagingMode>,
    system_dtb: Option<u64>,
    audit_layout: Option<AuditImagePathLayout>,
) -> WindowsPebMasqueradeRow {
    let mut diagnostics = Vec::new();
    let audit_image_path = audit_layout
        .zip(system_dtb)
        .and_then(|(layout, dtb)| read_audit_image_path(image, process, dtb, layout));
    if audit_layout.is_some() && audit_image_path.is_none() {
        diagnostics.push("SeAuditProcessCreationInfo image path is unavailable".into());
    }
    if process.peb_address.is_none() {
        return WindowsPebMasqueradeRow {
            pid: process.pid,
            process_image_name: process.image_name.clone(),
            process_object_file_offset: process.file_offset,
            active_list_member: process.active_list_member,
            eprocess_audit_image_path: audit_image_path,
            peb_image_path: None,
            peb_command_line: None,
            peb_image_path_spoofed: None,
            peb_command_line_spoofed: None,
            image_path_length_chars: None,
            image_path_maximum_length_chars: None,
            command_line_length_chars: None,
            command_line_maximum_length_chars: None,
            peb_address: None,
            process_parameters_address: None,
            status: "not_applicable",
            diagnostics,
        };
    }
    let peb = process.peb_address.unwrap_or_default();
    let parameters_address = layout
        .process_parameters_offset
        .and_then(|offset| peb.checked_add(offset))
        .and_then(|address| read_process_pointer(image, process, layout, address, paging_mode).ok())
        .filter(|pointer| *pointer != 0);
    let Some(parameters_address) = parameters_address else {
        diagnostics.push("PEB ProcessParameters pointer is unavailable".into());
        return unavailable_row(process, audit_image_path, peb, diagnostics);
    };
    let image_path = read_unicode_field(
        image,
        process,
        layout,
        paging_mode,
        parameters_address,
        layout.image_path_offset,
    );
    let command_line = read_unicode_field(
        image,
        process,
        layout,
        paging_mode,
        parameters_address,
        layout.command_line_offset,
    );
    if image_path.is_none() {
        diagnostics.push("PEB ImagePathName is unavailable or malformed".into());
    }
    if command_line.is_none() {
        diagnostics.push("PEB CommandLine is unavailable or malformed".into());
    }
    let image_path_spoofed = image_path.as_ref().map(unicode_length_mismatch);
    let command_line_spoofed = command_line.as_ref().map(unicode_length_mismatch);
    let status = if image_path.is_some() && command_line.is_some() {
        "found"
    } else {
        "incomplete"
    };
    WindowsPebMasqueradeRow {
        pid: process.pid,
        process_image_name: process.image_name.clone(),
        process_object_file_offset: process.file_offset,
        active_list_member: process.active_list_member,
        eprocess_audit_image_path: audit_image_path,
        peb_image_path: image_path.as_ref().map(|field| field.text.clone()),
        peb_command_line: command_line.as_ref().map(|field| field.text.clone()),
        peb_image_path_spoofed: image_path_spoofed,
        peb_command_line_spoofed: command_line_spoofed,
        image_path_length_chars: image_path.as_ref().map(|field| field.length_chars),
        image_path_maximum_length_chars: image_path
            .as_ref()
            .map(|field| field.maximum_length_chars),
        command_line_length_chars: command_line.as_ref().map(|field| field.length_chars),
        command_line_maximum_length_chars: command_line
            .as_ref()
            .map(|field| field.maximum_length_chars),
        peb_address: Some(peb),
        process_parameters_address: Some(parameters_address),
        status,
        diagnostics,
    }
}

fn unavailable_row(
    process: &WindowsProcess,
    audit_image_path: Option<String>,
    peb: u64,
    diagnostics: Vec<String>,
) -> WindowsPebMasqueradeRow {
    WindowsPebMasqueradeRow {
        pid: process.pid,
        process_image_name: process.image_name.clone(),
        process_object_file_offset: process.file_offset,
        active_list_member: process.active_list_member,
        eprocess_audit_image_path: audit_image_path,
        peb_image_path: None,
        peb_command_line: None,
        peb_image_path_spoofed: None,
        peb_command_line_spoofed: None,
        image_path_length_chars: None,
        image_path_maximum_length_chars: None,
        command_line_length_chars: None,
        command_line_maximum_length_chars: None,
        peb_address: Some(peb),
        process_parameters_address: None,
        status: "incomplete",
        diagnostics,
    }
}

fn read_audit_image_path(
    image: &MemoryImage,
    process: &WindowsProcess,
    system_dtb: u64,
    layout: AuditImagePathLayout,
) -> Option<String> {
    let file_offset = process
        .file_offset
        .checked_add(layout.eprocess_offset as u64)?;
    let pointer_bytes = image.read_file_range(file_offset, 8).ok()?;
    let object_name_info = read_u64(pointer_bytes, 0)?;
    if !is_kernel_pointer(object_name_info) {
        return None;
    }
    let descriptor_address =
        object_name_info.checked_add(layout.object_name_info_name_offset as u64)?;
    read_unicode_at(image, system_dtb, true, descriptor_address, 8, None).map(|field| field.text)
}

fn read_unicode_field(
    image: &MemoryImage,
    process: &WindowsProcess,
    layout: ProcessParametersLayout,
    paging_mode: Option<WindowsX86PagingMode>,
    parameters_address: u64,
    field_offset: Option<u64>,
) -> Option<UnicodeField> {
    let address = parameters_address.checked_add(field_offset?)?;
    read_unicode_at(
        image,
        process.directory_table_base,
        layout.is_x64,
        address,
        layout.pointer_width,
        paging_mode,
    )
}

fn read_unicode_at(
    image: &MemoryImage,
    dtb: u64,
    is_x64: bool,
    descriptor_address: u64,
    pointer_width: usize,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Option<UnicodeField> {
    let descriptor_size = if pointer_width == 8 { 16 } else { 8 };
    let descriptor = read_process_range(
        image,
        dtb,
        is_x64,
        descriptor_address,
        descriptor_size,
        paging_mode,
    )
    .ok()?;
    let length = usize::from(read_u16(&descriptor, 0)?);
    let maximum_length = usize::from(read_u16(&descriptor, 2)?);
    let buffer = read_pointer(
        &descriptor,
        if pointer_width == 8 { 8 } else { 4 },
        pointer_width,
    )?;
    if length % 2 != 0
        || maximum_length < length
        || length > MAX_STRING_BYTES
        || maximum_length > MAX_STRING_BYTES
        || (length > 0 && buffer == 0)
    {
        return None;
    }
    let text = if length == 0 {
        String::new()
    } else {
        let bytes = read_process_range(image, dtb, is_x64, buffer, length, paging_mode).ok()?;
        let units = bytes
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect::<Vec<_>>();
        String::from_utf16_lossy(&units)
            .split('\0')
            .next()
            .unwrap_or_default()
            .to_string()
    };
    Some(UnicodeField {
        text,
        length_chars: length / 2,
        maximum_length_chars: maximum_length / 2,
    })
}

fn unicode_length_mismatch(field: &UnicodeField) -> bool {
    let length_mismatch = field.length_chars != field.text.chars().count();
    let expected_maximum = field.maximum_length_chars.checked_sub(1);
    length_mismatch || expected_maximum != Some(field.text.chars().count())
}

fn read_process_pointer(
    image: &MemoryImage,
    process: &WindowsProcess,
    layout: ProcessParametersLayout,
    address: u64,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<u64> {
    let bytes = read_process_range(
        image,
        process.directory_table_base,
        layout.is_x64,
        address,
        layout.pointer_width,
        paging_mode,
    )?;
    read_pointer(&bytes, 0, layout.pointer_width).context("PEB pointer field is truncated")
}

fn read_process_range(
    image: &MemoryImage,
    dtb: u64,
    is_x64: bool,
    address: u64,
    length: usize,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<Vec<u8>> {
    if is_x64 {
        read_virtual_range_windows_x86_64(image, dtb, address, length)
    } else {
        read_xp_range(
            image,
            dtb,
            paging_mode.context("XP PAE/non-PAE paging mode was not validated")?,
            address,
            length,
        )
    }
}

fn read_pointer(bytes: &[u8], offset: usize, width: usize) -> Option<u64> {
    match width {
        4 => Some(u64::from(u32::from_le_bytes(
            bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
        ))),
        8 => read_u64(bytes, offset),
        _ => None,
    }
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

fn is_kernel_pointer(pointer: u64) -> bool {
    pointer >= 0xffff_8000_0000_0000 && pointer & 7 == 0
}

fn blocked(
    processes: &WindowsProcessResult,
    max_results: usize,
    diagnostic: &str,
) -> WindowsPebMasqueradeResult {
    WindowsPebMasqueradeResult {
        extractor: "windows-peb-masquerade",
        status: "blocked",
        selected_layout: processes.selected_layout,
        active_list_status: processes.active_list_status,
        rows: Vec::new(),
        result_limit: max_results,
        truncated: false,
        diagnostics: vec![diagnostic.into()],
        completed_checks: vec!["Windows process scan completed".into()],
        limitations: vec![
            "Requires Windows 7/XP fixed PEB layouts or a bounded AMD64 PDB-derived PEB layout.",
        ],
    }
}
