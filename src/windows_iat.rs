use anyhow::{Context, Result, bail};
use serde::Serialize;

use crate::image::MemoryImage;
use crate::windows_processes::{WindowsProcess, WindowsProcessResult, scan_windows_processes};
use crate::windows_x86_paging::{WindowsX86PagingMode, detect_xp_paging_mode, read_xp_range};
use crate::x86_paging::read_virtual_range_windows_x86_64;

const MAX_RESULTS: usize = 1_000_000;
const MAX_IMAGE_SIZE: u32 = 1024 * 1024 * 1024;
const MAX_IMPORT_DIRECTORY_SIZE: u32 = 16 * 1024 * 1024;
const MAX_IMPORTS_PER_PROCESS: usize = 100_000;
const MAX_IMPORT_DESCRIPTORS: usize = 16_384;
const MAX_STRING_LENGTH: usize = 4096;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsIatEntry {
    pub pid: u64,
    pub process_name: String,
    pub library: String,
    pub bound: bool,
    pub function: String,
    /// Virtual address of the Import Address Table slot, matching Volatility's Address column.
    pub address: u64,
    /// Pointer currently stored in the slot. A target outside the expected library can indicate a hook.
    pub resolved_address: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsIatProcess {
    pub pid: u64,
    pub process_name: String,
    pub image_base: Option<u64>,
    pub imports: usize,
    pub status: &'static str,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsIatResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub selected_pid: Option<u64>,
    pub process_scan_status: &'static str,
    pub processes_scanned: usize,
    pub imports_scanned: usize,
    pub entries: Vec<WindowsIatEntry>,
    pub processes: Vec<WindowsIatProcess>,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

pub fn scan_windows_iat(
    image: &MemoryImage,
    pid_filter: Option<u64>,
    max_results: usize,
) -> Result<WindowsIatResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    extract_windows_iat(image, &processes, pid_filter, max_results)
}

pub(crate) fn extract_windows_iat(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    pid_filter: Option<u64>,
    max_results: usize,
) -> Result<WindowsIatResult> {
    let max_results = max_results.clamp(1, MAX_RESULTS);
    let Some(layout) = processes.selected_layout else {
        return Ok(empty_result(
            None,
            processes.status,
            pid_filter,
            "Windows build context is unsupported.",
        ));
    };
    let x64 = matches!(
        layout,
        "Windows 6.1.7601 x64" | "PDB-derived AMD64 EPROCESS"
    );
    let x86 = crate::windows_processes::is_windows_xp_x86_layout(layout);
    if !x64 && !x86 {
        return Ok(empty_result(
            Some(layout),
            processes.status,
            pid_filter,
            "IAT extraction supports Windows 7/PDB AMD64 and XP SP2/SP3 x86 layouts.",
        ));
    }
    let system = processes.processes.iter().find(|process| process.pid == 4);
    let x86_mode = if x86 {
        let Some(system) = system else {
            return Ok(empty_result(
                Some(layout),
                processes.status,
                pid_filter,
                "The System process page tables are unavailable for XP paging-mode selection.",
            ));
        };
        Some(detect_xp_paging_mode(image, system.directory_table_base)?)
    } else {
        None
    };

    let mut entries = Vec::new();
    let mut process_rows = Vec::new();
    let mut diagnostics = Vec::new();
    let mut truncated = processes.truncated;
    let selected = processes
        .processes
        .iter()
        .filter(|process| process.active_list_member == Some(true))
        .filter(|process| pid_filter.is_none_or(|pid| process.pid == pid));
    let mut processes_scanned = 0usize;
    for process in selected {
        if entries.len() >= max_results {
            truncated = true;
            break;
        }
        processes_scanned += 1;
        if process.peb_address.unwrap_or(0) == 0 {
            process_rows.push(WindowsIatProcess {
                pid: process.pid,
                process_name: process.image_name.clone(),
                image_base: None,
                imports: 0,
                status: "not_applicable",
                diagnostic: None,
            });
            continue;
        }
        match scan_process_imports(image, process, x86_mode, x64, max_results - entries.len()) {
            Ok((base, imports)) => {
                let count = imports.len();
                entries.extend(imports);
                process_rows.push(WindowsIatProcess {
                    pid: process.pid,
                    process_name: process.image_name.clone(),
                    image_base: Some(base),
                    imports: count,
                    status: "complete",
                    diagnostic: None,
                });
            }
            Err(error) => {
                let message = format!("PID {} ({}): {error:#}", process.pid, process.image_name);
                diagnostics.push(message.clone());
                process_rows.push(WindowsIatProcess {
                    pid: process.pid,
                    process_name: process.image_name.clone(),
                    image_base: None,
                    imports: 0,
                    status: "incomplete",
                    diagnostic: Some(message),
                });
            }
        }
    }
    if pid_filter.is_some_and(|pid| {
        !processes
            .processes
            .iter()
            .any(|process| process.pid == pid && process.active_list_member == Some(true))
    }) {
        diagnostics.push(format!(
            "PID {} was not present in the recovered active process list.",
            pid_filter.unwrap()
        ));
    }
    if processes.status != "found" {
        diagnostics.push(format!("Process scan status is {}.", processes.status));
    }
    if processes.active_list_status != "complete" {
        diagnostics.push(format!(
            "Active process list status is {}.",
            processes.active_list_status
        ));
    }
    if entries.len() >= max_results {
        truncated = true;
    }
    let status = if truncated || !diagnostics.is_empty() {
        "incomplete"
    } else if entries.is_empty() {
        "not_found"
    } else {
        "found"
    };
    Ok(WindowsIatResult {
        extractor: "windows_iat",
        status,
        selected_layout: Some(layout),
        selected_pid: pid_filter,
        process_scan_status: processes.status,
        processes_scanned,
        imports_scanned: entries.len(),
        entries,
        processes: process_rows,
        truncated,
        diagnostics,
        limitations: vec![
            "Parses import descriptors from the main executable image identified through the PEB; DLL imports are not enumerated as separate images.",
            "Reports the IAT slot and current target for hook triage, but does not classify forwarded exports or validate targets against expected module ranges.",
            "Supports Windows 7/PDB AMD64 and XP SP2/SP3 x86; other layouts and image comparison remain pending.",
        ],
    })
}

fn scan_process_imports(
    image: &MemoryImage,
    process: &WindowsProcess,
    x86_mode: Option<WindowsX86PagingMode>,
    x64: bool,
    remaining_results: usize,
) -> Result<(u64, Vec<WindowsIatEntry>)> {
    let dtb = process.directory_table_base;
    let pointer_width = if x64 { 8 } else { 4 };
    let peb = process
        .peb_address
        .context("PEB address was not recovered")?;
    let peb_image_base_offset = if x64 { 0x10 } else { 0x08 };
    let peb_bytes = read_virtual(
        image,
        dtb,
        x86_mode,
        peb,
        peb_image_base_offset + pointer_width,
    )?;
    let image_base = read_pointer(&peb_bytes, peb_image_base_offset, pointer_width)?;
    if image_base == 0 {
        bail!("PEB ImageBaseAddress is null");
    }
    let read = |address, length| read_virtual(image, dtb, x86_mode, address, length);
    let dos = read(image_base, 0x40)?;
    if dos.get(..2) != Some(b"MZ") {
        bail!("main executable has no DOS MZ signature");
    }
    let pe_offset = u64::from(u32_at(&dos, 0x3c)?);
    if pe_offset > 1024 * 1024 {
        bail!("PE header offset exceeds the 1 MiB bound");
    }
    let nt_address = image_base
        .checked_add(pe_offset)
        .context("PE address overflow")?;
    let nt = read(nt_address, 24)?;
    if nt.get(..4) != Some(b"PE\0\0") {
        bail!("main executable has no PE signature");
    }
    let optional_size = usize::from(u16_at(&nt, 20)?);
    if optional_size < 2 || optional_size > 4096 {
        bail!("PE optional header has an invalid size");
    }
    let optional = read(
        nt_address
            .checked_add(24)
            .context("optional header overflow")?,
        optional_size,
    )?;
    let (pointer_width, size_offset, directory_count_offset, directory_offset) =
        match u16_at(&optional, 0)? {
            0x10b => (4, 56, 92, 96),
            0x20b => (8, 56, 108, 112),
            _ => bail!("unsupported PE optional-header magic"),
        };
    if (pointer_width == 8) != x64 {
        bail!("PE bitness does not match the recovered process layout");
    }
    let size_of_image = u32_at(&optional, size_offset)?;
    if size_of_image == 0 || size_of_image > MAX_IMAGE_SIZE {
        bail!("PE SizeOfImage is invalid or exceeds 1 GiB");
    }
    let directory_count = u32_at(&optional, directory_count_offset)?;
    if directory_count <= 1 || optional.len() < directory_offset + 16 {
        return Ok((image_base, Vec::new()));
    }
    let import_rva = u32_at(&optional, directory_offset + 8)?;
    let import_size = u32_at(&optional, directory_offset + 12)?;
    if import_rva == 0 || import_size == 0 {
        return Ok((image_base, Vec::new()));
    }
    if import_size > MAX_IMPORT_DIRECTORY_SIZE
        || import_rva
            .checked_add(import_size)
            .is_none_or(|end| end > size_of_image)
    {
        bail!("PE import directory exceeds the image or scan bounds");
    }
    let mut entries = Vec::new();
    let descriptor_count = (import_size as usize / 20).min(MAX_IMPORT_DESCRIPTORS);
    let mut descriptors_terminated = false;
    for descriptor_index in 0..descriptor_count {
        let descriptor_rva = import_rva
            .checked_add((descriptor_index * 20) as u32)
            .context("import descriptor RVA overflow")?;
        if descriptor_rva
            .checked_add(20)
            .is_none_or(|end| end > size_of_image)
        {
            bail!("import descriptor exceeds SizeOfImage");
        }
        let descriptor_address = image_base
            .checked_add(u64::from(descriptor_rva))
            .context("descriptor address overflow")?;
        let descriptor = read(descriptor_address, 20)?;
        let original_thunk = u32_at(&descriptor, 0)?;
        let timestamp = u32_at(&descriptor, 4)?;
        let name_rva = u32_at(&descriptor, 12)?;
        let first_thunk = u32_at(&descriptor, 16)?;
        if original_thunk == 0 && timestamp == 0 && name_rva == 0 && first_thunk == 0 {
            descriptors_terminated = true;
            break;
        }
        if name_rva == 0 || first_thunk == 0 {
            continue;
        }
        let library = read_c_string(&read, image_base, size_of_image, name_rva)?;
        let lookup_rva = if original_thunk == 0 {
            first_thunk
        } else {
            original_thunk
        };
        let mut thunks_terminated = false;
        for thunk_index in 0..MAX_IMPORTS_PER_PROCESS {
            if entries.len() >= remaining_results {
                return Ok((image_base, entries));
            }
            let displacement = (thunk_index as u64)
                .checked_mul(pointer_width as u64)
                .context("thunk displacement overflow")?;
            let lookup_slot = u64::from(lookup_rva)
                .checked_add(displacement)
                .context("lookup RVA overflow")?;
            let iat_slot = u64::from(first_thunk)
                .checked_add(displacement)
                .context("IAT RVA overflow")?;
            if lookup_slot
                .checked_add(pointer_width as u64)
                .is_none_or(|end| end > u64::from(size_of_image))
                || iat_slot
                    .checked_add(pointer_width as u64)
                    .is_none_or(|end| end > u64::from(size_of_image))
            {
                bail!("import thunk array exceeds SizeOfImage");
            }
            let lookup_bytes = read(
                image_base
                    .checked_add(lookup_slot)
                    .context("lookup address overflow")?,
                pointer_width,
            )?;
            let lookup = read_pointer(&lookup_bytes, 0, pointer_width)?;
            if lookup == 0 {
                thunks_terminated = true;
                break;
            }
            let ordinal_flag = if pointer_width == 8 {
                1u64 << 63
            } else {
                1u64 << 31
            };
            let function = if lookup & ordinal_flag != 0 {
                format!("ordinal {}", lookup & 0xffff)
            } else if original_thunk == 0 && lookup >= u64::from(size_of_image) {
                "<unavailable>".to_string()
            } else {
                let name_rva =
                    u32::try_from(lookup).context("import-by-name RVA exceeds 32 bits")?;
                let name_rva = name_rva
                    .checked_add(2)
                    .context("import-name RVA overflow")?;
                read_c_string(&read, image_base, size_of_image, name_rva)?
            };
            let slot_address = image_base
                .checked_add(iat_slot)
                .context("IAT slot address overflow")?;
            let resolved_address = read(slot_address, pointer_width)
                .ok()
                .and_then(|bytes| read_pointer(&bytes, 0, pointer_width).ok());
            entries.push(WindowsIatEntry {
                pid: process.pid,
                process_name: process.image_name.clone(),
                library: library.clone(),
                bound: timestamp != 0,
                function,
                address: slot_address,
                resolved_address,
            });
        }
        if !thunks_terminated {
            bail!("import thunk table exceeds the 100,000-entry bound");
        }
        if entries.len() >= remaining_results {
            break;
        }
    }
    if !descriptors_terminated && entries.len() < remaining_results {
        if import_size as usize / 20 >= MAX_IMPORT_DESCRIPTORS {
            bail!("import descriptor table exceeds the 16,384-entry bound");
        }
        bail!("import descriptor table has no terminating null entry");
    }
    Ok((image_base, entries))
}

fn read_c_string<F>(read: &F, image_base: u64, image_size: u32, rva: u32) -> Result<String>
where
    F: Fn(u64, usize) -> Result<Vec<u8>>,
{
    if rva >= image_size {
        bail!("PE string RVA is outside SizeOfImage");
    }
    let count = (image_size - rva).min(MAX_STRING_LENGTH as u32) as usize;
    let address = image_base
        .checked_add(u64::from(rva))
        .context("PE string address overflow")?;
    let bytes = read(address, count)?;
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .context("unterminated PE string")?;
    if end == 0 {
        bail!("empty PE string");
    }
    Ok(String::from_utf8_lossy(&bytes[..end]).into_owned())
}

pub(crate) fn read_virtual(
    image: &MemoryImage,
    dtb: u64,
    x86_mode: Option<WindowsX86PagingMode>,
    address: u64,
    length: usize,
) -> Result<Vec<u8>> {
    if let Some(mode) = x86_mode {
        read_xp_range(image, dtb, mode, address, length)
    } else {
        read_virtual_range_windows_x86_64(image, dtb, address, length)
    }
}

fn read_pointer(bytes: &[u8], offset: usize, width: usize) -> Result<u64> {
    match width {
        4 => Ok(u64::from(u32_at(bytes, offset)?)),
        8 => Ok(u64::from_le_bytes(
            bytes
                .get(offset..offset + 8)
                .context("short PE pointer")?
                .try_into()?,
        )),
        _ => bail!("unsupported pointer width"),
    }
}

fn u16_at(bytes: &[u8], offset: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(
        bytes
            .get(offset..offset + 2)
            .context("short PE structure")?
            .try_into()?,
    ))
}

fn u32_at(bytes: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        bytes
            .get(offset..offset + 4)
            .context("short PE structure")?
            .try_into()?,
    ))
}

fn empty_result(
    layout: Option<&'static str>,
    process_scan_status: &'static str,
    pid_filter: Option<u64>,
    diagnostic: &'static str,
) -> WindowsIatResult {
    WindowsIatResult {
        extractor: "windows_iat",
        status: "blocked",
        selected_layout: layout,
        selected_pid: pid_filter,
        process_scan_status,
        processes_scanned: 0,
        imports_scanned: 0,
        entries: Vec::new(),
        processes: Vec::new(),
        truncated: false,
        diagnostics: vec![diagnostic.to_string()],
        limitations: vec![
            "Parses import descriptors from each process's main executable image identified through the PEB.",
            "Supports Windows 7/PDB AMD64 and XP SP2/SP3 x86; other layouts and image comparison remain pending.",
        ],
    }
}
