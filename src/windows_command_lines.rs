use anyhow::{Context, Result, bail};
use serde::Serialize;
use std::path::Path;

use crate::image::MemoryImage;
use crate::windows_processes::{
    WindowsProcess, WindowsProcessResult, is_windows_xp_x86_layout, scan_windows_processes,
    scan_windows_processes_with_pdb,
};
use crate::windows_x86_paging::{WindowsX86PagingMode, detect_xp_paging_mode, read_xp_range};
use crate::x86_paging::read_virtual_range_x86_64;

const MAX_COMMAND_LINE_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct WindowsCommandLine {
    pub pid: u64,
    pub image_name: String,
    pub process_object_file_offset: u64,
    pub peb_address: Option<u64>,
    pub command_line_buffer_address: Option<u64>,
    pub command_line: Option<String>,
    pub status: &'static str,
    pub detail: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsCommandLineResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub page_frame_source: &'static str,
    pub command_lines: Vec<WindowsCommandLine>,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Extract process command lines from the supported Windows PEB layouts.
/// Process virtual addresses are translated through each EPROCESS directory table.
pub fn scan_windows_command_lines(
    image: &MemoryImage,
    pid_filter: Option<u64>,
    max_results: usize,
) -> Result<WindowsCommandLineResult> {
    scan_windows_command_lines_with_pdb(image, pid_filter, max_results, None)
}

pub fn scan_windows_command_lines_with_pdb(
    image: &MemoryImage,
    pid_filter: Option<u64>,
    max_results: usize,
    pdb_path: Option<&Path>,
) -> Result<WindowsCommandLineResult> {
    let max_results = max_results.clamp(1, 100_000);
    let processes = if let Some(path) = pdb_path {
        scan_windows_processes_with_pdb(image, 100_000, path)?
    } else {
        scan_windows_processes(image, 100_000)?
    };
    extract_windows_command_lines(image, &processes, pid_filter, max_results)
}

/// Extract command lines from an already completed process scan. General image
/// analysis uses this to avoid scanning the image a second time.
pub fn extract_windows_command_lines(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    pid_filter: Option<u64>,
    max_results: usize,
) -> Result<WindowsCommandLineResult> {
    let max_results = max_results.clamp(1, 100_000);
    let Some(layout) = processes.selected_layout else {
        return Ok(WindowsCommandLineResult {
            extractor: "windows_command_lines",
            status: "blocked",
            selected_layout: None,
            page_frame_source: image.page_frame_source(),
            command_lines: Vec::new(),
            result_limit: max_results,
            truncated: false,
            completed_checks: vec!["Windows build context scan completed".into()],
            limitations: vec![
                "Command-line extraction supports only Windows 6.1.7601 x64 and Windows XP SP2/SP3 x86.",
            ],
        });
    };
    let pdb_peb_layout = processes.peb_layout.as_ref();
    let pdb_supported = layout == "PDB-derived AMD64 EPROCESS"
        && pdb_peb_layout
            .is_some_and(|p| p.process_parameters.is_some() && p.command_line.is_some());
    if !matches!(layout, "Windows 6.1.7601 x64")
        && !is_windows_xp_x86_layout(layout)
        && !pdb_supported
    {
        return Ok(WindowsCommandLineResult {
            extractor: "windows_command_lines",
            status: "blocked",
            selected_layout: Some(layout),
            page_frame_source: image.page_frame_source(),
            command_lines: Vec::new(),
            result_limit: max_results,
            truncated: false,
            completed_checks: vec!["Windows process layout was identified".into()],
            limitations: vec![
                "Command-line extraction requires a supported fixed layout or bounded PDB-derived PEB and process-parameter fields.",
            ],
        });
    }

    let paging_mode = if is_windows_xp_x86_layout(layout) {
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

    let mut command_lines = Vec::new();
    let mut truncated = false;
    for process in processes
        .processes
        .iter()
        .filter(|process| pid_filter.is_none_or(|pid| process.pid == pid))
    {
        if command_lines.len() == max_results {
            truncated = true;
            break;
        }
        command_lines.push(extract_process_command_line(
            image,
            process,
            layout,
            pdb_peb_layout,
            paging_mode,
        ));
    }
    let process_scan_incomplete = processes.status != "found" || processes.truncated;
    let all_found = command_lines
        .iter()
        .any(|command_line| command_line.status == "found")
        && command_lines
            .iter()
            .all(|command_line| matches!(command_line.status, "found" | "not_applicable"));
    Ok(WindowsCommandLineResult {
        extractor: "windows_command_lines",
        status: if truncated || process_scan_incomplete {
            "incomplete"
        } else if all_found {
            "found"
        } else {
            "incomplete"
        },
        selected_layout: Some(layout),
        page_frame_source: image.page_frame_source(),
        command_lines,
        result_limit: max_results,
        truncated: truncated || processes.truncated,
        completed_checks: {
            let mut checks = vec![
                "Windows EPROCESS candidate scan completed".to_string(),
                "process page tables were used to read PEB and process parameters".to_string(),
            ];
            if let Some(mode) = paging_mode {
                checks.push(format!(
                    "validated XP paging mode: {}",
                    paging_mode_name(mode)
                ));
            } else if is_windows_xp_x86_layout(layout) {
                checks.push(
                    "XP KPCR did not validate uniquely under PAE or non-PAE page tables".into(),
                );
            }
            checks
        },
        limitations: vec![
            "Fixed command-line layouts cover Windows 7 SP1 x64 and Windows XP SP2/SP3 x86; other builds require matching PDB type data.",
            "Page translation supports four-level x86_64 and XP x86 PAE/non-PAE selected through KPCR validation; five-level Windows paging is not inferred.",
            "Each command line must be fully mapped in the captured image; missing pages remain explicitly unavailable.",
            "PEB data may be stale, modified, or absent for terminated or protected processes.",
        ],
    })
}

fn extract_process_command_line(
    image: &MemoryImage,
    process: &WindowsProcess,
    layout: &str,
    pdb_layout: Option<&crate::windows_symbols::WindowsPdbPebLayout>,
    paging_mode: Option<WindowsX86PagingMode>,
) -> WindowsCommandLine {
    let mut result = WindowsCommandLine {
        pid: process.pid,
        image_name: process.image_name.clone(),
        process_object_file_offset: process.file_offset,
        peb_address: process.peb_address,
        command_line_buffer_address: None,
        command_line: None,
        status: if process.peb_address.is_none() {
            "not_applicable"
        } else {
            "unavailable"
        },
        detail: None,
    };
    if process.peb_address.is_none() {
        result.detail = Some("process has no PEB, so it has no user command line".to_string());
        return result;
    }
    let extracted = extract_command_line(image, process, layout, pdb_layout, paging_mode);
    match extracted {
        Ok((buffer_address, command_line)) => {
            result.command_line_buffer_address = Some(buffer_address);
            result.command_line = Some(command_line);
            result.status = "found";
        }
        Err(error) => result.detail = Some(format!("{error:#}")),
    }
    result
}

fn extract_command_line(
    image: &MemoryImage,
    process: &WindowsProcess,
    layout: &str,
    pdb_layout: Option<&crate::windows_symbols::WindowsPdbPebLayout>,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<(u64, String)> {
    let peb = process
        .peb_address
        .filter(|address| *address != 0)
        .context("EPROCESS has no PEB pointer")?;
    let x64 = layout == "Windows 6.1.7601 x64" || layout == "PDB-derived AMD64 EPROCESS";
    let (peb_parameters_offset, command_line_offset, pointer_width) =
        if layout == "PDB-derived AMD64 EPROCESS" {
            let pdb = pdb_layout.context("PDB did not provide a PEB type layout")?;
            (
                pdb.process_parameters
                    .context("PDB PEB has no ProcessParameters member")?,
                pdb.command_line
                    .context("PDB process parameters have no CommandLine member")?,
                8usize,
            )
        } else if x64 {
            (0x20u64, 0x70u64, 8usize)
        } else if is_windows_xp_x86_layout(layout) {
            (0x10, 0x40, 4)
        } else {
            bail!("unsupported Windows command-line layout {layout}");
        };
    let parameters_address = read_process_pointer(
        image,
        process.directory_table_base,
        x64,
        peb.checked_add(peb_parameters_offset)
            .context("PEB field address overflow")?,
        pointer_width,
        paging_mode,
    )?;
    if parameters_address == 0 {
        bail!("PEB ProcessParameters pointer is null");
    }
    let unicode_string = parameters_address
        .checked_add(command_line_offset)
        .context("command-line descriptor address overflow")?;
    let descriptor_size = if x64 { 16 } else { 8 };
    let descriptor = read_process_range(
        image,
        process.directory_table_base,
        x64,
        unicode_string,
        descriptor_size,
        paging_mode,
    )?;
    let length = u16::from_le_bytes([descriptor[0], descriptor[1]]) as usize;
    let maximum_length = u16::from_le_bytes([descriptor[2], descriptor[3]]) as usize;
    let buffer_address =
        read_pointer_from_bytes(&descriptor, if x64 { 8 } else { 4 }, pointer_width)
            .context("command-line buffer pointer is unavailable")?;
    if length == 0
        || !length.is_multiple_of(2)
        || length > maximum_length
        || length > MAX_COMMAND_LINE_BYTES
    {
        bail!("UNICODE_STRING command-line length is invalid or exceeds the bound");
    }
    if buffer_address == 0 {
        bail!("UNICODE_STRING command-line buffer is null");
    }
    let bytes = read_process_range(
        image,
        process.directory_table_base,
        x64,
        buffer_address,
        length,
        paging_mode,
    )?;
    let units = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect::<Vec<_>>();
    let command_line = String::from_utf16_lossy(&units)
        .split('\0')
        .next()
        .unwrap_or_default()
        .trim()
        .to_string();
    Ok((buffer_address, command_line))
}

fn read_process_pointer(
    image: &MemoryImage,
    directory_table_base: u64,
    x64: bool,
    address: u64,
    width: usize,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<u64> {
    let bytes = read_process_range(
        image,
        directory_table_base,
        x64,
        address,
        width,
        paging_mode,
    )?;
    read_pointer_from_bytes(&bytes, 0, width).context("process pointer is truncated")
}

fn read_pointer_from_bytes(bytes: &[u8], offset: usize, width: usize) -> Option<u64> {
    match width {
        4 => Some(u32::from_le_bytes(bytes.get(offset..offset + 4)?.try_into().ok()?) as u64),
        8 => Some(u64::from_le_bytes(
            bytes.get(offset..offset + 8)?.try_into().ok()?,
        )),
        _ => None,
    }
}

fn read_process_range(
    image: &MemoryImage,
    directory_table_base: u64,
    x64: bool,
    address: u64,
    length: usize,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<Vec<u8>> {
    if x64 {
        read_virtual_range_x86_64(image, directory_table_base, address, length)
    } else {
        read_xp_range(
            image,
            directory_table_base,
            paging_mode.ok_or_else(|| anyhow::anyhow!("XP paging mode was not validated"))?,
            address,
            length,
        )
    }
}

fn paging_mode_name(mode: WindowsX86PagingMode) -> &'static str {
    match mode {
        WindowsX86PagingMode::Pae => "PAE",
        WindowsX86PagingMode::NonPae => "non-PAE",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows_processes::scan_windows_processes;

    const PID: usize = 0x180;
    const PARENT_PID: usize = 0x290;
    const CREATE_TIME: usize = 0x168;
    const DIRECTORY_TABLE_BASE: usize = 0x28;
    const ACTIVE_LINKS: usize = 0x188;
    const IMAGE_NAME: usize = 0x2e0;
    const PRIORITY: usize = 0x2ef;
    const PEB: usize = 0x338;

    fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
        bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    #[test]
    fn extracts_a_windows_7_process_command_line_through_its_page_tables() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("win7-command-line.raw");
        let mut bytes = vec![0; 0x10000];
        bytes[0x100..0x10c].copy_from_slice(b"ntoskrnl.exe");
        bytes[0x200..0x210].copy_from_slice(b"6.1.7601\0\0\0\0\0\0\0\0");
        let process_offset = 0x8000;
        bytes[process_offset + PID..process_offset + PID + 8]
            .copy_from_slice(&1234u64.to_le_bytes());
        bytes[process_offset + PARENT_PID..process_offset + PARENT_PID + 8]
            .copy_from_slice(&480u64.to_le_bytes());
        bytes[process_offset + CREATE_TIME..process_offset + CREATE_TIME + 8]
            .copy_from_slice(&0x01d5_569c_2314_96bau64.to_le_bytes());
        bytes[process_offset + DIRECTORY_TABLE_BASE..process_offset + DIRECTORY_TABLE_BASE + 8]
            .copy_from_slice(&0x1000u64.to_le_bytes());
        bytes[process_offset + ACTIVE_LINKS..process_offset + ACTIVE_LINKS + 8]
            .copy_from_slice(&0xffff_fa80_0012_3450u64.to_le_bytes());
        bytes[process_offset + ACTIVE_LINKS + 8..process_offset + ACTIVE_LINKS + 16]
            .copy_from_slice(&0xffff_fa80_0012_3460u64.to_le_bytes());
        bytes[process_offset + IMAGE_NAME..process_offset + IMAGE_NAME + 10]
            .copy_from_slice(b"sample.exe");
        bytes[process_offset + PRIORITY] = 2;
        bytes[process_offset + PEB..process_offset + PEB + 8]
            .copy_from_slice(&0x0040_0000u64.to_le_bytes());

        put_u64(&mut bytes, 0x1000, 0x2000 | 3);
        put_u64(&mut bytes, 0x2000, 0x3000 | 3);
        put_u64(&mut bytes, 0x3000 + 2 * 8, 0x4000 | 3);
        put_u64(&mut bytes, 0x4000, 0x5000 | 3);
        put_u64(&mut bytes, 0x4000 + 8, 0x6000 | 3);
        put_u64(&mut bytes, 0x4000 + 2 * 8, 0x7000 | 3);
        // PEB -> RTL_USER_PROCESS_PARAMETERS.
        put_u64(&mut bytes, 0x5000 + 0x20, 0x0040_1000);
        // UNICODE_STRING at ProcessParameters + 0x70.
        let command = "C:\\Windows\\System32\\cmd.exe /c whoami";
        let encoded = format!("{command}\0stale trailing data")
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        let descriptor = 0x6000 + 0x70;
        bytes[descriptor..descriptor + 2].copy_from_slice(&(encoded.len() as u16).to_le_bytes());
        bytes[descriptor + 2..descriptor + 4]
            .copy_from_slice(&(encoded.len() as u16).to_le_bytes());
        put_u64(&mut bytes, descriptor + 8, 0x0040_2000);
        bytes[0x7000..0x7000 + encoded.len()].copy_from_slice(&encoded);

        std::fs::write(&path, &bytes).unwrap();
        let image = MemoryImage::open(path).unwrap();
        let process_result = scan_windows_processes(&image, 10).unwrap();
        assert_eq!(process_result.processes.len(), 1);
        let result = scan_windows_command_lines(&image, Some(1234), 10).unwrap();
        assert_eq!(result.status, "found");
        assert_eq!(result.command_lines.len(), 1);
        assert_eq!(
            result.command_lines[0].command_line.as_deref(),
            Some(command)
        );
        assert_eq!(
            result.command_lines[0].command_line_buffer_address,
            Some(0x0040_2000)
        );
    }
}
