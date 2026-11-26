use anyhow::{Context, Result, bail};
use serde::Serialize;
use std::path::Path;

use crate::image::MemoryImage;
use crate::windows_processes::{
    WindowsProcess, WindowsProcessResult, is_windows_xp_x86_layout, scan_windows_processes,
    scan_windows_processes_with_pdb,
};
use crate::windows_x86_paging::{WindowsX86PagingMode, detect_xp_paging_mode, read_xp_range};
use crate::x86_paging::read_virtual_range_windows_x86_64;

const MAX_ENVIRONMENT_BYTES: usize = 1024 * 1024;
const MAX_ENVIRONMENT_VARIABLES: usize = 100_000;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct WindowsEnvironmentVariable {
    pub pid: u64,
    pub image_name: String,
    pub process_object_file_offset: u64,
    pub environment_block_address: u64,
    pub name: String,
    pub value: String,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct WindowsEnvironmentProcess {
    pub pid: u64,
    pub image_name: String,
    pub process_object_file_offset: u64,
    pub environment_block_address: Option<u64>,
    pub status: &'static str,
    pub variable_count: usize,
    pub detail: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsEnvironmentResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub page_frame_source: &'static str,
    pub processes: Vec<WindowsEnvironmentProcess>,
    pub variables: Vec<WindowsEnvironmentVariable>,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

struct ProcessEnvironmentRead {
    address: Option<u64>,
    entries: Vec<(String, String)>,
    complete: bool,
    detail: Option<String>,
}

/// Extract Unicode process environment blocks through their process page tables.
pub fn scan_windows_envars(
    image: &MemoryImage,
    pid_filter: Option<u64>,
    max_results: usize,
) -> Result<WindowsEnvironmentResult> {
    scan_windows_envars_with_pdb(image, pid_filter, max_results, None)
}

pub fn scan_windows_envars_with_pdb(
    image: &MemoryImage,
    pid_filter: Option<u64>,
    max_results: usize,
    pdb_path: Option<&Path>,
) -> Result<WindowsEnvironmentResult> {
    let max_results = max_results.clamp(1, MAX_ENVIRONMENT_VARIABLES);
    let processes = if let Some(path) = pdb_path {
        scan_windows_processes_with_pdb(image, 100_000, path)?
    } else {
        scan_windows_processes(image, 100_000)?
    };
    extract_windows_envars(image, &processes, pid_filter, max_results)
}

/// Extract environment blocks from an already completed process scan.
pub fn extract_windows_envars(
    image: &MemoryImage,
    process_result: &WindowsProcessResult,
    pid_filter: Option<u64>,
    max_results: usize,
) -> Result<WindowsEnvironmentResult> {
    let max_results = max_results.clamp(1, MAX_ENVIRONMENT_VARIABLES);
    let Some(layout) = process_result.selected_layout else {
        return Ok(WindowsEnvironmentResult {
            extractor: "windows_envars",
            status: "blocked",
            selected_layout: None,
            page_frame_source: image.page_frame_source(),
            processes: Vec::new(),
            variables: Vec::new(),
            result_limit: max_results,
            truncated: false,
            completed_checks: vec!["Windows build context scan completed".into()],
            limitations: vec![
                "Environment extraction supports only Windows 6.1.7601 x64 and Windows XP SP2/SP3 x86.",
            ],
        });
    };
    let pdb_layout = process_result.peb_layout.as_ref();
    let pdb_supported = layout == "PDB-derived AMD64 EPROCESS"
        && pdb_layout.is_some_and(|p| p.process_parameters.is_some() && p.environment.is_some());
    let x64 = layout == "Windows 6.1.7601 x64" || layout == "PDB-derived AMD64 EPROCESS";
    if !x64 && !is_windows_xp_x86_layout(layout)
        || (layout == "PDB-derived AMD64 EPROCESS" && !pdb_supported)
    {
        return Ok(WindowsEnvironmentResult {
            extractor: "windows_envars",
            status: "blocked",
            selected_layout: Some(layout),
            page_frame_source: image.page_frame_source(),
            processes: Vec::new(),
            variables: Vec::new(),
            result_limit: max_results,
            truncated: false,
            completed_checks: vec!["Windows process layout was identified".into()],
            limitations: vec![
                "Environment extraction requires a supported fixed layout or bounded PDB-derived PEB and environment fields.",
            ],
        });
    }

    let paging_mode = if is_windows_xp_x86_layout(layout) {
        process_result
            .processes
            .iter()
            .find(|process| process.pid == 4)
            .map(|process| process.directory_table_base)
            .filter(|dtb| *dtb != 0)
            .and_then(|dtb| detect_xp_paging_mode(image, dtb).ok())
    } else {
        None
    };

    let mut process_rows = Vec::new();
    let mut variables = Vec::new();
    let mut truncated = false;
    let mut incomplete = process_result.status != "found" || process_result.truncated;
    for process in process_result
        .processes
        .iter()
        .filter(|process| pid_filter.is_none_or(|pid| process.pid == pid))
    {
        if variables.len() >= max_results {
            truncated = true;
            break;
        }
        let extracted = extract_process_environment(image, process, x64, pdb_layout, paging_mode);
        match extracted {
            Ok(extracted) => {
                let status = if process.peb_address.is_none() {
                    "not_applicable"
                } else if extracted.complete {
                    "found"
                } else {
                    incomplete = true;
                    "incomplete"
                };
                let variable_count = extracted.entries.len();
                process_rows.push(WindowsEnvironmentProcess {
                    pid: process.pid,
                    image_name: process.image_name.clone(),
                    process_object_file_offset: process.file_offset,
                    environment_block_address: extracted.address,
                    status,
                    variable_count,
                    detail: extracted.detail,
                });
                for (name, value) in extracted.entries {
                    if variables.len() >= max_results {
                        truncated = true;
                        break;
                    }
                    variables.push(WindowsEnvironmentVariable {
                        pid: process.pid,
                        image_name: process.image_name.clone(),
                        process_object_file_offset: process.file_offset,
                        environment_block_address: extracted.address.unwrap_or_default(),
                        name,
                        value,
                    });
                }
            }
            Err(error) => {
                incomplete = true;
                process_rows.push(WindowsEnvironmentProcess {
                    pid: process.pid,
                    image_name: process.image_name.clone(),
                    process_object_file_offset: process.file_offset,
                    environment_block_address: None,
                    status: if process.peb_address.is_none() {
                        "not_applicable"
                    } else {
                        "unavailable"
                    },
                    variable_count: 0,
                    detail: Some(format!("{error:#}")),
                });
            }
        }
        if truncated {
            break;
        }
    }
    let complete_processes = process_rows
        .iter()
        .all(|process| matches!(process.status, "found" | "not_applicable"));
    let status = if truncated || incomplete || !complete_processes {
        "incomplete"
    } else if variables.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    Ok(WindowsEnvironmentResult {
        extractor: "windows_envars",
        status,
        selected_layout: Some(layout),
        page_frame_source: image.page_frame_source(),
        processes: process_rows,
        variables,
        result_limit: max_results,
        truncated,
        completed_checks: vec![
            "supported Windows process candidate scan completed".into(),
            "process page tables were used to read PEB, process parameters, and Unicode environment blocks".into(),
        ].into_iter().chain(paging_mode.map(|mode| format!("validated XP paging mode: {}", paging_mode_name(mode)))).chain((is_windows_xp_x86_layout(layout) && paging_mode.is_none()).then(|| "XP KPCR did not validate uniquely under PAE or non-PAE page tables".into())).collect(),
        limitations: vec![
            "Fixed environment layouts cover Windows 7 SP1 x64 and Windows XP SP2/SP3 x86; other builds require matching PDB type data.",
            "Each block is bounded to 1 MiB; missing pages, invalid lengths, and blocks without a double-null terminator remain incomplete.",
            "Environment blocks may be stale or modified, and pool-scanned processes may have exited before capture.",
            "XP flat VMware page-frame reads without snapshot metadata are a disclosed hypothesis, not a physical map.",
        ],
    })
}

fn extract_process_environment(
    image: &MemoryImage,
    process: &WindowsProcess,
    x64: bool,
    pdb_layout: Option<&crate::windows_symbols::WindowsPdbPebLayout>,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<ProcessEnvironmentRead> {
    let Some(peb) = process.peb_address.filter(|address| *address != 0) else {
        return Ok(ProcessEnvironmentRead {
            address: None,
            entries: Vec::new(),
            complete: true,
            detail: Some("process has no PEB".into()),
        });
    };
    let pointer_width = if x64 { 8 } else { 4 };
    let (parameters_offset, environment_offset) = if let Some(pdb) = pdb_layout {
        (
            pdb.process_parameters
                .context("PDB PEB has no ProcessParameters member")?,
            pdb.environment
                .context("PDB process parameters have no Environment member")?,
        )
    } else if x64 {
        (0x20, 0x80)
    } else {
        (0x10, 0x48)
    };
    let parameters = read_process_pointer(
        image,
        process.directory_table_base,
        x64,
        peb.checked_add(parameters_offset)
            .context("PEB process-parameters address overflow")?,
        pointer_width,
        paging_mode,
    )?;
    if parameters == 0 {
        bail!("PEB ProcessParameters pointer is null");
    }
    let environment = read_process_pointer(
        image,
        process.directory_table_base,
        x64,
        parameters
            .checked_add(environment_offset)
            .context("environment pointer field address overflow")?,
        pointer_width,
        paging_mode,
    )?;
    if environment == 0 {
        bail!("process environment pointer is null");
    }
    if !environment.is_multiple_of(2) {
        bail!("process environment pointer is not UTF-16 aligned");
    }

    let declared_size = if let Some(offset) = pdb_layout.and_then(|pdb| pdb.environment_size) {
        let bytes = read_process_range(
            image,
            process.directory_table_base,
            x64,
            parameters
                .checked_add(offset)
                .context("environment size field address overflow")?,
            4,
            paging_mode,
        )?;
        Some(u32::from_le_bytes(bytes.try_into().unwrap()) as usize)
    } else if pdb_layout.is_none() && x64 {
        let bytes = read_process_range(
            image,
            process.directory_table_base,
            x64,
            parameters
                .checked_add(0x3f0)
                .context("environment size field address overflow")?,
            8,
            paging_mode,
        )?;
        Some(usize::try_from(u64::from_le_bytes(bytes.try_into().unwrap())).unwrap_or(usize::MAX))
    } else {
        None
    };
    let (block, complete, detail) = read_environment_block(
        image,
        process.directory_table_base,
        x64,
        environment,
        declared_size,
        paging_mode,
    );
    let entries = parse_environment_entries(&block);
    Ok(ProcessEnvironmentRead {
        address: Some(environment),
        entries,
        complete,
        detail,
    })
}

fn read_environment_block(
    image: &MemoryImage,
    directory_table_base: u64,
    x64: bool,
    address: u64,
    declared_size: Option<usize>,
    paging_mode: Option<WindowsX86PagingMode>,
) -> (Vec<u8>, bool, Option<String>) {
    let bound = match declared_size {
        Some(size) if (4..=MAX_ENVIRONMENT_BYTES).contains(&size) && size.is_multiple_of(2) => size,
        Some(_) => MAX_ENVIRONMENT_BYTES,
        None => MAX_ENVIRONMENT_BYTES,
    };
    let invalid_declared_size = declared_size.is_some_and(|size| {
        !(4..=MAX_ENVIRONMENT_BYTES).contains(&size) || !size.is_multiple_of(2)
    });
    let mut bytes = Vec::new();
    while bytes.len() < bound {
        let current_address = match address.checked_add(bytes.len() as u64) {
            Some(address) => address,
            None => {
                return (
                    bytes,
                    false,
                    Some("environment block address overflow".into()),
                );
            }
        };
        let to_page_end = (0x1000 - (current_address as usize & 0xfff)) & !1;
        let length = (bound - bytes.len()).min(to_page_end.max(2));
        let chunk = match read_process_range(
            image,
            directory_table_base,
            x64,
            current_address,
            length,
            paging_mode,
        ) {
            Ok(chunk) => chunk,
            Err(error) => {
                let detail = if invalid_declared_size {
                    format!("invalid EnvironmentSize; scan stopped at unreadable page: {error:#}")
                } else {
                    format!("environment page is unreadable: {error:#}")
                };
                return (bytes, false, Some(detail));
            }
        };
        bytes.extend(chunk);
        if let Some(end) = find_utf16_double_null(&bytes) {
            bytes.truncate(end);
            return (
                bytes,
                !invalid_declared_size,
                invalid_declared_size
                    .then(|| "invalid EnvironmentSize; used bounded terminator scan".into()),
            );
        }
    }
    let detail = if invalid_declared_size {
        "invalid EnvironmentSize and no double-null terminator within the 1 MiB scan bound"
    } else if declared_size.is_some() {
        "environment block lacks a double-null terminator within EnvironmentSize"
    } else {
        "environment block lacks a double-null terminator within the 1 MiB scan bound"
    };
    (bytes, false, Some(detail.into()))
}

fn find_utf16_double_null(bytes: &[u8]) -> Option<usize> {
    (0..bytes.len().saturating_sub(3))
        .step_by(2)
        .find(|offset| bytes[*offset..*offset + 4] == [0, 0, 0, 0])
        .map(|offset| offset + 4)
}

fn parse_environment_entries(bytes: &[u8]) -> Vec<(String, String)> {
    let units = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair));
    let mut entries = Vec::new();
    let mut current = Vec::new();
    for unit in units {
        if unit == 0 {
            if current.is_empty() {
                break;
            }
            let entry = String::from_utf16_lossy(&current);
            if let Some((name, value)) = split_environment_entry(&entry) {
                entries.push((name, value));
            }
            current.clear();
        } else {
            current.push(unit);
        }
    }
    entries
}

fn split_environment_entry(entry: &str) -> Option<(String, String)> {
    if let Some(rest) = entry.strip_prefix('=') {
        let (drive, value) = rest.split_once('=')?;
        if drive.len() == 2 && drive.as_bytes()[1] == b':' {
            return Some((format!("={drive}"), value.to_string()));
        }
    }
    let (name, value) = entry.split_once('=')?;
    (!name.is_empty()).then(|| (name.to_string(), value.to_string()))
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
    match width {
        4 => Ok(u32::from_le_bytes(bytes.try_into().unwrap()) as u64),
        8 => Ok(u64::from_le_bytes(bytes.try_into().unwrap())),
        _ => bail!("unsupported process pointer width {width}"),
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
        read_virtual_range_windows_x86_64(image, directory_table_base, address, length)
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

    fn utf16(values: &[&str]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for value in values {
            bytes.extend(value.encode_utf16().flat_map(u16::to_le_bytes));
            bytes.extend([0, 0]);
        }
        bytes.extend([0, 0]);
        bytes
    }

    #[test]
    fn parses_environment_entries_and_drive_current_directories() {
        let block = utf16(&["PATH=C:\\Windows", "=C:=C:\\work", "EMPTY=", "A=B=C"]);
        assert_eq!(
            parse_environment_entries(&block),
            [
                ("PATH".into(), "C:\\Windows".into()),
                ("=C:".into(), "C:\\work".into()),
                ("EMPTY".into(), "".into()),
                ("A".into(), "B=C".into()),
            ]
        );
    }

    #[test]
    fn finds_aligned_double_null_terminators_only() {
        assert_eq!(find_utf16_double_null(&[b'A', 0, 0, 0, 0, 0]), Some(6));
        assert_eq!(find_utf16_double_null(&[b'A', 0, 0, 0]), None);
        assert_eq!(find_utf16_double_null(&[b'A', 0, 1, 0, 0, 0]), None);
    }
}
