use anyhow::{Context, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::image::MemoryImage;
use crate::windows_processes::{WindowsProcess, WindowsProcessResult, scan_windows_processes};
use crate::x86_paging::read_virtual_range_windows_x86_64;

const PAGE_SIZE: u64 = 0x1000;
const MAX_IMAGE_SIZE: usize = 1024 * 1024 * 1024;
const MAX_HEADER_SIZE: usize = 16 * 1024 * 1024;
const MAX_SECTIONS: usize = 96;
const MAX_DUMPS: usize = 10_000;
const MAX_MISSING_RANGES: usize = 100_000;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsPeMissingRange {
    pub virtual_address: u64,
    pub image_offset: usize,
    pub length: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsPeDump {
    pub pid: u64,
    pub process_name: String,
    pub process_file_offset: u64,
    pub image_base: u64,
    pub pe_format: &'static str,
    pub size_of_image: usize,
    pub output_file: PathBuf,
    pub manifest_file: PathBuf,
    pub sha256: String,
    pub missing_page_count: usize,
    pub missing_ranges: Vec<WindowsPeMissingRange>,
    pub missing_ranges_truncated: bool,
    pub image_base_fixed: bool,
    pub status: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsPeProcessScan {
    pub pid: u64,
    pub process_name: String,
    pub status: &'static str,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsPeDumpResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub image_base: u64,
    pub requested_pid: Option<u64>,
    pub dumps: Vec<WindowsPeDump>,
    pub processes: Vec<WindowsPeProcessScan>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Copy)]
struct PeHeaders {
    image_base_offset: usize,
    image_base_width: usize,
    section_table_offset: usize,
    section_count: usize,
    section_alignment: usize,
    size_of_image: usize,
}

#[derive(Serialize)]
struct PeDumpManifest<'a> {
    extractor: &'static str,
    pid: u64,
    process_name: &'a str,
    image_base: u64,
    pe_format: &'static str,
    size_of_image: usize,
    sha256: &'a str,
    image_base_fixed: bool,
    missing_page_count: usize,
    missing_ranges: &'a [WindowsPeMissingRange],
    missing_ranges_truncated: bool,
    reconstruction: &'static str,
    limitations: &'static [&'static str],
}

pub fn scan_windows_pe_dump(
    image: &MemoryImage,
    image_base: u64,
    pid_filter: Option<u64>,
    output_directory: impl AsRef<Path>,
    max_results: usize,
) -> Result<WindowsPeDumpResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    extract_windows_pe_dump(
        image,
        &processes,
        image_base,
        pid_filter,
        output_directory,
        max_results,
    )
}

pub fn extract_windows_pe_dump(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    image_base: u64,
    pid_filter: Option<u64>,
    output_directory: impl AsRef<Path>,
    max_results: usize,
) -> Result<WindowsPeDumpResult> {
    let max_results = max_results.clamp(1, MAX_DUMPS);
    let selected_layout = processes.selected_layout;
    let supported_layout = selected_layout
        .is_some_and(|layout| layout.contains("AMD64") || layout == "Windows 6.1.7601 x64");
    if !supported_layout {
        return Ok(empty_result(
            image_base,
            pid_filter,
            selected_layout,
            max_results,
            "PE reconstruction currently requires a supported AMD64 process layout and x64 page tables",
        ));
    }
    if !is_user_or_kernel_canonical(image_base) {
        return Ok(empty_result(
            image_base,
            pid_filter,
            selected_layout,
            max_results,
            "the requested PE base is not a canonical AMD64 virtual address",
        ));
    }
    let output_directory = output_directory.as_ref();
    fs::create_dir_all(output_directory).with_context(|| {
        format!(
            "cannot create output directory {}",
            output_directory.display()
        )
    })?;
    let selected_processes = processes
        .processes
        .iter()
        .filter(|process| pid_filter.is_none_or(|pid| pid == process.pid))
        .filter(|process| {
            processes.active_list_status != "complete" || process.active_list_member == Some(true)
        })
        .collect::<Vec<_>>();
    let mut dumps = Vec::new();
    let mut process_scans = Vec::new();
    let mut diagnostics = Vec::new();
    let mut truncated = processes.truncated;
    for process in selected_processes {
        if dumps.len() >= max_results {
            truncated = true;
            break;
        }
        match dump_one_process(image, process, image_base, output_directory) {
            Ok(Some(dump)) => {
                process_scans.push(WindowsPeProcessScan {
                    pid: process.pid,
                    process_name: process.image_name.clone(),
                    status: dump.status,
                    diagnostic: (dump.status != "complete").then(|| {
                        format!("{} memory pages were unavailable", dump.missing_page_count)
                    }),
                });
                dumps.push(dump);
            }
            Ok(None) => process_scans.push(WindowsPeProcessScan {
                pid: process.pid,
                process_name: process.image_name.clone(),
                status: "not_found",
                diagnostic: None,
            }),
            Err(error) => {
                let detail = format!("PID {}: {error:#}", process.pid);
                diagnostics.push(detail.clone());
                process_scans.push(WindowsPeProcessScan {
                    pid: process.pid,
                    process_name: process.image_name.clone(),
                    status: "incomplete",
                    diagnostic: Some(detail),
                });
            }
        }
    }
    if processes.active_list_status != "complete" {
        diagnostics.push(format!(
            "active process list status is {}; candidate-only processes were not filtered",
            processes.active_list_status
        ));
    }
    let status = if truncated
        || !diagnostics.is_empty()
        || dumps.iter().any(|dump| dump.status != "complete")
    {
        "incomplete"
    } else if dumps.is_empty() {
        "not_found"
    } else {
        "found"
    };
    Ok(WindowsPeDumpResult {
        extractor: "windows-pedump",
        status,
        selected_layout,
        image_base,
        requested_pid: pid_filter,
        dumps,
        processes: process_scans,
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks: vec![
            "processes were selected from recovered EPROCESS records and active-list membership when complete".into(),
            "DOS, NT, COFF, optional, and section headers were bounds-checked before reconstruction".into(),
            "the output preserves the loaded virtual image layout, adjusts section headers, and fixes ImageBase where representable".into(),
            "unreadable 4 KiB pages are zero-filled and recorded in a sidecar manifest".into(),
        ],
        limitations: vec![
            "Supports AMD64 process page tables and PE32/PE32+ images; x86 process page tables and kernel-module mode are pending.",
            "This reconstructs one caller-supplied base per selected process; it does not discover every executable or DLL automatically.",
            "Zero-filled missing pages and loader-modified memory mean the output is an in-memory reconstruction, not a byte-identical disk file.",
        ],
    })
}

fn dump_one_process(
    image: &MemoryImage,
    process: &WindowsProcess,
    image_base: u64,
    output_directory: &Path,
) -> Result<Option<WindowsPeDump>> {
    if process.directory_table_base == 0 {
        anyhow::bail!("process has no usable directory-table base");
    }
    let Some(first_page) =
        try_read_virtual(image, process.directory_table_base, image_base, 0x1000)?
    else {
        return Ok(None);
    };
    if read_u16(&first_page, 0) != Some(0x5a4d) {
        return Ok(None);
    }
    let Some(pe_offset) = read_u32(&first_page, 0x3c).map(|value| value as usize) else {
        anyhow::bail!("DOS header has no e_lfanew field");
    };
    if pe_offset > 0x10_0000 {
        anyhow::bail!("DOS e_lfanew exceeds the 1 MiB header bound");
    }
    let minimum_headers = pe_offset
        .checked_add(24)
        .context("PE header offset overflowed")?;
    let base_headers = try_read_virtual(
        image,
        process.directory_table_base,
        image_base,
        minimum_headers.max(0x1000),
    )?
    .context("PE headers are not fully mapped")?;
    if read_u32(&base_headers, pe_offset) != Some(0x0000_4550) {
        anyhow::bail!("NT header signature is invalid");
    }
    let section_count = usize::from(read_u16(&base_headers, pe_offset + 6).unwrap_or(0));
    let optional_size = usize::from(read_u16(&base_headers, pe_offset + 20).unwrap_or(0));
    if section_count == 0 || section_count > MAX_SECTIONS {
        anyhow::bail!("PE section count {section_count} is outside the supported bounds");
    }
    let optional_header_offset = pe_offset
        .checked_add(24)
        .context("optional header offset overflowed")?;
    let optional_header_end = optional_header_offset
        .checked_add(optional_size)
        .context("optional header size overflowed")?;
    if optional_header_end > MAX_HEADER_SIZE || optional_size < 64 {
        anyhow::bail!("optional header size {optional_size} is invalid or exceeds the bound");
    }
    let headers_for_sections = optional_header_end
        .checked_add(
            section_count
                .checked_mul(40)
                .context("section table size overflowed")?,
        )
        .context("section table end overflowed")?;
    let headers = try_read_virtual(
        image,
        process.directory_table_base,
        image_base,
        headers_for_sections.max(0x1000),
    )?
    .context("PE headers and section table are not fully mapped")?;
    let magic = read_u16(&headers, optional_header_offset).unwrap_or(0);
    let (format, image_base_field, image_base_width) = match magic {
        0x10b if optional_size >= 64 => ("PE32", optional_header_offset + 28, 4),
        0x20b if optional_size >= 64 => ("PE32+", optional_header_offset + 24, 8),
        _ => anyhow::bail!("unsupported PE optional-header magic 0x{magic:04x}"),
    };
    let section_alignment = read_u32(&headers, optional_header_offset + 32)
        .context("optional header has no SectionAlignment")? as usize;
    let size_of_image = read_u32(&headers, optional_header_offset + 56)
        .context("optional header has no SizeOfImage")? as usize;
    let size_of_headers = read_u32(&headers, optional_header_offset + 60)
        .context("optional header has no SizeOfHeaders")? as usize;
    if section_alignment == 0
        || section_alignment > 0x10_0000
        || size_of_image == 0
        || size_of_image > MAX_IMAGE_SIZE
        || size_of_headers == 0
        || size_of_headers > size_of_image
        || headers_for_sections > MAX_HEADER_SIZE
        || headers_for_sections > size_of_headers
    {
        anyhow::bail!("PE section alignment or image/header size is invalid or exceeds bounds");
    }
    let last_image_address = image_base
        .checked_add(size_of_image as u64)
        .and_then(|end| end.checked_sub(1));
    if last_image_address.is_none_or(|address| address > 0x0000_7fff_ffff_ffff) {
        anyhow::bail!("PE image range overflows the canonical user address space");
    }
    let section_table_offset = optional_header_end;
    let pe_headers = PeHeaders {
        image_base_offset: image_base_field,
        image_base_width,
        section_table_offset,
        section_count,
        section_alignment,
        size_of_image,
    };
    validate_sections(&headers, pe_headers)?;

    let mut reconstructed = vec![0u8; size_of_image];
    let mut missing_ranges = Vec::new();
    let mut missing_page_count = 0usize;
    let mut missing_ranges_truncated = false;
    let mut offset = 0usize;
    while offset < size_of_image {
        let length = (size_of_image - offset).min(PAGE_SIZE as usize);
        let address = image_base
            .checked_add(offset as u64)
            .context("image virtual address overflowed")?;
        match try_read_virtual(image, process.directory_table_base, address, length)? {
            Some(bytes) => reconstructed[offset..offset + length].copy_from_slice(&bytes),
            None => {
                missing_page_count = missing_page_count.saturating_add(1);
                if missing_ranges.len() < MAX_MISSING_RANGES {
                    missing_ranges.push(WindowsPeMissingRange {
                        virtual_address: address,
                        image_offset: offset,
                        length,
                    });
                } else {
                    missing_ranges_truncated = true;
                }
            }
        }
        offset += length;
    }
    let image_base_fixed = patch_image_base(&mut reconstructed, pe_headers, image_base);
    patch_sections(&mut reconstructed, pe_headers)?;

    let component = sanitize_filename_component(&process.image_name);
    let file_name = format!(
        "{component}.pid-{}.proc-{:x}.base-{image_base:016x}.dmp",
        process.pid, process.file_offset
    );
    let output_file = output_directory.join(file_name);
    write_new_file(&output_file, &reconstructed)?;
    let sha256 = sha256_hex(&reconstructed);
    let manifest_file = PathBuf::from(format!("{}.json", output_file.display()));
    let status = if missing_page_count == 0 && image_base_fixed {
        "complete"
    } else {
        "incomplete"
    };
    let manifest = PeDumpManifest {
        extractor: "windows-pedump",
        pid: process.pid,
        process_name: &process.image_name,
        image_base,
        pe_format: format,
        size_of_image,
        sha256: &sha256,
        image_base_fixed,
        missing_page_count,
        missing_ranges: &missing_ranges,
        missing_ranges_truncated,
        reconstruction: "memory-layout PE: loaded image bytes with adjusted section headers",
        limitations: &[
            "The bytes reflect captured process memory after loader/runtime changes.",
            "Unavailable pages are zero-filled and listed as virtual-address ranges.",
            "The output is not a byte-identical copy of the original disk file.",
        ],
    };
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
    if let Err(error) = write_new_file(&manifest_file, &manifest_bytes) {
        let _ = fs::remove_file(&output_file);
        return Err(error);
    }
    Ok(Some(WindowsPeDump {
        pid: process.pid,
        process_name: process.image_name.clone(),
        process_file_offset: process.file_offset,
        image_base,
        pe_format: format,
        size_of_image,
        output_file,
        manifest_file,
        sha256,
        missing_page_count,
        missing_ranges,
        missing_ranges_truncated,
        image_base_fixed,
        status,
    }))
}

fn validate_sections(headers: &[u8], pe: PeHeaders) -> Result<()> {
    for index in 0..pe.section_count {
        let offset = pe.section_table_offset + index * 40;
        let virtual_size =
            read_u32(headers, offset + 8).context("section VirtualSize is truncated")? as usize;
        let virtual_address =
            read_u32(headers, offset + 12).context("section VirtualAddress is truncated")? as usize;
        let raw_size =
            read_u32(headers, offset + 16).context("section SizeOfRawData is truncated")? as usize;
        if virtual_address > pe.size_of_image
            || virtual_size > pe.size_of_image
            || raw_size > pe.size_of_image
        {
            anyhow::bail!("section {index} claims an address or size larger than SizeOfImage");
        }
        if virtual_address
            .checked_add(virtual_size)
            .is_none_or(|end| end > pe.size_of_image)
        {
            anyhow::bail!("section {index} virtual range exceeds SizeOfImage");
        }
    }
    Ok(())
}

fn patch_image_base(bytes: &mut [u8], pe: PeHeaders, image_base: u64) -> bool {
    let Some(field) =
        bytes.get_mut(pe.image_base_offset..pe.image_base_offset + pe.image_base_width)
    else {
        return false;
    };
    match pe.image_base_width {
        4 if image_base <= u64::from(u32::MAX) => {
            field.copy_from_slice(&(image_base as u32).to_le_bytes());
            true
        }
        8 => {
            field.copy_from_slice(&image_base.to_le_bytes());
            true
        }
        _ => false,
    }
}

fn patch_sections(bytes: &mut [u8], pe: PeHeaders) -> Result<()> {
    for index in 0..pe.section_count {
        let offset = pe.section_table_offset + index * 40;
        let virtual_address =
            read_u32(bytes, offset + 12).context("section VirtualAddress is truncated")?;
        let virtual_size =
            read_u32(bytes, offset + 8).context("section VirtualSize is truncated")? as usize;
        let aligned_size =
            align_up(virtual_size, pe.section_alignment).context("section alignment overflowed")?;
        if aligned_size > pe.size_of_image || aligned_size > u32::MAX as usize {
            anyhow::bail!("section {index} aligned size exceeds bounds");
        }
        write_u32(bytes, offset + 8, aligned_size as u32)?;
        write_u32(bytes, offset + 12, virtual_address)?;
        write_u32(bytes, offset + 16, aligned_size as u32)?;
        write_u32(bytes, offset + 20, virtual_address)?;
    }
    Ok(())
}

fn try_read_virtual(
    image: &MemoryImage,
    dtb: u64,
    address: u64,
    length: usize,
) -> Result<Option<Vec<u8>>> {
    match read_virtual_range_windows_x86_64(image, dtb, address, length) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(_) => Ok(None),
    }
}

fn write_new_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .with_context(|| {
                format!(
                    "cannot create output file {} (existing files are not overwritten)",
                    path.display()
                )
            })?;
        file.write_all(bytes)
            .with_context(|| format!("cannot write output file {}", path.display()))?;
        file.sync_all()
            .with_context(|| format!("cannot sync output file {}", path.display()))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(path);
    }
    result
}

fn sanitize_filename_component(value: &str) -> String {
    let mut result = value
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
                ch
            } else {
                '_'
            }
        })
        .collect::<String>();
    while result.starts_with('.') {
        result.remove(0);
    }
    if result.is_empty() {
        "process".into()
    } else {
        result
    }
}

fn align_up(value: usize, alignment: usize) -> Option<usize> {
    if alignment == 0 {
        return None;
    }
    value
        .checked_add(alignment - 1)
        .map(|sum| sum / alignment * alignment)
}

fn write_u32(bytes: &mut [u8], offset: usize, value: u32) -> Result<()> {
    let end = offset
        .checked_add(4)
        .context("PE header field offset overflowed")?;
    bytes
        .get_mut(offset..end)
        .context("PE header field is outside the reconstructed image")?
        .copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn is_user_or_kernel_canonical(address: u64) -> bool {
    address <= 0x0000_7fff_ffff_ffff
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn empty_result(
    image_base: u64,
    requested_pid: Option<u64>,
    selected_layout: Option<&'static str>,
    max_results: usize,
    diagnostic: &str,
) -> WindowsPeDumpResult {
    WindowsPeDumpResult {
        extractor: "windows-pedump",
        status: "blocked",
        selected_layout,
        image_base,
        requested_pid,
        dumps: Vec::new(),
        processes: Vec::new(),
        result_limit: max_results,
        truncated: false,
        diagnostics: vec![diagnostic.into()],
        completed_checks: vec!["Windows process scan completed".into()],
        limitations: vec![
            "Requires a supported AMD64 process layout and readable process page tables.",
        ],
    }
}
