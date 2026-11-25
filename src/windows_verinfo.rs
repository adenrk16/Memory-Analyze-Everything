use anyhow::{Context, Result, bail};
use serde::Serialize;
use std::collections::HashSet;

use crate::image::MemoryImage;
use crate::windows_kernel_modules::extract_windows_kernel_modules;
use crate::windows_modules::extract_windows_modules;
use crate::windows_processes::{
    WindowsProcessResult, is_windows_xp_x86_layout, scan_windows_processes,
};
use crate::windows_x86_paging::{WindowsX86PagingMode, detect_xp_paging_mode, read_xp_range};
use crate::x86_paging::read_virtual_range_windows_x86_64;

const MAX_RESULTS: usize = 100_000;
const MAX_IMAGE_SIZE: u32 = 1024 * 1024 * 1024;
const MAX_OPTIONAL_HEADER_SIZE: usize = 4096;
const MAX_VERSION_RESOURCE_SIZE: usize = 1024 * 1024;
const MAX_RESOURCE_DIRECTORY_SIZE: u32 = 64 * 1024 * 1024;
const MAX_RESOURCE_NODES: usize = 4096;
const MAX_RESOURCE_DEPTH: usize = 6;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct WindowsVersionRecord {
    pub pid: Option<u64>,
    pub process_name: Option<String>,
    pub image_base: u64,
    pub image_name: String,
    pub major: Option<u16>,
    pub minor: Option<u16>,
    pub product: Option<u16>,
    pub build: Option<u16>,
    pub status: &'static str,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsVerInfoResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub process_modules_status: &'static str,
    pub kernel_modules_status: &'static str,
    pub modules_scanned: usize,
    pub records: Vec<WindowsVersionRecord>,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Copy)]
struct ModuleTarget<'a> {
    pid: Option<u64>,
    process_name: Option<&'a str>,
    base: u64,
    size: u32,
    name: &'a str,
    dtb: u64,
}

#[derive(Clone, Copy)]
struct PeResourceDirectory {
    rva: u32,
    size: u32,
}

/// Extract product versions from loaded Windows process and kernel PE images.
pub fn scan_windows_verinfo(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsVerInfoResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    extract_windows_verinfo(image, &processes, max_results)
}

fn extract_windows_verinfo(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    max_results: usize,
) -> Result<WindowsVerInfoResult> {
    let max_results = max_results.clamp(1, MAX_RESULTS);
    let Some(layout) = processes.selected_layout else {
        return Ok(empty_result(
            None,
            "blocked",
            "Windows build context is unsupported.",
        ));
    };
    let x64 = matches!(
        layout,
        "Windows 6.1.7601 x64" | "PDB-derived AMD64 EPROCESS"
    );
    let x86 = is_windows_xp_x86_layout(layout);
    if !x64 && !x86 {
        return Ok(empty_result(
            Some(layout),
            "unsupported",
            "Version extraction supports Windows 7/PDB AMD64 and XP SP2/SP3 x86 layouts.",
        ));
    }
    let system = processes.processes.iter().find(|process| process.pid == 4);
    let Some(system) = system else {
        return Ok(empty_result(
            Some(layout),
            "blocked",
            "The System process page tables were not recovered.",
        ));
    };
    if system.directory_table_base == 0 {
        return Ok(empty_result(
            Some(layout),
            "blocked",
            "The System process has no directory-table base.",
        ));
    }
    let x86_mode = if x86 {
        Some(detect_xp_paging_mode(image, system.directory_table_base)?)
    } else {
        None
    };

    let process_modules = extract_windows_modules(image, processes, None, MAX_RESULTS)?;
    let kernel_modules = extract_windows_kernel_modules(image, processes, MAX_RESULTS)?;
    let mut diagnostics = Vec::new();
    let mut truncated =
        processes.truncated || process_modules.truncated || kernel_modules.truncated;
    if processes.active_list_status != "complete" {
        diagnostics.push(format!(
            "Active process list status is {}; process module ownership may include candidates outside the active list.",
            processes.active_list_status
        ));
    }
    if process_modules.status != "found" {
        diagnostics.push(format!(
            "Process module scan status is {}.",
            process_modules.status
        ));
    }
    if kernel_modules.list_status != "complete"
        || kernel_modules.truncated
        || kernel_modules.kdbg_scan_truncated
    {
        diagnostics.push(format!(
            "Kernel module list status is {}, result_truncated={}, KDBG_scan_truncated={}.",
            kernel_modules.list_status,
            kernel_modules.truncated,
            kernel_modules.kdbg_scan_truncated
        ));
    }
    let mut targets = Vec::new();
    let process_by_pid = processes
        .processes
        .iter()
        .map(|process| (process.pid, process))
        .collect::<std::collections::HashMap<_, _>>();
    for module in &process_modules.modules {
        let Some(process) = process_by_pid.get(&module.pid) else {
            diagnostics.push(format!(
                "Module {} belongs to missing process PID {}.",
                module.base_name, module.pid
            ));
            continue;
        };
        targets.push(ModuleTarget {
            pid: Some(module.pid),
            process_name: Some(&module.process_image_name),
            base: module.dll_base,
            size: module.size_of_image,
            name: &module.base_name,
            dtb: process.directory_table_base,
        });
    }
    for module in &kernel_modules.modules {
        targets.push(ModuleTarget {
            pid: None,
            process_name: None,
            base: module.dll_base,
            size: module.size_of_image,
            name: module
                .base_name
                .as_deref()
                .or(module.full_name.as_deref())
                .unwrap_or("<unnamed kernel module>"),
            dtb: system.directory_table_base,
        });
    }
    if targets.len() > max_results {
        targets.truncate(max_results);
        truncated = true;
    }

    let mut records = Vec::with_capacity(targets.len());
    for target in targets {
        let result = get_product_version(image, target.dtb, x86_mode, target.base, target.size);
        match result {
            Ok(Some((major, minor, product, build))) => records.push(WindowsVersionRecord {
                pid: target.pid,
                process_name: target.process_name.map(str::to_owned),
                image_base: target.base,
                image_name: target.name.to_string(),
                major: Some(major),
                minor: Some(minor),
                product: Some(product),
                build: Some(build),
                status: "found",
                diagnostic: None,
            }),
            Ok(None) => records.push(WindowsVersionRecord {
                pid: target.pid,
                process_name: target.process_name.map(str::to_owned),
                image_base: target.base,
                image_name: target.name.to_string(),
                major: None,
                minor: None,
                product: None,
                build: None,
                status: "no_version_resource",
                diagnostic: None,
            }),
            Err(error) => {
                let detail = format!("{} at 0x{:x}: {error:#}", target.name, target.base);
                diagnostics.push(detail.clone());
                records.push(WindowsVersionRecord {
                    pid: target.pid,
                    process_name: target.process_name.map(str::to_owned),
                    image_base: target.base,
                    image_name: target.name.to_string(),
                    major: None,
                    minor: None,
                    product: None,
                    build: None,
                    status: "unreadable",
                    diagnostic: Some(detail),
                });
            }
        }
    }
    let found = records
        .iter()
        .filter(|record| record.status == "found")
        .count();
    let status = if truncated || !diagnostics.is_empty() {
        "incomplete"
    } else if found == 0 {
        "not_found"
    } else {
        "partial"
    };
    Ok(WindowsVerInfoResult {
        extractor: "windows_verinfo",
        status,
        selected_layout: Some(layout),
        process_modules_status: process_modules.status,
        kernel_modules_status: kernel_modules.list_status,
        modules_scanned: records.len(),
        records,
        truncated,
        diagnostics,
        limitations: vec![
            "Reads ProductVersion from loaded PE RT_VERSION resources; it does not reproduce Volatility's extensive physical-layer OriginalFilename fallback, and image comparison is pending.",
            "Supported Windows layouts are Windows 7/PDB AMD64 and XP SP2/SP3 x86; module and resource reads are bounded.",
        ],
    })
}

fn get_product_version(
    image: &MemoryImage,
    dtb: u64,
    x86_mode: Option<WindowsX86PagingMode>,
    image_base: u64,
    size_of_image: u32,
) -> Result<Option<(u16, u16, u16, u16)>> {
    if size_of_image == 0 || size_of_image > MAX_IMAGE_SIZE {
        bail!("PE image size is invalid or exceeds 1 GiB");
    }
    let read = |address, length| read_virtual_range(image, dtb, x86_mode, address, length);
    let dos = read(image_base, 0x40)?;
    if dos.get(..2) != Some(b"MZ") {
        bail!("image has no DOS MZ signature");
    }
    let pe_offset = u64::from(u32_at(&dos, 0x3c)?);
    if pe_offset
        .checked_add(24)
        .is_none_or(|end| end > u64::from(size_of_image) || pe_offset > 1024 * 1024)
    {
        bail!("PE header offset is outside supported module bounds");
    }
    let nt_address = image_base
        .checked_add(pe_offset)
        .context("PE header address overflowed")?;
    let nt = read(nt_address, 24)?;
    if nt.get(..4) != Some(b"PE\0\0") {
        bail!("image has no PE signature");
    }
    let optional_size = usize::from(u16_at(&nt, 20)?);
    if optional_size < 2 || optional_size > MAX_OPTIONAL_HEADER_SIZE {
        bail!("optional-header size is outside supported bounds");
    }
    let optional_address = nt_address
        .checked_add(24)
        .context("optional-header address overflowed")?;
    if pe_offset
        .checked_add(24 + optional_size as u64)
        .is_none_or(|end| end > u64::from(size_of_image))
    {
        bail!("optional header extends beyond SizeOfImage");
    }
    let optional = read(optional_address, optional_size)?;
    let (directories_offset, directory_count_offset) = match u16_at(&optional, 0)? {
        0x10b => (96usize, 92usize),
        0x20b => (112usize, 108usize),
        _ => bail!("unsupported PE optional-header magic"),
    };
    if optional.len() < directories_offset || optional.len() < directory_count_offset + 4 {
        bail!("optional header has no data-directory table");
    }
    let directory_count = u32_at(&optional, directory_count_offset)?;
    if directory_count <= 2 || optional.len() < directories_offset + 3 * 8 {
        return Ok(None);
    }
    let resource_rva = u32_at(&optional, directories_offset + 2 * 8)?;
    let resource_size = u32_at(&optional, directories_offset + 2 * 8 + 4)?;
    if resource_rva == 0 || resource_size < 16 {
        return Ok(None);
    }
    if resource_rva
        .checked_add(resource_size)
        .is_none_or(|end| end > size_of_image)
    {
        bail!("resource directory extends beyond SizeOfImage");
    }
    if resource_size > MAX_RESOURCE_DIRECTORY_SIZE {
        bail!("resource directory exceeds the 64 MiB scan bound");
    }
    let resources = PeResourceDirectory {
        rva: resource_rva,
        size: resource_size,
    };
    let mut data_entries = Vec::new();
    let mut visited = HashSet::new();
    walk_resource_directory(
        &read,
        image_base,
        size_of_image,
        resources,
        0,
        0,
        false,
        &mut visited,
        &mut data_entries,
    )?;
    for (rva, size) in data_entries {
        let size = usize::try_from(size).unwrap_or(usize::MAX);
        if size == 0 || size > MAX_VERSION_RESOURCE_SIZE {
            continue;
        }
        let address = image_base
            .checked_add(u64::from(rva))
            .context("version resource address overflowed")?;
        let Some(end) = rva.checked_add(size as u32) else {
            continue;
        };
        if end > size_of_image {
            continue;
        }
        let resource = read(address, size)?;
        if let Some(version) = parse_fixed_file_version(&resource) {
            return Ok(Some(version));
        }
    }
    Ok(None)
}

fn walk_resource_directory<F>(
    read: &F,
    image_base: u64,
    image_size: u32,
    resource: PeResourceDirectory,
    directory_offset: u32,
    depth: usize,
    in_version_tree: bool,
    visited: &mut HashSet<u32>,
    data_entries: &mut Vec<(u32, u32)>,
) -> Result<()>
where
    F: Fn(u64, usize) -> Result<Vec<u8>>,
{
    if depth > MAX_RESOURCE_DEPTH {
        bail!("resource directory exceeds the nesting-depth bound");
    }
    if visited.len() >= MAX_RESOURCE_NODES {
        bail!("resource directory exceeds the node-count bound");
    }
    if !visited.insert(directory_offset) {
        bail!("resource directory contains a cycle or reused directory offset");
    }
    let Some(directory_end) = directory_offset.checked_add(16) else {
        bail!("resource directory offset overflowed");
    };
    if directory_end > resource.size {
        bail!("resource directory header lies outside the resource data directory");
    }
    let directory_address = image_base
        .checked_add(u64::from(resource.rva))
        .and_then(|address| address.checked_add(u64::from(directory_offset)))
        .context("resource directory address overflowed")?;
    let directory = read(directory_address, 16)?;
    let entry_count =
        usize::from(u16_at(&directory, 12)?).saturating_add(usize::from(u16_at(&directory, 14)?));
    if entry_count > MAX_RESOURCE_NODES {
        bail!("resource directory contains too many entries");
    }
    let entries_offset = directory_offset.saturating_add(16);
    let Some(entries_end) = entries_offset.checked_add((entry_count * 8) as u32) else {
        bail!("resource directory entries overflowed");
    };
    if entries_end > resource.size {
        bail!("resource directory entries lie outside the resource data directory");
    }
    let entries_address = directory_address
        .checked_add(16)
        .context("resource entries address overflowed")?;
    let entries = read(entries_address, entry_count * 8)?;
    for entry in entries.chunks_exact(8) {
        let name = u32_at(entry, 0)?;
        let target = u32_at(entry, 4)?;
        if depth == 0 {
            let is_version_type = name & 0x8000_0000 == 0 && name & 0xffff == 16;
            if !is_version_type {
                continue;
            }
        } else if !in_version_tree {
            continue;
        }
        let target_offset = target & 0x7fff_ffff;
        if target & 0x8000_0000 != 0 {
            walk_resource_directory(
                read,
                image_base,
                image_size,
                resource,
                target_offset,
                depth + 1,
                true,
                visited,
                data_entries,
            )?;
        } else {
            if data_entries.len() >= MAX_RESOURCE_NODES {
                bail!("resource data-entry count exceeds the scan bound");
            }
            let Some(data_end) = target_offset.checked_add(16) else {
                bail!("resource data-entry offset overflowed");
            };
            if data_end > resource.size {
                bail!("resource data entry lies outside the resource data directory");
            }
            let data_entry_address = image_base
                .checked_add(u64::from(resource.rva))
                .and_then(|address| address.checked_add(u64::from(target_offset)))
                .context("resource data-entry address overflowed")?;
            let data = read(data_entry_address, 16)?;
            let data_rva = u32_at(&data, 0)?;
            let data_size = u32_at(&data, 4)?;
            if data_rva
                .checked_add(data_size)
                .is_some_and(|end| end <= image_size)
            {
                data_entries.push((data_rva, data_size));
            }
        }
    }
    Ok(())
}

fn parse_fixed_file_version(data: &[u8]) -> Option<(u16, u16, u16, u16)> {
    const SIGNATURE: [u8; 4] = [0xbd, 0x04, 0xef, 0xfe];
    let signature_offset = data.windows(4).position(|window| window == SIGNATURE)?;
    let product_ms_offset = signature_offset.checked_add(16)?;
    let product_ls_offset = signature_offset.checked_add(20)?;
    let product_ms = u32_at(data, product_ms_offset).ok()?;
    let product_ls = u32_at(data, product_ls_offset).ok()?;
    Some((
        (product_ms >> 16) as u16,
        product_ms as u16,
        (product_ls >> 16) as u16,
        product_ls as u16,
    ))
}

fn read_virtual_range(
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

fn u16_at(bytes: &[u8], offset: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(
        bytes
            .get(offset..offset + 2)
            .context("short PE/resource structure")?
            .try_into()?,
    ))
}

fn u32_at(bytes: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        bytes
            .get(offset..offset + 4)
            .context("short PE/resource structure")?
            .try_into()?,
    ))
}

fn empty_result(
    selected_layout: Option<&'static str>,
    status: &'static str,
    diagnostic: &str,
) -> WindowsVerInfoResult {
    WindowsVerInfoResult {
        extractor: "windows_verinfo",
        status,
        selected_layout,
        process_modules_status: "blocked",
        kernel_modules_status: "blocked",
        modules_scanned: 0,
        records: Vec::new(),
        truncated: false,
        diagnostics: vec![diagnostic.to_string()],
        limitations: vec![
            "Reads ProductVersion from loaded PE RT_VERSION resources; it does not reproduce Volatility's extensive physical-layer OriginalFilename fallback, and image comparison is pending.",
        ],
    }
}
