use anyhow::{Context, Result, bail};
use serde::Serialize;
use std::collections::HashSet;
use std::path::Path;

use crate::image::MemoryImage;
use crate::windows_memory_regions::extract_windows_memory_regions;
use crate::windows_processes::{
    WindowsProcess, WindowsProcessResult, is_windows_xp_x86_layout, scan_windows_processes,
    scan_windows_processes_with_pdb,
};
use crate::windows_x86_paging::{WindowsX86PagingMode, detect_xp_paging_mode, read_xp_range};
use crate::x86_paging::read_virtual_range_x86_64;

const MAX_MODULES_PER_PROCESS: usize = 4096;
const MAX_MODULE_NAME_BYTES: usize = 8192;
const MAX_IMAGE_SIZE: u32 = 1024 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct WindowsModule {
    pub pid: u64,
    pub process_image_name: String,
    pub process_object_file_offset: u64,
    pub list_entry_virtual_address: u64,
    pub dll_base: u64,
    pub entry_point: u64,
    pub size_of_image: u32,
    pub full_name: Option<String>,
    pub base_name: String,
    pub mapped_file_path: Option<String>,
    pub discovery_source: &'static str,
    pub in_load_order: bool,
    pub in_initialization_order: bool,
    pub in_memory_order: bool,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct WindowsProcessModuleScan {
    pub pid: u64,
    pub process_image_name: String,
    pub status: &'static str,
    pub module_count: usize,
    pub detail: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsModuleResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub modules: Vec<WindowsModule>,
    pub processes: Vec<WindowsProcessModuleScan>,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Walk supported Windows PEB loader lists and return process module records.
pub fn scan_windows_modules(
    image: &MemoryImage,
    pid_filter: Option<u64>,
    max_results: usize,
) -> Result<WindowsModuleResult> {
    scan_windows_modules_with_pdb(image, pid_filter, max_results, None)
}

pub fn scan_windows_modules_with_pdb(
    image: &MemoryImage,
    pid_filter: Option<u64>,
    max_results: usize,
    pdb_path: Option<&Path>,
) -> Result<WindowsModuleResult> {
    let processes = if let Some(path) = pdb_path {
        scan_windows_processes_with_pdb(image, 100_000, path)?
    } else {
        scan_windows_processes(image, 100_000)?
    };
    extract_windows_modules(image, &processes, pid_filter, max_results)
}

/// Walk PEB loader lists from an already completed EPROCESS scan.
pub fn extract_windows_modules(
    image: &MemoryImage,
    process_result: &WindowsProcessResult,
    pid_filter: Option<u64>,
    max_results: usize,
) -> Result<WindowsModuleResult> {
    let max_results = max_results.clamp(1, 100_000);
    let Some(layout) = process_result.selected_layout else {
        return Ok(WindowsModuleResult {
            extractor: "windows_modules",
            status: "blocked",
            selected_layout: None,
            modules: Vec::new(),
            processes: Vec::new(),
            result_limit: max_results,
            truncated: false,
            completed_checks: vec!["Windows build context scan completed".into()],
            limitations: vec![
                "Module enumeration supports only Windows 6.1.7601 x64 and Windows XP SP2/SP3 x86.",
            ],
        });
    };
    let pdb_layout = process_result.peb_layout.as_ref();
    let pdb_supported = layout == "PDB-derived AMD64 EPROCESS"
        && pdb_layout.is_some_and(|pdb| {
            pdb.ldr.is_some()
                && pdb.ldr_data_size.is_some()
                && pdb.ldr_length.is_some()
                && pdb.ldr_initialized.is_some()
                && pdb.load_order_module_list.is_some()
                && pdb.memory_order_module_list.is_some()
                && pdb.initialization_order_module_list.is_some()
                && pdb.ldr_entry_size.is_some()
                && pdb.load_order_links.is_some()
                && pdb.memory_order_links.is_some()
                && pdb.initialization_order_links.is_some()
                && pdb.dll_base.is_some()
                && pdb.entry_point.is_some()
                && pdb.size_of_image.is_some()
                && pdb.full_dll_name.is_some()
                && pdb.base_dll_name.is_some()
        });
    let x64 = layout == "Windows 6.1.7601 x64" || layout == "PDB-derived AMD64 EPROCESS";
    if !x64 && !is_windows_xp_x86_layout(layout)
        || (layout == "PDB-derived AMD64 EPROCESS" && !pdb_supported)
    {
        return Ok(WindowsModuleResult {
            extractor: "windows_modules",
            status: "blocked",
            selected_layout: Some(layout),
            modules: Vec::new(),
            processes: Vec::new(),
            result_limit: max_results,
            truncated: false,
            completed_checks: vec!["Windows process layout was identified".into()],
            limitations: vec![
                "Module enumeration requires a supported fixed layout or bounded PDB-derived PEB loader layouts.",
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

    let mut modules = Vec::new();
    let mut process_scans = Vec::new();
    let mut truncated = false;
    for process in process_result
        .processes
        .iter()
        .filter(|process| pid_filter.is_none_or(|pid| process.pid == pid))
    {
        if modules.len() >= max_results {
            truncated = true;
            break;
        }
        if process.peb_address.is_none() {
            process_scans.push(WindowsProcessModuleScan {
                pid: process.pid,
                process_image_name: process.image_name.clone(),
                status: "not_applicable",
                module_count: 0,
                detail: Some("process has no PEB, so it has no user-mode loader list".to_string()),
            });
            continue;
        }
        let remaining = max_results - modules.len();
        match walk_process_modules(image, process, x64, remaining, pdb_layout, paging_mode) {
            Ok(process_modules) => {
                let module_count = process_modules.len();
                modules.extend(process_modules);
                process_scans.push(WindowsProcessModuleScan {
                    pid: process.pid,
                    process_image_name: process.image_name.clone(),
                    status: "complete",
                    module_count,
                    detail: None,
                });
            }
            Err(error) => process_scans.push(WindowsProcessModuleScan {
                pid: process.pid,
                process_image_name: process.image_name.clone(),
                status: "incomplete",
                module_count: 0,
                detail: Some(format!("{error:#}")),
            }),
        }
        if modules.len() >= max_results {
            truncated = true;
            break;
        }
    }
    let vad_result = extract_windows_memory_regions(image, process_result, pid_filter, 100_000)?;
    let mut vad_incomplete = vad_result.status == "blocked"
        || vad_result.truncated
        || vad_result
            .processes
            .iter()
            .any(|scan| scan.status == "incomplete")
        || (vad_result.processes.is_empty() && !process_result.processes.is_empty());
    let mut vad_detail_by_pid = HashSet::new();
    for scan in &vad_result.processes {
        if scan.status == "incomplete" {
            vad_incomplete = true;
            if let Some(process_scan) = process_scans.iter_mut().find(|item| item.pid == scan.pid) {
                process_scan.status = "incomplete";
                process_scan.detail = Some(match (&process_scan.detail, &scan.detail) {
                    (Some(existing), Some(detail)) => format!("{existing}; VAD scan: {detail}"),
                    (_, Some(detail)) => format!("VAD scan: {detail}"),
                    (Some(existing), None) => existing.clone(),
                    (None, None) => "VAD scan was incomplete".to_string(),
                });
            }
            vad_detail_by_pid.insert(scan.pid);
        }
    }
    for region in &vad_result.regions {
        let Some(mapped_file_path) = region.mapped_file_name.as_deref() else {
            continue;
        };
        let Some(process) = process_result
            .processes
            .iter()
            .find(|p| p.pid == region.pid)
        else {
            vad_incomplete = true;
            continue;
        };
        let image_metadata = match read_mapped_pe_metadata(
            image,
            process,
            x64,
            region.start_address,
            region.size_bytes,
            paging_mode,
        ) {
            Ok(Some(metadata)) => metadata,
            Ok(None) => continue,
            Err(error) => {
                vad_incomplete = true;
                if !vad_detail_by_pid.contains(&region.pid) {
                    if let Some(process_scan) =
                        process_scans.iter_mut().find(|item| item.pid == region.pid)
                    {
                        process_scan.status = "incomplete";
                        process_scan.detail = Some(format!(
                            "mapped image at 0x{:x}: {error:#}",
                            region.start_address
                        ));
                    }
                    vad_detail_by_pid.insert(region.pid);
                }
                continue;
            }
        };
        if let Some(existing) = modules.iter_mut().find(|module: &&mut WindowsModule| {
            module.pid == region.pid && module.dll_base == region.start_address
        }) {
            existing.mapped_file_path = Some(mapped_file_path.to_string());
            continue;
        }
        if modules.len() >= max_results {
            truncated = true;
            break;
        }
        let base_name = mapped_file_path
            .rsplit(['\\', '/'])
            .next()
            .filter(|name| !name.is_empty())
            .unwrap_or(mapped_file_path)
            .to_string();
        modules.push(WindowsModule {
            pid: region.pid,
            process_image_name: process.image_name.clone(),
            process_object_file_offset: process.file_offset,
            list_entry_virtual_address: 0,
            dll_base: region.start_address,
            entry_point: image_metadata.entry_point,
            size_of_image: image_metadata.size_of_image,
            full_name: Some(mapped_file_path.to_string()),
            base_name,
            mapped_file_path: Some(mapped_file_path.to_string()),
            discovery_source: "file_backed_vad",
            in_load_order: false,
            in_initialization_order: false,
            in_memory_order: false,
        });
        if let Some(process_scan) = process_scans.iter_mut().find(|item| item.pid == region.pid) {
            process_scan.module_count += 1;
        }
    }
    modules.sort_unstable_by_key(|module| (module.pid, module.dll_base));
    let partial_processes = process_scans
        .iter()
        .any(|process| process.status == "incomplete");
    let process_scan_incomplete = process_result.status != "found" || process_result.truncated;
    Ok(WindowsModuleResult {
        extractor: "windows_modules",
        status: if truncated
            || process_scan_incomplete
            || partial_processes
            || vad_incomplete
            || modules.is_empty()
        {
            "incomplete"
        } else {
            "found"
        },
        selected_layout: Some(layout),
        modules,
        processes: process_scans,
        result_limit: max_results,
        truncated: truncated || process_result.truncated || vad_result.truncated,
        completed_checks: {
            let mut checks = vec![
                "supported Windows EPROCESS candidate scan completed".to_string(),
                "PEB InLoadOrderModuleList, InMemoryOrderModuleList, and InInitializationOrderModuleList were checked".to_string(),
                "file-backed VADs were compared with loader-list entries after PE header validation".to_string(),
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
            "Fixed loader-list layouts cover Windows 7 SP1 x64 and Windows XP SP2/SP3 x86; other AMD64 builds require matching PDB type data.",
            "Process virtual reads use four-level x86_64 and XP x86 PAE/non-PAE selected through KPCR validation. Five-level Windows paging is not inferred.",
            "Only file-backed VADs with readable, valid PE headers are compared; private or manually mapped images are outside this comparison.",
            "PEB loader lists can contain stale entries, and terminated processes may retain stale list data.",
            "PEB-listed records require validated reciprocal links and plausible image metadata; VAD-only records require a mapped filename and readable PE headers.",
            "The output reflects user-mode loader lists, not kernel drivers or every mapped executable region.",
        ],
    })
}

fn walk_process_modules(
    image: &MemoryImage,
    process: &WindowsProcess,
    x64: bool,
    max_results: usize,
    pdb_layout: Option<&crate::windows_symbols::WindowsPdbPebLayout>,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<Vec<WindowsModule>> {
    let peb = process
        .peb_address
        .filter(|address| *address != 0)
        .context("EPROCESS has no PEB pointer")?;
    let (
        pointer_width,
        peb_ldr_offset,
        ldr_length_offset,
        ldr_initialized_offset,
        list_offsets,
        links_offsets,
        entry_common,
    ) = if let Some(pdb) = pdb_layout {
        (
            8usize,
            pdb.ldr.context("PDB PEB has no Ldr member")?,
            pdb.ldr_length
                .context("PDB loader data has no Length member")?,
            pdb.ldr_initialized
                .context("PDB loader data has no Initialized member")?,
            [
                pdb.load_order_module_list.context("missing load list")?,
                pdb.memory_order_module_list
                    .context("missing memory list")?,
                pdb.initialization_order_module_list
                    .context("missing initialization list")?,
            ],
            [
                pdb.load_order_links.context("missing load links")?,
                pdb.memory_order_links.context("missing memory links")?,
                pdb.initialization_order_links
                    .context("missing initialization links")?,
            ],
            ModuleEntryOffsets {
                links: 0,
                dll_base: pdb
                    .dll_base
                    .context("PDB loader entry has no DllBase member")?,
                entry_point: pdb
                    .entry_point
                    .context("PDB loader entry has no EntryPoint member")?,
                size_of_image: pdb
                    .size_of_image
                    .context("PDB loader entry has no SizeOfImage member")?,
                full_name: pdb
                    .full_dll_name
                    .context("PDB loader entry has no FullDllName member")?,
                base_name: pdb
                    .base_dll_name
                    .context("PDB loader entry has no BaseDllName member")?,
            },
        )
    } else if x64 {
        (
            8,
            0x18,
            0,
            4,
            [0x10, 0x20, 0x30],
            [0, 0x10, 0x20],
            ModuleEntryOffsets {
                links: 0,
                dll_base: 0x30,
                entry_point: 0x38,
                size_of_image: 0x40,
                full_name: 0x48,
                base_name: 0x58,
            },
        )
    } else {
        (
            4,
            0x0c,
            0,
            4,
            [0x0c, 0x14, 0x1c],
            [0, 8, 0x10],
            ModuleEntryOffsets {
                links: 0,
                dll_base: 0x18,
                entry_point: 0x1c,
                size_of_image: 0x20,
                full_name: 0x24,
                base_name: 0x2c,
            },
        )
    };
    let ldr = read_process_pointer(
        image,
        process,
        x64,
        peb.checked_add(peb_ldr_offset)
            .context("PEB loader pointer address overflow")?,
        pointer_width,
        paging_mode,
    )?;
    if ldr == 0 {
        bail!("PEB loader data pointer is null");
    }
    let ldr_prefix_len = (ldr_length_offset + 4).max(ldr_initialized_offset + 1) as usize;
    let ldr_header = read_process_range(image, process, x64, ldr, ldr_prefix_len, paging_mode)?;
    let ldr_length = read_u32(&ldr_header, ldr_length_offset as usize)? as u64;
    let initialized = ldr_header[ldr_initialized_offset as usize] != 0;
    let declared_ldr_size = pdb_layout
        .and_then(|pdb| pdb.ldr_data_size)
        .unwrap_or(u64::MAX);
    if !initialized
        || ldr_length > declared_ldr_size
        || list_offsets
            .iter()
            .any(|offset| ldr_length < *offset + (pointer_width * 2) as u64)
    {
        bail!("PEB loader data is not initialized or has an implausible length");
    }
    let mut modules: Vec<WindowsModule> = Vec::new();
    for (index, (list_offset, links_offset)) in
        list_offsets.into_iter().zip(links_offsets).enumerate()
    {
        let list_head = ldr
            .checked_add(list_offset)
            .context("loader list head address overflow")?;
        let mut entry_offsets = entry_common;
        entry_offsets.links = links_offset;
        let found = walk_loader_list(
            image,
            process,
            x64,
            max_results,
            paging_mode,
            pointer_width,
            list_head,
            entry_offsets,
            index,
        )?;
        for module in found {
            if let Some(existing) = modules
                .iter_mut()
                .find(|item| item.dll_base == module.dll_base)
            {
                existing.in_load_order |= module.in_load_order;
                existing.in_memory_order |= module.in_memory_order;
                existing.in_initialization_order |= module.in_initialization_order;
            } else {
                if modules.len() >= max_results {
                    bail!("combined PEB loader lists reached the configured module bound");
                }
                modules.push(module);
            }
        }
    }
    Ok(modules)
}

fn walk_loader_list(
    image: &MemoryImage,
    process: &WindowsProcess,
    x64: bool,
    max_results: usize,
    paging_mode: Option<WindowsX86PagingMode>,
    pointer_width: usize,
    list_head: u64,
    entry_offsets: ModuleEntryOffsets,
    list_index: usize,
) -> Result<Vec<WindowsModule>> {
    let head = read_list_entry(image, process, x64, list_head, pointer_width, paging_mode)?;
    let mut current = head.flink;
    let mut previous = list_head;
    let mut visited = HashSet::new();
    let mut modules = Vec::new();
    while current != list_head {
        if current == 0 || !visited.insert(current) {
            bail!("loader list contains a null pointer or cycle");
        }
        if modules.len() >= MAX_MODULES_PER_PROCESS || modules.len() >= max_results {
            bail!("loader list reached the configured module bound");
        }
        let links = read_list_entry(image, process, x64, current, pointer_width, paging_mode)?;
        if links.blink != previous {
            bail!("loader list backward link does not match the previous entry");
        }
        let entry_base = current
            .checked_sub(entry_offsets.links)
            .context("loader entry address underflow")?;
        let module =
            read_module_entry(image, process, x64, entry_base, entry_offsets, paging_mode)?;
        modules.push(WindowsModule {
            pid: process.pid,
            process_image_name: process.image_name.clone(),
            process_object_file_offset: process.file_offset,
            list_entry_virtual_address: current,
            dll_base: module.dll_base,
            entry_point: module.entry_point,
            size_of_image: module.size_of_image,
            full_name: module.full_name,
            base_name: module.base_name,
            mapped_file_path: None,
            discovery_source: "peb_loader_list",
            in_load_order: list_index == 0,
            in_initialization_order: list_index == 2,
            in_memory_order: list_index == 1,
        });
        previous = current;
        current = links.flink;
    }
    if head.blink != previous {
        bail!("loader list head backward link does not match the last entry");
    }
    Ok(modules)
}

#[derive(Clone, Copy)]
struct ModuleEntryOffsets {
    links: u64,
    dll_base: u64,
    entry_point: u64,
    size_of_image: u64,
    full_name: u64,
    base_name: u64,
}

struct ListEntry {
    flink: u64,
    blink: u64,
}

struct ModuleEntry {
    dll_base: u64,
    entry_point: u64,
    size_of_image: u32,
    full_name: Option<String>,
    base_name: String,
}

struct MappedPeMetadata {
    entry_point: u64,
    size_of_image: u32,
}

fn read_mapped_pe_metadata(
    image: &MemoryImage,
    process: &WindowsProcess,
    x64: bool,
    base: u64,
    region_size: u64,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<Option<MappedPeMetadata>> {
    if region_size < 0x40 {
        return Ok(None);
    }
    let dos = read_process_range(image, process, x64, base, 0x40, paging_mode)?;
    if dos.get(..2) != Some(b"MZ") {
        return Ok(None);
    }
    let pe_offset = read_u32(&dos, 0x3c)? as u64;
    if pe_offset < 0x40 || pe_offset > 1024 * 1024 || pe_offset + 24 > region_size {
        return Ok(None);
    }
    let pe_address = base
        .checked_add(pe_offset)
        .context("PE header address overflow")?;
    let file_header = read_process_range(image, process, x64, pe_address, 24, paging_mode)?;
    if file_header.get(..4) != Some(b"PE\0\0") {
        return Ok(None);
    }
    let optional_size = read_u16(&file_header, 20)? as usize;
    if optional_size < 60
        || optional_size > 4096
        || pe_offset
            .checked_add(24)
            .and_then(|offset| offset.checked_add(optional_size as u64))
            .is_none_or(|end| end > region_size)
    {
        return Ok(None);
    }
    let optional = read_process_range(
        image,
        process,
        x64,
        pe_address
            .checked_add(24)
            .context("PE optional header address overflow")?,
        optional_size,
        paging_mode,
    )?;
    let magic = read_u16(&optional, 0)?;
    if magic != 0x10b && magic != 0x20b {
        return Ok(None);
    }
    let entry_rva = read_u32(&optional, 16)? as u64;
    let size_of_image = read_u32(&optional, 56)?;
    if size_of_image == 0 || size_of_image > MAX_IMAGE_SIZE {
        return Ok(None);
    }
    let entry_point = base
        .checked_add(entry_rva)
        .context("PE entry point address overflow")?;
    if entry_rva >= u64::from(size_of_image) {
        return Ok(None);
    }
    Ok(Some(MappedPeMetadata {
        entry_point,
        size_of_image,
    }))
}

fn read_module_entry(
    image: &MemoryImage,
    process: &WindowsProcess,
    x64: bool,
    address: u64,
    offsets: ModuleEntryOffsets,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<ModuleEntry> {
    let pointer_width = if x64 { 8 } else { 4 };
    let dll_base = read_process_pointer(
        image,
        process,
        x64,
        address
            .checked_add(offsets.dll_base)
            .context("DllBase address overflow")?,
        pointer_width,
        paging_mode,
    )?;
    let entry_point = read_process_pointer(
        image,
        process,
        x64,
        address
            .checked_add(offsets.entry_point)
            .context("EntryPoint address overflow")?,
        pointer_width,
        paging_mode,
    )?;
    let size_bytes = read_process_range(
        image,
        process,
        x64,
        address
            .checked_add(offsets.size_of_image)
            .context("SizeOfImage address overflow")?,
        4,
        paging_mode,
    )?;
    let size_of_image = read_u32(&size_bytes, 0)?;
    if dll_base == 0 || size_of_image == 0 || size_of_image > MAX_IMAGE_SIZE {
        bail!("module image base or size is invalid");
    }
    dll_base
        .checked_add(size_of_image as u64)
        .context("module image address range overflows")?;
    let full_name = read_unicode_string(
        image,
        process,
        x64,
        address
            .checked_add(offsets.full_name)
            .context("FullDllName address overflow")?,
        pointer_width,
        paging_mode,
    )?;
    let base_name = read_unicode_string(
        image,
        process,
        x64,
        address
            .checked_add(offsets.base_name)
            .context("BaseDllName address overflow")?,
        pointer_width,
        paging_mode,
    )?
    .context("module BaseDllName is empty")?;
    Ok(ModuleEntry {
        dll_base,
        entry_point,
        size_of_image,
        full_name,
        base_name,
    })
}

fn read_unicode_string(
    image: &MemoryImage,
    process: &WindowsProcess,
    x64: bool,
    address: u64,
    pointer_width: usize,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<Option<String>> {
    let descriptor =
        read_process_range(image, process, x64, address, pointer_width * 2, paging_mode)?;
    let length = read_u16(&descriptor, 0)? as usize;
    let maximum_length = read_u16(&descriptor, 2)? as usize;
    let buffer_offset = if x64 { 8 } else { 4 };
    let buffer = read_pointer_from_bytes(&descriptor, buffer_offset, pointer_width)
        .context("UNICODE_STRING buffer pointer is truncated")?;
    if length == 0 {
        return Ok(None);
    }
    if !length.is_multiple_of(2) || length > maximum_length || length > MAX_MODULE_NAME_BYTES {
        bail!("UNICODE_STRING module name length is invalid or too large");
    }
    if buffer == 0 {
        bail!("UNICODE_STRING module name buffer is null");
    }
    let bytes = read_process_range(image, process, x64, buffer, length, paging_mode)?;
    let units = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair));
    let name = String::from_utf16_lossy(&units.collect::<Vec<_>>())
        .split('\0')
        .next()
        .unwrap_or_default()
        .to_string();
    if name.is_empty() {
        Ok(None)
    } else {
        Ok(Some(name))
    }
}

fn read_list_entry(
    image: &MemoryImage,
    process: &WindowsProcess,
    x64: bool,
    address: u64,
    pointer_width: usize,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<ListEntry> {
    let bytes = read_process_range(image, process, x64, address, pointer_width * 2, paging_mode)?;
    Ok(ListEntry {
        flink: read_pointer_from_bytes(&bytes, 0, pointer_width)
            .context("loader list Flink is truncated")?,
        blink: read_pointer_from_bytes(&bytes, pointer_width, pointer_width)
            .context("loader list Blink is truncated")?,
    })
}

fn read_process_pointer(
    image: &MemoryImage,
    process: &WindowsProcess,
    x64: bool,
    address: u64,
    width: usize,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<u64> {
    let bytes = read_process_range(image, process, x64, address, width, paging_mode)?;
    read_pointer_from_bytes(&bytes, 0, width).context("process pointer is truncated")
}

fn read_process_range(
    image: &MemoryImage,
    process: &WindowsProcess,
    x64: bool,
    address: u64,
    length: usize,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<Vec<u8>> {
    if x64 {
        read_virtual_range_x86_64(image, process.directory_table_base, address, length)
    } else {
        read_xp_range(
            image,
            process.directory_table_base,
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

fn read_pointer_from_bytes(bytes: &[u8], offset: usize, width: usize) -> Option<u64> {
    match width {
        4 => Some(u32::from_le_bytes(bytes.get(offset..offset + 4)?.try_into().ok()?) as u64),
        8 => Some(u64::from_le_bytes(
            bytes.get(offset..offset + 8)?.try_into().ok()?,
        )),
        _ => None,
    }
}

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(
        bytes
            .get(offset..offset + 2)
            .context("short 16-bit field")?
            .try_into()
            .map_err(|_| anyhow::anyhow!("short 16-bit field"))?,
    ))
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        bytes
            .get(offset..offset + 4)
            .context("short 32-bit field")?
            .try_into()
            .map_err(|_| anyhow::anyhow!("short 32-bit field"))?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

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

    fn put_unicode_string(bytes: &mut [u8], descriptor: usize, buffer: u64, value: &str) {
        let encoded = value
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        bytes[descriptor..descriptor + 2].copy_from_slice(&(encoded.len() as u16).to_le_bytes());
        bytes[descriptor + 2..descriptor + 4]
            .copy_from_slice(&(encoded.len() as u16).to_le_bytes());
        put_u64(bytes, descriptor + 8, buffer);
        let buffer_offset = buffer as usize - 0x0040_0000 + 0x5000;
        bytes[buffer_offset..buffer_offset + encoded.len()].copy_from_slice(&encoded);
    }

    #[test]
    fn extracts_a_windows_7_module_from_a_consistent_peb_loader_list() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("win7-modules.raw");
        let mut bytes = vec![0; 0x10000];
        bytes[0x100..0x10c].copy_from_slice(b"ntoskrnl.exe");
        bytes[0x200..0x210].copy_from_slice(b"6.1.7601\0\0\0\0\0\0\0\0");

        let process_offset = 0xc000;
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
        for index in 0..7 {
            put_u64(
                &mut bytes,
                0x4000 + index * 8,
                (0x5000 + index as u64 * 0x1000) | 3,
            );
        }

        // PEB -> PEB_LDR_DATA; the list contains exactly one circular entry.
        put_u64(&mut bytes, 0x5000 + 0x18, 0x0040_3000);
        bytes[0x8000..0x8004].copy_from_slice(&0x58u32.to_le_bytes());
        bytes[0x8004] = 1;
        let head = 0x0040_3010usize;
        let entry = 0x0040_4000usize;
        put_u64(&mut bytes, 0x8000 + 0x10, entry as u64);
        put_u64(&mut bytes, 0x8000 + 0x18, entry as u64);
        put_u64(&mut bytes, 0x8000 + 0x20, entry as u64 + 0x10);
        put_u64(&mut bytes, 0x8000 + 0x28, entry as u64 + 0x10);
        put_u64(&mut bytes, 0x8000 + 0x30, entry as u64 + 0x20);
        put_u64(&mut bytes, 0x8000 + 0x38, entry as u64 + 0x20);
        put_u64(&mut bytes, 0x9000, head as u64);
        put_u64(&mut bytes, 0x9008, head as u64);
        put_u64(&mut bytes, 0x9010, head as u64 + 0x10);
        put_u64(&mut bytes, 0x9018, head as u64 + 0x10);
        put_u64(&mut bytes, 0x9020, head as u64 + 0x20);
        put_u64(&mut bytes, 0x9028, head as u64 + 0x20);
        put_u64(&mut bytes, 0x9000 + 0x30, 0x0040_0000);
        put_u64(&mut bytes, 0x9000 + 0x38, 0x0040_1000);
        bytes[0x9000 + 0x40..0x9000 + 0x44].copy_from_slice(&0x5000u32.to_le_bytes());
        put_unicode_string(
            &mut bytes,
            0x9000 + 0x48,
            0x0040_5000,
            "C:\\Windows\\sample.dll",
        );
        put_unicode_string(&mut bytes, 0x9000 + 0x58, 0x0040_6000, "sample.dll");

        std::fs::write(&path, &bytes).unwrap();
        let image = MemoryImage::open(path).unwrap();
        let result = scan_windows_modules(&image, Some(1234), 10).unwrap();
        assert_eq!(result.status, "found");
        assert_eq!(result.modules.len(), 1);
        assert_eq!(result.modules[0].base_name, "sample.dll");
        assert_eq!(
            result.modules[0].full_name.as_deref(),
            Some("C:\\Windows\\sample.dll")
        );
        assert_eq!(result.modules[0].dll_base, 0x0040_0000);
        assert!(result.modules[0].in_load_order);
        assert!(result.modules[0].in_initialization_order);
        assert!(result.modules[0].in_memory_order);
        assert_eq!(result.processes[0].status, "complete");
    }
}
