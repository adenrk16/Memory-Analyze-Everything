use anyhow::{Context, Result, bail};
use serde::Serialize;
use std::collections::{HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::image::MemoryImage;
use crate::windows_processes::{WindowsProcessResult, scan_windows_processes};
use crate::windows_registry_hives::{
    WindowsRegistryHive, WindowsRegistryHiveResult, extract_windows_registry_hives,
};
use crate::windows_x86_paging::{WindowsX86PagingMode, detect_xp_paging_mode, read_xp_range};
use crate::x86_paging::read_virtual_range_windows_x86_64;

const WIN7: &str = "Windows 6.1.7601 x64";
const XP: &str = "Windows XP SP3 x86";
const PDB_AMD64: &str = "PDB-derived AMD64 EPROCESS";
const MAX_HIVES: usize = 100_000;
const MAX_SUBKEYS: usize = 65_536;
const MAX_VALUES: usize = 16_384;
const MAX_CELL_SIZE: usize = 4 * 1024 * 1024;
const MAX_VALUE_BYTES: usize = 64 * 1024;
const MAX_DEPTH: usize = 32;
const BIG_DATA_CHUNK_SIZE: usize = 0x3fd8;
const BIG_DATA_SIGNATURE: u16 = u16::from_le_bytes(*b"db");
const MAX_BIG_DATA_CHUNKS: usize = MAX_VALUE_BYTES.div_ceil(BIG_DATA_CHUNK_SIZE);
const MAX_DUMP_HIVES: usize = 10_000;
const MAX_DUMP_HIVE_BYTES: u64 = 512 * 1024 * 1024;
const REGISTRY_BASE_BLOCK_SIZE: usize = 0x1000;
const REGISTRY_DUMP_CHUNK: usize = 1024 * 1024;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsRegistryValue {
    pub name: String,
    pub value_type: u32,
    pub type_name: &'static str,
    pub data_length: usize,
    pub data_status: &'static str,
    pub data_diagnostic: Option<String>,
    pub data_hex: Option<String>,
    pub data_display: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsRegistryKey {
    pub hive_name: Option<String>,
    pub hive_file_offset: u64,
    pub hive_virtual_address: Option<u64>,
    pub address_space_pid: Option<u64>,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub class_name: Option<String>,
    pub cell_index: u32,
    pub last_write_filetime: u64,
    pub subkeys: Vec<String>,
    pub subkeys_status: &'static str,
    pub unreadable_subkey_cells: Vec<u32>,
    pub values: Vec<WindowsRegistryValue>,
    pub values_status: &'static str,
    pub diagnostics: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsRegistryResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub page_frame_source: &'static str,
    pub requested_hive_name: Option<String>,
    pub requested_key_path: Option<String>,
    pub max_depth: usize,
    pub depth_limited: bool,
    pub hives_considered: usize,
    pub hive_diagnostics: Vec<String>,
    pub keys: Vec<WindowsRegistryKey>,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsRegistryHiveDump {
    pub hive_address: Option<u64>,
    pub hive_file_offset: u64,
    pub hive_name: Option<String>,
    pub status: &'static str,
    pub bytes_written: u64,
    pub output_path: Option<PathBuf>,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsRegistryDumpResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub output_directory: PathBuf,
    pub hive_count: usize,
    pub dumped_count: usize,
    pub hives: Vec<WindowsRegistryHiveDump>,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Copy)]
struct RegistryLayout {
    pointer_width: usize,
    hive_baseblock_offset: usize,
    hive_flat_offset: usize,
    hive_flat_bit: u8,
    hive_storage_offset: usize,
    hive_version_offset: usize,
    dual_map_offset: usize,
    map_directory_entries: usize,
    map_table_entry_size: usize,
    hmap_entry_data_offset: usize,
    hmap_entry_block_offset: Option<usize>,
    dual_size: u64,
}

const WIN7_LAYOUT: RegistryLayout = RegistryLayout {
    pointer_width: 8,
    hive_baseblock_offset: 0x50,
    hive_flat_offset: 0x78,
    hive_flat_bit: 0,
    hive_storage_offset: 0xa8,
    hive_version_offset: 0xa4,
    dual_map_offset: 0x8,
    map_directory_entries: 8,
    map_table_entry_size: 0x20,
    hmap_entry_data_offset: 0,
    hmap_entry_block_offset: None,
    dual_size: 0x278,
};

const XP_LAYOUT: RegistryLayout = RegistryLayout {
    pointer_width: 4,
    hive_baseblock_offset: 0x24,
    hive_flat_offset: 0x40,
    hive_flat_bit: 0,
    hive_storage_offset: 0x58,
    hive_version_offset: 0x54,
    dual_map_offset: 0x4,
    map_directory_entries: 4,
    map_table_entry_size: 0x10,
    hmap_entry_data_offset: 0,
    hmap_entry_block_offset: None,
    dual_size: 0xdc,
};

fn pdb_registry_layout(
    layout: &crate::windows_symbols::WindowsPdbRegistryLayout,
) -> Option<RegistryLayout> {
    let add = |left: Option<u64>, right: Option<u64>| left?.checked_add(right?);
    let cmhive_hive = layout.cmhive_hive;
    let baseblock = add(cmhive_hive, layout.hhive_base_block)?;
    let flat = add(cmhive_hive, layout.hhive_flat_offset)?;
    let version = add(cmhive_hive, layout.hhive_version)?;
    let storage = add(cmhive_hive, layout.hhive_storage)?;
    let flat_bit = layout.hhive_flat_bit?;
    let dual_map = layout.dual_map?;
    let entry_data = layout.hmap_entry_address?;
    let entry_block_offset = layout.hmap_entry_block_offset;
    let hhive_end = cmhive_hive?.checked_add(layout.hhive_size)?;
    let storage_end = storage.checked_add(layout.dual_size.checked_mul(2)?)?;
    if flat_bit > 7
        || baseblock.checked_add(8).is_none_or(|end| end > hhive_end)
        || flat.checked_add(1).is_none_or(|end| end > hhive_end)
        || version.checked_add(4).is_none_or(|end| end > hhive_end)
        || storage_end > hhive_end
        || dual_map
            .checked_add(8)
            .is_none_or(|end| end > layout.dual_size)
        || entry_data.checked_add(8)? > layout.hmap_entry_size
        || entry_block_offset.is_some_and(|offset| {
            offset
                .checked_add(4)
                .is_none_or(|end| end > layout.hmap_entry_size)
        })
    {
        return None;
    }
    Some(RegistryLayout {
        pointer_width: 8,
        hive_baseblock_offset: usize::try_from(baseblock).ok()?,
        hive_flat_offset: usize::try_from(flat).ok()?,
        hive_flat_bit: u8::try_from(flat_bit).ok()?,
        hive_storage_offset: usize::try_from(storage).ok()?,
        hive_version_offset: usize::try_from(version).ok()?,
        dual_map_offset: usize::try_from(dual_map).ok()?,
        map_directory_entries: 8,
        map_table_entry_size: usize::try_from(layout.hmap_entry_size).ok()?,
        hmap_entry_data_offset: usize::try_from(entry_data).ok()?,
        hmap_entry_block_offset: entry_block_offset.and_then(|offset| usize::try_from(offset).ok()),
        dual_size: layout.dual_size,
    })
}

struct HiveReader<'a> {
    image: &'a MemoryImage,
    system_dtb: u64,
    address_space_pid: u64,
    address_spaces: Vec<(u64, u64)>,
    hive: &'a WindowsRegistryHive,
    layout_name: &'static str,
    layout: RegistryLayout,
    paging_mode: Option<WindowsX86PagingMode>,
    baseblock: u64,
    flat: bool,
    hive_version: u32,
    storage_lengths: [u32; 2],
}

pub fn scan_windows_registry(
    image: &MemoryImage,
    hive_name_filter: Option<&str>,
    key_path: Option<&str>,
    max_results: usize,
    max_depth: usize,
) -> Result<WindowsRegistryResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    extract_windows_registry(
        image,
        &processes,
        hive_name_filter,
        key_path,
        max_results,
        max_depth,
    )
}

/// Export the stable storage of each recovered registry hive as a hive file.
pub fn dump_windows_registry_hives(
    image: &MemoryImage,
    destination_dir: impl AsRef<Path>,
    hive_name_filter: Option<&str>,
    max_hives: usize,
) -> Result<WindowsRegistryDumpResult> {
    let destination_dir = destination_dir.as_ref().to_path_buf();
    if destination_dir.exists() {
        bail!(
            "destination directory already exists: {}",
            destination_dir.display()
        );
    }
    let max_hives = max_hives.clamp(1, MAX_DUMP_HIVES);
    let processes = scan_windows_processes(image, 100_000)?;
    let hives_result = extract_windows_registry_hives(image, &processes, MAX_HIVES)?;
    let (layout_name, layout) = match processes.selected_layout {
        Some(WIN7) => (WIN7, WIN7_LAYOUT),
        Some(XP) => (XP, XP_LAYOUT),
        Some(PDB_AMD64) => {
            let Some(layout) = processes
                .registry_layout
                .as_ref()
                .and_then(pdb_registry_layout)
            else {
                bail!("the matching kernel PDB does not contain a bounded hive map layout");
            };
            (PDB_AMD64, layout)
        }
        other => bail!("registry hive export does not support layout {other:?}"),
    };
    let system_dtb = processes
        .processes
        .iter()
        .find(|process| process.pid == 4)
        .map(|process| process.directory_table_base)
        .filter(|dtb| *dtb != 0)
        .context("System process directory-table base is unavailable")?;
    let paging_mode = if layout_name == XP {
        Some(detect_xp_paging_mode(image, system_dtb)?)
    } else {
        None
    };
    let mut address_spaces = Vec::new();
    let mut seen_dtbs = HashSet::new();
    for process in processes
        .processes
        .iter()
        .filter(|process| process.pid == 4)
        .chain(processes.processes.iter())
    {
        if process.directory_table_base != 0 && seen_dtbs.insert(process.directory_table_base) {
            address_spaces.push((process.pid, process.directory_table_base));
        }
    }
    let filter = hive_name_filter.map(str::to_lowercase);
    let unresolved_filtered_hives = if filter.is_some() {
        hives_result
            .hives
            .iter()
            .filter(|hive| hive.name.is_none())
            .count()
    } else {
        0
    };
    let matching_hives = hives_result
        .hives
        .iter()
        .filter(|hive| {
            filter.as_ref().is_none_or(|filter| {
                hive.name
                    .as_ref()
                    .is_some_and(|name| name.to_lowercase().contains(filter))
            })
        })
        .collect::<Vec<_>>();
    fs::create_dir(&destination_dir).with_context(|| {
        format!(
            "creating registry dump directory {}",
            destination_dir.display()
        )
    })?;
    let limited = matching_hives.len() > max_hives;
    let mut hives = Vec::new();
    let mut diagnostics = Vec::new();
    for hive in matching_hives.into_iter().take(max_hives) {
        let Some(hive_va) = hive.virtual_address else {
            let diagnostic = "hive has no recovered kernel virtual address".to_string();
            diagnostics.push(format!(
                "hive at file offset 0x{:x}: {diagnostic}",
                hive.file_offset
            ));
            hives.push(WindowsRegistryHiveDump {
                hive_address: None,
                hive_file_offset: hive.file_offset,
                hive_name: hive.name.clone(),
                status: "incomplete",
                bytes_written: 0,
                output_path: None,
                diagnostic: Some(diagnostic),
            });
            continue;
        };
        let reader = match HiveReader::new(
            image,
            system_dtb,
            &address_spaces,
            hive,
            layout_name,
            layout,
            paging_mode,
        ) {
            Ok(reader) => reader,
            Err(error) => {
                let diagnostic = format!("cannot validate hive storage: {error:#}");
                diagnostics.push(format!("hive 0x{hive_va:x}: {diagnostic}"));
                hives.push(WindowsRegistryHiveDump {
                    hive_address: Some(hive_va),
                    hive_file_offset: hive.file_offset,
                    hive_name: hive.name.clone(),
                    status: "incomplete",
                    bytes_written: 0,
                    output_path: None,
                    diagnostic: Some(diagnostic),
                });
                continue;
            }
        };
        let Some(stable_size) = usize::try_from(reader.storage_lengths[0])
            .ok()
            .filter(|size| *size > 0 && *size as u64 <= MAX_DUMP_HIVE_BYTES)
        else {
            let diagnostic = format!(
                "stable storage size {} exceeds the 512 MiB export bound",
                reader.storage_lengths[0]
            );
            diagnostics.push(format!("hive 0x{hive_va:x}: {diagnostic}"));
            hives.push(WindowsRegistryHiveDump {
                hive_address: Some(hive_va),
                hive_file_offset: hive.file_offset,
                hive_name: hive.name.clone(),
                status: "incomplete",
                bytes_written: 0,
                output_path: None,
                diagnostic: Some(diagnostic),
            });
            continue;
        };
        let file_name = format!(
            "registry.0x{:x}.{}.reg",
            hive_va,
            sanitize_hive_name(hive.name.as_deref().unwrap_or("unnamed"))
        );
        let output_path = destination_dir.join(file_name);
        let write_result = (|| -> Result<u64> {
            let mut output = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&output_path)
                .with_context(|| format!("creating hive output {}", output_path.display()))?;
            let base_block = reader.read_virtual(reader.baseblock, REGISTRY_BASE_BLOCK_SIZE)?;
            if base_block.get(..4) != Some(b"regf") {
                bail!("hive base block signature changed during export");
            }
            output.write_all(&base_block)?;
            let mut offset = 0u64;
            while offset < stable_size as u64 {
                let length = (stable_size as u64 - offset).min(REGISTRY_DUMP_CHUNK as u64) as usize;
                let bytes = reader.read_stable_storage_range(offset, length)?;
                output.write_all(&bytes)?;
                offset += length as u64;
            }
            output.flush()?;
            output.sync_all()?;
            Ok(REGISTRY_BASE_BLOCK_SIZE as u64 + stable_size as u64)
        })();
        match write_result {
            Ok(bytes_written) => hives.push(WindowsRegistryHiveDump {
                hive_address: Some(hive_va),
                hive_file_offset: hive.file_offset,
                hive_name: hive.name.clone(),
                status: "dumped",
                bytes_written,
                output_path: Some(output_path),
                diagnostic: None,
            }),
            Err(error) => {
                let _ = fs::remove_file(&output_path);
                let diagnostic = format!("hive export failed: {error:#}");
                diagnostics.push(format!("hive 0x{hive_va:x}: {diagnostic}"));
                hives.push(WindowsRegistryHiveDump {
                    hive_address: Some(hive_va),
                    hive_file_offset: hive.file_offset,
                    hive_name: hive.name.clone(),
                    status: "incomplete",
                    bytes_written: 0,
                    output_path: None,
                    diagnostic: Some(diagnostic),
                });
            }
        }
    }
    if limited {
        diagnostics.push(format!(
            "registry hive export reached the {max_hives} hive limit"
        ));
    }
    let source_complete = matches!(
        hives_result.status,
        "found" | "not_found_after_completed_checks"
    );
    if !source_complete {
        diagnostics.push(format!(
            "registry hive scan status is {}",
            hives_result.status
        ));
    }
    if unresolved_filtered_hives > 0 {
        diagnostics.push(format!(
            "{unresolved_filtered_hives} unnamed hives could not be evaluated against the requested name filter"
        ));
    }
    let dumped_count = hives.iter().filter(|hive| hive.status == "dumped").count();
    let incomplete = limited
        || !source_complete
        || unresolved_filtered_hives > 0
        || hives.iter().any(|hive| hive.status != "dumped");
    let status = if incomplete {
        "incomplete"
    } else if dumped_count == 0 {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    Ok(WindowsRegistryDumpResult {
        extractor: "windows_dump_registry",
        status,
        selected_layout: Some(layout_name),
        output_directory: destination_dir,
        hive_count: hives.len(),
        dumped_count,
        hives,
        diagnostics,
        limitations: vec![
            "Exports the recovered base block and stable hive storage; volatile hive storage and transaction-log replay are not included.",
            "Every emitted byte must be readable; an incomplete hive is omitted and reported rather than padded with fabricated data.",
            "Registry hives may contain deleted or stale cells and do not establish which keys were active at acquisition time.",
        ],
    })
}

pub fn extract_windows_registry(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    hive_name_filter: Option<&str>,
    key_path: Option<&str>,
    max_results: usize,
    max_depth: usize,
) -> Result<WindowsRegistryResult> {
    let hives = extract_windows_registry_hives(image, processes, MAX_HIVES)?;
    extract_windows_registry_from_hives(
        image,
        processes,
        &hives,
        hive_name_filter,
        key_path,
        max_results,
        max_depth,
    )
}

pub fn extract_windows_registry_from_hives(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    hives_result: &WindowsRegistryHiveResult,
    hive_name_filter: Option<&str>,
    key_path: Option<&str>,
    max_results: usize,
    max_depth: usize,
) -> Result<WindowsRegistryResult> {
    let max_results = max_results.clamp(1, MAX_HIVES);
    let max_depth = max_depth.min(MAX_DEPTH);
    let (layout_name, layout) = match processes.selected_layout {
        Some(WIN7) => (WIN7, WIN7_LAYOUT),
        Some(XP) => (XP, XP_LAYOUT),
        Some(PDB_AMD64) => match processes
            .registry_layout
            .as_ref()
            .and_then(pdb_registry_layout)
        {
            Some(layout) => (PDB_AMD64, layout),
            None => {
                return Ok(blocked_result(
                    image,
                    Some(PDB_AMD64),
                    hive_name_filter,
                    key_path,
                    max_results,
                    max_depth,
                    "The matching kernel PDB does not contain a bounded registry hive/map layout.",
                ));
            }
        },
        selected_layout => {
            return Ok(blocked_result(
                image,
                selected_layout,
                hive_name_filter,
                key_path,
                max_results,
                max_depth,
                "Registry cell traversal supports Windows 7 SP1 x64, XP SP3 x86, and AMD64 builds with matching registry structure layouts.",
            ));
        }
    };
    let Some(system_dtb) = processes
        .processes
        .iter()
        .find(|process| process.pid == 4)
        .map(|process| process.directory_table_base)
        .filter(|dtb| *dtb != 0)
    else {
        return Ok(blocked_result(
            image,
            Some(layout_name),
            hive_name_filter,
            key_path,
            max_results,
            max_depth,
            "System process directory-table base is unavailable for registry cell reads.",
        ));
    };
    let paging_mode = if layout_name == XP {
        match detect_xp_paging_mode(image, system_dtb) {
            Ok(mode) => Some(mode),
            Err(error) => {
                return Ok(blocked_result(
                    image,
                    Some(layout_name),
                    hive_name_filter,
                    key_path,
                    max_results,
                    max_depth,
                    format!("XP KPCR did not validate under one paging mode: {error:#}"),
                ));
            }
        }
    } else {
        None
    };
    let mut address_spaces = Vec::new();
    let mut seen_dtbs = HashSet::new();
    for process in processes
        .processes
        .iter()
        .filter(|process| process.pid == 4)
    {
        if process.directory_table_base != 0 && seen_dtbs.insert(process.directory_table_base) {
            address_spaces.push((process.pid, process.directory_table_base));
        }
    }
    for process in &processes.processes {
        if process.directory_table_base != 0 && seen_dtbs.insert(process.directory_table_base) {
            address_spaces.push((process.pid, process.directory_table_base));
        }
    }
    let requested = normalize_key_path(key_path.unwrap_or(""));
    let requested_parts = requested
        .split('\\')
        .filter(|part| !part.is_empty())
        .map(str::to_string)
        .collect::<Vec<_>>();
    let filter = hive_name_filter.map(str::to_lowercase);
    let selected_hives = hives_result
        .hives
        .iter()
        .filter(|hive| {
            filter.as_ref().is_none_or(|filter| {
                hive.name
                    .as_ref()
                    .is_some_and(|name| name.to_lowercase().contains(filter))
            })
        })
        .collect::<Vec<_>>();
    let mut keys = Vec::new();
    let mut hive_diagnostics = Vec::new();
    let mut unresolved_hives = if filter.is_some() {
        hives_result
            .hives
            .iter()
            .filter(|hive| hive.name.is_none())
            .count()
    } else {
        0
    };
    let mut truncated = hives_result.truncated;
    let mut depth_limited = false;
    for hive in &selected_hives {
        let Some(hive_va) = hive.virtual_address else {
            unresolved_hives = unresolved_hives.saturating_add(1);
            continue;
        };
        let reader = match HiveReader::new(
            image,
            system_dtb,
            &address_spaces,
            hive,
            layout_name,
            layout,
            paging_mode,
        ) {
            Ok(reader) => reader,
            Err(error) => {
                record_hive_diagnostic(&mut hive_diagnostics, hive_va, &error);
                unresolved_hives = unresolved_hives.saturating_add(1);
                continue;
            }
        };
        let root_cell = match reader.root_cell() {
            Ok(root_cell) => root_cell,
            Err(error) => {
                record_hive_diagnostic(&mut hive_diagnostics, hive_va, &error);
                unresolved_hives = unresolved_hives.saturating_add(1);
                continue;
            }
        };
        let mut current = match reader.read_key(root_cell) {
            Ok(key) => key,
            Err(error) => {
                record_hive_diagnostic(&mut hive_diagnostics, hive_va, &error);
                unresolved_hives = unresolved_hives.saturating_add(1);
                continue;
            }
        };
        let mut current_path = String::new();
        let mut path_complete = true;
        for component in &requested_parts {
            let subkeys = match reader.subkey_cells(&current) {
                Ok(cells) => cells,
                Err(_) => {
                    unresolved_hives = unresolved_hives.saturating_add(1);
                    path_complete = false;
                    break;
                }
            };
            let mut next = None;
            let mut unreadable_child = false;
            for child_cell in subkeys {
                match reader.read_key(child_cell) {
                    Ok(child) if child.name.eq_ignore_ascii_case(component) => {
                        next = Some(child);
                        break;
                    }
                    Ok(_) => {}
                    Err(_) => unreadable_child = true,
                }
            }
            let Some(child) = next else {
                if unreadable_child {
                    unresolved_hives = unresolved_hives.saturating_add(1);
                }
                path_complete = false;
                break;
            };
            current = child;
            current_path = join_path(&current_path, &current.name);
        }
        if !path_complete {
            continue;
        }
        if requested_parts.is_empty() {
            current_path = current.name.clone();
        }
        let mut pending = VecDeque::from([(current, current_path, 0usize)]);
        let mut visited = HashSet::new();
        visited.insert(pending.front().expect("root key queued").0.cell_index);
        while let Some((current, current_path, depth)) = pending.pop_front() {
            if keys.len() >= max_results {
                truncated = true;
                break;
            }
            let mut diagnostics = Vec::new();
            let mut topology_incomplete = false;
            let (subkeys, unreadable_subkey_cells) = match reader.subkey_cells(&current) {
                Ok(cells) => {
                    let mut names = Vec::with_capacity(cells.len());
                    let mut unreadable = Vec::new();
                    for cell in cells {
                        match reader.read_key(cell) {
                            Ok(key) => {
                                names.push(key.name.clone());
                                if depth < max_depth && visited.insert(key.cell_index) {
                                    pending.push_back((
                                        key.clone(),
                                        join_path(&current_path, &key.name),
                                        depth + 1,
                                    ));
                                } else if depth >= max_depth && max_depth > 0 {
                                    depth_limited = true;
                                } else if visited.contains(&key.cell_index) && depth < max_depth {
                                    topology_incomplete = true;
                                    diagnostics.push(format!(
                                        "repeated subkey cell 0x{:08x} was not traversed",
                                        key.cell_index
                                    ));
                                }
                            }
                            Err(error) => {
                                unreadable.push(cell);
                                diagnostics.push(format!("key cell 0x{cell:08x}: {error:#}"));
                            }
                        }
                    }
                    (names, unreadable)
                }
                Err(error) => {
                    diagnostics.push(format!("subkey index: {error:#}"));
                    (Vec::new(), vec![u32::MAX])
                }
            };
            let subkeys_status = if unreadable_subkey_cells.is_empty() && !topology_incomplete {
                "complete"
            } else {
                "incomplete"
            };
            let (values, values_status) = match reader.values(&current) {
                Ok(values) => values,
                Err(error) => {
                    diagnostics.push(format!("value list: {error:#}"));
                    (Vec::new(), "incomplete")
                }
            };
            if values_status != "complete" {
                diagnostics.push("one or more value cells or value data were unavailable".into());
            }
            keys.push(WindowsRegistryKey {
                hive_name: hive.name.clone(),
                hive_file_offset: hive.file_offset,
                hive_virtual_address: Some(hive_va),
                address_space_pid: Some(reader.address_space_pid),
                path: current_path,
                class_name: current.class_name.clone(),
                cell_index: current.cell_index,
                last_write_filetime: current.last_write_filetime,
                subkeys,
                subkeys_status,
                unreadable_subkey_cells,
                values,
                values_status,
                diagnostics,
            });
        }
        if truncated {
            break;
        }
    }
    let incomplete = truncated
        || depth_limited
        || unresolved_hives > 0
        || hives_result.status == "incomplete"
        || keys
            .iter()
            .any(|key| key.subkeys_status != "complete" || key.values_status != "complete");
    let status = if incomplete {
        "incomplete"
    } else if keys.is_empty() {
        "not_found"
    } else {
        "found"
    };
    Ok(WindowsRegistryResult {
        extractor: "windows_registry",
        status,
        selected_layout: Some(layout_name),
        page_frame_source: image.page_frame_source(),
        requested_hive_name: hive_name_filter.map(str::to_string),
        requested_key_path: key_path.map(normalize_key_path),
        max_depth,
        depth_limited,
        hives_considered: selected_hives.len(),
        hive_diagnostics,
        keys,
        result_limit: max_results,
        truncated,
        completed_checks: {
            let mut checks = vec![
            format!("hive discovery status={}; hives selected={}", hives_result.status, selected_hives.len()),
            format!("registry cell reads used supported {layout_name} HHIVE map layouts"),
            format!("registry key path components checked={}; unresolved hives={unresolved_hives}", requested_parts.len()),
            format!("recursive depth limit={max_depth}; depth limited={depth_limited}"),
            "key names, child indexes, value lists, and bounded value data were decoded when mapped".into(),
            ];
            if let Some(mode) = paging_mode {
                checks.push(format!(
                    "validated XP paging mode: {}",
                    if mode == WindowsX86PagingMode::Pae {
                        "PAE"
                    } else {
                        "non-PAE"
                    }
                ));
            }
            checks
        },
        limitations: vec![
            "Registry key traversal uses fixed Windows 7/XP layouts and matching AMD64 kernel-PDB registry layouts; hive cell pages absent from the capture remain incomplete.",
            "Key subkey/value lists are bounded; values larger than 64 KiB and malformed big-data chunk chains remain unavailable.",
            "A registry snapshot may contain deleted or stale cells; this extractor does not establish that a key or value was active at capture time.",
            "XP flat VMware page-frame reads without snapshot metadata are a disclosed file-offset hypothesis, not a physical map.",
        ],
    })
}

fn record_hive_diagnostic(diagnostics: &mut Vec<String>, hive_va: u64, error: &anyhow::Error) {
    if diagnostics.len() < 100 {
        diagnostics.push(format!("hive 0x{hive_va:x}: {error:#}"));
    }
}

#[derive(Clone, Debug)]
struct RegistryKeyCell {
    cell_index: u32,
    name: String,
    last_write_filetime: u64,
    stable_subkey_count: usize,
    volatile_subkey_count: usize,
    stable_subkey_list: u32,
    volatile_subkey_list: u32,
    value_count: usize,
    value_list: u32,
    class_name: Option<String>,
}

impl<'a> HiveReader<'a> {
    fn new(
        image: &'a MemoryImage,
        system_dtb: u64,
        address_spaces: &[(u64, u64)],
        hive: &'a WindowsRegistryHive,
        layout_name: &'static str,
        layout: RegistryLayout,
        paging_mode: Option<WindowsX86PagingMode>,
    ) -> Result<Self> {
        let hive_va = hive
            .virtual_address
            .ok_or_else(|| anyhow::anyhow!("hive has no kernel virtual mapping"))?;
        let (hhive, address_space_pid, system_dtb) = read_virtual_using_processes(
            image,
            address_spaces,
            system_dtb,
            hive_va,
            layout.hive_storage_offset + layout.dual_size as usize + 4,
            layout_name,
            paging_mode,
        )?;
        let baseblock = read_pointer(&hhive, layout.hive_baseblock_offset, layout.pointer_width)
            .filter(|address| *address != 0)
            .ok_or_else(|| anyhow::anyhow!("HHIVE base block pointer is unavailable"))?;
        let flat = hhive
            .get(layout.hive_flat_offset)
            .is_some_and(|byte| byte & (1 << layout.hive_flat_bit) != 0);
        let hive_version = read_u32(&hhive, layout.hive_version_offset)
            .ok_or_else(|| anyhow::anyhow!("HHIVE version is unavailable"))?;
        let stable_length = read_u32(&hhive, layout.hive_storage_offset)
            .ok_or_else(|| anyhow::anyhow!("stable hive length is unavailable"))?;
        let volatile_length = read_u32(
            &hhive,
            layout.hive_storage_offset + layout.dual_size as usize,
        )
        .ok_or_else(|| anyhow::anyhow!("volatile hive length is unavailable"))?;
        if stable_length == 0 || stable_length > 0x4000_0000 || volatile_length > 0x4000_0000 {
            bail!("stable hive length is outside the supported bounds");
        }
        let reader = Self {
            image,
            system_dtb,
            address_space_pid,
            address_spaces: address_spaces.to_vec(),
            hive,
            layout_name,
            paging_mode,
            layout,
            baseblock,
            flat,
            hive_version,
            storage_lengths: [stable_length, volatile_length],
        };
        reader
            .root_cell()
            .and_then(|root| reader.read_key(root).map(|_| ()))
            .context("no available process page table can read the registry hive root")?;
        Ok(reader)
    }

    fn root_cell(&self) -> Result<u32> {
        let base = self.read_virtual(self.baseblock, 0x28)?;
        if read_u32(&base, 0) != Some(0x6667_6572) {
            bail!("registry base block signature is unavailable");
        }
        let root =
            read_u32(&base, 0x24).ok_or_else(|| anyhow::anyhow!("root cell index unavailable"))?;
        if root == u32::MAX || (root & 0x7fff_ffff) >= self.storage_lengths[0] {
            bail!("root cell index is outside stable storage");
        }
        Ok(root)
    }

    fn read_virtual(&self, address: u64, length: usize) -> Result<Vec<u8>> {
        read_virtual_using_processes(
            self.image,
            &self.address_spaces,
            self.system_dtb,
            address,
            length,
            self.layout_name,
            self.paging_mode,
        )
        .map(|(bytes, _, _)| bytes)
    }

    fn cell_address(&self, cell_index: u32) -> Result<u64> {
        let volatile = (cell_index >> 31) as usize;
        let cell_offset = cell_index & 0x7fff_ffff;
        if volatile > 1 || cell_offset >= self.storage_lengths[volatile] {
            bail!("cell index is outside supported hive storage");
        }
        let storage = self
            .hive
            .virtual_address
            .ok_or_else(|| anyhow::anyhow!("hive virtual address unavailable"))?
            .checked_add(self.layout.hive_storage_offset as u64)
            .and_then(|address| address.checked_add(volatile as u64 * self.layout.dual_size))
            .ok_or_else(|| anyhow::anyhow!("storage address overflow"))?;
        if self.flat {
            return self
                .baseblock
                .checked_add(0x1004)
                .and_then(|address| address.checked_add(u64::from(cell_offset)))
                .ok_or_else(|| anyhow::anyhow!("flat cell address overflow"));
        }
        let table_index = ((cell_offset & 0x7fe0_0000) >> 21) as u64;
        let block_index = ((cell_offset & 0x001f_f000) >> 12) as u64;
        let cell_byte_offset = u64::from(cell_offset & 0xfff);
        let map_directory = self.read_pointer_at(storage + self.layout.dual_map_offset as u64)?;
        if map_directory == 0 {
            bail!("hive map directory is unavailable");
        }
        let table_slot = map_directory
            .checked_add(table_index * self.layout.map_directory_entries as u64)
            .ok_or_else(|| anyhow::anyhow!("hive map table address overflow"))?;
        let table = self.read_pointer_at(table_slot)?;
        if table == 0 {
            bail!("hive map table is unavailable");
        }
        let entry = table
            .checked_add(block_index * self.layout.map_table_entry_size as u64)
            .ok_or_else(|| anyhow::anyhow!("hive map entry address overflow"))?;
        let raw_block = self.read_pointer_at(entry + self.layout.hmap_entry_data_offset as u64)?;
        let block = if let Some(block_offset_field) = self.layout.hmap_entry_block_offset {
            let offset = self.read_virtual(entry + block_offset_field as u64, 4)?;
            let block_offset = read_u32(&offset, 0)
                .ok_or_else(|| anyhow::anyhow!("hive map block offset is unavailable"))?;
            (raw_block & !0xf)
                .checked_add(u64::from(block_offset))
                .ok_or_else(|| anyhow::anyhow!("hive map block address overflow"))?
        } else {
            raw_block
        };
        if block == 0 {
            bail!("hive cell block is unavailable");
        }
        block
            .checked_add(cell_byte_offset)
            .and_then(|address| address.checked_add(4))
            .ok_or_else(|| anyhow::anyhow!("hive cell address overflow"))
    }

    fn read_cell(&self, cell_index: u32, length: usize) -> Result<Vec<u8>> {
        if length > MAX_CELL_SIZE {
            bail!("requested registry cell read exceeds the cell size bound");
        }
        let address = self.cell_address(cell_index)?;
        let header = self.read_virtual(address - 4, 4)?;
        let signed_size =
            read_u32(&header, 0).ok_or_else(|| anyhow::anyhow!("cell header unavailable"))? as i32;
        let cell_size = signed_size.unsigned_abs() as usize;
        if !(4..=MAX_CELL_SIZE).contains(&cell_size) || length > cell_size - 4 {
            bail!("registry cell size is invalid or shorter than requested data");
        }
        self.read_cell_range(cell_index, 0, length)
    }

    fn read_cell_range(
        &self,
        cell_index: u32,
        inner_offset: usize,
        length: usize,
    ) -> Result<Vec<u8>> {
        let type_bit = cell_index & 0x8000_0000;
        let mut offset = (cell_index & 0x7fff_ffff) as u64 + inner_offset as u64;
        let end = offset
            .checked_add(length as u64)
            .ok_or_else(|| anyhow::anyhow!("cell range overflow"))?;
        if end > u64::from(self.storage_lengths[(cell_index >> 31) as usize]) {
            bail!("registry cell range exceeds storage length");
        }
        let mut result = Vec::with_capacity(length);
        while offset < end {
            let index = type_bit | (offset as u32);
            let in_block = (offset & 0xfff) as usize;
            let chunk = (end - offset).min((0x1000 - in_block) as u64) as usize;
            let address = self.cell_address(index)?;
            result.extend(self.read_virtual(address, chunk)?);
            offset += chunk as u64;
        }
        Ok(result)
    }

    fn read_stable_storage_range(&self, offset: u64, length: usize) -> Result<Vec<u8>> {
        let end = offset
            .checked_add(length as u64)
            .context("stable hive range overflows")?;
        if end > u64::from(self.storage_lengths[0]) {
            bail!("stable hive range exceeds the captured storage length");
        }
        let mut result = Vec::with_capacity(length);
        let mut cursor = offset;
        while cursor < end {
            let index = u32::try_from(cursor).context("stable hive offset exceeds cell index")?;
            let address = self
                .cell_address(index)?
                .checked_sub(4)
                .context("stable hive mapping underflows cell header")?;
            let within_page = (cursor & 0xfff) as usize;
            let chunk = (end - cursor).min((0x1000 - within_page) as u64) as usize;
            result.extend(self.read_virtual(address, chunk)?);
            cursor += chunk as u64;
        }
        Ok(result)
    }

    fn read_pointer_at(&self, address: u64) -> Result<u64> {
        let bytes = self.read_virtual(address, self.layout.pointer_width)?;
        read_pointer(&bytes, 0, self.layout.pointer_width)
            .ok_or_else(|| anyhow::anyhow!("pointer unavailable"))
    }

    fn read_key(&self, cell_index: u32) -> Result<RegistryKeyCell> {
        let fixed = self.read_cell(cell_index, 0x4c)?;
        if read_u16(&fixed, 0) != Some(u16::from_le_bytes(*b"nk")) {
            bail!("cell is not a registry key node");
        }
        let flags = read_u16(&fixed, 2).ok_or_else(|| anyhow::anyhow!("key flags unavailable"))?;
        let name_length = usize::from(read_u16(&fixed, 0x48).unwrap_or(0));
        if name_length > 1024 {
            bail!("registry key name is overlong");
        }
        let bytes = self.read_cell(cell_index, 0x4c + name_length)?;
        let name = decode_name(&bytes[0x4c..0x4c + name_length], flags & 0x20 != 0);
        let class_length = usize::from(read_u16(&fixed, 0x4a).unwrap_or(0));
        let class_index = read_u32(&fixed, 0x30).unwrap_or(u32::MAX);
        let class_name = if class_length == 0
            || class_length % 2 != 0
            || class_index == u32::MAX
            || class_length > 4096
        {
            None
        } else {
            self.read_cell(class_index, class_length)
                .ok()
                .and_then(|bytes| {
                    let units = bytes
                        .chunks_exact(2)
                        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                        .collect::<Vec<_>>();
                    String::from_utf16(&units).ok()
                })
        };
        let value_count = read_u32(&fixed, 0x24).unwrap_or(u32::MAX);
        let value_list = read_u32(&fixed, 0x28).unwrap_or(u32::MAX);
        Ok(RegistryKeyCell {
            cell_index,
            name,
            last_write_filetime: read_u64(&fixed, 4).unwrap_or(0),
            stable_subkey_count: read_u32(&fixed, 0x14).unwrap_or(0) as usize,
            volatile_subkey_count: read_u32(&fixed, 0x18).unwrap_or(0) as usize,
            stable_subkey_list: read_u32(&fixed, 0x1c).unwrap_or(u32::MAX),
            volatile_subkey_list: read_u32(&fixed, 0x20).unwrap_or(u32::MAX),
            value_count: value_count as usize,
            value_list,
            class_name,
        })
    }

    fn subkey_cells(&self, key: &RegistryKeyCell) -> Result<Vec<u32>> {
        let mut cells = Vec::new();
        for (count, list) in [
            (key.stable_subkey_count, key.stable_subkey_list),
            (key.volatile_subkey_count, key.volatile_subkey_list),
        ] {
            if count == 0 {
                continue;
            }
            if count > MAX_SUBKEYS || list == u32::MAX {
                bail!("subkey count or index is invalid");
            }
            self.expand_index(list, count, 0, &mut HashSet::new(), &mut cells)?;
        }
        Ok(cells)
    }

    fn expand_index(
        &self,
        index_cell: u32,
        expected: usize,
        depth: usize,
        seen: &mut HashSet<u32>,
        output: &mut Vec<u32>,
    ) -> Result<()> {
        if depth > 8
            || output.len().saturating_add(expected) > MAX_SUBKEYS
            || !seen.insert(index_cell)
        {
            bail!("registry subkey index exceeded bounds or contains a cycle");
        }
        let header = self.read_cell(index_cell, 4)?;
        let signature = &header[0..2];
        let count = usize::from(read_u16(&header, 2).unwrap_or(0));
        if count > MAX_SUBKEYS || count == 0 {
            bail!("registry subkey index count is invalid");
        }
        let stride = if signature == b"li" { 4 } else { 8 };
        let data = self.read_cell(index_cell, 4 + count * stride)?;
        match signature {
            b"li" => {
                for i in 0..count {
                    output.push(
                        read_u32(&data, 4 + i * 4)
                            .ok_or_else(|| anyhow::anyhow!("li child index missing"))?,
                    );
                }
            }
            b"lf" | b"lh" => {
                for i in 0..count {
                    output.push(
                        read_u32(&data, 4 + i * stride)
                            .ok_or_else(|| anyhow::anyhow!("hash index child missing"))?,
                    );
                }
            }
            b"ri" => {
                let indexes = (0..count)
                    .map(|i| read_u32(&data, 4 + i * 4).unwrap_or(u32::MAX))
                    .collect::<Vec<_>>();
                for child_index in indexes {
                    if child_index == u32::MAX {
                        bail!("ri subindex missing");
                    }
                    let before = output.len();
                    self.expand_index(child_index, expected, depth + 1, seen, output)?;
                    if output.len() > MAX_SUBKEYS {
                        bail!("ri expansion exceeds subkey bound");
                    }
                    if output.len() == before {
                        bail!("ri expansion returned no entries");
                    }
                }
            }
            _ => bail!("registry subkey index signature is unsupported"),
        }
        Ok(())
    }

    fn values(&self, key: &RegistryKeyCell) -> Result<(Vec<WindowsRegistryValue>, &'static str)> {
        if key.value_count == 0 {
            return Ok((Vec::new(), "complete"));
        }
        if key.value_count > MAX_VALUES || key.value_list == u32::MAX {
            return Ok((Vec::new(), "incomplete"));
        }
        let indexes = self.read_cell(key.value_list, key.value_count * 4)?;
        let mut values = Vec::with_capacity(key.value_count.min(4096));
        let mut incomplete = false;
        for i in 0..key.value_count {
            let Some(cell_index) = read_u32(&indexes, i * 4) else {
                incomplete = true;
                continue;
            };
            match self.read_value(cell_index) {
                Ok(value) => {
                    if value.data_length > 0 && value.data_status != "read" {
                        incomplete = true;
                    }
                    values.push(value);
                }
                Err(_) => incomplete = true,
            }
        }
        Ok((values, if incomplete { "incomplete" } else { "complete" }))
    }

    fn read_value(&self, cell_index: u32) -> Result<WindowsRegistryValue> {
        let fixed = self.read_cell(cell_index, 0x14)?;
        if read_u16(&fixed, 0) != Some(u16::from_le_bytes(*b"vk")) {
            bail!("cell is not a registry value node");
        }
        let name_length = usize::from(read_u16(&fixed, 2).unwrap_or(0));
        let data_length_raw = read_u32(&fixed, 4).unwrap_or(0);
        let data_length = (data_length_raw & 0x7fff_ffff) as usize;
        let data_cell = read_u32(&fixed, 8).unwrap_or(u32::MAX);
        let value_type = read_u32(&fixed, 0xc).unwrap_or(u32::MAX);
        let flags = read_u16(&fixed, 0x10).unwrap_or(0);
        if name_length > 1024 {
            bail!("registry value name is overlong");
        }
        let name_cell = self.read_cell(cell_index, 0x14 + name_length)?;
        let name = if name_length == 0 {
            "(Default)".into()
        } else {
            decode_name(&name_cell[0x14..0x14 + name_length], flags & 1 != 0)
        };
        let type_name = registry_type_name(value_type);
        if data_length > MAX_VALUE_BYTES {
            return Ok(WindowsRegistryValue {
                name,
                value_type,
                type_name,
                data_length,
                data_status: "bounded",
                data_diagnostic: Some(
                    "value length exceeds the configured registry data bound".into(),
                ),
                data_hex: None,
                data_display: None,
            });
        }
        let data = if data_length_raw & 0x8000_0000 != 0 {
            fixed
                .get(8..8 + data_length)
                .ok_or_else(|| anyhow::anyhow!("inline registry data is truncated"))?
                .to_vec()
        } else if data_length == 0 {
            Vec::new()
        } else if data_cell == u32::MAX {
            return Ok(WindowsRegistryValue {
                name,
                value_type,
                type_name,
                data_length,
                data_status: "unavailable",
                data_diagnostic: Some("value has nonzero length but no data cell index".into()),
                data_hex: None,
                data_display: None,
            });
        } else {
            let data_result = if self.hive_version == 5 && data_length > 0x4000 {
                self.read_big_data_value(data_cell, data_length)
            } else {
                self.read_cell(data_cell, data_length)
            };
            match data_result {
                Ok(bytes) => bytes,
                Err(error) => {
                    return Ok(WindowsRegistryValue {
                        name,
                        value_type,
                        type_name,
                        data_length,
                        data_status: "unavailable",
                        data_diagnostic: Some(format!(
                            "registry data cell {data_cell:#x}: {error:#}"
                        )),
                        data_hex: None,
                        data_display: None,
                    });
                }
            }
        };
        let data_display = decode_registry_data(value_type, &data);
        Ok(WindowsRegistryValue {
            name,
            value_type,
            type_name,
            data_length,
            data_status: "read",
            data_diagnostic: None,
            data_hex: Some(bytes_hex(&data)),
            data_display,
        })
    }

    fn read_big_data_value(&self, cell_index: u32, data_length: usize) -> Result<Vec<u8>> {
        if !(0x4001..=MAX_VALUE_BYTES).contains(&data_length) {
            bail!("big-data value length is outside the supported bounds");
        }
        let big_data = self.read_cell(cell_index, 8)?;
        let signature = read_u16(&big_data, 0)
            .ok_or_else(|| anyhow::anyhow!("big-data cell signature is unavailable"))?;
        if signature != BIG_DATA_SIGNATURE {
            bail!("registry cell is not a CM_BIG_DATA record");
        }
        let count = usize::from(
            read_u16(&big_data, 2)
                .ok_or_else(|| anyhow::anyhow!("big-data chunk count is unavailable"))?,
        );
        let list_cell = read_u32(&big_data, 4)
            .ok_or_else(|| anyhow::anyhow!("big-data list cell is unavailable"))?;
        let list_bytes = count
            .checked_mul(4)
            .ok_or_else(|| anyhow::anyhow!("big-data list length overflow"))?;
        let indexes = self.read_cell(list_cell, list_bytes)?;
        assemble_big_data_value(data_length, count, &indexes, |chunk, length| {
            let index = read_u32(&indexes, chunk * 4)
                .ok_or_else(|| anyhow::anyhow!("big-data chunk index is unavailable"))?;
            self.read_cell(index, length)
        })
    }
}

fn sanitize_hive_name(name: &str) -> String {
    let cleaned = name
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-') {
                character
            } else {
                '_'
            }
        })
        .collect::<String>();
    let cleaned = cleaned.trim_matches('.');
    if cleaned.is_empty() {
        "unnamed".into()
    } else {
        cleaned.to_string()
    }
}

fn assemble_big_data_value<F>(
    data_length: usize,
    chunk_count: usize,
    indexes: &[u8],
    mut read_chunk: F,
) -> Result<Vec<u8>>
where
    F: FnMut(usize, usize) -> Result<Vec<u8>>,
{
    if !(0x4001..=MAX_VALUE_BYTES).contains(&data_length) {
        bail!("big-data value length is outside the supported bounds");
    }
    let expected_count = data_length.div_ceil(BIG_DATA_CHUNK_SIZE);
    if chunk_count != expected_count
        || chunk_count == 0
        || chunk_count > MAX_BIG_DATA_CHUNKS
        || indexes.len() != chunk_count * 4
    {
        bail!("big-data chunk list does not match the declared value length");
    }
    let mut assembled = Vec::with_capacity(data_length);
    let mut remaining = data_length;
    for chunk in 0..chunk_count {
        let length = remaining.min(BIG_DATA_CHUNK_SIZE);
        let bytes = read_chunk(chunk, length)?;
        if bytes.len() != length {
            bail!("big-data chunk is shorter than its declared length");
        }
        assembled.extend(bytes);
        remaining -= length;
    }
    if remaining != 0 || assembled.len() != data_length {
        bail!("big-data chunks do not reconstruct the declared value length");
    }
    Ok(assembled)
}

fn normalize_key_path(path: &str) -> String {
    path.trim_matches('\\')
        .split('\\')
        .filter(|component| !component.is_empty())
        .collect::<Vec<_>>()
        .join("\\")
}

fn join_path(parent: &str, child: &str) -> String {
    if parent.is_empty() {
        child.into()
    } else if child.is_empty() {
        parent.into()
    } else {
        format!("{parent}\\{child}")
    }
}

fn decode_name(bytes: &[u8], compressed: bool) -> String {
    if compressed {
        bytes.iter().map(|byte| char::from(*byte)).collect()
    } else {
        let (pairs, _) = bytes.as_chunks::<2>();
        String::from_utf16_lossy(
            &pairs
                .iter()
                .map(|pair| u16::from_le_bytes(*pair))
                .collect::<Vec<_>>(),
        )
    }
}

fn registry_type_name(value_type: u32) -> &'static str {
    match value_type {
        0 => "REG_NONE",
        1 => "REG_SZ",
        2 => "REG_EXPAND_SZ",
        3 => "REG_BINARY",
        4 => "REG_DWORD",
        5 => "REG_DWORD_BIG_ENDIAN",
        6 => "REG_LINK",
        7 => "REG_MULTI_SZ",
        11 => "REG_QWORD",
        _ => "REG_UNKNOWN",
    }
}

fn decode_registry_data(value_type: u32, bytes: &[u8]) -> Option<String> {
    match value_type {
        1 | 2 | 6 => Some(decode_utf16(bytes).trim_end_matches('\0').to_string()),
        7 => Some(
            decode_utf16(bytes)
                .trim_end_matches('\0')
                .replace('\0', "; "),
        ),
        4 if bytes.len() == 4 => Some(format!(
            "{} (0x{:08x})",
            read_u32(bytes, 0)?,
            read_u32(bytes, 0)?
        )),
        5 if bytes.len() == 4 => Some(format!(
            "{} (0x{:08x})",
            u32::from_be_bytes(bytes.try_into().ok()?),
            u32::from_be_bytes(bytes.try_into().ok()?)
        )),
        11 if bytes.len() == 8 => Some(format!(
            "{} (0x{:016x})",
            read_u64(bytes, 0)?,
            read_u64(bytes, 0)?
        )),
        _ => None,
    }
}

fn decode_utf16(bytes: &[u8]) -> String {
    let (pairs, _) = bytes.as_chunks::<2>();
    String::from_utf16_lossy(
        &pairs
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect::<Vec<_>>(),
    )
}

fn bytes_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn read_virtual(
    image: &MemoryImage,
    dtb: u64,
    address: u64,
    length: usize,
    layout_name: &str,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<Vec<u8>> {
    if layout_name == XP {
        read_xp_range(
            image,
            dtb,
            paging_mode.ok_or_else(|| anyhow::anyhow!("XP paging mode was not validated"))?,
            address,
            length,
        )
    } else {
        read_virtual_range_windows_x86_64(image, dtb, address, length)
    }
}

fn read_virtual_using_processes(
    image: &MemoryImage,
    address_spaces: &[(u64, u64)],
    preferred_dtb: u64,
    address: u64,
    length: usize,
    layout_name: &str,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<(Vec<u8>, u64, u64)> {
    let mut attempted = HashSet::new();
    let mut last_error = None;
    for (pid, dtb) in address_spaces
        .iter()
        .filter(|(_, dtb)| *dtb == preferred_dtb)
        .chain(
            address_spaces
                .iter()
                .filter(|(_, dtb)| *dtb != preferred_dtb),
        )
    {
        if !attempted.insert(*dtb) {
            continue;
        }
        match read_virtual(image, *dtb, address, length, layout_name, paging_mode) {
            Ok(bytes) => return Ok((bytes, *pid, *dtb)),
            Err(error) => {
                last_error = Some(anyhow::anyhow!("PID {pid} page table {dtb:#x}: {error:#}"));
            }
        }
    }
    Err(last_error.unwrap_or_else(|| {
        anyhow::anyhow!("no process page tables available for virtual address {address:#x}")
    }))
}

fn read_pointer(bytes: &[u8], offset: usize, width: usize) -> Option<u64> {
    if width == 8 {
        read_u64(bytes, offset)
    } else {
        read_u32(bytes, offset).map(u64::from)
    }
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

fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?,
    ))
}

fn blocked_result(
    image: &MemoryImage,
    layout: Option<&'static str>,
    hive_filter: Option<&str>,
    key_path: Option<&str>,
    limit: usize,
    max_depth: usize,
    diagnostic: impl Into<String>,
) -> WindowsRegistryResult {
    WindowsRegistryResult {
        extractor: "windows_registry",
        status: "blocked",
        selected_layout: layout,
        page_frame_source: image.page_frame_source(),
        requested_hive_name: hive_filter.map(str::to_string),
        requested_key_path: key_path.map(normalize_key_path),
        max_depth,
        depth_limited: false,
        hives_considered: 0,
        hive_diagnostics: Vec::new(),
        keys: Vec::new(),
        result_limit: limit,
        truncated: false,
        completed_checks: vec![diagnostic.into()],
        limitations: vec![
            "Windows 7/XP fixed layouts and AMD64 PDB-derived registry layouts are supported.",
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_registry_value_types_without_losing_raw_evidence() {
        assert_eq!(registry_type_name(1), "REG_SZ");
        assert_eq!(
            decode_registry_data(1, &[b'C', 0, b':', 0, 0, 0]).as_deref(),
            Some("C:")
        );
        assert_eq!(
            decode_registry_data(4, &[0x2a, 0, 0, 0]).as_deref(),
            Some("42 (0x0000002a)")
        );
        assert_eq!(decode_name(b"Run", true), "Run");
        assert_eq!(
            normalize_key_path("\\Software\\Vendor\\"),
            "Software\\Vendor"
        );
    }

    #[test]
    fn supported_layouts_use_profiled_hive_map_offsets() {
        assert_eq!(WIN7_LAYOUT.hive_storage_offset, 0xa8);
        assert_eq!(WIN7_LAYOUT.hive_version_offset, 0xa4);
        assert_eq!(WIN7_LAYOUT.dual_map_offset, 8);
        assert_eq!(WIN7_LAYOUT.map_table_entry_size, 0x20);
        assert_eq!(XP_LAYOUT.hive_storage_offset, 0x58);
        assert_eq!(XP_LAYOUT.hive_version_offset, 0x54);
        assert_eq!(XP_LAYOUT.dual_map_offset, 4);
        assert_eq!(XP_LAYOUT.map_table_entry_size, 0x10);
        assert_eq!(XP_LAYOUT.dual_size, 0xdc);
    }

    #[test]
    fn reconstructs_big_data_chunks_to_the_declared_length() {
        let data_length = 0x4001;
        let indexes = [1, 0, 2, 0, 0, 0, 0, 0];
        let mut calls = Vec::new();
        let bytes = assemble_big_data_value(data_length, 2, &indexes, |chunk, length| {
            calls.push((chunk, length));
            Ok(vec![u8::try_from(chunk + 1).unwrap(); length])
        })
        .unwrap();
        assert_eq!(bytes.len(), data_length);
        assert_eq!(bytes[0], 1);
        assert_eq!(bytes[BIG_DATA_CHUNK_SIZE], 2);
        assert_eq!(
            calls,
            [
                (0, BIG_DATA_CHUNK_SIZE),
                (1, data_length - BIG_DATA_CHUNK_SIZE)
            ]
        );
    }

    #[test]
    fn rejects_malformed_or_short_big_data_chunk_chains() {
        let data_length = 0x4001;
        let indexes = [0; 8];
        assert!(
            assemble_big_data_value(data_length, 1, &indexes, |_, length| {
                Ok(vec![0; length])
            })
            .is_err()
        );
        assert!(
            assemble_big_data_value(data_length, 2, &indexes[..4], |_, length| {
                Ok(vec![0; length])
            })
            .is_err()
        );
        assert!(
            assemble_big_data_value(data_length, 2, &indexes, |_, length| {
                Ok(vec![0; length.saturating_sub(1)])
            })
            .is_err()
        );
    }
}
