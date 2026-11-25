use anyhow::{Context, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::image::MemoryImage;
use crate::windows_files::{WindowsFileCandidate, extract_windows_files};
use crate::windows_processes::WindowsProcessResult;
use crate::windows_symbols::{
    WindowsPdbNamedTypeLayout, read_windows_pdb_array_member_count, read_windows_pdb_type_layouts,
};
use crate::x86_paging::read_virtual_range_windows_x86_64;

const PDB_AMD64: &str = "PDB-derived AMD64 EPROCESS";
const PAGE_SIZE: u64 = 4096;
const MAX_FILE_SIZE: u64 = 1024 * 1024 * 1024;
const MAX_PTES_PER_FILE: usize = (MAX_FILE_SIZE / PAGE_SIZE) as usize;
const MAX_TOTAL_CACHE_PTES: usize = 65_536;
const MAX_SUBSECTIONS: usize = 65_536;
const VACB_SIZE: u64 = 256 * 1024;
const VACB_OFFSET_MASK: u64 = 0xffff_ffff_ffff_0000;
const VACB_ARRAY_ENTRIES: usize = 128;
const VACB_FIRST_LEVEL_SIZE: u64 = VACB_SIZE * VACB_ARRAY_ENTRIES as u64;
const MAX_VACB_ARRAYS: usize = 4096;
const FILE_DEVICE_DISK: u32 = 7;
const FILE_DEVICE_NETWORK_FILE_SYSTEM: u32 = 0x14;
const PFN_MASK: u64 = 0x000f_ffff_ffff_f000;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsCachedSectionDump {
    pub file_object_virtual_address: u64,
    pub file_name: Option<String>,
    pub cache_kind: &'static str,
    pub cache_structure_virtual_address: u64,
    pub output_file: PathBuf,
    pub declared_size: u64,
    pub resident_pages_written: usize,
    pub unavailable_pages: usize,
    pub sha256: String,
    pub status: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsCacheFilesResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub file_objects_scanned: usize,
    pub cache_sections_found: usize,
    pub dumps: Vec<WindowsCachedSectionDump>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Recover resident DataSectionObject and ImageSectionObject pages from
/// profile-described ControlArea/Subsection/MMPTE structures.
pub fn dump_windows_cached_sections(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    output_directory: impl AsRef<Path>,
    max_files: usize,
    max_file_size: u64,
) -> Result<WindowsCacheFilesResult> {
    let max_files = max_files.clamp(1, 10_000);
    let Some(layout) = processes.selected_layout else {
        return Ok(blocked(
            None,
            max_files,
            "Windows process layout is unavailable",
        ));
    };
    if layout != PDB_AMD64 {
        return Ok(blocked(
            Some(layout),
            max_files,
            "Cache-section extraction currently requires the verified PDB-derived AMD64 path",
        ));
    }
    let Some(pdb_path) = processes.symbol_source.as_deref().map(Path::new) else {
        return Ok(blocked(
            Some(layout),
            max_files,
            "matching Windows kernel PDB is unavailable",
        ));
    };
    let Some(system_dtb) = processes
        .processes
        .iter()
        .find(|process| process.pid == 4)
        .map(|process| process.directory_table_base)
        .filter(|dtb| *dtb != 0)
    else {
        return Ok(blocked(
            Some(layout),
            max_files,
            "System process page-table root is unavailable",
        ));
    };
    let requested = [
        "_FILE_OBJECT",
        "_DEVICE_OBJECT",
        "_SECTION_OBJECT_POINTERS",
        "_CONTROL_AREA",
        "_SEGMENT",
        "_SUBSECTION",
        "_SHARED_CACHE_MAP",
        "_VACB",
    ];
    let types = read_windows_pdb_type_layouts(pdb_path, &requested)?;
    let Some(file_type) = types.get("_FILE_OBJECT") else {
        return Ok(blocked(
            Some(layout),
            max_files,
            "PDB does not describe _FILE_OBJECT",
        ));
    };
    let Some(device_type) = types.get("_DEVICE_OBJECT") else {
        return Ok(blocked(
            Some(layout),
            max_files,
            "PDB does not describe _DEVICE_OBJECT",
        ));
    };
    let Some(section_ptrs_type) = types.get("_SECTION_OBJECT_POINTERS") else {
        return Ok(blocked(
            Some(layout),
            max_files,
            "PDB does not describe _SECTION_OBJECT_POINTERS",
        ));
    };
    let Some(control_area_type) = types.get("_CONTROL_AREA") else {
        return Ok(blocked(
            Some(layout),
            max_files,
            "PDB does not describe _CONTROL_AREA",
        ));
    };
    let Some(segment_type) = types.get("_SEGMENT") else {
        return Ok(blocked(
            Some(layout),
            max_files,
            "PDB does not describe _SEGMENT",
        ));
    };
    let Some(subsection_type) = types.get("_SUBSECTION") else {
        return Ok(blocked(
            Some(layout),
            max_files,
            "PDB does not describe _SUBSECTION",
        ));
    };
    let Some(shared_cache_map_type) = types.get("_SHARED_CACHE_MAP") else {
        return Ok(blocked(
            Some(layout),
            max_files,
            "PDB does not describe _SHARED_CACHE_MAP",
        ));
    };
    let Some(vacb_type) = types.get("_VACB") else {
        return Ok(blocked(
            Some(layout),
            max_files,
            "PDB does not describe _VACB",
        ));
    };
    let file_device =
        member(file_type, "DeviceObject").context("_FILE_OBJECT.DeviceObject is missing")?;
    let file_section_ptrs = member(file_type, "SectionObjectPointer")
        .context("_FILE_OBJECT.SectionObjectPointer is missing")?;
    let device_kind =
        member(device_type, "DeviceType").context("_DEVICE_OBJECT.DeviceType is missing")?;
    let data_section = member(section_ptrs_type, "DataSectionObject")
        .context("_SECTION_OBJECT_POINTERS.DataSectionObject is missing")?;
    let image_section = member(section_ptrs_type, "ImageSectionObject")
        .context("_SECTION_OBJECT_POINTERS.ImageSectionObject is missing")?;
    let shared_cache_map = member(section_ptrs_type, "SharedCacheMap")
        .context("_SECTION_OBJECT_POINTERS.SharedCacheMap is missing")?;
    let cache_map_file_size = member(shared_cache_map_type, "FileSize")
        .context("_SHARED_CACHE_MAP.FileSize is missing")?;
    let cache_map_section_size = member(shared_cache_map_type, "SectionSize")
        .context("_SHARED_CACHE_MAP.SectionSize is missing")?;
    let initial_vacbs = member(shared_cache_map_type, "InitialVacbs")
        .context("_SHARED_CACHE_MAP.InitialVacbs is missing")?;
    let dynamic_vacbs =
        member(shared_cache_map_type, "Vacbs").context("_SHARED_CACHE_MAP.Vacbs is missing")?;
    let vacb_map =
        member(vacb_type, "SharedCacheMap").context("_VACB.SharedCacheMap is missing")?;
    let vacb_base = member(vacb_type, "BaseAddress").context("_VACB.BaseAddress is missing")?;
    let vacb_overlay = member(vacb_type, "Overlay").context("_VACB.Overlay is missing")?;
    let initial_vacb_count =
        read_windows_pdb_array_member_count(pdb_path, "_SHARED_CACHE_MAP", "InitialVacbs", 8)?
            .context("PDB does not describe _SHARED_CACHE_MAP.InitialVacbs array")?;
    if !(1..=16).contains(&initial_vacb_count) {
        return Ok(blocked(
            Some(layout),
            max_files,
            "PDB InitialVacbs array count is outside the supported bounds",
        ));
    }
    let control_area_segment =
        member(control_area_type, "Segment").context("_CONTROL_AREA.Segment is missing")?;
    let segment_control_area =
        member(segment_type, "ControlArea").context("_SEGMENT.ControlArea is missing")?;
    let segment_size =
        member(segment_type, "SizeOfSegment").context("_SEGMENT.SizeOfSegment is missing")?;
    let segment_pages = member(segment_type, "TotalNumberOfPtes")
        .context("_SEGMENT.TotalNumberOfPtes is missing")?;
    let control_area_size = control_area_type.size;
    let subsection_control_area =
        member(subsection_type, "ControlArea").context("_SUBSECTION.ControlArea is missing")?;
    let subsection_base = member(subsection_type, "SubsectionBase")
        .context("_SUBSECTION.SubsectionBase is missing")?;
    let subsection_pte_count = member(subsection_type, "PtesInSubsection")
        .context("_SUBSECTION.PtesInSubsection is missing")?;
    let subsection_start_sector = member(subsection_type, "StartingSector")
        .context("_SUBSECTION.StartingSector is missing")?;
    let subsection_next = member(subsection_type, "NextSubsection")
        .context("_SUBSECTION.NextSubsection is missing")?;
    let files = extract_windows_files(image, processes, max_files.saturating_mul(16).min(100_000))?;
    let mut diagnostics = Vec::new();
    let mut dumps = Vec::new();
    let mut section_count = 0usize;
    let mut truncated = files.truncated;
    let mut remaining_ptes = MAX_TOTAL_CACHE_PTES;
    let mut seen = HashSet::new();
    for file in files.files.iter().take(max_files.saturating_mul(16)) {
        let Some(file_address) = file.kernel_virtual_address else {
            continue;
        };
        let device = read_ptr(
            image,
            system_dtb,
            file_address
                .checked_add(file_device)
                .context("file DeviceObject address overflows")?,
        )?;
        if device == 0 {
            continue;
        }
        let device_kind_value = read_u32(
            image,
            system_dtb,
            device
                .checked_add(device_kind)
                .context("DeviceType address overflows")?,
        )?;
        if device_kind_value != FILE_DEVICE_DISK
            && device_kind_value != FILE_DEVICE_NETWORK_FILE_SYSTEM
        {
            continue;
        }
        let section_ptrs = read_ptr(
            image,
            system_dtb,
            file_address
                .checked_add(file_section_ptrs)
                .context("SectionObjectPointer address overflows")?,
        )?;
        if section_ptrs == 0 {
            continue;
        }
        for (cache_kind, field_offset) in [
            ("DataSectionObject", data_section),
            ("ImageSectionObject", image_section),
        ] {
            let control_area = read_ptr(
                image,
                system_dtb,
                section_ptrs
                    .checked_add(field_offset)
                    .context("section pointer address overflows")?,
            )?;
            if control_area == 0 || !seen.insert((file_address, control_area, cache_kind)) {
                continue;
            }
            section_count += 1;
            if dumps.len() >= max_files {
                truncated = true;
                break;
            }
            match dump_control_area(
                image,
                system_dtb,
                file,
                file_address,
                control_area,
                cache_kind,
                control_area_size,
                control_area_segment,
                segment_control_area,
                segment_size,
                segment_pages,
                subsection_control_area,
                subsection_base,
                subsection_pte_count,
                subsection_start_sector,
                subsection_next,
                output_directory.as_ref(),
                max_file_size,
                &mut remaining_ptes,
            ) {
                Ok(Some(dump)) => dumps.push(dump),
                Ok(None) => {}
                Err(error) => diagnostics.push(format!(
                    "{} {cache_kind} at {control_area:#x}: {error:#}",
                    file.file_name.as_deref().unwrap_or("unnamed file")
                )),
            }
        }
        let cache_map = read_ptr(
            image,
            system_dtb,
            section_ptrs
                .checked_add(shared_cache_map)
                .context("SharedCacheMap pointer address overflows")?,
        )?;
        if cache_map != 0 {
            section_count += 1;
            if dumps.len() < max_files {
                match dump_initial_vacbs(
                    image,
                    system_dtb,
                    file,
                    file_address,
                    cache_map,
                    cache_map_file_size,
                    cache_map_section_size,
                    initial_vacbs,
                    dynamic_vacbs,
                    initial_vacb_count as usize,
                    vacb_map,
                    vacb_base,
                    vacb_overlay,
                    output_directory.as_ref(),
                    max_file_size,
                    &mut remaining_ptes,
                ) {
                    Ok(Some(dump)) => dumps.push(dump),
                    Ok(None) => {}
                    Err(error) => diagnostics.push(format!(
                        "{} SharedCacheMap at {cache_map:#x}: {error:#}",
                        file.file_name.as_deref().unwrap_or("unnamed file")
                    )),
                }
            } else {
                truncated = true;
            }
        }
        if dumps.len() >= max_files {
            truncated = true;
            break;
        }
        if remaining_ptes == 0 {
            truncated = true;
            diagnostics.push(format!(
                "cache extraction reached its {MAX_TOTAL_CACHE_PTES} PTE inspection bound"
            ));
            break;
        }
    }
    if files.files.is_empty() {
        diagnostics.push("FILE_OBJECT scan recovered no file objects".into());
    }
    let status = if truncated || !diagnostics.is_empty() || files.status != "found" {
        "incomplete"
    } else if dumps.is_empty() {
        "not_found"
    } else {
        "found"
    };
    Ok(WindowsCacheFilesResult {
        extractor: "windows_cache_files",
        status,
        selected_layout: Some(layout),
        file_objects_scanned: files.files.len(),
        cache_sections_found: section_count,
        dumps,
        result_limit: max_files,
        truncated,
        diagnostics,
        limitations: vec![
            "Exports resident pages from PDB-described DataSectionObject and ImageSectionObject ControlArea/Subsection MMPTE chains, preserving file offsets; nonresident pages remain sparse and are counted.",
            "The implementation requires verified PDB-derived AMD64 layouts. SharedCacheMap extraction covers InitialVacbs, flat VACB arrays, and bounded sparse VACB index trees; x86/fixed layouts, active-handle and VAD-specific candidate discovery, and image comparison remain pending.",
            "Pool-carved FILE_OBJECT candidates may be stale or freed; output is cache content associated with the structure, not proof the file was open at capture time.",
        ],
    })
}

#[allow(clippy::too_many_arguments)]
fn dump_control_area(
    image: &MemoryImage,
    dtb: u64,
    file: &WindowsFileCandidate,
    file_address: u64,
    control_area: u64,
    cache_kind: &'static str,
    control_area_size: u64,
    control_area_segment_offset: u64,
    segment_control_area_offset: u64,
    segment_size_offset: u64,
    segment_pages_offset: u64,
    subsection_control_area_offset: u64,
    subsection_base_offset: u64,
    subsection_pte_count_offset: u64,
    subsection_start_sector_offset: u64,
    subsection_next_offset: u64,
    output_directory: &Path,
    max_file_size: u64,
    remaining_ptes: &mut usize,
) -> Result<Option<WindowsCachedSectionDump>> {
    let segment = read_ptr(
        image,
        dtb,
        control_area
            .checked_add(control_area_segment_offset)
            .context("CONTROL_AREA.Segment address overflows")?,
    )?;
    if segment == 0
        || read_ptr(
            image,
            dtb,
            segment
                .checked_add(segment_control_area_offset)
                .context("SEGMENT.ControlArea address overflows")?,
        )? != control_area
    {
        return Ok(None);
    }
    let size = read_u64(
        image,
        dtb,
        segment
            .checked_add(segment_size_offset)
            .context("SEGMENT.SizeOfSegment address overflows")?,
    )?;
    let declared_pages = read_u32(
        image,
        dtb,
        segment
            .checked_add(segment_pages_offset)
            .context("SEGMENT.TotalNumberOfPtes address overflows")?,
    )? as u64;
    if size == 0
        || size > max_file_size.min(MAX_FILE_SIZE)
        || declared_pages == 0
        || declared_pages > MAX_PTES_PER_FILE as u64
        || size > declared_pages.saturating_mul(PAGE_SIZE)
    {
        anyhow::bail!("segment size/page metadata is invalid or exceeds the configured limit");
    }
    let name = file.file_name.as_deref().unwrap_or("unnamed");
    let filename = format!(
        "file.{file_address:#x}.{control_area:#x}.{cache_kind}.{}.{}",
        safe_name(name),
        if cache_kind == "ImageSectionObject" {
            "img"
        } else {
            "dat"
        }
    );
    fs::create_dir_all(output_directory)?;
    let output_file = output_directory.join(filename);
    let mut output = OpenOptions::new()
        .write(true)
        .read(true)
        .create_new(true)
        .open(&output_file)
        .with_context(|| {
            format!(
                "cannot create cache dump without overwriting: {}",
                output_file.display()
            )
        })?;
    let mut cleanup = OutputFileCleanup {
        path: output_file.clone(),
        keep: false,
    };
    output.set_len(size)?;
    let mut current = control_area
        .checked_add(control_area_size)
        .context("first SUBSECTION address overflows")?;
    let mut total_entries = 0usize;
    let mut resident_pages_written = 0usize;
    let mut unavailable_pages = 0usize;
    let mut seen = HashSet::new();
    'subsections: for _ in 0..MAX_SUBSECTIONS {
        if current == 0 {
            break;
        }
        if !seen.insert(current) {
            anyhow::bail!("SUBSECTION list cycle repeated at {current:#x}");
        }
        let owner = read_ptr(
            image,
            dtb,
            current
                .checked_add(subsection_control_area_offset)
                .context("SUBSECTION.ControlArea address overflows")?,
        )?;
        if owner != control_area {
            break;
        }
        let pte_base = read_ptr(
            image,
            dtb,
            current
                .checked_add(subsection_base_offset)
                .context("SUBSECTION.SubsectionBase address overflows")?,
        )?;
        let pte_count = read_u32(
            image,
            dtb,
            current
                .checked_add(subsection_pte_count_offset)
                .context("SUBSECTION.PtesInSubsection address overflows")?,
        )? as usize;
        let start_sector = read_u32(
            image,
            dtb,
            current
                .checked_add(subsection_start_sector_offset)
                .context("SUBSECTION.StartingSector address overflows")?,
        )? as u64;
        if pte_count == 0 || pte_count > MAX_PTES_PER_FILE || pte_base == 0 {
            anyhow::bail!("SUBSECTION has invalid PTE metadata");
        }
        let file_offset = start_sector
            .checked_mul(512)
            .context("StartingSector offset overflows")?;
        if file_offset >= size {
            break;
        }
        for index in 0..pte_count {
            if *remaining_ptes == 0 {
                break 'subsections;
            }
            *remaining_ptes -= 1;
            if total_entries >= MAX_PTES_PER_FILE {
                anyhow::bail!("CONTROL_AREA exceeded the PTE safety bound");
            }
            total_entries += 1;
            let write_offset = file_offset
                .checked_add((index as u64).saturating_mul(PAGE_SIZE))
                .context("cache file offset overflows")?;
            if write_offset >= size {
                break;
            }
            let pte_address = pte_base
                .checked_add(
                    (index as u64)
                        .checked_mul(8)
                        .context("MMPTE index overflows")?,
                )
                .context("MMPTE address overflows")?;
            let pte = match read_u64(image, dtb, pte_address) {
                Ok(value) => value,
                Err(_) => {
                    unavailable_pages += 1;
                    continue;
                }
            };
            let valid = pte & 1 != 0;
            let transition = !valid && pte & (1 << 11) != 0 && pte & (1 << 10) == 0;
            if !valid && !transition {
                unavailable_pages += 1;
                continue;
            }
            let physical = pte & PFN_MASK;
            if physical == 0 {
                unavailable_pages += 1;
                continue;
            }
            let length = (size - write_offset).min(PAGE_SIZE) as usize;
            match image.read_page_frame_range(physical, length) {
                Ok(bytes) => {
                    output.seek(SeekFrom::Start(write_offset))?;
                    output.write_all(&bytes)?;
                    resident_pages_written += 1;
                }
                Err(_) => unavailable_pages += 1,
            }
        }
        current = read_ptr(
            image,
            dtb,
            current
                .checked_add(subsection_next_offset)
                .context("SUBSECTION.NextSubsection address overflows")?,
        )?;
    }
    if seen.len() == MAX_SUBSECTIONS {
        anyhow::bail!("SUBSECTION chain exceeded its safety bound");
    }
    if resident_pages_written == 0 {
        drop(output);
        let _ = fs::remove_file(&output_file);
        return Ok(None);
    }
    output.sync_all()?;
    drop(output);
    let sha256 = hash_file(&output_file)?;
    cleanup.keep = true;
    Ok(Some(WindowsCachedSectionDump {
        file_object_virtual_address: file_address,
        file_name: file.file_name.clone(),
        cache_kind,
        cache_structure_virtual_address: control_area,
        output_file,
        declared_size: size,
        resident_pages_written,
        unavailable_pages,
        sha256,
        status: if unavailable_pages == 0 {
            "complete"
        } else {
            "partial"
        },
    }))
}

#[allow(clippy::too_many_arguments)]
fn dump_initial_vacbs(
    image: &MemoryImage,
    dtb: u64,
    file: &WindowsFileCandidate,
    file_address: u64,
    cache_map: u64,
    file_size_offset: u64,
    section_size_offset: u64,
    initial_vacbs_offset: u64,
    dynamic_vacbs_offset: u64,
    initial_vacb_count: usize,
    vacb_map_offset: u64,
    vacb_base_offset: u64,
    vacb_overlay_offset: u64,
    output_directory: &Path,
    max_file_size: u64,
    remaining_ptes: &mut usize,
) -> Result<Option<WindowsCachedSectionDump>> {
    let size = read_u64(
        image,
        dtb,
        cache_map
            .checked_add(file_size_offset)
            .context("SHARED_CACHE_MAP.FileSize address overflows")?,
    )?;
    if size == 0 || size > max_file_size.min(MAX_FILE_SIZE) {
        anyhow::bail!("SharedCacheMap file size is invalid or exceeds the configured limit");
    }
    let section_size = read_u64(
        image,
        dtb,
        cache_map
            .checked_add(section_size_offset)
            .context("SHARED_CACHE_MAP.SectionSize address overflows")?,
    )?;
    if section_size == 0 || section_size > MAX_FILE_SIZE {
        anyhow::bail!("SharedCacheMap SectionSize is invalid or exceeds the extraction bound");
    }
    let name = file.file_name.as_deref().unwrap_or("unnamed");
    let output_file = output_directory.join(format!(
        "file.{file_address:#x}.{cache_map:#x}.SharedCacheMap.{}.dat",
        safe_name(name)
    ));
    fs::create_dir_all(output_directory)?;
    let mut output = OpenOptions::new()
        .write(true)
        .read(true)
        .create_new(true)
        .open(&output_file)
        .with_context(|| {
            format!(
                "cannot create cache dump without overwriting: {}",
                output_file.display()
            )
        })?;
    let mut cleanup = OutputFileCleanup {
        path: output_file.clone(),
        keep: false,
    };
    output.set_len(size)?;
    let mut resident_pages_written = 0usize;
    let mut unavailable_pages = 0usize;
    let mut seen_vacbs = HashSet::new();
    let mut seen_file_offsets = HashSet::new();
    for index in 0..initial_vacb_count {
        let slot = cache_map
            .checked_add(initial_vacbs_offset)
            .and_then(|address| address.checked_add((index as u64).checked_mul(8)?))
            .context("InitialVacbs slot address overflows")?;
        let vacb = read_ptr(image, dtb, slot)?;
        if vacb == 0 || !seen_vacbs.insert(vacb) {
            continue;
        }
        if read_ptr(
            image,
            dtb,
            vacb.checked_add(vacb_map_offset)
                .context("VACB owner address overflows")?,
        )? != cache_map
        {
            continue;
        }
        let base = read_ptr(
            image,
            dtb,
            vacb.checked_add(vacb_base_offset)
                .context("VACB BaseAddress overflows")?,
        )?;
        let raw_offset = read_u64(
            image,
            dtb,
            vacb.checked_add(vacb_overlay_offset)
                .context("VACB Overlay address overflows")?,
        )?;
        let file_offset = raw_offset & VACB_OFFSET_MASK;
        if base == 0
            || file_offset >= size.min(section_size)
            || file_offset % VACB_SIZE != 0
            || !seen_file_offsets.insert(file_offset)
        {
            continue;
        }
        let view_length = VACB_SIZE
            .min(size - file_offset)
            .min(section_size - file_offset);
        let page_count = view_length.div_ceil(PAGE_SIZE) as usize;
        for page_index in 0..page_count {
            if *remaining_ptes == 0 {
                break;
            }
            *remaining_ptes -= 1;
            let offset = (page_index as u64) * PAGE_SIZE;
            let virtual_address = base
                .checked_add(offset)
                .context("VACB page address overflows")?;
            let length = (view_length - offset).min(PAGE_SIZE) as usize;
            match read_virtual(image, dtb, virtual_address, length) {
                Ok(bytes) => {
                    output.seek(SeekFrom::Start(file_offset + offset))?;
                    output.write_all(&bytes)?;
                    resident_pages_written += 1;
                }
                Err(_) => unavailable_pages += 1,
            }
        }
        if *remaining_ptes == 0 {
            break;
        }
    }
    if *remaining_ptes > 0 {
        let dynamic_root = read_ptr(
            image,
            dtb,
            cache_map
                .checked_add(dynamic_vacbs_offset)
                .context("SHARED_CACHE_MAP.Vacbs address overflows")?,
        )?;
        if dynamic_root != 0 {
            let initial_first = read_ptr(
                image,
                dtb,
                cache_map
                    .checked_add(initial_vacbs_offset)
                    .context("InitialVacbs[0] address overflows")?,
            )?;
            if dynamic_root != initial_first {
                let max_views = section_size
                    .div_ceil(VACB_SIZE)
                    .min(MAX_PTES_PER_FILE as u64) as usize;
                let mut dynamic_candidates = Vec::new();
                let mut visited_arrays = HashSet::new();
                if section_size <= VACB_FIRST_LEVEL_SIZE {
                    let flat_count = max_views.min(VACB_ARRAY_ENTRIES);
                    for index in 0..flat_count {
                        let address = dynamic_root
                            .checked_add((index as u64) * 8)
                            .context("flat VACB index address overflows")?;
                        if let Ok(vacb) = read_ptr(image, dtb, address)
                            && vacb != 0
                        {
                            dynamic_candidates.push(vacb);
                        }
                    }
                } else {
                    collect_vacb_index(
                        image,
                        dtb,
                        dynamic_root,
                        cache_map,
                        vacb_map_offset,
                        0,
                        6,
                        &mut visited_arrays,
                        &mut dynamic_candidates,
                    );
                }
                for vacb in dynamic_candidates.into_iter().take(max_views) {
                    if *remaining_ptes == 0 || !seen_vacbs.insert(vacb) {
                        continue;
                    }
                    if read_ptr(
                        image,
                        dtb,
                        vacb.checked_add(vacb_map_offset)
                            .context("VACB owner address overflows")?,
                    )? != cache_map
                    {
                        continue;
                    }
                    let base = read_ptr(
                        image,
                        dtb,
                        vacb.checked_add(vacb_base_offset)
                            .context("VACB BaseAddress overflows")?,
                    )?;
                    let raw_offset = read_u64(
                        image,
                        dtb,
                        vacb.checked_add(vacb_overlay_offset)
                            .context("VACB Overlay address overflows")?,
                    )?;
                    let file_offset = raw_offset & VACB_OFFSET_MASK;
                    if base == 0
                        || file_offset >= size.min(section_size)
                        || file_offset % VACB_SIZE != 0
                        || !seen_file_offsets.insert(file_offset)
                    {
                        continue;
                    }
                    let view_length = VACB_SIZE
                        .min(size - file_offset)
                        .min(section_size - file_offset);
                    let page_count = view_length.div_ceil(PAGE_SIZE) as usize;
                    for page_index in 0..page_count {
                        if *remaining_ptes == 0 {
                            break;
                        }
                        *remaining_ptes -= 1;
                        let offset = (page_index as u64) * PAGE_SIZE;
                        let virtual_address = base
                            .checked_add(offset)
                            .context("VACB page address overflows")?;
                        let length = (view_length - offset).min(PAGE_SIZE) as usize;
                        match read_virtual(image, dtb, virtual_address, length) {
                            Ok(bytes) => {
                                output.seek(SeekFrom::Start(file_offset + offset))?;
                                output.write_all(&bytes)?;
                                resident_pages_written += 1;
                            }
                            Err(_) => unavailable_pages += 1,
                        }
                    }
                }
            }
        }
    }
    if resident_pages_written == 0 {
        drop(output);
        let _ = fs::remove_file(&output_file);
        return Ok(None);
    }
    output.sync_all()?;
    drop(output);
    let sha256 = hash_file(&output_file)?;
    cleanup.keep = true;
    Ok(Some(WindowsCachedSectionDump {
        file_object_virtual_address: file_address,
        file_name: file.file_name.clone(),
        cache_kind: "SharedCacheMap",
        cache_structure_virtual_address: cache_map,
        output_file,
        declared_size: size,
        resident_pages_written,
        unavailable_pages,
        sha256,
        status: if unavailable_pages == 0 {
            "complete"
        } else {
            "partial"
        },
    }))
}

#[allow(clippy::too_many_arguments)]
fn collect_vacb_index(
    image: &MemoryImage,
    dtb: u64,
    array_address: u64,
    cache_map: u64,
    vacb_map_offset: u64,
    depth: usize,
    max_depth: usize,
    visited_arrays: &mut HashSet<u64>,
    candidates: &mut Vec<u64>,
) {
    if depth > max_depth
        || candidates.len() >= MAX_PTES_PER_FILE
        || visited_arrays.len() >= MAX_VACB_ARRAYS
        || !visited_arrays.insert(array_address)
    {
        return;
    }
    for index in 0..VACB_ARRAY_ENTRIES {
        if candidates.len() >= MAX_PTES_PER_FILE || visited_arrays.len() >= MAX_VACB_ARRAYS {
            break;
        }
        let Some(slot) = array_address.checked_add((index as u64) * 8) else {
            break;
        };
        let Ok(pointer) = read_ptr(image, dtb, slot) else {
            continue;
        };
        if pointer == 0 {
            continue;
        }
        let owner_address = pointer.checked_add(vacb_map_offset);
        if owner_address.and_then(|address| read_ptr(image, dtb, address).ok()) == Some(cache_map) {
            candidates.push(pointer);
        } else {
            collect_vacb_index(
                image,
                dtb,
                pointer,
                cache_map,
                vacb_map_offset,
                depth + 1,
                max_depth,
                visited_arrays,
                candidates,
            );
        }
    }
}

struct OutputFileCleanup {
    path: PathBuf,
    keep: bool,
}

impl Drop for OutputFileCleanup {
    fn drop(&mut self) {
        if !self.keep {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn member(layout: &WindowsPdbNamedTypeLayout, name: &str) -> Option<u64> {
    layout.members.get(name).copied()
}
fn read_virtual(image: &MemoryImage, dtb: u64, address: u64, length: usize) -> Result<Vec<u8>> {
    read_virtual_range_windows_x86_64(image, dtb, address, length)
}
fn read_u64(image: &MemoryImage, dtb: u64, address: u64) -> Result<u64> {
    Ok(u64::from_le_bytes(
        read_virtual(image, dtb, address, 8)?
            .try_into()
            .expect("8-byte read"),
    ))
}
fn read_u32(image: &MemoryImage, dtb: u64, address: u64) -> Result<u32> {
    Ok(u32::from_le_bytes(
        read_virtual(image, dtb, address, 4)?
            .try_into()
            .expect("4-byte read"),
    ))
}
fn read_ptr(image: &MemoryImage, dtb: u64, address: u64) -> Result<u64> {
    read_u64(image, dtb, address)
}
fn safe_name(path: &str) -> String {
    let base = path.rsplit(['\\', '/']).next().unwrap_or(path);
    let safe = base
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .take(100)
        .collect::<String>();
    if safe.is_empty() {
        "unnamed".into()
    } else {
        safe
    }
}
fn hash_file(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 1024 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}
fn blocked(
    layout: Option<&'static str>,
    limit: usize,
    diagnostic: &str,
) -> WindowsCacheFilesResult {
    WindowsCacheFilesResult {
        extractor: "windows_cache_files",
        status: "blocked",
        selected_layout: layout,
        file_objects_scanned: 0,
        cache_sections_found: 0,
        dumps: Vec::new(),
        result_limit: limit,
        truncated: false,
        diagnostics: vec![diagnostic.to_owned()],
        limitations: vec![
            "Requires PDB-derived AMD64 layouts. SharedCacheMap index traversal is bounded and may omit unusually deep/corrupt VACB trees; non-AMD64 layouts remain pending.",
        ],
    }
}
