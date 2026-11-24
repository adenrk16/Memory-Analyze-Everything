use anyhow::Result;
use memchr::memmem;
use serde::Serialize;
use std::collections::HashSet;
use std::path::PathBuf;

use crate::image::MemoryImage;
use crate::windows_files::read_pdb_bitfield;
use crate::windows_processes::{WindowsProcessResult, scan_windows_processes};
use crate::windows_symbols::read_windows_pdb_type_layouts;
use crate::windows_x86_paging::{WindowsX86PagingMode, detect_xp_paging_mode, read_xp_range};
use crate::x86_paging::{map_kernel_physical_pages_x86_64, read_virtual_range_windows_x86_64};

const WINDOWS_7_X64: &str = "Windows 6.1.7601 x64";
const WINDOWS_XP_SP3_X86: &str = "Windows XP SP3 x86";
const PDB_AMD64: &str = "PDB-derived AMD64 EPROCESS";
const DRIVER_POOL_TAG: &[u8; 4] = b"Dri\xf6";
const MAX_DRIVER_OBJECTS: usize = 100_000;
const MAX_NAME_BYTES: usize = 4096;
const MAX_POOL_PREAMBLE: usize = 0x60;
const MAX_DRIVER_SIZE: u32 = 1024 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct WindowsDriverObjectCandidate {
    /// Source-file offset of the DRIVER_OBJECT body, matching Volatility's Offset(P).
    pub file_offset: u64,
    /// Physical address when the image format provides an actual physical map.
    pub physical_address: Option<u64>,
    pub pool_header_physical_address: Option<u64>,
    pub kernel_virtual_address: Option<u64>,
    pub pool_header_file_offset: u64,
    pub pool_index: u8,
    pub pool_type: u8,
    pub pool_block_size: u16,
    pub pointer_count: i64,
    pub handle_count: i64,
    pub driver_start: u64,
    pub driver_size: u32,
    pub service_key_name: Option<String>,
    pub object_name: Option<String>,
    pub driver_name: Option<String>,
    pub metadata_status: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsDriverObjectResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub page_frame_source: &'static str,
    pub drivers: Vec<WindowsDriverObjectCandidate>,
    pub scanned_pool_tags: usize,
    pub pool_candidates: usize,
    pub rejected_candidates: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Copy)]
struct DriverLayout {
    pointer_width: usize,
    pool_header_size: usize,
    pool_alignment: usize,
    object_header_size: usize,
    object_body_offset: usize,
    driver_object_size: usize,
    driver_extension_offset: usize,
    driver_start_offset: usize,
    driver_size_offset: usize,
    driver_name_offset: usize,
    service_key_offset: usize,
}

const WIN7_LAYOUT: DriverLayout = DriverLayout {
    pointer_width: 8,
    pool_header_size: 0x10,
    pool_alignment: 0x10,
    object_header_size: 0x30,
    object_body_offset: 0x30,
    driver_object_size: 0x150,
    driver_extension_offset: 0x30,
    driver_start_offset: 0x18,
    driver_size_offset: 0x20,
    driver_name_offset: 0x38,
    service_key_offset: 0x18,
};

const XP_LAYOUT: DriverLayout = DriverLayout {
    pointer_width: 4,
    pool_header_size: 8,
    pool_alignment: 8,
    object_header_size: 0x18,
    object_body_offset: 0x18,
    driver_object_size: 0xa8,
    driver_extension_offset: 0x18,
    driver_start_offset: 0x0c,
    driver_size_offset: 0x10,
    driver_name_offset: 0x1c,
    service_key_offset: 0x0c,
};

pub fn scan_windows_driver_objects(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsDriverObjectResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    extract_windows_driver_objects(image, &processes, max_results)
}

pub fn extract_windows_driver_objects(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    max_results: usize,
) -> Result<WindowsDriverObjectResult> {
    let max_results = max_results.clamp(1, MAX_DRIVER_OBJECTS);
    let (layout_name, layout) = match processes.selected_layout {
        Some(WINDOWS_7_X64) => (WINDOWS_7_X64, WIN7_LAYOUT),
        Some(WINDOWS_XP_SP3_X86) => (WINDOWS_XP_SP3_X86, XP_LAYOUT),
        Some(PDB_AMD64)
            if image
                .windows_crash_dump_info()
                .is_some_and(|dump| matches!(dump.minor_version, 19041 | 26100)) =>
        {
            return scan_windows_driver_objects_pdb(image, processes, max_results);
        }
        selected_layout => {
            return Ok(incomplete_result(
                image,
                selected_layout,
                max_results,
                "Windows driver-object pool scanning supports Windows 7 SP1 x64, XP SP3 x86, and validated PDB-derived Windows 10 build 19041 and Windows 11 build 26100 paths.",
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
        return Ok(incomplete_result(
            image,
            Some(layout_name),
            max_results,
            "System process directory-table base is unavailable for driver-object validation.",
        ));
    };
    let paging_mode = if layout_name == WINDOWS_XP_SP3_X86 {
        match detect_xp_paging_mode(image, system_dtb) {
            Ok(mode) => Some(mode),
            Err(error) => {
                return Ok(incomplete_result(
                    image,
                    Some(layout_name),
                    max_results,
                    &format!("XP KPCR did not validate under one paging mode: {error:#}"),
                ));
            }
        }
    } else {
        None
    };

    let mut scanned_pool_tags = 0usize;
    let mut pool_candidates = 0usize;
    let mut rejected_candidates = 0usize;
    let mut truncated = false;
    let mut drivers = Vec::new();
    let mut visited = HashSet::new();
    image.scan_image_chunks_while(0x200, |physical_start, file_start, owned_len, bytes| {
        for tag_offset in memmem::find_iter(bytes, DRIVER_POOL_TAG) {
            if tag_offset >= owned_len || tag_offset < 4 {
                continue;
            }
            scanned_pool_tags = scanned_pool_tags.saturating_add(1);
            let pool_header_offset = tag_offset - 4;
            let Some(pool_header_end) = pool_header_offset.checked_add(layout.pool_header_size)
            else {
                rejected_candidates = rejected_candidates.saturating_add(1);
                continue;
            };
            let Some(header) = bytes.get(pool_header_offset..pool_header_end) else {
                rejected_candidates = rejected_candidates.saturating_add(1);
                continue;
            };
            let (pool_index, block_size, pool_type) = parse_pool_header(header, layout_name);
            let allocation_size = usize::from(block_size).saturating_mul(layout.pool_alignment);
            if pool_index >= 5 || block_size == 0 || allocation_size < 0xf8 {
                rejected_candidates = rejected_candidates.saturating_add(1);
                continue;
            }
            pool_candidates = pool_candidates.saturating_add(1);
            let search_start = match pool_header_offset.checked_add(layout.pool_header_size) {
                Some(offset) => offset,
                None => {
                    rejected_candidates = rejected_candidates.saturating_add(1);
                    continue;
                }
            };
            let allocation_end = match pool_header_offset.checked_add(allocation_size) {
                Some(offset) => offset,
                None => {
                    rejected_candidates = rejected_candidates.saturating_add(1);
                    continue;
                }
            };
            let search_end = search_start
                .saturating_add(MAX_POOL_PREAMBLE)
                .min(allocation_end)
                .min(bytes.len());
            let mut accepted = None;
            let mut object_header_offset = search_start;
            while object_header_offset < search_end
                && object_header_offset
                    .checked_add(layout.object_header_size)
                    .is_some_and(|end| end <= allocation_end.min(bytes.len()))
            {
                let Some(object_header) = bytes
                    .get(object_header_offset..object_header_offset + layout.object_header_size)
                else {
                    break;
                };
                if validate_object_header(
                    image,
                    system_dtb,
                    object_header,
                    layout_name,
                    paging_mode,
                ) {
                    let object_offset =
                        match object_header_offset.checked_add(layout.object_body_offset) {
                            Some(offset) => offset,
                            None => break,
                        };
                    if object_offset
                        .checked_add(layout.driver_object_size)
                        .is_some_and(|end| end <= bytes.len())
                    {
                        accepted = Some((object_header_offset, object_offset, object_header));
                        break;
                    }
                }
                object_header_offset += layout.pool_alignment;
            }
            let Some((object_header_offset, object_offset, object_header)) = accepted else {
                rejected_candidates = rejected_candidates.saturating_add(1);
                continue;
            };
            let object_file_offset = file_start + object_offset as u64;
            if !visited.insert(object_file_offset) {
                continue;
            }
            if drivers.len() >= max_results {
                truncated = true;
                return Ok(false);
            }
            let Some(object) = bytes.get(object_offset..object_offset + layout.driver_object_size)
            else {
                rejected_candidates = rejected_candidates.saturating_add(1);
                continue;
            };
            match parse_driver_candidate(
                image,
                system_dtb,
                object,
                object_header,
                file_start + object_header_offset as u64,
                object_file_offset,
                file_start + pool_header_offset as u64,
                physical_start.map(|start| start + object_offset as u64),
                pool_index,
                pool_type,
                block_size,
                layout_name,
                layout,
                paging_mode,
            ) {
                Some(candidate) => drivers.push(candidate),
                None => rejected_candidates = rejected_candidates.saturating_add(1),
            }
        }
        Ok(true)
    })?;
    drivers.sort_unstable_by_key(|driver| driver.file_offset);
    let status = if truncated {
        "incomplete"
    } else if drivers.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    let recovered_count = drivers.len();
    Ok(WindowsDriverObjectResult {
        extractor: "windows_driver_objects",
        status,
        selected_layout: Some(layout_name),
        page_frame_source: image.page_frame_source(),
        drivers,
        scanned_pool_tags,
        pool_candidates,
        rejected_candidates,
        result_limit: max_results,
        truncated,
        completed_checks: {
            let mut checks = vec![
                format!(
                    "scanned mapped memory for the protected {DRIVER_POOL_TAG:?} driver pool tag"
                ),
                format!(
                    "validated pool index, minimum block size, Driver object header, and {} layout fields",
                    layout_name
                ),
                format!(
                    "pool tags scanned={scanned_pool_tags}; structurally eligible allocations={pool_candidates}; driver objects recovered={}",
                    recovered_count
                ),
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
            "Driver-object pool scanning supports Windows 7 SP1 x64, XP SP3 x86, and the validated Windows 11 build 26100 PDB path; pool objects may be freed or stale.",
            "A pool candidate is not proof that the driver is currently loaded; compare DriverStart with the linked kernel-module list when live membership matters.",
            "XP flat VMware page-frame reads are a disclosed hypothesis when no snapshot map exists; physical addresses remain unknown in that case.",
        ],
    })
}

fn scan_windows_driver_objects_pdb(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    max_results: usize,
) -> Result<WindowsDriverObjectResult> {
    let max_results = max_results.clamp(1, MAX_DRIVER_OBJECTS);
    let Some(system_dtb) = processes
        .processes
        .iter()
        .find(|process| process.pid == 4)
        .map(|process| process.directory_table_base)
        .filter(|dtb| *dtb != 0)
    else {
        return Ok(incomplete_result(
            image,
            Some(PDB_AMD64),
            max_results,
            "System process page-table root is unavailable for PDB-derived driver-object names.",
        ));
    };
    let Some(pdb_path) = processes.symbol_source.as_ref().map(PathBuf::from) else {
        return Ok(incomplete_result(
            image,
            Some(PDB_AMD64),
            max_results,
            "The matching kernel PDB is unavailable for PDB-derived driver-object layouts.",
        ));
    };
    let types = read_windows_pdb_type_layouts(
        &pdb_path,
        &[
            "_POOL_HEADER",
            "_OBJECT_HEADER",
            "_OBJECT_HEADER_CREATOR_INFO",
            "_OBJECT_HEADER_NAME_INFO",
            "_OBJECT_HEADER_HANDLE_INFO",
            "_OBJECT_HEADER_QUOTA_INFO",
            "_OBJECT_HEADER_PROCESS_INFO",
            "_OBJECT_HEADER_AUDIT_INFO",
            "_OBJECT_HEADER_EXTENDED_INFO",
            "_OBJECT_HEADER_HANDLE_REVOCATION_INFO",
            "_OBJECT_HEADER_PADDING_INFO",
            "_DRIVER_OBJECT",
            "_DRIVER_EXTENSION",
        ],
    )?;
    let Some(pool) = types.get("_POOL_HEADER") else {
        return Ok(incomplete_result(
            image,
            Some(PDB_AMD64),
            max_results,
            "The PDB has no complete _POOL_HEADER layout.",
        ));
    };
    let Some(header) = types.get("_OBJECT_HEADER") else {
        return Ok(incomplete_result(
            image,
            Some(PDB_AMD64),
            max_results,
            "The PDB has no complete _OBJECT_HEADER layout.",
        ));
    };
    let Some(driver_type) = types.get("_DRIVER_OBJECT") else {
        return Ok(incomplete_result(
            image,
            Some(PDB_AMD64),
            max_results,
            "The PDB has no complete _DRIVER_OBJECT layout.",
        ));
    };
    let Some(extension_type) = types.get("_DRIVER_EXTENSION") else {
        return Ok(incomplete_result(
            image,
            Some(PDB_AMD64),
            max_results,
            "The PDB has no complete _DRIVER_EXTENSION layout.",
        ));
    };
    let member = |layout: &crate::windows_symbols::WindowsPdbNamedTypeLayout, name: &str| {
        layout
            .members
            .get(name)
            .copied()
            .and_then(|value| usize::try_from(value).ok())
    };
    let (
        Some(pool_header_size),
        Some(pool_tag_offset),
        Some(body_offset),
        Some(pointer_count_offset),
        Some(info_mask_offset),
    ) = (
        usize::try_from(pool.size).ok(),
        member(pool, "PoolTag"),
        member(header, "Body"),
        member(header, "PointerCount"),
        member(header, "InfoMask"),
    )
    else {
        return Ok(incomplete_result(
            image,
            Some(PDB_AMD64),
            max_results,
            "Required pool/object header fields are missing from the PDB.",
        ));
    };
    let (
        Some(driver_object_size),
        Some(driver_type_offset),
        Some(driver_object_size_offset),
        Some(driver_size_field_offset),
        Some(driver_start_offset),
        Some(driver_name_offset),
        Some(extension_offset),
    ) = (
        usize::try_from(driver_type.size).ok(),
        member(driver_type, "Type"),
        member(driver_type, "Size"),
        member(driver_type, "DriverSize"),
        member(driver_type, "DriverStart"),
        member(driver_type, "DriverName"),
        member(driver_type, "DriverExtension"),
    )
    else {
        return Ok(incomplete_result(
            image,
            Some(PDB_AMD64),
            max_results,
            "Required _DRIVER_OBJECT fields are missing from the PDB.",
        ));
    };
    let Some(service_key_offset) = member(extension_type, "ServiceKeyName") else {
        return Ok(incomplete_result(
            image,
            Some(PDB_AMD64),
            max_results,
            "The PDB _DRIVER_EXTENSION.ServiceKeyName field is unavailable.",
        ));
    };
    let pool_index_bits = pool.bitfields.get("PoolIndex").copied();
    let block_size_bits = pool.bitfields.get("BlockSize").copied();
    let pool_type_bits = pool.bitfields.get("PoolType").copied();
    let (Some(pool_index_bits), Some(block_size_bits), Some(pool_type_bits)) =
        (pool_index_bits, block_size_bits, pool_type_bits)
    else {
        return Ok(incomplete_result(
            image,
            Some(PDB_AMD64),
            max_results,
            "The PDB _POOL_HEADER bitfields are incomplete.",
        ));
    };
    if pool_header_size != 0x10
        || pool_tag_offset != 4
        || body_offset != 0x30
        || driver_object_size > 0x1000
    {
        return Ok(incomplete_result(
            image,
            Some(PDB_AMD64),
            max_results,
            "PDB structure sizes do not match the validated AMD64 pool-object path.",
        ));
    }

    let optional_names = [
        "_OBJECT_HEADER_CREATOR_INFO",
        "_OBJECT_HEADER_NAME_INFO",
        "_OBJECT_HEADER_HANDLE_INFO",
        "_OBJECT_HEADER_QUOTA_INFO",
        "_OBJECT_HEADER_PROCESS_INFO",
        "_OBJECT_HEADER_AUDIT_INFO",
        "_OBJECT_HEADER_EXTENDED_INFO",
        "_OBJECT_HEADER_HANDLE_REVOCATION_INFO",
        "_OBJECT_HEADER_PADDING_INFO",
    ];
    let optional_layouts = optional_names
        .iter()
        .filter_map(|name| types.get(*name).map(|layout| (*name, layout.size as usize)))
        .collect::<Vec<_>>();
    let optional_sizes = optional_layouts
        .iter()
        .map(|(_, size)| *size)
        .collect::<Vec<_>>();
    let optional_header_limit = optional_sizes.iter().sum::<usize>();
    let name_info_index = optional_layouts
        .iter()
        .position(|(name, _)| *name == "_OBJECT_HEADER_NAME_INFO");
    let Some(name_info_size) = name_info_index.map(|index| optional_sizes[index]) else {
        return Ok(incomplete_result(
            image,
            Some(PDB_AMD64),
            max_results,
            "The PDB _OBJECT_HEADER_NAME_INFO layout is unavailable.",
        ));
    };
    let name_info_name_offset = types
        .get("_OBJECT_HEADER_NAME_INFO")
        .and_then(|layout| layout.members.get("Name"))
        .and_then(|value| usize::try_from(*value).ok())
        .unwrap_or(8);

    let mut scanned_pool_tags = 0usize;
    let mut pool_candidates = 0usize;
    let mut rejected_candidates = 0usize;
    let mut drivers = Vec::new();
    let mut seen = HashSet::new();
    let mut scan_truncated = false;
    image.scan_image_chunks_while(0x2000, |physical_start, file_start, owned_len, bytes| {
        for tag in [b"Driv".as_slice(), DRIVER_POOL_TAG.as_slice()] {
            for tag_offset in memmem::find_iter(bytes, tag) {
                if tag_offset >= owned_len || tag_offset < pool_tag_offset {
                    continue;
                }
                scanned_pool_tags = scanned_pool_tags.saturating_add(1);
                let pool_header_offset = tag_offset - pool_tag_offset;
                let Some(pool_header) =
                    bytes.get(pool_header_offset..pool_header_offset + pool_header_size)
                else {
                    rejected_candidates = rejected_candidates.saturating_add(1);
                    continue;
                };
                let pool_index =
                    read_pdb_bitfield(pool_header, pool_index_bits).unwrap_or(u64::MAX) as u8;
                let block_size =
                    read_pdb_bitfield(pool_header, block_size_bits).unwrap_or(0) as usize;
                let pool_type =
                    read_pdb_bitfield(pool_header, pool_type_bits).unwrap_or(u64::MAX) as u8;
                let allocation_size = block_size.saturating_mul(16);
                if block_size == 0
                    || allocation_size < 248
                    || (pool_type != 0 && !pool_type.is_multiple_of(2))
                {
                    rejected_candidates = rejected_candidates.saturating_add(1);
                    continue;
                }
                pool_candidates = pool_candidates.saturating_add(1);
                let search_limit =
                    optional_header_limit.min(allocation_size.saturating_sub(pool_header_size));
                let mut accepted = None;
                for object_header_delta in (0..search_limit).step_by(16) {
                    let object_header_offset =
                        pool_header_offset + pool_header_size + object_header_delta;
                    let Some(pointer_count) =
                        read_u64(bytes, object_header_offset + pointer_count_offset)
                            .map(|value| value as i64)
                    else {
                        continue;
                    };
                    if !(0..0x0100_0000).contains(&pointer_count) {
                        continue;
                    }
                    let Some(info_mask) =
                        bytes.get(object_header_offset + info_mask_offset).copied()
                    else {
                        continue;
                    };
                    let optional_length = optional_sizes
                        .iter()
                        .enumerate()
                        .filter(|(bit, _)| info_mask & (1 << bit) != 0)
                        .map(|(_, size)| *size)
                        .sum::<usize>();
                    if optional_length > object_header_delta {
                        continue;
                    }
                    let object_offset = object_header_offset + body_offset;
                    let Some(object) = bytes.get(object_offset..object_offset + driver_object_size)
                    else {
                        continue;
                    };
                    if read_u16(object, driver_type_offset) != Some(4)
                        || usize::from(read_u16(object, driver_object_size_offset).unwrap_or(0))
                            < driver_object_size
                    {
                        continue;
                    }
                    let driver_start = read_u64(object, driver_start_offset).unwrap_or(0);
                    if driver_start != 0 && driver_start < 0xffff_8000_0000_0000 {
                        continue;
                    }
                    let driver_name = object
                        .get(driver_name_offset..driver_name_offset + 16)
                        .and_then(|descriptor| {
                            read_unicode_descriptor(image, system_dtb, descriptor, 8, PDB_AMD64)
                        });
                    let extension = read_u64(object, extension_offset).unwrap_or(0);
                    let service_key_name = if extension >= 0xffff_8000_0000_0000 {
                        read_virtual(
                            image,
                            system_dtb,
                            extension + service_key_offset as u64,
                            16,
                            PDB_AMD64,
                        )
                        .ok()
                        .and_then(|descriptor| {
                            read_unicode_descriptor(image, system_dtb, &descriptor, 8, PDB_AMD64)
                        })
                    } else {
                        None
                    };
                    let object_name = if let Some(name_bit) = name_info_index {
                        let mask = 1u8 << name_bit;
                        if info_mask & mask != 0 {
                            let creator_size = optional_layouts
                                .iter()
                                .position(|(name, _)| *name == "_OBJECT_HEADER_CREATOR_INFO")
                                .filter(|bit| info_mask & (1u8 << bit) != 0)
                                .map(|bit| optional_sizes[bit])
                                .unwrap_or(0);
                            let name_header_offset =
                                object_header_offset.checked_sub(name_info_size + creator_size);
                            name_header_offset
                                .and_then(|offset| offset.checked_add(name_info_name_offset))
                                .and_then(|offset| bytes.get(offset..offset + 16))
                                .and_then(|descriptor| {
                                    read_unicode_descriptor(
                                        image, system_dtb, descriptor, 8, PDB_AMD64,
                                    )
                                })
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    if driver_name.is_none() && service_key_name.is_none() && object_name.is_none()
                    {
                        continue;
                    }
                    let object_file_offset = file_start + object_offset as u64;
                    if !seen.insert(object_file_offset) {
                        continue;
                    }
                    if drivers.len() >= MAX_DRIVER_OBJECTS {
                        scan_truncated = true;
                        return Ok(false);
                    }
                    let candidate = WindowsDriverObjectCandidate {
                        file_offset: object_file_offset,
                        physical_address: physical_start.map(|start| start + object_offset as u64),
                        pool_header_physical_address: physical_start
                            .map(|start| start + pool_header_offset as u64),
                        kernel_virtual_address: None,
                        pool_header_file_offset: file_start + pool_header_offset as u64,
                        pool_index,
                        pool_type,
                        pool_block_size: block_size as u16,
                        pointer_count,
                        handle_count: read_u64(bytes, object_header_offset + 8).unwrap_or(0) as i64,
                        driver_start,
                        driver_size: read_u32(object, driver_size_field_offset).unwrap_or(0),
                        service_key_name,
                        object_name,
                        driver_name,
                        metadata_status: if driver_start != 0
                            && read_u32(object, driver_size_field_offset)
                                .is_some_and(|size| size > 0 && size <= MAX_DRIVER_SIZE)
                        {
                            "complete"
                        } else {
                            "partial"
                        },
                    };
                    accepted = Some(candidate);
                    break;
                }
                if let Some(candidate) = accepted {
                    drivers.push(candidate);
                } else {
                    rejected_candidates = rejected_candidates.saturating_add(1);
                }
            }
        }
        Ok(true)
    })?;

    let physical_pages = drivers
        .iter()
        .flat_map(|driver| {
            [driver.physical_address, driver.pool_header_physical_address]
                .into_iter()
                .flatten()
                .map(|address| address & !0xfff)
        })
        .collect::<Vec<_>>();
    let mappings = map_kernel_physical_pages_x86_64(image, system_dtb, &physical_pages).ok();
    drivers.retain_mut(|driver| {
        let (Some(body), Some(pool_header)) =
            (driver.physical_address, driver.pool_header_physical_address)
        else {
            return false;
        };
        let Some(body_aliases) = mappings.as_ref().and_then(|map| map.get(&(body & !0xfff))) else {
            return false;
        };
        let Some(header_aliases) = mappings
            .as_ref()
            .and_then(|map| map.get(&(pool_header & !0xfff)))
        else {
            return false;
        };
        let expected_delta = body.checked_sub(pool_header);
        let mut candidates = body_aliases
            .iter()
            .flat_map(|body_alias| {
                header_aliases.iter().filter_map(move |header_alias| {
                    let body_virtual = body_alias + (body & 0xfff);
                    let header_virtual = header_alias + (pool_header & 0xfff);
                    (body_virtual.checked_sub(header_virtual) == expected_delta)
                        .then_some(body_virtual)
                })
            })
            .collect::<Vec<_>>();
        candidates.sort_unstable_by_key(|address| {
            (
                (*address & 0xffff_f000_0000_0000) != 0xffff_e000_0000_0000,
                *address,
            )
        });
        driver.kernel_virtual_address = candidates.first().copied();
        driver.kernel_virtual_address.is_some()
    });
    drivers.sort_unstable_by_key(|driver| driver.file_offset);
    let truncated = scan_truncated || drivers.len() > max_results;
    drivers.truncate(max_results);
    let status = if truncated {
        "incomplete"
    } else if drivers.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    let recovered = drivers.len();
    Ok(WindowsDriverObjectResult {
        extractor: "windows_driver_objects",
        status,
        selected_layout: Some(PDB_AMD64),
        page_frame_source: image.page_frame_source(),
        drivers,
        scanned_pool_tags,
        pool_candidates,
        rejected_candidates,
        result_limit: max_results,
        truncated,
        completed_checks: vec![
            format!(
                "scanned modern Driv/legacy Dri\\xf6 pools using PDB bitfield layouts; tags={scanned_pool_tags}, eligible allocations={pool_candidates}"
            ),
            format!(
                "validated PDB-described _OBJECT_HEADER and _DRIVER_OBJECT types, names, service keys and kernel mappings; drivers recovered={recovered}"
            ),
        ],
        limitations: vec![
            "PDB-derived driver-object pool records can be stale or freed and do not establish that a driver is currently loaded.",
            "Compare DriverStart with the PDB-derived linked kernel-module list when current loaded-driver membership matters.",
        ],
    })
}

fn parse_pool_header(bytes: &[u8], layout_name: &str) -> (u8, u16, u8) {
    if layout_name == WINDOWS_7_X64 {
        let word = read_u32(bytes, 0).unwrap_or(0);
        (
            ((word >> 8) & 0xff) as u8,
            ((word >> 16) & 0xff) as u16,
            (word >> 24) as u8,
        )
    } else {
        let first = read_u16(bytes, 0).unwrap_or(0);
        let second = read_u16(bytes, 2).unwrap_or(0);
        ((first >> 9) as u8, second & 0x1ff, (second >> 9) as u8)
    }
}

fn validate_object_header(
    image: &MemoryImage,
    dtb: u64,
    header: &[u8],
    layout_name: &str,
    paging_mode: Option<WindowsX86PagingMode>,
) -> bool {
    if layout_name == WINDOWS_7_X64 {
        let pointer_count = read_u64(header, 0).unwrap_or(u64::MAX);
        pointer_count <= 0x0100_0000 && header.get(0x18) == Some(&26)
    } else {
        let pointer_count = read_u32(header, 0).unwrap_or(u32::MAX) as i32;
        let type_object = u64::from(read_u32(header, 8).unwrap_or(0));
        (0..=0x0100_0000).contains(&pointer_count)
            && is_kernel_pointer_for(type_object, WINDOWS_XP_SP3_X86)
            && read_xp_type_name_with_mode(image, dtb, type_object, paging_mode).as_deref()
                == Some("Driver")
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_driver_candidate(
    image: &MemoryImage,
    dtb: u64,
    object: &[u8],
    object_header: &[u8],
    object_header_file_offset: u64,
    object_file_offset: u64,
    pool_header_file_offset: u64,
    physical_address: Option<u64>,
    pool_index: u8,
    pool_type: u8,
    pool_block_size: u16,
    layout_name: &str,
    layout: DriverLayout,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Option<WindowsDriverObjectCandidate> {
    if read_u16(object, 0)? != 4 || usize::from(read_u16(object, 2)?) < layout.driver_object_size {
        return None;
    }
    let read_pointer = |bytes: &[u8], offset: usize| -> Option<u64> {
        match layout.pointer_width {
            4 => read_u32(bytes, offset).map(u64::from),
            8 => read_u64(bytes, offset),
            _ => None,
        }
    };
    let driver_start = read_pointer(object, layout.driver_start_offset)?;
    let driver_size = read_u32(object, layout.driver_size_offset)?;
    let driver_name = read_struct_unicode(
        image,
        dtb,
        object,
        layout.driver_name_offset,
        layout.pointer_width,
        layout_name,
        paging_mode,
    );
    let extension = read_pointer(object, layout.driver_extension_offset).unwrap_or(0);
    let service_key_name = if is_kernel_pointer_for(extension, layout_name) {
        read_kernel_unicode(
            image,
            dtb,
            extension + layout.service_key_offset as u64,
            layout.pointer_width,
            layout_name,
            paging_mode,
        )
    } else {
        None
    };
    let object_name = read_object_name(
        image,
        dtb,
        object_header,
        object_header_file_offset,
        layout_name,
        paging_mode,
    );
    let metadata_status = if driver_start != 0 && driver_size > 0 && driver_size <= MAX_DRIVER_SIZE
    {
        "complete"
    } else {
        "partial"
    };
    let physical_address =
        physical_address.filter(|address| image.physical_to_file_offset(*address).is_some());
    Some(WindowsDriverObjectCandidate {
        file_offset: object_file_offset,
        physical_address,
        pool_header_physical_address: None,
        kernel_virtual_address: None,
        pool_header_file_offset,
        pool_index,
        pool_type,
        pool_block_size,
        pointer_count: if layout_name == WINDOWS_7_X64 {
            read_u64(object_header, 0)? as i64
        } else {
            read_u32(object_header, 0)? as i32 as i64
        },
        handle_count: if layout_name == WINDOWS_7_X64 {
            read_u64(object_header, 8)? as i64
        } else {
            read_u32(object_header, 4)? as i32 as i64
        },
        driver_start,
        driver_size,
        service_key_name,
        object_name,
        driver_name,
        metadata_status,
    })
}

fn read_object_name(
    image: &MemoryImage,
    dtb: u64,
    object_header: &[u8],
    object_header_file_offset: u64,
    layout_name: &str,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Option<String> {
    if layout_name == WINDOWS_7_X64 {
        let info_mask = *object_header.get(0x1a)?;
        if info_mask & 0x02 == 0 {
            return None;
        }
        let mut optional_header_size = 0x20usize;
        if info_mask & 0x01 != 0 {
            optional_header_size += 0x20;
        }
        let name_info_offset =
            object_header_file_offset.checked_sub(optional_header_size as u64)?;
        let descriptor_offset = usize::try_from(name_info_offset.checked_add(8)?).ok()?;
        let descriptor = image
            .bytes()
            .get(descriptor_offset..descriptor_offset.checked_add(16)?)?;
        read_unicode_descriptor_with_mode(image, dtb, descriptor, 8, WINDOWS_7_X64, paging_mode)
    } else {
        let name_info_offset = usize::from(*object_header.get(0x0c)?);
        if name_info_offset < 0x10 {
            return None;
        }
        let name_info = object_header_file_offset.checked_sub(name_info_offset as u64)?;
        let descriptor_offset = usize::try_from(name_info.checked_add(4)?).ok()?;
        let descriptor = image
            .bytes()
            .get(descriptor_offset..descriptor_offset.checked_add(8)?)?;
        read_unicode_descriptor_with_mode(
            image,
            dtb,
            descriptor,
            4,
            WINDOWS_XP_SP3_X86,
            paging_mode,
        )
    }
}

fn read_struct_unicode(
    image: &MemoryImage,
    dtb: u64,
    bytes: &[u8],
    offset: usize,
    pointer_width: usize,
    layout_name: &str,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Option<String> {
    let descriptor_size = if pointer_width == 8 { 16 } else { 8 };
    let descriptor = bytes.get(offset..offset.checked_add(descriptor_size)?)?;
    read_unicode_descriptor_with_mode(
        image,
        dtb,
        descriptor,
        pointer_width,
        layout_name,
        paging_mode,
    )
}

fn read_kernel_unicode(
    image: &MemoryImage,
    dtb: u64,
    address: u64,
    pointer_width: usize,
    layout_name: &str,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Option<String> {
    let descriptor_size = if pointer_width == 8 { 16 } else { 8 };
    let descriptor = read_virtual_with_mode(
        image,
        dtb,
        address,
        descriptor_size,
        layout_name,
        paging_mode,
    )
    .ok()?;
    read_unicode_descriptor_with_mode(
        image,
        dtb,
        &descriptor,
        pointer_width,
        layout_name,
        paging_mode,
    )
}

fn read_unicode_descriptor(
    image: &MemoryImage,
    dtb: u64,
    descriptor: &[u8],
    pointer_width: usize,
    layout_name: &str,
) -> Option<String> {
    read_unicode_descriptor_with_mode(image, dtb, descriptor, pointer_width, layout_name, None)
}

fn read_unicode_descriptor_with_mode(
    image: &MemoryImage,
    dtb: u64,
    descriptor: &[u8],
    pointer_width: usize,
    layout_name: &str,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Option<String> {
    let length = read_u16(descriptor, 0)? as usize;
    let maximum_length = read_u16(descriptor, 2)? as usize;
    let buffer = if pointer_width == 8 {
        read_u64(descriptor, 8)?
    } else {
        u64::from(read_u32(descriptor, 4)?)
    };
    if length == 0
        || !length.is_multiple_of(2)
        || length > maximum_length
        || length > MAX_NAME_BYTES
        || !is_kernel_pointer_for(buffer, layout_name)
    {
        return None;
    }
    let data = read_virtual_with_mode(image, dtb, buffer, length, layout_name, paging_mode).ok()?;
    Some(String::from_utf16_lossy(
        &data
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect::<Vec<_>>(),
    ))
}

fn read_xp_type_name_with_mode(
    image: &MemoryImage,
    dtb: u64,
    type_object: u64,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Option<String> {
    let descriptor = read_virtual_with_mode(
        image,
        dtb,
        type_object.checked_add(0x40)?,
        8,
        WINDOWS_XP_SP3_X86,
        paging_mode,
    )
    .ok()?;
    read_unicode_descriptor_with_mode(image, dtb, &descriptor, 4, WINDOWS_XP_SP3_X86, paging_mode)
}

fn read_virtual(
    image: &MemoryImage,
    dtb: u64,
    address: u64,
    length: usize,
    layout_name: &str,
) -> Result<Vec<u8>> {
    read_virtual_with_mode(image, dtb, address, length, layout_name, None)
}

fn read_virtual_with_mode(
    image: &MemoryImage,
    dtb: u64,
    address: u64,
    length: usize,
    layout_name: &str,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<Vec<u8>> {
    if layout_name == WINDOWS_XP_SP3_X86 {
        match paging_mode {
            Some(mode) => read_xp_range(image, dtb, mode, address, length),
            None => anyhow::bail!("XP paging mode was not validated"),
        }
    } else {
        read_virtual_range_windows_x86_64(image, dtb, address, length)
    }
}

fn is_kernel_pointer_for(pointer: u64, layout_name: &str) -> bool {
    if layout_name == WINDOWS_XP_SP3_X86 {
        (0x8000_0000..=u32::MAX as u64).contains(&pointer)
    } else {
        (0xffff_8000_0000_0000..=u64::MAX).contains(&pointer)
    }
}

fn incomplete_result(
    image: &MemoryImage,
    selected_layout: Option<&'static str>,
    result_limit: usize,
    diagnostic: &str,
) -> WindowsDriverObjectResult {
    WindowsDriverObjectResult {
        extractor: "windows_driver_objects",
        status: "incomplete",
        selected_layout,
        page_frame_source: image.page_frame_source(),
        drivers: Vec::new(),
        scanned_pool_tags: 0,
        pool_candidates: 0,
        rejected_candidates: 0,
        result_limit,
        truncated: false,
        completed_checks: vec![diagnostic.to_string()],
        limitations: vec![
            "Driver-object pool scanning supports Windows 7 SP1 x64, XP SP3 x86, and validated PDB-derived Windows 10 build 19041 and Windows 11 build 26100 paths.",
            "Pool candidates may be freed or stale and do not prove that a driver is currently loaded.",
            "XP flat VMware page-frame reads are a disclosed hypothesis when no snapshot sidecar exists.",
        ],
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
