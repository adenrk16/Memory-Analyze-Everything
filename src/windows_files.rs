use anyhow::Result;
use memchr::memmem;
use serde::Serialize;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

use crate::image::MemoryImage;
use crate::windows_processes::{
    WindowsProcessResult, scan_windows_processes, scan_windows_processes_with_pdb,
};
use crate::windows_symbols::read_windows_pdb_type_layouts;
use crate::windows_x86_paging::{WindowsX86PagingMode, detect_xp_paging_mode, read_xp_range};
use crate::x86_paging::{map_kernel_physical_pages_x86_64, read_virtual_range_windows_x86_64};

const WINDOWS_7_X64: &str = "Windows 6.1.7601 x64";
const WINDOWS_XP_SP3_X86: &str = "Windows XP SP3 x86";
const PDB_AMD64: &str = "PDB-derived AMD64 EPROCESS";
const FILE_POOL_TAG: &[u8; 4] = b"Fil\xe5";
const MAX_FILES: usize = 100_000;
const MAX_NAME_BYTES: usize = 4096;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct WindowsFileCandidate {
    /// Source-file offset of the FILE_OBJECT body, matching Volatility's Offset(P).
    pub file_offset: u64,
    pub physical_address: Option<u64>,
    pub pool_header_physical_address: Option<u64>,
    /// Kernel virtual address derived from the active System page tables.
    pub kernel_virtual_address: Option<u64>,
    pub pool_header_file_offset: u64,
    pub pool_index: u8,
    pub pool_type: u8,
    pub pool_block_size: u16,
    pub pointer_count: i64,
    pub handle_count: i64,
    pub access: String,
    pub file_name: Option<String>,
    pub relative_file_name: Option<String>,
    pub device_name: Option<String>,
    pub metadata_status: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsFileResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub page_frame_source: &'static str,
    pub files: Vec<WindowsFileCandidate>,
    pub scanned_pool_tags: usize,
    pub pool_candidates: usize,
    pub rejected_candidates: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Copy)]
struct FileLayout {
    pointer_width: usize,
    pool_header_size: usize,
    pool_alignment: usize,
    object_header_size: usize,
    object_body_offset: usize,
    file_object_size: usize,
    device_object_size: usize,
    file_name_offset: usize,
    device_object_offset: usize,
    access_offset: usize,
    minimum_pool_size: usize,
}

const WIN7_LAYOUT: FileLayout = FileLayout {
    pointer_width: 8,
    pool_header_size: 0x10,
    pool_alignment: 0x10,
    object_header_size: 0x30,
    object_body_offset: 0x30,
    file_object_size: 0xd8,
    device_object_size: 0x150,
    file_name_offset: 0x58,
    device_object_offset: 8,
    access_offset: 0x4a,
    minimum_pool_size: 0x98,
};

const XP_LAYOUT: FileLayout = FileLayout {
    pointer_width: 4,
    pool_header_size: 8,
    pool_alignment: 8,
    object_header_size: 0x18,
    object_body_offset: 0x18,
    file_object_size: 0x70,
    device_object_size: 0xb8,
    file_name_offset: 0x30,
    device_object_offset: 4,
    access_offset: 0x26,
    minimum_pool_size: 0x98,
};

pub fn scan_windows_files(image: &MemoryImage, max_results: usize) -> Result<WindowsFileResult> {
    scan_windows_files_with_pdb(image, max_results, None)
}

pub fn scan_windows_files_with_pdb(
    image: &MemoryImage,
    max_results: usize,
    pdb_path: Option<&Path>,
) -> Result<WindowsFileResult> {
    let processes = if let Some(path) = pdb_path {
        scan_windows_processes_with_pdb(image, 100_000, path)?
    } else {
        scan_windows_processes(image, 100_000)?
    };
    extract_windows_files(image, &processes, max_results)
}

pub fn extract_windows_files(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    max_results: usize,
) -> Result<WindowsFileResult> {
    let max_results = max_results.clamp(1, MAX_FILES);
    let (layout_name, layout) = match processes.selected_layout {
        Some(WINDOWS_7_X64) => (WINDOWS_7_X64, WIN7_LAYOUT),
        Some(WINDOWS_XP_SP3_X86) => (WINDOWS_XP_SP3_X86, XP_LAYOUT),
        Some(PDB_AMD64) => {
            return scan_windows_pdb_files(image, processes, max_results);
        }
        selected_layout => {
            return Ok(incomplete_result(
                image,
                selected_layout,
                max_results,
                "Windows FILE_OBJECT pool scanning supports Windows 7 SP1 x64, XP SP3 x86, and validated AMD64 PDB paths on Windows 10 builds 17134 and 19041 and Windows 11 build 26100.",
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
            "System process directory-table base is unavailable for FILE_OBJECT validation.",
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
    let mut files = Vec::new();
    let mut visited = HashSet::new();
    // Bottom-up carving places FILE_OBJECT at the end of its pool block. Keep
    // enough lookahead to cover the largest 9-bit Windows pool block size.
    image.scan_image_chunks_while(0x2000, |physical_start, file_start, owned_len, bytes| {
        for tag_offset in memmem::find_iter(bytes, FILE_POOL_TAG) {
            if tag_offset >= owned_len || tag_offset < 4 {
                continue;
            }
            scanned_pool_tags = scanned_pool_tags.saturating_add(1);
            let pool_header_offset = tag_offset - 4;
            let Some(header_end) = pool_header_offset.checked_add(layout.pool_header_size) else {
                rejected_candidates = rejected_candidates.saturating_add(1);
                continue;
            };
            let Some(header) = bytes.get(pool_header_offset..header_end) else {
                rejected_candidates = rejected_candidates.saturating_add(1);
                continue;
            };
            let (pool_index, block_size, pool_type) = parse_pool_header(header, layout_name);
            let allocation_size = usize::from(block_size).saturating_mul(layout.pool_alignment);
            if pool_index >= 5
                || block_size == 0
                || allocation_size < layout.minimum_pool_size
                || !pool_type_allowed(pool_type, layout_name)
            {
                rejected_candidates = rejected_candidates.saturating_add(1);
                continue;
            }
            pool_candidates = pool_candidates.saturating_add(1);
            let object_size = align_up(layout.file_object_size, layout.pool_alignment);
            let Some(object_offset) = pool_header_offset
                .checked_add(allocation_size)
                .and_then(|end| end.checked_sub(object_size))
            else {
                rejected_candidates = rejected_candidates.saturating_add(1);
                continue;
            };
            let Some(object_end) = object_offset.checked_add(layout.file_object_size) else {
                rejected_candidates = rejected_candidates.saturating_add(1);
                continue;
            };
            let Some(object) = bytes.get(object_offset..object_end) else {
                rejected_candidates = rejected_candidates.saturating_add(1);
                continue;
            };
            if read_u16(object, 0) != Some(5)
                || usize::from(read_u16(object, 2).unwrap_or(0)) < layout.file_object_size
            {
                rejected_candidates = rejected_candidates.saturating_add(1);
                continue;
            }
            let object_file_offset = file_start + object_offset as u64;
            if !visited.insert(object_file_offset) {
                continue;
            }
            if files.len() >= max_results {
                truncated = true;
                return Ok(false);
            }
            let object_header_file_offset =
                file_start + object_offset as u64 - layout.object_body_offset as u64;
            let Some(candidate) = parse_file_candidate(
                image,
                system_dtb,
                object,
                object_file_offset,
                file_start + pool_header_offset as u64,
                physical_start.map(|start| start + object_offset as u64),
                pool_index,
                pool_type,
                block_size,
                object_header_file_offset,
                layout_name,
                layout,
                paging_mode,
            ) else {
                rejected_candidates = rejected_candidates.saturating_add(1);
                continue;
            };
            files.push(candidate);
        }
        Ok(true)
    })?;
    files.sort_unstable_by_key(|file| file.file_offset);
    let status = if truncated {
        "incomplete"
    } else if files.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    let recovered = files.len();
    let paging_check = paging_mode.map(|mode| {
        format!(
            "validated XP paging mode: {}",
            if mode == WindowsX86PagingMode::Pae {
                "PAE"
            } else {
                "non-PAE"
            }
        )
    });
    let mut completed_checks = vec![
        format!("scanned mapped memory for the protected {FILE_POOL_TAG:?} FILE_OBJECT pool tag"),
        format!("validated pool bounds, object type and header using {layout_name}"),
        format!(
            "pool tags scanned={scanned_pool_tags}; eligible allocations={pool_candidates}; file objects recovered={recovered}"
        ),
    ];
    completed_checks.extend(paging_check);
    Ok(WindowsFileResult {
        extractor: "windows_files",
        status,
        selected_layout: Some(layout_name),
        page_frame_source: image.page_frame_source(),
        files,
        scanned_pool_tags,
        pool_candidates,
        rejected_candidates,
        result_limit: max_results,
        truncated,
        completed_checks,
        limitations: vec![
            "FILE_OBJECT pool scanning supports Windows 7 SP1 x64 and XP SP3 x86 only; pool objects may be stale or freed.",
            "A FILE_OBJECT candidate does not prove that its file is currently open or that cached file content is recoverable.",
            "Device-object names and file-name buffers are optional when their kernel virtual pages are unavailable.",
            "XP flat VMware page-frame reads are a disclosed hypothesis when no snapshot map exists; physical addresses remain unknown in that case.",
        ],
    })
}

fn scan_windows_pdb_files(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    max_results: usize,
) -> Result<WindowsFileResult> {
    let max_results = max_results.clamp(1, MAX_FILES);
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
            "System process directory-table base is unavailable for FILE_OBJECT validation.",
        ));
    };
    let Some(pdb_path) = processes.symbol_source.as_ref().map(PathBuf::from) else {
        return Ok(incomplete_result(
            image,
            Some(PDB_AMD64),
            max_results,
            "The matching kernel PDB is unavailable for FILE_OBJECT layouts.",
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
            "_FILE_OBJECT",
        ],
    )?;
    let Some(pool) = types.get("_POOL_HEADER") else {
        return Ok(incomplete_result(
            image,
            Some(PDB_AMD64),
            max_results,
            "The matching kernel PDB has no complete _POOL_HEADER layout.",
        ));
    };
    let Some(header) = types.get("_OBJECT_HEADER") else {
        return Ok(incomplete_result(
            image,
            Some(PDB_AMD64),
            max_results,
            "The matching kernel PDB has no complete _OBJECT_HEADER layout.",
        ));
    };
    let Some(file) = types.get("_FILE_OBJECT") else {
        return Ok(incomplete_result(
            image,
            Some(PDB_AMD64),
            max_results,
            "The matching kernel PDB has no complete _FILE_OBJECT layout.",
        ));
    };
    let member = |layout: &crate::windows_symbols::WindowsPdbNamedTypeLayout, name: &str| {
        layout
            .members
            .get(name)
            .copied()
            .and_then(|value| usize::try_from(value).ok())
    };
    let (Some(pool_header_size), Some(pool_tag_offset)) =
        (usize::try_from(pool.size).ok(), member(pool, "PoolTag"))
    else {
        return Ok(incomplete_result(
            image,
            Some(PDB_AMD64),
            max_results,
            "The PDB _POOL_HEADER fields are incomplete.",
        ));
    };
    let Some(pool_index_bits) = pool.bitfields.get("PoolIndex").copied() else {
        return Ok(incomplete_result(
            image,
            Some(PDB_AMD64),
            max_results,
            "The PDB _POOL_HEADER.PoolIndex bitfield is unavailable.",
        ));
    };
    let Some(block_size_bits) = pool.bitfields.get("BlockSize").copied() else {
        return Ok(incomplete_result(
            image,
            Some(PDB_AMD64),
            max_results,
            "The PDB _POOL_HEADER.BlockSize bitfield is unavailable.",
        ));
    };
    let Some(pool_type_bits) = pool.bitfields.get("PoolType").copied() else {
        return Ok(incomplete_result(
            image,
            Some(PDB_AMD64),
            max_results,
            "The PDB _POOL_HEADER.PoolType bitfield is unavailable.",
        ));
    };
    let (
        Some(object_header_size),
        Some(body_offset),
        Some(pointer_count_offset),
        Some(info_mask_offset),
    ) = (
        usize::try_from(header.size).ok(),
        member(header, "Body"),
        member(header, "PointerCount"),
        member(header, "InfoMask"),
    )
    else {
        return Ok(incomplete_result(
            image,
            Some(PDB_AMD64),
            max_results,
            "The PDB _OBJECT_HEADER fields are incomplete.",
        ));
    };
    let (Some(file_object_size), Some(type_offset), Some(size_offset), Some(file_name_offset)) = (
        usize::try_from(file.size).ok(),
        member(file, "Type"),
        member(file, "Size"),
        member(file, "FileName"),
    ) else {
        return Ok(incomplete_result(
            image,
            Some(PDB_AMD64),
            max_results,
            "The PDB _FILE_OBJECT fields are incomplete.",
        ));
    };
    if pool_header_size != 0x10
        || pool_tag_offset != 4
        || object_header_size > 0x100
        || file_object_size > 0x1000
    {
        return Ok(incomplete_result(
            image,
            Some(PDB_AMD64),
            max_results,
            "The PDB structure sizes do not match the validated AMD64 pool-scanner path.",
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
    let padding_available = optional_layouts
        .iter()
        .position(|(name, _)| *name == "_OBJECT_HEADER_PADDING_INFO");
    let optional_header_limit = optional_sizes.iter().sum::<usize>();
    if optional_header_limit == 0 || optional_header_limit > 0x400 {
        return Ok(incomplete_result(
            image,
            Some(PDB_AMD64),
            max_results,
            "The PDB optional object-header sizes are unavailable or outside safe bounds.",
        ));
    }

    let mut scanned_pool_tags = 0usize;
    let mut pool_candidates = 0usize;
    let mut rejected_candidates = 0usize;
    let mut object_headers_checked = 0usize;
    let mut file_objects_checked = 0usize;
    let mut name_buffers_checked = 0usize;
    let mut truncated = false;
    let mut files = Vec::new();
    let mut visited = HashSet::new();
    image.scan_image_chunks_while(0x2000, |physical_start, file_start, owned_len, bytes| {
        for tag in [b"File".as_slice(), FILE_POOL_TAG.as_slice()] {
            for tag_offset in memmem::find_iter(bytes, tag) {
                if tag_offset >= owned_len || tag_offset < 4 {
                    continue;
                }
                scanned_pool_tags = scanned_pool_tags.saturating_add(1);
                let pool_header_offset = tag_offset - 4;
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
                    || allocation_size < 150
                    || (pool_type != 0 && !pool_type.is_multiple_of(2))
                {
                    rejected_candidates = rejected_candidates.saturating_add(1);
                    continue;
                }
                pool_candidates = pool_candidates.saturating_add(1);
                let search_limit =
                    optional_header_limit.min(allocation_size.saturating_sub(pool_header_size));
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
                    object_headers_checked = object_headers_checked.saturating_add(1);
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
                    let mut padding_length = 0usize;
                    if let Some(padding_bit) = padding_available
                        && info_mask & (1 << padding_bit) != 0
                    {
                        let Some(padding_at) = object_header_offset.checked_sub(optional_length)
                        else {
                            continue;
                        };
                        let Some(total_padding) = read_u32(bytes, padding_at).map(|v| v as usize)
                        else {
                            continue;
                        };
                        padding_length = total_padding.saturating_sub(optional_sizes[padding_bit]);
                    }
                    if object_header_delta.saturating_sub(optional_length) >= padding_length
                        && padding_length > object_header_delta
                    {
                        continue;
                    }
                    let object_offset = object_header_offset + body_offset;
                    let Some(object) = bytes.get(object_offset..object_offset + file_object_size)
                    else {
                        continue;
                    };
                    if read_u16(object, type_offset) != Some(5)
                        || usize::from(read_u16(object, size_offset).unwrap_or(0))
                            < file_object_size
                    {
                        continue;
                    }
                    file_objects_checked = file_objects_checked.saturating_add(1);
                    let object_file_offset = file_start + object_offset as u64;
                    if !visited.insert(object_file_offset) {
                        continue;
                    }
                    if files.len() >= MAX_FILES {
                        truncated = true;
                        return Ok(false);
                    }
                    let Some(descriptor) = object.get(file_name_offset..file_name_offset + 16)
                    else {
                        continue;
                    };
                    name_buffers_checked = name_buffers_checked.saturating_add(1);
                    let file_name =
                        read_unicode_descriptor(image, system_dtb, descriptor, 8, PDB_AMD64);
                    if file_name.is_none() {
                        rejected_candidates = rejected_candidates.saturating_add(1);
                    }
                    let name_readable = file_name.is_some();
                    let access = access_string(object.get(0x4a..0x50).unwrap_or(&[]));
                    let relative_file_name = file_name.clone();
                    files.push(WindowsFileCandidate {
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
                        access,
                        file_name,
                        relative_file_name,
                        device_name: None,
                        metadata_status: if name_readable { "complete" } else { "partial" },
                    });
                    break;
                }
            }
        }
        Ok(true)
    })?;
    let physical_pages = files
        .iter()
        .flat_map(|file| {
            [file.physical_address, file.pool_header_physical_address]
                .into_iter()
                .flatten()
                .map(|address| address & !0xfff)
        })
        .collect::<Vec<_>>();
    let mappings = map_kernel_physical_pages_x86_64(image, system_dtb, &physical_pages).ok();
    files.retain_mut(|file| {
        let Some(physical) = file.physical_address else {
            return false;
        };
        let Some(pool_physical) = file.pool_header_physical_address else {
            return false;
        };
        let page = physical & !0xfff;
        let pool_page = pool_physical & !0xfff;
        let Some(aliases) = mappings.as_ref().and_then(|mapping| mapping.get(&page)) else {
            return false;
        };
        let Some(pool_aliases) = mappings
            .as_ref()
            .and_then(|mapping| mapping.get(&pool_page))
        else {
            return false;
        };
        let mut virtual_candidates = aliases
            .iter()
            .flat_map(|alias| {
                pool_aliases.iter().filter_map(move |pool_alias| {
                    let object_virtual = alias + (physical & 0xfff);
                    let pool_virtual = pool_alias + (pool_physical & 0xfff);
                    (object_virtual.checked_sub(pool_virtual)
                        == physical.checked_sub(pool_physical))
                    .then_some(object_virtual)
                })
            })
            .collect::<Vec<_>>();
        if virtual_candidates.is_empty() {
            return false;
        }
        virtual_candidates.sort_unstable_by_key(|address| {
            (
                (address & 0xffff_f000_0000_0000) != 0xffff_e000_0000_0000,
                *address,
            )
        });
        file.kernel_virtual_address = virtual_candidates.first().copied();
        true
    });
    if files.len() > max_results {
        files.truncate(max_results);
        truncated = true;
    }
    files.sort_unstable_by_key(|file| file.file_offset);
    let names_available = files.iter().filter(|file| file.file_name.is_some()).count();
    let partial_metadata = files.len().saturating_sub(names_available);
    let has_partial_files = files.iter().any(|file| file.metadata_status != "complete");
    let status = if truncated || has_partial_files {
        "incomplete"
    } else if files.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    let recovered = files.len();
    Ok(WindowsFileResult {
        extractor: "windows_files",
        status,
        selected_layout: Some(PDB_AMD64),
        page_frame_source: image.page_frame_source(),
        files,
        scanned_pool_tags,
        pool_candidates,
        rejected_candidates,
        result_limit: max_results,
        truncated,
        completed_checks: vec![
            format!(
                "scanned mapped memory for PDB-described File and Fil\\xe5 pool tags; pool header size={pool_header_size}, FILE_OBJECT size={file_object_size}"
            ),
            format!(
                "validated PDB-described object-header bounds and FILE_OBJECT type/size; filename buffers checked={name_buffers_checked}, names available={names_available}, partial names={partial_metadata}, tags={scanned_pool_tags}, eligible allocations={pool_candidates}, object headers={object_headers_checked}, FILE_OBJECTs={file_objects_checked}, accepted={recovered}"
            ),
        ],
        limitations: vec![
            "PDB-derived AMD64 FILE_OBJECT carving is validated on Windows 10 builds 17134 and 19041 and Windows 11 build 26100; pool candidates can be stale or freed.",
            "The FILE_OBJECT body source offset is reported; it does not prove current file activity or recover cached file contents.",
            "File-name buffers are read through the System page tables; validated FILE_OBJECTs remain as partial rows when names are malformed or unreadable, and device names are not reconstructed on this build.",
        ],
    })
}

#[allow(clippy::too_many_arguments)]
fn parse_file_candidate(
    image: &MemoryImage,
    dtb: u64,
    object: &[u8],
    object_file_offset: u64,
    pool_header_file_offset: u64,
    physical_address: Option<u64>,
    pool_index: u8,
    pool_type: u8,
    pool_block_size: u16,
    object_header_file_offset: u64,
    layout_name: &str,
    layout: FileLayout,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Option<WindowsFileCandidate> {
    let pointer_count = if layout.pointer_width == 8 {
        read_u64(
            image.bytes(),
            usize::try_from(object_header_file_offset).ok()?,
        )? as i64
    } else {
        read_u32(
            image.bytes(),
            usize::try_from(object_header_file_offset).ok()?,
        )? as i32 as i64
    };
    if !(0..=0x0100_0000).contains(&pointer_count) {
        return None;
    }
    let handle_count = if layout.pointer_width == 8 {
        read_u64(
            image.bytes(),
            usize::try_from(object_header_file_offset.checked_add(8)?).ok()?,
        )? as i64
    } else {
        read_u32(
            image.bytes(),
            usize::try_from(object_header_file_offset.checked_add(4)?).ok()?,
        )? as i32 as i64
    };
    let type_valid = if layout_name == WINDOWS_7_X64 {
        let header = image
            .bytes()
            .get(usize::try_from(object_header_file_offset).ok()?..)?;
        header.get(0x18) == Some(&28)
    } else {
        let type_object = u64::from(read_u32(
            image.bytes(),
            usize::try_from(object_header_file_offset.checked_add(8)?).ok()?,
        )?);
        read_xp_type_name_with_mode(image, dtb, type_object, paging_mode).as_deref() == Some("File")
    };
    if !type_valid {
        return None;
    }
    let descriptor_size = if layout.pointer_width == 8 { 16 } else { 8 };
    let descriptor = object
        .get(layout.file_name_offset..layout.file_name_offset.checked_add(descriptor_size)?)?;
    let relative_file_name = read_unicode_descriptor_with_mode(
        image,
        dtb,
        descriptor,
        layout.pointer_width,
        layout_name,
        paging_mode,
    );
    let relative_file_name = relative_file_name.filter(|name| !name.is_empty())?;
    let access_bytes = object.get(layout.access_offset..layout.access_offset + 6)?;
    let access = access_string(access_bytes);
    let device_pointer = if layout.pointer_width == 8 {
        read_u64(object, layout.device_object_offset)?
    } else {
        u64::from(read_u32(object, layout.device_object_offset)?)
    };
    let device_name = if is_kernel_pointer_for(device_pointer, layout_name) {
        read_device_object_name(image, dtb, device_pointer, layout_name, layout, paging_mode)
    } else {
        None
    };
    let file_name = Some(match &device_name {
        Some(device) => format!("\\Device\\{device}{relative_file_name}"),
        None => relative_file_name.clone(),
    });
    Some(WindowsFileCandidate {
        file_offset: object_file_offset,
        physical_address: physical_address
            .filter(|address| image.physical_to_file_offset(*address).is_some()),
        pool_header_physical_address: None,
        kernel_virtual_address: None,
        pool_header_file_offset,
        pool_index,
        pool_type,
        pool_block_size,
        pointer_count,
        handle_count,
        access,
        file_name,
        relative_file_name: Some(relative_file_name),
        device_name,
        metadata_status: "complete",
    })
}

/// Resolve a process handle's FILE_OBJECT body to its stored file name.
pub(crate) fn read_file_object_name(
    image: &MemoryImage,
    dtb: u64,
    file_object: u64,
    layout_name: &str,
) -> Option<String> {
    read_file_object_name_with_paging_mode(image, dtb, file_object, layout_name, None)
}

pub(crate) fn read_file_object_name_with_paging_mode(
    image: &MemoryImage,
    dtb: u64,
    file_object: u64,
    layout_name: &str,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Option<String> {
    let layout = match layout_name {
        WINDOWS_7_X64 => WIN7_LAYOUT,
        WINDOWS_XP_SP3_X86 => XP_LAYOUT,
        _ => return None,
    };
    let object = read_virtual_with_mode(
        image,
        dtb,
        file_object,
        layout.file_object_size,
        layout_name,
        paging_mode,
    )
    .ok()?;
    if read_u16(&object, 0) != Some(5)
        || usize::from(read_u16(&object, 2)?) < layout.file_object_size
    {
        return None;
    }
    let descriptor_size = if layout.pointer_width == 8 { 16 } else { 8 };
    let descriptor =
        object.get(layout.file_name_offset..layout.file_name_offset + descriptor_size)?;
    let relative_name = read_unicode_descriptor_with_mode(
        image,
        dtb,
        descriptor,
        layout.pointer_width,
        layout_name,
        paging_mode,
    )?;
    if relative_name.is_empty() {
        return None;
    }
    let device_pointer = if layout.pointer_width == 8 {
        read_u64(&object, layout.device_object_offset)?
    } else {
        u64::from(read_u32(&object, layout.device_object_offset)?)
    };
    let device_name = if is_kernel_pointer_for(device_pointer, layout_name) {
        read_device_object_name(image, dtb, device_pointer, layout_name, layout, paging_mode)
    } else {
        None
    };
    Some(match device_name {
        Some(device) => format!("\\Device\\{device}{relative_name}"),
        None => relative_name,
    })
}

fn read_device_object_name(
    image: &MemoryImage,
    dtb: u64,
    device_object: u64,
    layout_name: &str,
    layout: FileLayout,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Option<String> {
    let type_size =
        read_virtual_with_mode(image, dtb, device_object, 4, layout_name, paging_mode).ok()?;
    if read_u16(&type_size, 0) != Some(3)
        || usize::from(read_u16(&type_size, 2).unwrap_or(0)) < layout.device_object_size
    {
        return None;
    }
    let header_address = device_object.checked_sub(layout.object_body_offset as u64)?;
    let header = read_virtual_with_mode(
        image,
        dtb,
        header_address,
        layout.object_header_size,
        layout_name,
        paging_mode,
    )
    .ok()?;
    read_object_name(
        image,
        dtb,
        &header,
        header_address,
        layout_name,
        paging_mode,
    )
}

fn read_object_name(
    image: &MemoryImage,
    dtb: u64,
    header: &[u8],
    header_address: u64,
    layout_name: &str,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Option<String> {
    if layout_name == WINDOWS_7_X64 {
        let mask = *header.get(0x1a)?;
        if mask & 2 == 0 {
            return None;
        }
        let optional_size = 0x20 + if mask & 1 != 0 { 0x20 } else { 0 };
        let descriptor_address = header_address.checked_sub(optional_size)?.checked_add(8)?;
        let descriptor =
            read_virtual_with_mode(image, dtb, descriptor_address, 16, layout_name, paging_mode)
                .ok()?;
        read_unicode_descriptor_with_mode(image, dtb, &descriptor, 8, layout_name, paging_mode)
    } else {
        let name_offset = u64::from(*header.get(0x0c)?);
        if name_offset < 0x10 {
            return None;
        }
        let descriptor_address = header_address.checked_sub(name_offset)?.checked_add(4)?;
        let descriptor =
            read_virtual_with_mode(image, dtb, descriptor_address, 8, layout_name, paging_mode)
                .ok()?;
        read_unicode_descriptor_with_mode(image, dtb, &descriptor, 4, layout_name, paging_mode)
    }
}

pub(crate) fn read_xp_type_name(
    image: &MemoryImage,
    dtb: u64,
    type_object: u64,
    paging_mode: WindowsX86PagingMode,
) -> Option<String> {
    read_xp_type_name_with_mode(image, dtb, type_object, Some(paging_mode))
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

pub(crate) fn read_unicode_descriptor(
    image: &MemoryImage,
    dtb: u64,
    descriptor: &[u8],
    pointer_width: usize,
    layout_name: &str,
) -> Option<String> {
    read_unicode_descriptor_with_mode(image, dtb, descriptor, pointer_width, layout_name, None)
}

pub(crate) fn read_unicode_descriptor_with_mode(
    image: &MemoryImage,
    dtb: u64,
    descriptor: &[u8],
    pointer_width: usize,
    layout_name: &str,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Option<String> {
    let length = usize::from(read_u16(descriptor, 0)?);
    let maximum_length = usize::from(read_u16(descriptor, 2)?);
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
    let words = data
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect::<Vec<_>>();
    let decoded = String::from_utf16_lossy(&words);
    Some(decoded.split('\0').next()?.to_string())
}

pub(crate) fn read_virtual(
    image: &MemoryImage,
    dtb: u64,
    address: u64,
    length: usize,
    layout: &str,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<Vec<u8>> {
    read_virtual_with_mode(image, dtb, address, length, layout, paging_mode)
}

fn read_virtual_with_mode(
    image: &MemoryImage,
    dtb: u64,
    address: u64,
    length: usize,
    layout: &str,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<Vec<u8>> {
    if layout == WINDOWS_XP_SP3_X86 {
        match paging_mode {
            Some(mode) => read_xp_range(image, dtb, mode, address, length),
            None => anyhow::bail!("XP paging mode was not validated"),
        }
    } else {
        read_virtual_range_windows_x86_64(image, dtb, address, length)
    }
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

fn pool_type_allowed(pool_type: u8, layout_name: &str) -> bool {
    if layout_name == WINDOWS_7_X64 {
        pool_type == 0 || (pool_type > 0 && pool_type.is_multiple_of(2))
    } else {
        pool_type == 0 || pool_type % 2 == 1
    }
}

fn access_string(access: &[u8]) -> String {
    const FLAGS: [(usize, u8, u8); 6] = [
        (0, b'R', b'r'),
        (1, b'W', b'w'),
        (2, b'D', b'd'),
        (3, b'R', b'r'),
        (4, b'W', b'w'),
        (5, b'D', b'd'),
    ];
    FLAGS
        .iter()
        .enumerate()
        .map(|(index, (offset, upper, lower))| {
            if access.get(*offset).copied().unwrap_or(0) != 0 {
                if index < 3 {
                    *upper as char
                } else {
                    *lower as char
                }
            } else {
                '-'
            }
        })
        .collect()
}

fn align_up(value: usize, alignment: usize) -> usize {
    value.saturating_add(alignment - 1) / alignment * alignment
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
) -> WindowsFileResult {
    WindowsFileResult {
        extractor: "windows_files",
        status: "incomplete",
        selected_layout,
        page_frame_source: image.page_frame_source(),
        files: Vec::new(),
        scanned_pool_tags: 0,
        pool_candidates: 0,
        rejected_candidates: 0,
        result_limit,
        truncated: false,
        completed_checks: vec![diagnostic.to_string()],
        limitations: vec![
            "FILE_OBJECT pool scanning supports Windows 7 SP1 x64, XP SP3 x86, and validated PDB paths for Windows 10 builds 17134 and 19041 and Windows 11 build 26100.",
            "Pool objects may be stale or freed and do not prove that files are currently open.",
            "XP flat VMware page-frame reads are a disclosed hypothesis without snapshot metadata.",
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

pub(crate) fn read_pdb_bitfield(bytes: &[u8], layout: (u64, u64, u64)) -> Option<u64> {
    let (offset, position, length) = layout;
    let offset = usize::try_from(offset).ok()?;
    let bit_end = position.checked_add(length)?;
    let storage_bits = bit_end.div_ceil(8) * 8;
    if length == 0 || storage_bits > 64 {
        return None;
    }
    let width = usize::try_from(storage_bits / 8).ok()?;
    let raw = match width {
        1 => u64::from(*bytes.get(offset)?),
        2 => u64::from(read_u16(bytes, offset)?),
        4 => u64::from(read_u32(bytes, offset)?),
        8 => read_u64(bytes, offset)?,
        _ => return None,
    };
    let mask = if length == 64 {
        u64::MAX
    } else {
        (1u64 << length) - 1
    };
    Some((raw >> position) & mask)
}

#[cfg(test)]
mod tests {
    use super::read_pdb_bitfield;

    #[test]
    fn pdb_bitfield_uses_symbol_offset_position_and_width() {
        let bytes = [0x34, 0x12, 0xab, 0xcd, 0, 0, 0, 0];
        assert_eq!(read_pdb_bitfield(&bytes, (0, 8, 8)), Some(0x12));
        assert_eq!(read_pdb_bitfield(&bytes, (2, 8, 8)), Some(0xcd));
        assert_eq!(read_pdb_bitfield(&bytes, (2, 0, 8)), Some(0xab));
        assert_eq!(
            read_pdb_bitfield(&bytes, (0, 0, 64)),
            Some(0x0000_0000_cdab_1234)
        );
        assert_eq!(read_pdb_bitfield(&bytes, (0, 0, 0)), None);
        assert_eq!(read_pdb_bitfield(&bytes, (0, 63, 2)), None);
    }
}
