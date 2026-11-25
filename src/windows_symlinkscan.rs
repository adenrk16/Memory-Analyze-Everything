use anyhow::Result;
use memchr::memmem;
use serde::Serialize;
use std::collections::HashSet;

use crate::image::MemoryImage;
use crate::windows_files::{read_pdb_bitfield, read_unicode_descriptor};
use crate::windows_processes::{WindowsProcessResult, scan_windows_processes};
use crate::windows_symbols::read_windows_pdb_type_layouts;
use crate::x86_paging::{map_kernel_physical_pages_x86_64, read_virtual_range_windows_x86_64};

const PDB_AMD64: &str = "PDB-derived AMD64";
const SYMLINK_TAGS: [&[u8; 4]; 2] = [b"Sym\xe2", b"Symb"];
const MAX_SYMLINKS: usize = 100_000;
const MAX_OBJECT_SIZE: usize = 0x1000;
const MAX_OPTIONAL_HEADER_SIZE: usize = 0x400;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsSymlink {
    pub file_offset: u64,
    pub kernel_virtual_address: Option<u64>,
    pub physical_address: Option<u64>,
    pub pool_header_file_offset: u64,
    pub pool_index: u8,
    pub pool_type: u8,
    pub pool_block_size: u16,
    pub pointer_count: i64,
    pub handle_count: i64,
    pub name: Option<String>,
    pub target: String,
    pub creation_time_filetime: Option<u64>,
    pub creation_time: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsSymlinkScanResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub page_frame_source: &'static str,
    pub symlinks: Vec<WindowsSymlink>,
    pub scanned_pool_tags: usize,
    pub pool_candidates: usize,
    pub rejected_candidates: usize,
    pub object_type_validation_available: bool,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Copy)]
struct Layout {
    pool_header_size: usize,
    pool_tag_offset: usize,
    pool_index_bits: (u64, u64, u64),
    block_size_bits: (u64, u64, u64),
    pool_type_bits: (u64, u64, u64),
    object_header_size: usize,
    object_body_offset: usize,
    pointer_count_offset: usize,
    handle_count_offset: usize,
    info_mask_offset: usize,
    type_index_offset: usize,
    name_info_size: usize,
    creator_info_size: usize,
    name_field_offset: usize,
    symlink_size: usize,
    creation_time_offset: usize,
    link_target_offset: usize,
    target_descriptor_size: usize,
    object_type_name_offset: usize,
    pool_alignment: usize,
}

#[derive(Clone)]
struct Candidate {
    file_offset: u64,
    header_file_offset: u64,
    body_physical_address: Option<u64>,
    pool_header_file_offset: u64,
    pool_index: u8,
    pool_type: u8,
    block_size: u16,
    pointer_count: i64,
    handle_count: i64,
    name: Option<String>,
    target_descriptor: Vec<u8>,
    creation_time_filetime: Option<u64>,
}

/// Scan supported AMD64 kernel pool tags for PDB-validated symbolic-link objects.
pub fn scan_windows_symlinks(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsSymlinkScanResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    extract_windows_symlinks(image, &processes, max_results)
}

pub fn extract_windows_symlinks(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    max_results: usize,
) -> Result<WindowsSymlinkScanResult> {
    let max_results = max_results.clamp(1, MAX_SYMLINKS);
    if processes.selected_layout != Some(PDB_AMD64)
        || !image
            .windows_crash_dump_info()
            .is_some_and(|dump| matches!(dump.minor_version, 19041 | 26100))
    {
        return Ok(incomplete(
            image,
            processes.selected_layout,
            max_results,
            "Symbolic-link pool scanning currently supports the validated AMD64 PDB path for Windows 10 build 19041 and Windows 11 build 26100.",
        ));
    }
    let Some(dtb) = processes
        .processes
        .iter()
        .find(|process| process.pid == 4)
        .map(|process| process.directory_table_base)
        .filter(|value| *value != 0)
    else {
        return Ok(incomplete(
            image,
            Some(PDB_AMD64),
            max_results,
            "System process page-table root is unavailable.",
        ));
    };
    let Some(pdb_path) = processes.symbol_source.as_deref() else {
        return Ok(incomplete(
            image,
            Some(PDB_AMD64),
            max_results,
            "The matching kernel PDB is unavailable.",
        ));
    };
    let requested = [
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
        "_OBJECT_SYMBOLIC_LINK",
        "_OBJECT_TYPE",
    ];
    let types = read_windows_pdb_type_layouts(std::path::Path::new(pdb_path), &requested)?;
    let member = |type_name: &str, field: &str| -> Option<usize> {
        types
            .get(type_name)?
            .members
            .get(field)
            .copied()
            .and_then(|value| usize::try_from(value).ok())
    };
    let Some(pool) = types.get("_POOL_HEADER") else {
        return Ok(incomplete(
            image,
            Some(PDB_AMD64),
            max_results,
            "The PDB has no _POOL_HEADER type.",
        ));
    };
    let Some(header) = types.get("_OBJECT_HEADER") else {
        return Ok(incomplete(
            image,
            Some(PDB_AMD64),
            max_results,
            "The PDB has no _OBJECT_HEADER type.",
        ));
    };
    let Some(link) = types.get("_OBJECT_SYMBOLIC_LINK") else {
        return Ok(incomplete(
            image,
            Some(PDB_AMD64),
            max_results,
            "The PDB has no _OBJECT_SYMBOLIC_LINK type.",
        ));
    };
    let Some(object_type) = types.get("_OBJECT_TYPE") else {
        return Ok(incomplete(
            image,
            Some(PDB_AMD64),
            max_results,
            "The PDB has no _OBJECT_TYPE type.",
        ));
    };
    let (
        Some(pool_header_size),
        Some(pool_tag_offset),
        Some(pool_index_bits),
        Some(block_size_bits),
        Some(pool_type_bits),
        Some(object_header_size),
        Some(object_body_offset),
        Some(pointer_count_offset),
        Some(handle_count_offset),
        Some(info_mask_offset),
        Some(type_index_offset),
        Some(name_info_size),
        Some(name_field_offset),
        Some(symlink_size),
        Some(creation_time_offset),
        Some(link_target_offset),
        Some(object_type_size),
        Some(object_type_name_offset),
    ) = (
        usize::try_from(pool.size).ok(),
        member("_POOL_HEADER", "PoolTag"),
        pool.bitfields.get("PoolIndex").copied(),
        pool.bitfields.get("BlockSize").copied(),
        pool.bitfields.get("PoolType").copied(),
        usize::try_from(header.size).ok(),
        member("_OBJECT_HEADER", "Body"),
        member("_OBJECT_HEADER", "PointerCount"),
        member("_OBJECT_HEADER", "HandleCount"),
        member("_OBJECT_HEADER", "InfoMask"),
        member("_OBJECT_HEADER", "TypeIndex"),
        types
            .get("_OBJECT_HEADER_NAME_INFO")
            .and_then(|layout| usize::try_from(layout.size).ok()),
        member("_OBJECT_HEADER_NAME_INFO", "Name"),
        usize::try_from(link.size).ok(),
        member("_OBJECT_SYMBOLIC_LINK", "CreationTime"),
        member("_OBJECT_SYMBOLIC_LINK", "LinkTarget"),
        usize::try_from(object_type.size).ok(),
        member("_OBJECT_TYPE", "Name"),
    )
    else {
        return Ok(incomplete(
            image,
            Some(PDB_AMD64),
            max_results,
            "Required pool, object-header, symbolic-link, or object-type PDB fields are incomplete.",
        ));
    };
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
    let optional_sizes = optional_names
        .iter()
        .map(|name| types.get(*name).map_or(0, |layout| layout.size as usize))
        .collect::<Vec<_>>();
    let optional_header_bound = optional_sizes.iter().sum::<usize>();
    if pool_header_size != 0x10
        || pool_tag_offset != 4
        || object_header_size > 0x100
        || symlink_size == 0
        || symlink_size > MAX_OBJECT_SIZE
        || object_type_size == 0
        || object_type_size > MAX_OBJECT_SIZE
        || optional_header_bound == 0
        || optional_header_bound > MAX_OPTIONAL_HEADER_SIZE
        || name_field_offset
            .checked_add(16)
            .is_none_or(|end| end > name_info_size)
        || link_target_offset
            .checked_add(16)
            .is_none_or(|end| end > symlink_size)
        || creation_time_offset
            .checked_add(8)
            .is_none_or(|end| end > symlink_size)
    {
        return Ok(incomplete(
            image,
            Some(PDB_AMD64),
            max_results,
            "PDB object and pool structure sizes exceed the validated AMD64 scan bounds.",
        ));
    }
    let Some(handle_layout) = processes.handle_layout.as_ref() else {
        return Ok(incomplete(
            image,
            Some(PDB_AMD64),
            max_results,
            "Object-type cookie and type-table RVAs are unavailable; candidate objects cannot be validated as SymbolicLink.",
        ));
    };
    let (Some(cookie_rva), Some(type_table_rva)) = (
        handle_layout.ob_header_cookie_rva,
        handle_layout.ob_type_index_table_rva,
    ) else {
        return Ok(incomplete(
            image,
            Some(PDB_AMD64),
            max_results,
            "Object-type cookie and type-table RVAs are unavailable.",
        ));
    };
    let Some(dump) = image.windows_crash_dump_info() else {
        return Ok(incomplete(
            image,
            Some(PDB_AMD64),
            max_results,
            "Crash-dump page-table metadata is unavailable.",
        ));
    };
    let Some(kdbg) =
        read_virtual_range_windows_x86_64(image, dtb, dump.debugger_data_block, 0x340).ok()
    else {
        return Ok(incomplete(
            image,
            Some(PDB_AMD64),
            max_results,
            "KDBG bytes are unreadable.",
        ));
    };
    let Some(kernel_base) = read_u64(&kdbg, 0x18) else {
        return Ok(incomplete(
            image,
            Some(PDB_AMD64),
            max_results,
            "Kernel base is unavailable in KDBG.",
        ));
    };
    let Some(cookie) = kernel_base
        .checked_add(u64::from(cookie_rva))
        .and_then(|address| read_virtual_range_windows_x86_64(image, dtb, address, 1).ok())
        .and_then(|bytes| bytes.first().copied())
    else {
        return Ok(incomplete(
            image,
            Some(PDB_AMD64),
            max_results,
            "ObHeaderCookie is unreadable.",
        ));
    };
    let type_table = kernel_base
        .checked_add(u64::from(type_table_rva))
        .unwrap_or(0);
    if type_table == 0 {
        return Ok(incomplete(
            image,
            Some(PDB_AMD64),
            max_results,
            "ObTypeIndexTable address overflowed.",
        ));
    }
    let Some(target_descriptor_size) = types
        .get("_UNICODE_STRING")
        .and_then(|layout| usize::try_from(layout.size).ok())
    else {
        return Ok(incomplete(
            image,
            Some(PDB_AMD64),
            max_results,
            "The PDB _UNICODE_STRING type is unavailable.",
        ));
    };
    if target_descriptor_size != 16 {
        return Ok(incomplete(
            image,
            Some(PDB_AMD64),
            max_results,
            "The PDB _UNICODE_STRING size is not the expected 16-byte AMD64 descriptor.",
        ));
    }
    let layout = Layout {
        pool_header_size,
        pool_tag_offset,
        pool_index_bits,
        block_size_bits,
        pool_type_bits,
        object_header_size,
        object_body_offset,
        pointer_count_offset,
        handle_count_offset,
        info_mask_offset,
        type_index_offset,
        name_info_size,
        creator_info_size: optional_sizes[0],
        name_field_offset,
        symlink_size,
        creation_time_offset,
        link_target_offset,
        target_descriptor_size,
        object_type_name_offset,
        pool_alignment: 16,
    };
    let (
        candidates,
        scanned_pool_tags,
        pool_candidates,
        rejected_candidates,
        truncated,
        mut diagnostics,
    ) = scan_pool_candidates(image, dtb, &layout, max_results)?;
    let physical_pages = candidates
        .iter()
        .filter_map(|candidate| candidate.body_physical_address)
        .map(|address| address & !0xfff)
        .collect::<Vec<_>>();
    let mappings =
        map_kernel_physical_pages_x86_64(image, dtb, &physical_pages).unwrap_or_default();
    let mut symlinks = Vec::new();
    let mut seen = HashSet::new();
    for candidate in candidates {
        if symlinks.len() >= max_results {
            break;
        }
        if !seen.insert(candidate.file_offset) {
            continue;
        }
        let Some(physical) = candidate.body_physical_address else {
            continue;
        };
        let Some(aliases) = mappings.get(&(physical & !0xfff)) else {
            diagnostics.push(format!("symbolic-link candidate at file offset 0x{:x} has no validated kernel virtual alias", candidate.file_offset));
            continue;
        };
        let body_va = aliases
            .iter()
            .map(|alias| alias + (physical & 0xfff))
            .filter(|address| *address >= 0xffff_8000_0000_0000)
            .min_by_key(|address| (*address & 0xffff_f000_0000_0000) != 0xffff_e000_0000_0000);
        let Some(body_va) = body_va else { continue };
        let header_va = body_va
            .checked_sub(layout.object_body_offset as u64)
            .unwrap_or(0);
        let Some(header_offset) = usize::try_from(candidate.header_file_offset).ok() else {
            continue;
        };
        let Some(raw_index) = image
            .bytes()
            .get(header_offset + layout.type_index_offset)
            .copied()
        else {
            continue;
        };
        let decoded_index = raw_index ^ cookie ^ ((header_va >> 8) as u8);
        let Some(type_address) = type_table.checked_add(u64::from(decoded_index) * 8) else {
            continue;
        };
        let Some(type_object) = read_virtual_range_windows_x86_64(image, dtb, type_address, 8)
            .ok()
            .and_then(|bytes| read_u64(&bytes, 0))
        else {
            continue;
        };
        if type_object < 0xffff_8000_0000_0000 {
            continue;
        }
        let Some(type_name_descriptor) = type_object
            .checked_add(layout.object_type_name_offset as u64)
            .and_then(|address| read_virtual_range_windows_x86_64(image, dtb, address, 16).ok())
        else {
            continue;
        };
        let type_name = read_unicode_descriptor(image, dtb, &type_name_descriptor, 8, PDB_AMD64);
        if type_name.as_deref() != Some("SymbolicLink") {
            continue;
        }
        let target =
            read_unicode_descriptor(image, dtb, &candidate.target_descriptor, 8, PDB_AMD64);
        let Some(target) = target else {
            diagnostics.push(format!(
                "validated SymbolicLink at file offset 0x{:x} has an unreadable LinkTarget",
                candidate.file_offset
            ));
            continue;
        };
        symlinks.push(WindowsSymlink {
            file_offset: candidate.file_offset,
            kernel_virtual_address: Some(body_va),
            physical_address: Some(physical),
            pool_header_file_offset: candidate.pool_header_file_offset,
            pool_index: candidate.pool_index,
            pool_type: candidate.pool_type,
            pool_block_size: candidate.block_size,
            pointer_count: candidate.pointer_count,
            handle_count: candidate.handle_count,
            name: candidate.name,
            target,
            creation_time_filetime: candidate.creation_time_filetime,
            creation_time: candidate
                .creation_time_filetime
                .map(crate::windows_threads::format_filetime),
        });
    }
    let status = if truncated || !diagnostics.is_empty() {
        "incomplete"
    } else if symlinks.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    Ok(WindowsSymlinkScanResult {
        extractor: "windows_symlinkscan", status, selected_layout: Some(PDB_AMD64),
        page_frame_source: image.page_frame_source(), symlinks, scanned_pool_tags, pool_candidates,
        rejected_candidates, object_type_validation_available: true, result_limit: max_results, truncated,
        diagnostics,
        completed_checks: vec![
            "scanned Symb and Symβ pool tags using the matching AMD64 kernel PDB".into(),
            "validated pool bounds, object-header layout, ObHeaderCookie, and decoded ObjectType == SymbolicLink".into(),
            "recovered object names, LinkTarget Unicode strings, and creation FILETIME values when readable".into(),
        ],
        limitations: vec![
            "Currently supports the validated Windows 10 build 19041 and Windows 11 build 26100 AMD64 PDB path; Windows 7, XP, other builds, and image comparison remain pending.".into(),
            "Pool candidates may be freed or stale. A symbolic-link object is not proof that its target currently resolves.".into(),
        ],
    })
}

fn scan_pool_candidates(
    image: &MemoryImage,
    dtb: u64,
    layout: &Layout,
    result_limit: usize,
) -> Result<(Vec<Candidate>, usize, usize, usize, bool, Vec<String>)> {
    let mut candidates = Vec::new();
    let mut scanned_tags = 0usize;
    let mut pool_candidates = 0usize;
    let mut rejected = 0usize;
    let mut truncated = false;
    let mut diagnostics = Vec::new();
    let mut visited = HashSet::new();
    let optional_sizes = [
        layout.creator_info_size,
        layout.name_info_size,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    let optional_bound = optional_sizes.iter().sum::<usize>();
    image.scan_image_chunks_while(0x2000, |physical_start, file_start, owned_len, bytes| {
        for tag in SYMLINK_TAGS {
            for tag_offset in memmem::find_iter(bytes, tag) {
                if tag_offset >= owned_len || tag_offset < layout.pool_tag_offset {
                    continue;
                }
                scanned_tags = scanned_tags.saturating_add(1);
                let pool_offset = tag_offset - layout.pool_tag_offset;
                let Some(pool_header) =
                    bytes.get(pool_offset..pool_offset + layout.pool_header_size)
                else {
                    rejected = rejected.saturating_add(1);
                    continue;
                };
                let pool_index = read_pdb_bitfield(pool_header, layout.pool_index_bits)
                    .unwrap_or(u64::MAX) as u8;
                let block_size =
                    read_pdb_bitfield(pool_header, layout.block_size_bits).unwrap_or(0) as usize;
                let pool_type =
                    read_pdb_bitfield(pool_header, layout.pool_type_bits).unwrap_or(u64::MAX) as u8;
                let allocation_size = block_size.saturating_mul(layout.pool_alignment);
                if block_size == 0
                    || allocation_size
                        < layout.pool_header_size + layout.object_body_offset + layout.symlink_size
                    || allocation_size > 1024 * 1024
                    || (pool_type != 0 && !pool_type.is_multiple_of(2))
                {
                    rejected = rejected.saturating_add(1);
                    continue;
                }
                pool_candidates = pool_candidates.saturating_add(1);
                let allocation_end = pool_offset.saturating_add(allocation_size).min(bytes.len());
                let search_start = pool_offset + layout.pool_header_size;
                let Some(search_end) =
                    allocation_end.checked_sub(layout.object_body_offset + layout.symlink_size)
                else {
                    continue;
                };
                for header_offset in (search_start..=search_end).step_by(layout.pool_alignment) {
                    let Some(header) =
                        bytes.get(header_offset..header_offset + layout.object_header_size)
                    else {
                        continue;
                    };
                    let pointer_count =
                        read_u64(header, layout.pointer_count_offset).unwrap_or(u64::MAX) as i64;
                    if !(0..0x0100_0000).contains(&pointer_count) {
                        continue;
                    }
                    let Some(info_mask) = header.get(layout.info_mask_offset).copied() else {
                        continue;
                    };
                    let name_mask = 1u8 << 1;
                    if info_mask & name_mask == 0 {
                        continue;
                    }
                    let optional_len = optional_sizes
                        .iter()
                        .enumerate()
                        .filter(|(index, size)| **size > 0 && info_mask & (1u8 << index) != 0)
                        .map(|(_, size)| *size)
                        .sum::<usize>();
                    let delta = header_offset.saturating_sub(search_start);
                    if optional_len > delta || optional_len > optional_bound {
                        continue;
                    }
                    let body_offset = header_offset + layout.object_body_offset;
                    let Some(body) = bytes.get(body_offset..body_offset + layout.symlink_size)
                    else {
                        continue;
                    };
                    let Some(target_descriptor) = body.get(
                        layout.link_target_offset
                            ..layout.link_target_offset + layout.target_descriptor_size,
                    ) else {
                        continue;
                    };
                    let length = usize::from(read_u16(target_descriptor, 0).unwrap_or(0));
                    let maximum_length = usize::from(read_u16(target_descriptor, 2).unwrap_or(0));
                    let buffer = read_u64(target_descriptor, 8).unwrap_or(0);
                    if length == 0
                        || !length.is_multiple_of(2)
                        || length > maximum_length
                        || length > 0x1000
                        || buffer < 0xffff_8000_0000_0000
                    {
                        continue;
                    }
                    let name_info_offset = header_offset.checked_sub(
                        layout.name_info_size
                            + if info_mask & 1 != 0 {
                                layout.creator_info_size
                            } else {
                                0
                            },
                    );
                    let name = name_info_offset
                        .and_then(|offset| offset.checked_add(layout.name_field_offset))
                        .and_then(|offset| bytes.get(offset..offset + 16))
                        .and_then(|descriptor| {
                            read_unicode_descriptor(image, dtb, descriptor, 8, PDB_AMD64)
                        });
                    let header_file_offset = file_start + header_offset as u64;
                    let body_file_offset = file_start + body_offset as u64;
                    if !visited.insert(body_file_offset) {
                        continue;
                    }
                    if candidates.len() >= result_limit {
                        truncated = true;
                        return Ok(false);
                    }
                    candidates.push(Candidate {
                        file_offset: body_file_offset,
                        header_file_offset,
                        body_physical_address: physical_start
                            .and_then(|base| base.checked_add(body_offset as u64)),
                        pool_header_file_offset: file_start + pool_offset as u64,
                        pool_index,
                        pool_type,
                        block_size: block_size as u16,
                        pointer_count,
                        handle_count: read_u64(header, layout.handle_count_offset).unwrap_or(0)
                            as i64,
                        name,
                        target_descriptor: target_descriptor.to_vec(),
                        creation_time_filetime: read_u64(body, layout.creation_time_offset),
                    });
                }
            }
        }
        Ok(true)
    })?;
    if candidates.is_empty() && pool_candidates > 0 {
        diagnostics.push("pool allocations matched symbolic-link tags, but no candidate passed object-header and target-descriptor checks".into());
    }
    Ok((
        candidates,
        scanned_tags,
        pool_candidates,
        rejected,
        truncated,
        diagnostics,
    ))
}

fn incomplete(
    image: &MemoryImage,
    layout: Option<&'static str>,
    limit: usize,
    diagnostic: &str,
) -> WindowsSymlinkScanResult {
    WindowsSymlinkScanResult {
        extractor: "windows_symlinkscan", status: "incomplete", selected_layout: layout,
        page_frame_source: image.page_frame_source(), symlinks: Vec::new(), scanned_pool_tags: 0,
        pool_candidates: 0, rejected_candidates: 0, object_type_validation_available: false,
        result_limit: limit, truncated: false, diagnostics: vec![diagnostic.into()], completed_checks: Vec::new(),
        limitations: vec!["A symlink list is not reported unless the pool candidate can be validated as a SymbolicLink object.".into()],
    }
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?,
    ))
}
