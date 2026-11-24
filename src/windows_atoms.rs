use anyhow::Result;
use memchr::memmem;
use serde::Serialize;
use std::collections::HashSet;

use crate::image::MemoryImage;
use crate::windows_processes::{WindowsProcessResult, scan_windows_processes};
use crate::windows_x86_paging::{
    WindowsX86PagingMode, detect_xp_paging_mode, read_xp_range, translate_xp_address,
};
use crate::x86_paging::{read_virtual_range_windows_x86_64, translate_windows_x86_64};

const WINDOWS_7_X64: &str = "Windows 6.1.7601 x64";
const WINDOWS_XP_X86: &str = "Windows XP SP3 x86";
const ATOM_POOL_TAG: &[u8; 4] = b"AtmT";
const ATOM_TABLE_SIGNATURE: u32 = 0x6d6f_7441;
const MAX_ATOM_TABLES: usize = 100_000;
const MAX_ATOMS: usize = 1_000_000;
const MAX_BUCKETS: usize = 512;
const MAX_CHAIN_LENGTH: usize = 100_000;
const WIN7_POOL_HEADER_SIZE: usize = 0x10;
const WIN7_POOL_ALIGNMENT: usize = 0x10;
const WIN7_TABLE_PREAMBLE: usize = 0x10;
const WIN7_TABLE_BUCKET_COUNT_OFFSET: usize = 0x18;
const WIN7_TABLE_BUCKETS_OFFSET: usize = 0x20;
const WIN7_ATOM_ENTRY_SIZE: usize = 0x10;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct WindowsAtom {
    pub table_file_offset: u64,
    pub table_physical_address: Option<u64>,
    pub entry_virtual_address: u64,
    pub entry_file_offset: Option<u64>,
    pub atom_id: u16,
    pub reference_count: u16,
    pub handle_index: u16,
    pub pinned: bool,
    pub name: String,
    pub name_utf16le_hex: String,
    pub status: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsAtomsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub page_frame_source: &'static str,
    pub atoms: Vec<WindowsAtom>,
    pub tables_scanned: usize,
    pub scanned_pool_tags: usize,
    pub pool_candidates: usize,
    pub rejected_candidates: usize,
    pub unreadable_entries: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

pub fn scan_windows_atoms(image: &MemoryImage, max_results: usize) -> Result<WindowsAtomsResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    extract_windows_atoms(image, &processes, max_results)
}

pub fn extract_windows_atoms(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    max_results: usize,
) -> Result<WindowsAtomsResult> {
    let max_results = max_results.clamp(1, MAX_ATOMS);
    if processes.selected_layout == Some(WINDOWS_XP_X86) {
        return extract_windows_atoms_xp(image, processes, max_results);
    }
    if processes.selected_layout != Some(WINDOWS_7_X64) {
        let selected_layout = processes.selected_layout;
        return Ok(unsupported_result(image, selected_layout, max_results));
    }
    let Some(system_dtb) = processes
        .processes
        .iter()
        .find(|process| process.pid == 4)
        .map(|process| process.directory_table_base)
        .filter(|dtb| *dtb != 0)
    else {
        return Ok(incomplete_result(
            image,
            Some(WINDOWS_7_X64),
            max_results,
            "The System process page-table root is unavailable for atom entry reads.",
        ));
    };

    let mut scanned_pool_tags = 0usize;
    let mut pool_candidates = 0usize;
    let mut rejected_candidates = 0usize;
    let mut unreadable_entries = 0usize;
    let mut truncated = false;
    let mut atoms = Vec::new();
    let mut seen_tables = HashSet::new();
    let mut seen_atoms = HashSet::new();

    image.scan_image_chunks_while(0x2000, |physical_start, file_start, owned_len, bytes| {
        for tag_offset in memmem::find_iter(bytes, ATOM_POOL_TAG) {
            if tag_offset >= owned_len || tag_offset < 4 {
                continue;
            }
            scanned_pool_tags = scanned_pool_tags.saturating_add(1);
            let pool_header_offset = tag_offset - 4;
            let Some(header_end) = pool_header_offset.checked_add(WIN7_POOL_HEADER_SIZE) else {
                rejected_candidates = rejected_candidates.saturating_add(1);
                continue;
            };
            let Some(header) = bytes.get(pool_header_offset..header_end) else {
                rejected_candidates = rejected_candidates.saturating_add(1);
                continue;
            };
            let (pool_index, block_size, pool_type) = parse_pool_header(header);
            let allocation_size = usize::from(block_size).saturating_mul(WIN7_POOL_ALIGNMENT);
            if pool_index >= 5 || block_size == 0 || !pool_type_allowed(pool_type) {
                rejected_candidates = rejected_candidates.saturating_add(1);
                continue;
            }
            let Some(table_offset) = header_end.checked_add(WIN7_TABLE_PREAMBLE) else {
                rejected_candidates = rejected_candidates.saturating_add(1);
                continue;
            };
            let table_file_offset = file_start + table_offset as u64;
            if !seen_tables.insert(table_file_offset) {
                continue;
            }
            let Some(table_header) =
                bytes.get(table_offset..table_offset + WIN7_TABLE_BUCKETS_OFFSET)
            else {
                rejected_candidates = rejected_candidates.saturating_add(1);
                continue;
            };
            if read_u32(table_header, 0) != Some(ATOM_TABLE_SIGNATURE) {
                rejected_candidates = rejected_candidates.saturating_add(1);
                continue;
            }
            let Some(bucket_count) = read_u32(table_header, WIN7_TABLE_BUCKET_COUNT_OFFSET)
                .and_then(|count| usize::try_from(count).ok())
                .filter(|count| (1..=MAX_BUCKETS).contains(count))
            else {
                rejected_candidates = rejected_candidates.saturating_add(1);
                continue;
            };
            let Some(bucket_bytes) = bucket_count.checked_mul(8) else {
                rejected_candidates = rejected_candidates.saturating_add(1);
                continue;
            };
            let Some(table_length) = WIN7_TABLE_BUCKETS_OFFSET.checked_add(bucket_bytes) else {
                rejected_candidates = rejected_candidates.saturating_add(1);
                continue;
            };
            if allocation_size < (table_offset - pool_header_offset).saturating_add(table_length) {
                rejected_candidates = rejected_candidates.saturating_add(1);
                continue;
            }
            let Some(table) = bytes.get(table_offset..table_offset + table_length) else {
                rejected_candidates = rejected_candidates.saturating_add(1);
                continue;
            };
            if pool_candidates >= MAX_ATOM_TABLES {
                truncated = true;
                return Ok(false);
            }
            pool_candidates = pool_candidates.saturating_add(1);
            let table_physical_address = physical_start
                .map(|start| start + table_offset as u64)
                .filter(|address| image.physical_to_file_offset(*address).is_some());
            let mut visited_entries = HashSet::new();
            for bucket in 0..bucket_count {
                let Some(mut entry_va) = read_u64(table, WIN7_TABLE_BUCKETS_OFFSET + bucket * 8)
                else {
                    unreadable_entries = unreadable_entries.saturating_add(1);
                    continue;
                };
                let mut chain_count = 0usize;
                while entry_va != 0 {
                    if !is_kernel_pointer(entry_va) || !visited_entries.insert(entry_va) {
                        unreadable_entries = unreadable_entries.saturating_add(1);
                        break;
                    }
                    chain_count = chain_count.saturating_add(1);
                    if chain_count > MAX_CHAIN_LENGTH {
                        unreadable_entries = unreadable_entries.saturating_add(1);
                        break;
                    }
                    let Some(entry_header) = read_virtual_range_windows_x86_64(
                        image,
                        system_dtb,
                        entry_va,
                        WIN7_ATOM_ENTRY_SIZE,
                    )
                    .ok() else {
                        unreadable_entries = unreadable_entries.saturating_add(1);
                        break;
                    };
                    let Some(next_entry) = read_u64(&entry_header, 0) else {
                        unreadable_entries = unreadable_entries.saturating_add(1);
                        break;
                    };
                    let Some(atom_id) = read_u16(&entry_header, 0x0a) else {
                        unreadable_entries = unreadable_entries.saturating_add(1);
                        break;
                    };
                    let reference_count = read_u16(&entry_header, 0x0c).unwrap_or(0);
                    let flags = entry_header[0x0e];
                    let name_length = usize::from(entry_header[0x0f]);
                    if (0xc000..=0xffff).contains(&atom_id) {
                        if atoms.len() >= max_results {
                            truncated = true;
                            return Ok(false);
                        }
                        let name_bytes = if name_length == 0 {
                            Vec::new()
                        } else {
                            match read_virtual_range_windows_x86_64(
                                image,
                                system_dtb,
                                entry_va + 0x10,
                                name_length.saturating_mul(2),
                            ) {
                                Ok(bytes) => bytes,
                                Err(_) => {
                                    unreadable_entries = unreadable_entries.saturating_add(1);
                                    entry_va = next_entry;
                                    continue;
                                }
                            }
                        };
                        let words = name_bytes
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|pair| u16::from_le_bytes(*pair))
                            .collect::<Vec<_>>();
                        let name = String::from_utf16_lossy(&words)
                            .split('\0')
                            .next()
                            .unwrap_or_default()
                            .to_string();
                        let row = WindowsAtom {
                            table_file_offset,
                            table_physical_address,
                            entry_virtual_address: entry_va,
                            entry_file_offset: translate_windows_x86_64(
                                image, system_dtb, entry_va,
                            )?
                            .and_then(|physical| image.physical_to_file_offset(physical)),
                            atom_id,
                            reference_count,
                            handle_index: read_u16(&entry_header, 8).unwrap_or(0),
                            pinned: flags == 1,
                            name,
                            name_utf16le_hex: bytes_hex(&name_bytes),
                            status: if flags <= 1 && !name_bytes.is_empty() {
                                "decoded"
                            } else {
                                "partial"
                            },
                        };
                        if seen_atoms.insert((table_file_offset, entry_va, atom_id)) {
                            atoms.push(row);
                        }
                    }
                    entry_va = next_entry;
                }
            }
        }
        Ok(true)
    })?;

    let partial_atoms = atoms.iter().filter(|atom| atom.status != "decoded").count();
    let status = if truncated || unreadable_entries > 0 || partial_atoms > 0 {
        "incomplete"
    } else if atoms.is_empty() {
        "not_found"
    } else {
        "found"
    };
    Ok(WindowsAtomsResult {
        extractor: "windows_atoms",
        status,
        selected_layout: Some(WINDOWS_7_X64),
        page_frame_source: image.page_frame_source(),
        atoms,
        tables_scanned: pool_candidates,
        scanned_pool_tags,
        pool_candidates,
        rejected_candidates,
        unreadable_entries,
        result_limit: max_results,
        truncated,
        completed_checks: vec![
            format!("scanned mapped memory for the {ATOM_POOL_TAG:?} atom-table pool tag"),
            format!("validated {pool_candidates} Windows 7 x64 atom-table allocations"),
            format!(
                "read string atom entries through the System process page tables; unreadable entries={unreadable_entries}"
            ),
        ],
        limitations: vec![
            "Atom pool-table extraction is implemented for Windows 7 SP1 x64 only; XP and other Windows builds remain unsupported.",
            "Session and window-station names are not recovered; atom rows retain their containing table's source offset.",
            "Pool candidates can be stale or freed, and an atom entry does not prove the associated window or application is still active.",
            "Unmapped hash-chain entries remain incomplete rather than being treated as absent.",
        ],
    })
}

fn extract_windows_atoms_xp(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    max_results: usize,
) -> Result<WindowsAtomsResult> {
    let Some(system_dtb) = processes
        .processes
        .iter()
        .find(|process| process.pid == 4)
        .map(|process| process.directory_table_base)
        .filter(|dtb| *dtb != 0)
    else {
        return Ok(incomplete_result(
            image,
            Some(WINDOWS_XP_X86),
            max_results,
            "System process directory-table base is unavailable for XP paging-mode validation.",
        ));
    };
    let paging_mode = match detect_xp_paging_mode(image, system_dtb) {
        Ok(mode) => mode,
        Err(_) => {
            return Ok(incomplete_result(
                image,
                Some(WINDOWS_XP_X86),
                max_results,
                "XP KPCR did not validate uniquely under PAE or non-PAE page tables.",
            ));
        }
    };
    // Session-space mappings are visible in CSRSS's address space, while the
    // System process DTB does not map these user/session addresses on XP.
    let mut address_spaces = processes
        .processes
        .iter()
        .filter(|process| process.directory_table_base != 0)
        .collect::<Vec<_>>();
    address_spaces.sort_by_key(|process| {
        (
            !process.image_name.eq_ignore_ascii_case("csrss.exe"),
            process.pid == 4,
        )
    });
    if address_spaces.is_empty() {
        return Ok(incomplete_result(
            image,
            Some(WINDOWS_XP_X86),
            max_results,
            "No process page-table roots are available for XP session-space atom entry reads.",
        ));
    }

    let mut scanned_pool_tags = 0usize;
    let mut pool_candidates = 0usize;
    let mut rejected_candidates = 0usize;
    let mut unreadable_entries = 0usize;
    let mut truncated = false;
    let mut atoms = Vec::new();
    let mut seen_tables = HashSet::new();
    let mut seen_atoms = HashSet::new();

    image.scan_image_chunks_while(0x2000, |physical_start, file_start, owned_len, bytes| {
        for tag_offset in memmem::find_iter(bytes, ATOM_POOL_TAG) {
            if tag_offset >= owned_len || tag_offset < 4 {
                continue;
            }
            scanned_pool_tags = scanned_pool_tags.saturating_add(1);
            let pool_header_offset = tag_offset - 4;
            let table_offset = tag_offset + ATOM_POOL_TAG.len();
            let table_file_offset = file_start + table_offset as u64;
            if !seen_tables.insert(table_file_offset) {
                continue;
            }
            // XP x86 uses an 8-byte pool header. BlockSize is in 8-byte
            // units at byte 2; the atom table starts immediately after it.
            let Some(block_size) = bytes.get(pool_header_offset + 2).copied() else {
                rejected_candidates = rejected_candidates.saturating_add(1);
                continue;
            };
            let allocation_size = usize::from(block_size).saturating_mul(8);
            let Some(table_prefix) = bytes.get(table_offset..table_offset + 0x10) else {
                rejected_candidates = rejected_candidates.saturating_add(1);
                continue;
            };
            if read_u32(table_prefix, 0) != Some(ATOM_TABLE_SIGNATURE) {
                rejected_candidates = rejected_candidates.saturating_add(1);
                continue;
            }
            let Some(bucket_count) = read_u32(table_prefix, 0x0c)
                .and_then(|count| usize::try_from(count).ok())
                .filter(|count| (1..=MAX_BUCKETS).contains(count))
            else {
                rejected_candidates = rejected_candidates.saturating_add(1);
                continue;
            };
            let Some(bucket_bytes) = bucket_count.checked_mul(4) else {
                rejected_candidates = rejected_candidates.saturating_add(1);
                continue;
            };
            let Some(table_length) = 0x10usize.checked_add(bucket_bytes) else {
                rejected_candidates = rejected_candidates.saturating_add(1);
                continue;
            };
            if allocation_size < (table_offset - pool_header_offset).saturating_add(table_length) {
                rejected_candidates = rejected_candidates.saturating_add(1);
                continue;
            }
            let Some(table) = bytes.get(table_offset..table_offset + table_length) else {
                rejected_candidates = rejected_candidates.saturating_add(1);
                continue;
            };
            if pool_candidates >= MAX_ATOM_TABLES {
                truncated = true;
                return Ok(false);
            }
            pool_candidates += 1;
            let table_physical_address = physical_start
                .map(|start| start + table_offset as u64)
                .filter(|address| image.physical_to_file_offset(*address).is_some());
            let mut visited_entries = HashSet::new();
            for bucket in 0..bucket_count {
                let Some(mut entry_va) = read_u32(table, 0x10 + bucket * 4).map(u64::from) else {
                    unreadable_entries += 1;
                    continue;
                };
                let mut chain_count = 0usize;
                while entry_va != 0 {
                    if entry_va < 0x8000_0000
                        || !entry_va.is_multiple_of(4)
                        || !visited_entries.insert(entry_va)
                    {
                        unreadable_entries += 1;
                        break;
                    }
                    chain_count += 1;
                    if chain_count > MAX_CHAIN_LENGTH {
                        unreadable_entries += 1;
                        break;
                    }
                    let mut decoded = None;
                    for process in &address_spaces {
                        let Ok(header) = read_xp_range(
                            image,
                            process.directory_table_base,
                            paging_mode,
                            entry_va,
                            0x0c,
                        ) else {
                            continue;
                        };
                        if let (Some(next), Some(atom_id), Some(reference_count)) = (
                            read_u32(&header, 0).map(u64::from),
                            read_u16(&header, 6),
                            read_u16(&header, 8),
                        ) && read_u16(&header, 4).is_some()
                            && header[0x0a] <= 1
                        {
                            decoded = Some((process, header, next, atom_id, reference_count));
                            break;
                        }
                    }
                    let Some((process, header, next_entry, atom_id, reference_count)) = decoded
                    else {
                        unreadable_entries += 1;
                        break;
                    };
                    let flags = header[0x0a];
                    let name_length = usize::from(header[0x0b]);
                    if (0xc000..=0xffff).contains(&atom_id) {
                        if atoms.len() >= max_results {
                            truncated = true;
                            return Ok(false);
                        }
                        let name_bytes = if name_length == 0 {
                            Vec::new()
                        } else {
                            match read_xp_range(
                                image,
                                process.directory_table_base,
                                paging_mode,
                                entry_va + 0x0c,
                                name_length * 2,
                            ) {
                                Ok(bytes) => bytes,
                                Err(_) => {
                                    unreadable_entries += 1;
                                    entry_va = next_entry;
                                    continue;
                                }
                            }
                        };
                        let words = name_bytes
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|pair| u16::from_le_bytes(*pair))
                            .collect::<Vec<_>>();
                        let name = String::from_utf16_lossy(&words)
                            .split('\0')
                            .next()
                            .unwrap_or_default()
                            .to_string();
                        if seen_atoms.insert((table_file_offset, entry_va, u64::from(atom_id))) {
                            atoms.push(WindowsAtom {
                                table_file_offset,
                                table_physical_address,
                                entry_virtual_address: entry_va,
                                entry_file_offset: translate_xp_address(
                                    image,
                                    process.directory_table_base,
                                    paging_mode,
                                    entry_va,
                                )?
                                .and_then(|physical| image.physical_to_file_offset(physical)),
                                atom_id,
                                reference_count,
                                handle_index: read_u16(&header, 4).unwrap_or(0),
                                pinned: flags == 1,
                                name,
                                name_utf16le_hex: bytes_hex(&name_bytes),
                                status: if flags <= 1 && !name_bytes.is_empty() {
                                    "decoded"
                                } else {
                                    "partial"
                                },
                            });
                        }
                    }
                    entry_va = next_entry;
                }
            }
        }
        Ok(true)
    })?;

    let partial_atoms = atoms.iter().filter(|atom| atom.status != "decoded").count();
    let status = if truncated || unreadable_entries > 0 || partial_atoms > 0 {
        "incomplete"
    } else if atoms.is_empty() {
        "not_found"
    } else {
        "found"
    };
    Ok(WindowsAtomsResult {
        extractor: "windows_atoms",
        status,
        selected_layout: Some(WINDOWS_XP_X86),
        page_frame_source: image.page_frame_source(),
        atoms,
        tables_scanned: pool_candidates,
        scanned_pool_tags,
        pool_candidates,
        rejected_candidates,
        unreadable_entries,
        result_limit: max_results,
        truncated,
        completed_checks: vec![
            format!("scanned mapped memory for the {ATOM_POOL_TAG:?} atom-table pool tag"),
            format!("validated {pool_candidates} Windows XP x86 atom-table allocations"),
            format!(
                "tried process page tables for session-space entries; unreadable entries={unreadable_entries}"
            ),
            format!(
                "validated XP paging mode: {}",
                paging_mode_name(paging_mode)
            ),
        ],
        limitations: vec![
            "Session and window-station names are not recovered; atom rows retain their containing table's source offset.",
            "XP entry pointers are read through a process page table that maps the session-space address; process-to-session attribution is not reported.",
            "Pool candidates can be stale or freed, and an atom entry does not prove the associated window or application is still active.",
            "Unmapped hash-chain entries remain incomplete rather than being treated as absent.",
        ],
    })
}

fn paging_mode_name(mode: WindowsX86PagingMode) -> &'static str {
    match mode {
        WindowsX86PagingMode::Pae => "PAE",
        WindowsX86PagingMode::NonPae => "non-PAE",
    }
}

fn parse_pool_header(bytes: &[u8]) -> (u8, u16, u8) {
    let word = read_u32(bytes, 0).unwrap_or(0);
    (
        ((word >> 8) & 0xff) as u8,
        ((word >> 16) & 0xff) as u16,
        (word >> 24) as u8,
    )
}

fn pool_type_allowed(pool_type: u8) -> bool {
    matches!(pool_type, 0 | 2 | 3)
}

fn is_kernel_pointer(address: u64) -> bool {
    address >= 0xffff_8000_0000_0000 && address >> 48 == 0xffff && address.is_multiple_of(8)
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(offset..offset + 2)?.try_into().ok()?,
    ))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset + 8)?.try_into().ok()?,
    ))
}

fn bytes_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

fn unsupported_result(
    image: &MemoryImage,
    selected_layout: Option<&'static str>,
    result_limit: usize,
) -> WindowsAtomsResult {
    WindowsAtomsResult {
        extractor: "windows_atoms",
        status: "blocked",
        selected_layout,
        page_frame_source: image.page_frame_source(),
        atoms: Vec::new(),
        tables_scanned: 0,
        scanned_pool_tags: 0,
        pool_candidates: 0,
        rejected_candidates: 0,
        unreadable_entries: 0,
        result_limit,
        truncated: false,
        completed_checks: vec!["Windows build context was checked".to_string()],
        limitations: vec!["Atom pool-table extraction is implemented for Windows 7 SP1 x64 only."],
    }
}

fn incomplete_result(
    image: &MemoryImage,
    selected_layout: Option<&'static str>,
    result_limit: usize,
    reason: &'static str,
) -> WindowsAtomsResult {
    WindowsAtomsResult {
        extractor: "windows_atoms",
        status: "incomplete",
        selected_layout,
        page_frame_source: image.page_frame_source(),
        atoms: Vec::new(),
        tables_scanned: 0,
        scanned_pool_tags: 0,
        pool_candidates: 0,
        rejected_candidates: 0,
        unreadable_entries: 0,
        result_limit,
        truncated: false,
        completed_checks: vec!["selected process page tables were checked".to_string()],
        limitations: vec![reason],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_windows_7_pool_header_and_accepts_allowed_pool_types() {
        let header = [0, 1, 0x20, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(parse_pool_header(&header), (1, 0x20, 2));
        assert!(pool_type_allowed(0));
        assert!(pool_type_allowed(2));
        assert!(pool_type_allowed(3));
        assert!(!pool_type_allowed(1));
    }

    #[test]
    fn accepts_only_canonical_aligned_kernel_entry_pointers() {
        assert!(is_kernel_pointer(0xffff_f8a0_0171_e150));
        assert!(!is_kernel_pointer(0));
        assert!(!is_kernel_pointer(0xffff_f8a0_0171_e151));
        assert!(!is_kernel_pointer(0x0000_7fff_1234_5000));
    }
}
