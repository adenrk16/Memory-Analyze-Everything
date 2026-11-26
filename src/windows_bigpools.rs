use anyhow::{Context, Result, bail};
use serde::Serialize;
use std::path::Path;

use crate::image::MemoryImage;
use crate::windows_processes::{
    WindowsProcessResult, scan_windows_processes, scan_windows_processes_with_pdb,
};
use crate::windows_symbols::{read_windows_pdb_symbol_rva, read_windows_pdb_type_layouts};
use crate::x86_paging::read_virtual_range_windows_x86_64;

const MAX_BIG_POOL_ENTRIES: usize = 1_000_000;
const MAX_TABLE_BYTES: usize = 64 * 1024 * 1024;
const MAX_RESULTS: usize = 100_000;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsBigPoolEntry {
    pub allocation_address: u64,
    pub raw_virtual_address: u64,
    pub tag: String,
    pub tag_bytes_hex: String,
    pub pool_type: Option<u32>,
    pub number_of_bytes: u64,
    pub status: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsBigPoolsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub symbol_source: Option<String>,
    pub kernel_base: Option<u64>,
    pub reported_entry_count: Option<usize>,
    pub scanned_entry_count: usize,
    pub entries: Vec<WindowsBigPoolEntry>,
    pub tag_filter: Vec<String>,
    pub include_free: bool,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

/// Enumerate the Windows PoolBigPageTable using the image-matched kernel PDB.
pub fn scan_windows_bigpools(
    image: &MemoryImage,
    tags: &[String],
    include_free: bool,
    max_results: usize,
) -> Result<WindowsBigPoolsResult> {
    scan_windows_bigpools_with_pdb(image, tags, include_free, max_results, None)
}

pub fn scan_windows_bigpools_with_pdb(
    image: &MemoryImage,
    tags: &[String],
    include_free: bool,
    max_results: usize,
    pdb_path: Option<&Path>,
) -> Result<WindowsBigPoolsResult> {
    let processes = if let Some(path) = pdb_path {
        scan_windows_processes_with_pdb(image, 100_000, path)?
    } else {
        scan_windows_processes(image, 100_000)?
    };
    extract_windows_bigpools(image, &processes, tags, include_free, max_results)
}

pub fn extract_windows_bigpools(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    tags: &[String],
    include_free: bool,
    max_results: usize,
) -> Result<WindowsBigPoolsResult> {
    let max_results = max_results.clamp(1, MAX_RESULTS);
    if tags.iter().any(|tag| tag.len() != 4) {
        bail!("Windows pool tags must each contain exactly four bytes");
    }
    let Some(pdb_path) = processes.symbol_source.as_deref() else {
        return Ok(blocked(
            max_results,
            tags,
            include_free,
            None,
            "big-pool enumeration requires an identity-matched AMD64 kernel PDB",
        ));
    };
    if !Path::new(pdb_path).is_file() {
        return Ok(blocked(
            max_results,
            tags,
            include_free,
            Some(pdb_path.to_string()),
            "the matched kernel PDB is no longer available in the symbol cache",
        ));
    }
    let Some(system) = processes
        .processes
        .iter()
        .find(|process| process.pid == 4 && process.directory_table_base != 0)
    else {
        return Ok(blocked(
            max_results,
            tags,
            include_free,
            Some(pdb_path.to_string()),
            "PID 4 System has no usable page-table root",
        ));
    };
    let types = read_windows_pdb_type_layouts(Path::new(pdb_path), &["_POOL_TRACKER_BIG_PAGES"])?;
    let Some(entry_layout) = types.get("_POOL_TRACKER_BIG_PAGES") else {
        return Ok(blocked(
            max_results,
            tags,
            include_free,
            Some(pdb_path.to_string()),
            "the matched PDB does not describe _POOL_TRACKER_BIG_PAGES",
        ));
    };
    let offset = |name: &str| {
        entry_layout
            .members
            .get(name)
            .copied()
            .and_then(|value| usize::try_from(value).ok())
    };
    let (Some(va_offset), Some(key_offset), Some(bytes_offset)) =
        (offset("Va"), offset("Key"), offset("NumberOfBytes"))
    else {
        return Ok(blocked(
            max_results,
            tags,
            include_free,
            Some(pdb_path.to_string()),
            "the PDB big-pool entry lacks Va, Key, or NumberOfBytes fields",
        ));
    };
    let pool_type_bitfield = entry_layout.bitfields.get("PoolType").copied();
    let Some(entry_size) = usize::try_from(entry_layout.size)
        .ok()
        .filter(|size| *size >= 20 && *size <= 0x1000)
    else {
        return Ok(blocked(
            max_results,
            tags,
            include_free,
            Some(pdb_path.to_string()),
            "the PDB big-pool entry size is outside validated bounds",
        ));
    };
    if !field_fits(va_offset, 8, entry_size)
        || !field_fits(key_offset, 4, entry_size)
        || !field_fits(bytes_offset, 8, entry_size)
        || offset("PoolType").is_some_and(|pool_type| !field_fits(pool_type, 4, entry_size))
        || pool_type_bitfield.is_some_and(|(pool_type, position, width)| {
            usize::try_from(pool_type)
                .ok()
                .is_none_or(|offset| !field_fits(offset, 4, entry_size))
                || width == 0
                || width > 32
                || position >= 32
                || position.checked_add(width).is_none_or(|end| end > 32)
        })
    {
        return Ok(blocked(
            max_results,
            tags,
            include_free,
            Some(pdb_path.to_string()),
            "PDB big-pool member offsets exceed the entry size",
        ));
    }
    let (Some(table_rva), Some(count_rva)) = (
        read_windows_pdb_symbol_rva(Path::new(pdb_path), "PoolBigPageTable")?,
        read_windows_pdb_symbol_rva(Path::new(pdb_path), "PoolBigPageTableSize")?,
    ) else {
        return Ok(blocked(
            max_results,
            tags,
            include_free,
            Some(pdb_path.to_string()),
            "the matched PDB does not uniquely describe PoolBigPageTable and PoolBigPageTableSize",
        ));
    };
    let kernel_base = match discover_kernel_base(image, system.directory_table_base, pdb_path)? {
        Some(base) => base,
        None => {
            return Ok(blocked(
                max_results,
                tags,
                include_free,
                Some(pdb_path.to_string()),
                "the kernel base could not be validated against the matching PDB and page tables",
            ));
        }
    };
    let table_pointer_address = kernel_base
        .checked_add(u64::from(table_rva))
        .context("PoolBigPageTable address overflowed")?;
    let table_count_address = kernel_base
        .checked_add(u64::from(count_rva))
        .context("PoolBigPageTableSize address overflowed")?;
    let pointer_bytes = read_virtual_range_windows_x86_64(
        image,
        system.directory_table_base,
        table_pointer_address,
        8,
    );
    let count_bytes = read_virtual_range_windows_x86_64(
        image,
        system.directory_table_base,
        table_count_address,
        4,
    );
    let table_address = match pointer_bytes {
        Ok(bytes) => u64::from_le_bytes(bytes[..8].try_into()?),
        Err(error) => {
            return Ok(blocked(
                max_results,
                tags,
                include_free,
                Some(pdb_path.to_string()),
                &format!("PoolBigPageTable is unreadable through PID 4 page tables: {error:#}"),
            ));
        }
    };
    if !is_kernel_pointer(table_address) || !table_address.is_multiple_of(8) {
        return Ok(blocked(
            max_results,
            tags,
            include_free,
            Some(pdb_path.to_string()),
            "PoolBigPageTable is null, unaligned, or outside kernel address space",
        ));
    }
    let reported_count = match count_bytes {
        Ok(bytes) => u32::from_le_bytes(bytes[..4].try_into()?) as usize,
        Err(error) => {
            return Ok(blocked(
                max_results,
                tags,
                include_free,
                Some(pdb_path.to_string()),
                &format!("PoolBigPageTableSize is unreadable through PID 4 page tables: {error:#}"),
            ));
        }
    };
    if reported_count == 0 || reported_count > MAX_BIG_POOL_ENTRIES {
        return Ok(blocked(
            max_results,
            tags,
            include_free,
            Some(pdb_path.to_string()),
            &format!("PoolBigPageTableSize reports implausible count {reported_count}"),
        ));
    }
    let Some(byte_count) = reported_count
        .checked_mul(entry_size)
        .filter(|bytes| *bytes <= MAX_TABLE_BYTES)
    else {
        return Ok(blocked(
            max_results,
            tags,
            include_free,
            Some(pdb_path.to_string()),
            "PoolBigPageTable exceeds the 64 MiB read bound",
        ));
    };
    let table_bytes = match read_virtual_range_windows_x86_64(
        image,
        system.directory_table_base,
        table_address,
        byte_count,
    ) {
        Ok(bytes) => bytes,
        Err(error) => {
            return Ok(blocked(
                max_results,
                tags,
                include_free,
                Some(pdb_path.to_string()),
                &format!("PoolBigPageTable is not fully readable: {error:#}"),
            ));
        }
    };
    let tag_filter = tags.to_vec();
    let mut entries = Vec::new();
    let mut diagnostics = Vec::new();
    let mut truncated = false;
    let mut scanned_entry_count = 0usize;
    for (index, entry) in table_bytes.chunks_exact(entry_size).enumerate() {
        scanned_entry_count += 1;
        let Some(raw_va) = read_u64(entry, va_offset) else {
            diagnostics.push(format!("entry {index} has an unreadable VA field"));
            continue;
        };
        let Some(key) = read_u32(entry, key_offset) else {
            diagnostics.push(format!("entry {index} has an unreadable tag field"));
            continue;
        };
        let Some(number_of_bytes) = read_u64(entry, bytes_offset) else {
            diagnostics.push(format!("entry {index} has an unreadable size field"));
            continue;
        };
        if key == 0 {
            continue;
        }
        let tag_bytes = key.to_le_bytes();
        let tag = tag_bytes
            .iter()
            .map(|byte| {
                if (33..=126).contains(byte) {
                    *byte as char
                } else {
                    '.'
                }
            })
            .collect::<String>();
        if !tags.is_empty() && !tags.iter().any(|filter| filter.as_bytes() == tag_bytes) {
            continue;
        }
        let allocation_address = raw_va & !1;
        let free = raw_va & 1 != 0;
        if !is_kernel_pointer(allocation_address)
            || !allocation_address.is_multiple_of(0x1000)
            || number_of_bytes == 0
            || number_of_bytes > (1u64 << 40)
        {
            diagnostics.push(format!(
                "entry {index} failed big-pool address or size validation"
            ));
            continue;
        }
        if free && !include_free {
            continue;
        }
        if entries.len() >= max_results {
            truncated = true;
            break;
        }
        entries.push(WindowsBigPoolEntry {
            allocation_address,
            raw_virtual_address: raw_va,
            tag,
            tag_bytes_hex: format!(
                "{:02x}{:02x}{:02x}{:02x}",
                tag_bytes[0], tag_bytes[1], tag_bytes[2], tag_bytes[3]
            ),
            pool_type: offset("PoolType")
                .and_then(|pool_type| read_u32(entry, pool_type))
                .or_else(|| {
                    pool_type_bitfield.and_then(|(pool_type, position, width)| {
                        let offset = usize::try_from(pool_type).ok()?;
                        let raw = read_u32(entry, offset)?;
                        let mask = if width == 32 {
                            u32::MAX
                        } else {
                            (1u32 << width) - 1
                        };
                        Some((raw >> position) & mask)
                    })
                }),
            number_of_bytes,
            status: if free { "free" } else { "allocated" },
        });
    }
    Ok(WindowsBigPoolsResult {
        extractor: "windows_bigpools",
        status: if truncated || !diagnostics.is_empty() {
            "incomplete"
        } else if entries.is_empty() {
            "not_found_after_completed_checks"
        } else {
            "found"
        },
        symbol_source: Some(pdb_path.to_string()),
        kernel_base: Some(kernel_base),
        reported_entry_count: Some(reported_count),
        scanned_entry_count,
        entries,
        tag_filter,
        include_free,
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks: vec![
            "used an image-matched AMD64 kernel PDB and validated PID 4 page tables".into(),
            "read PoolBigPageTable and PoolBigPageTableSize using PDB symbol RVAs".into(),
            "validated big-pool allocation addresses, tags, and bounded sizes".into(),
        ],
        limitations: vec![
            "Currently supports AMD64 images whose matching kernel PDB describes PoolBigPageTable, PoolBigPageTableSize, and _POOL_TRACKER_BIG_PAGES; x86 layouts and image comparison are pending.".into(),
            "The table read is capped at one million entries and 64 MiB; PoolType is unavailable when absent from the PDB type.".into(),
            "Big-pool entries can be freed or stale; they do not prove an object remains live.".into(),
        ],
    })
}

fn discover_kernel_base(
    image: &MemoryImage,
    system_dtb: u64,
    pdb_path: &str,
) -> Result<Option<u64>> {
    if let Some(dump) = image.windows_crash_dump_info() {
        let kdbg =
            read_virtual_range_windows_x86_64(image, system_dtb, dump.debugger_data_block, 0x20)?;
        if read_u32(&kdbg, 0x10) != Some(u32::from_le_bytes(*b"KDBG"))
            || read_u32(&kdbg, 0x14).is_none_or(|size| size < 0x20)
        {
            return Ok(None);
        }
        return Ok(read_u64(&kdbg, 0x18).filter(|base| is_kernel_pointer(*base)));
    }
    crate::windows_kernel_modules::discover_pdb_kernel_base_for_symbol(image, pdb_path, system_dtb)
}

fn blocked(
    result_limit: usize,
    tags: &[String],
    include_free: bool,
    symbol_source: Option<String>,
    diagnostic: &str,
) -> WindowsBigPoolsResult {
    WindowsBigPoolsResult {
        extractor: "windows_bigpools",
        status: "blocked",
        symbol_source,
        kernel_base: None,
        reported_entry_count: None,
        scanned_entry_count: 0,
        entries: Vec::new(),
        tag_filter: tags.to_vec(),
        include_free,
        result_limit,
        truncated: false,
        diagnostics: vec![diagnostic.to_string()],
        completed_checks: Vec::new(),
        limitations: vec![
            "No big-pool records are reported without validated AMD64 PDB layouts and PID 4 page tables.".into(),
        ],
    }
}

fn field_fits(offset: usize, width: usize, size: usize) -> bool {
    offset.checked_add(width).is_some_and(|end| end <= size)
}

fn is_kernel_pointer(address: u64) -> bool {
    address >= 0xffff_8000_0000_0000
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
