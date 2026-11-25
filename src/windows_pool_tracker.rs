use anyhow::Result;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::windows_kdbgscan::scan_windows_kdbgscan;
use crate::windows_processes::scan_windows_processes;
use crate::windows_symbols::{read_windows_pdb_type_layouts, resolve_windows_kernel_pdb};
use crate::x86_paging::read_virtual_range_windows_x86_64;

const MAX_TRACKED_TAGS: usize = 100_000;
const POOL_TRACKER_ENTRY_BATCH: usize = 128;
const MAX_DIAGNOSTICS: usize = 256;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsPoolTrackerRow {
    pub tag: String,
    pub tag_hex: String,
    pub nonpaged_allocations: u32,
    pub nonpaged_frees: u32,
    pub nonpaged_bytes: u64,
    pub paged_allocations: u32,
    pub paged_frees: u32,
    pub paged_bytes: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsPoolTrackerResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub symbol_source: Option<String>,
    pub kdbg_source: Option<&'static str>,
    pub kdbg_virtual_address: Option<u64>,
    pub pool_track_table_address: Option<u64>,
    pub pool_track_table_entries: Option<usize>,
    pub scanned_entries: usize,
    pub returned_entries: usize,
    pub nonpaged_allocations: u64,
    pub nonpaged_frees: u64,
    pub nonpaged_bytes: u64,
    pub paged_allocations: u64,
    pub paged_frees: u64,
    pub paged_bytes: u64,
    pub totals_cover_all_matching_rows: bool,
    pub rows: Vec<WindowsPoolTrackerRow>,
    pub tag_filter: Vec<String>,
    pub show_free: bool,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Copy)]
struct PoolTrackerLayout {
    entry_size: usize,
    key: usize,
    nonpaged_allocations: usize,
    nonpaged_frees: usize,
    nonpaged_bytes: usize,
    paged_allocations: usize,
    paged_frees: usize,
    paged_bytes: usize,
}

pub fn scan_windows_pool_tracker(
    image: &MemoryImage,
    tags: &[String],
    show_free: bool,
    max_results: usize,
) -> Result<WindowsPoolTrackerResult> {
    let max_results = max_results.clamp(1, MAX_TRACKED_TAGS);
    let tag_filter = normalize_tags(tags)?;
    let processes = scan_windows_processes(image, MAX_TRACKED_TAGS)?;
    let (kdbg_address, system_dtb, kdbg_source, mut diagnostics) = if let Some(dump) =
        image.windows_crash_dump_info()
    {
        if dump.architecture != "x64" || dump.major_version != 6 {
            return Ok(blocked(
                processes.selected_layout,
                &tag_filter,
                show_free,
                max_results,
                "the first pool-tracker table reader supports Windows major version 6 AMD64 crash dumps only",
            ));
        }
        let Some(system) = processes.processes.iter().find(|process| process.pid == 4) else {
            return Ok(blocked(
                processes.selected_layout,
                &tag_filter,
                show_free,
                max_results,
                "PID 4 System and its page-table root were not recovered",
            ));
        };
        (
            dump.debugger_data_block,
            system.directory_table_base,
            "windows_crash_dump_header",
            Vec::new(),
        )
    } else {
        if processes.selected_layout != Some("Windows 6.1.7601 x64") {
            return Ok(blocked(
                processes.selected_layout,
                &tag_filter,
                show_free,
                max_results,
                "raw-image KDBG discovery currently supports Windows 7 SP1 x64 only",
            ));
        }
        let kdbg_scan = scan_windows_kdbgscan(image, 10_000)?;
        let validated = kdbg_scan
            .candidates
            .iter()
            .filter(|candidate| candidate.system_page_table_validated)
            .collect::<Vec<_>>();
        if validated.len() != 1 {
            let reason = if validated.is_empty() {
                "the physical scan found no KDBG validated through PID 4 page tables"
            } else {
                "the physical scan found multiple validated KDBG candidates"
            };
            return Ok(blocked(
                processes.selected_layout,
                &tag_filter,
                show_free,
                max_results,
                reason,
            ));
        }
        let Some(kdbg_address) = validated[0].virtual_addresses.first().copied() else {
            return Ok(blocked(
                processes.selected_layout,
                &tag_filter,
                show_free,
                max_results,
                "the validated KDBG candidate has no kernel virtual alias",
            ));
        };
        let Some(system_dtb) = kdbg_scan.system_directory_table_base else {
            return Ok(blocked(
                processes.selected_layout,
                &tag_filter,
                show_free,
                max_results,
                "the KDBG scan has no validated PID 4 directory-table base",
            ));
        };
        let mut diagnostics = kdbg_scan.diagnostics;
        if kdbg_scan.truncated {
            diagnostics.push("KDBG discovery reached its candidate or result bound".into());
        }
        (
            kdbg_address,
            system_dtb,
            "validated_physical_kdbg_scan",
            diagnostics,
        )
    };
    let Some(pdb_path) = resolve_windows_kernel_pdb(image)? else {
        return Ok(blocked(
            processes.selected_layout,
            &tag_filter,
            show_free,
            max_results,
            "no identity-matched kernel PDB is available for KDBG and pool-table layouts",
        ));
    };
    let types = read_windows_pdb_type_layouts(
        &pdb_path,
        &[
            "_KDDEBUGGER_DATA64",
            "KDDEBUGGER_DATA64",
            "_POOL_TRACKER_TABLE",
            "POOL_TRACKER_TABLE",
        ],
    )?;
    let kdbg_layout = types
        .get("_KDDEBUGGER_DATA64")
        .or_else(|| types.get("KDDEBUGGER_DATA64"));
    let Some(kdbg_layout) = kdbg_layout else {
        return Ok(blocked(
            processes.selected_layout,
            &tag_filter,
            show_free,
            max_results,
            "the matching kernel PDB has no KDDEBUGGER_DATA64 type layout",
        ));
    };
    let pool_tracker_layout = types
        .get("_POOL_TRACKER_TABLE")
        .or_else(|| types.get("POOL_TRACKER_TABLE"));
    let Some(pool_tracker_layout) = pool_tracker_layout else {
        return Ok(blocked(
            processes.selected_layout,
            &tag_filter,
            show_free,
            max_results,
            "the matching kernel PDB has no POOL_TRACKER_TABLE type layout",
        ));
    };
    let Some(pool_table_offset) = kdbg_layout.members.get("PoolTrackTable").copied() else {
        return Ok(blocked(
            processes.selected_layout,
            &tag_filter,
            show_free,
            max_results,
            "KDDEBUGGER_DATA64.PoolTrackTable is unavailable in the matching PDB",
        ));
    };
    let Some(layout) = make_pool_tracker_layout(pool_tracker_layout) else {
        return Ok(blocked(
            processes.selected_layout,
            &tag_filter,
            show_free,
            max_results,
            "the PDB POOL_TRACKER_TABLE fields are missing, out of bounds, or too large",
        ));
    };
    if !is_kernel_pointer(kdbg_address, 8) {
        return Ok(blocked(
            processes.selected_layout,
            &tag_filter,
            show_free,
            max_results,
            "the crash dump KDBG pointer is not a canonical kernel address",
        ));
    }
    let header = match read_virtual_range_windows_x86_64(image, system_dtb, kdbg_address, 0x20) {
        Ok(header) => header,
        Err(error) => {
            return Ok(blocked(
                processes.selected_layout,
                &tag_filter,
                show_free,
                max_results,
                &format!("the KDBG header is unreadable: {error:#}"),
            ));
        }
    };
    let kdbg_size = read_u32(&header, 0x14).unwrap_or(0) as u64;
    let Some(pool_table_member_end) = pool_table_offset.checked_add(8) else {
        return Ok(blocked(
            processes.selected_layout,
            &tag_filter,
            show_free,
            max_results,
            "KDDEBUGGER_DATA64.PoolTrackTable offset overflows",
        ));
    };
    if read_u32(&header, 0x10) != Some(u32::from_le_bytes(*b"KDBG"))
        || !(0x20..=0x1000).contains(&kdbg_size)
        || pool_table_member_end > kdbg_size
        || pool_table_member_end > kdbg_layout.size
    {
        return Ok(blocked(
            processes.selected_layout,
            &tag_filter,
            show_free,
            max_results,
            "KDBG owner, size, or PoolTrackTable member bounds failed validation",
        ));
    }
    let Some(pool_table_slot) = kdbg_address.checked_add(pool_table_offset) else {
        return Ok(blocked(
            processes.selected_layout,
            &tag_filter,
            show_free,
            max_results,
            "KDBG PoolTrackTable address overflows",
        ));
    };
    let pointer_slot =
        match read_virtual_range_windows_x86_64(image, system_dtb, pool_table_slot, 8) {
            Ok(bytes) => read_u64(&bytes, 0).unwrap_or(0),
            Err(error) => {
                return Ok(blocked(
                    processes.selected_layout,
                    &tag_filter,
                    show_free,
                    max_results,
                    &format!("KDBG PoolTrackTable pointer is unreadable: {error:#}"),
                ));
            }
        };
    if !is_kernel_pointer(pointer_slot, 8) {
        return Ok(blocked(
            processes.selected_layout,
            &tag_filter,
            show_free,
            max_results,
            "PoolTrackTable global pointer slot is not a canonical kernel address",
        ));
    }
    let Some(count_address) = pointer_slot.checked_sub(8) else {
        return Ok(blocked(
            processes.selected_layout,
            &tag_filter,
            show_free,
            max_results,
            "PoolTrackTable count address underflows",
        ));
    };
    let count_bytes = match read_virtual_range_windows_x86_64(image, system_dtb, count_address, 8) {
        Ok(bytes) => bytes,
        Err(error) => {
            return Ok(blocked(
                processes.selected_layout,
                &tag_filter,
                show_free,
                max_results,
                &format!("PoolTrackTable count is unreadable: {error:#}"),
            ));
        }
    };
    let entry_count = read_u64(&count_bytes, 0).unwrap_or(0);
    let table_bytes = match read_virtual_range_windows_x86_64(image, system_dtb, pointer_slot, 8) {
        Ok(bytes) => bytes,
        Err(error) => {
            return Ok(blocked(
                processes.selected_layout,
                &tag_filter,
                show_free,
                max_results,
                &format!("PoolTrackTable array pointer is unreadable: {error:#}"),
            ));
        }
    };
    let table_address = read_u64(&table_bytes, 0).unwrap_or(0);
    if entry_count > MAX_TRACKED_TAGS as u64 || !is_kernel_pointer(table_address, 8) {
        return Ok(blocked(
            processes.selected_layout,
            &tag_filter,
            show_free,
            max_results,
            "PoolTrackTable count or array pointer failed bounds and canonical-address checks",
        ));
    }
    let (rows, scanned_entries, table_truncated, table_diagnostics) = read_table_rows(
        image,
        system_dtb,
        table_address,
        entry_count as usize,
        layout,
        &tag_filter,
        show_free,
        max_results,
    );
    diagnostics.extend(table_diagnostics);
    if table_truncated {
        diagnostics.push("PoolTrackTable result limit reached".into());
    }
    let mut totals = [0u64; 6];
    for row in &rows {
        totals[0] = totals[0].saturating_add(u64::from(row.nonpaged_allocations));
        totals[1] = totals[1].saturating_add(u64::from(row.nonpaged_frees));
        totals[2] = totals[2].saturating_add(row.nonpaged_bytes);
        totals[3] = totals[3].saturating_add(u64::from(row.paged_allocations));
        totals[4] = totals[4].saturating_add(u64::from(row.paged_frees));
        totals[5] = totals[5].saturating_add(row.paged_bytes);
    }
    let status = if table_truncated || !diagnostics.is_empty() {
        "incomplete"
    } else if rows.is_empty() {
        "not_found"
    } else {
        "found"
    };
    Ok(WindowsPoolTrackerResult {
        extractor: "windows-pool-tracker",
        status,
        selected_layout: processes.selected_layout,
        symbol_source: Some(pdb_path.display().to_string()),
        kdbg_source: Some(kdbg_source),
        kdbg_virtual_address: Some(kdbg_address),
        pool_track_table_address: Some(table_address),
        pool_track_table_entries: Some(entry_count as usize),
        scanned_entries,
        returned_entries: rows.len(),
        nonpaged_allocations: totals[0],
        nonpaged_frees: totals[1],
        nonpaged_bytes: totals[2],
        paged_allocations: totals[3],
        paged_frees: totals[4],
        paged_bytes: totals[5],
        totals_cover_all_matching_rows: !table_truncated && diagnostics.is_empty(),
        rows,
        tag_filter,
        show_free,
        result_limit: max_results,
        truncated: table_truncated,
        diagnostics,
        completed_checks: vec![
            "the embedded crash-dump KDBG pointer and owner/size fields were checked".into(),
            "KDDEBUGGER_DATA64.PoolTrackTable and POOL_TRACKER_TABLE field layouts came from the identity-matched kernel PDB".into(),
            "table count, pointer, structure bounds, optional tag filter, and free-entry policy were validated".into(),
        ],
        limitations: vec![
            "Supports Windows major version 6 AMD64 full crash dumps and Windows 7 SP1 x64 raw images, with a matching kernel PDB; x86, XP/2003, bitmap dumps, other raw builds, and later major versions remain pending.",
            "Only tags with nonzero paged or nonpaged bytes are returned by default; --show-free includes table entries with zero bytes.",
            "The optional pooltag.txt driver/reason whitelist and exact full Volatility text schema are not included; image comparison remains pending.",
        ],
    })
}

fn read_table_rows(
    image: &MemoryImage,
    dtb: u64,
    table_address: u64,
    entry_count: usize,
    layout: PoolTrackerLayout,
    tags: &[String],
    show_free: bool,
    max_results: usize,
) -> (Vec<WindowsPoolTrackerRow>, usize, bool, Vec<String>) {
    let mut rows = Vec::new();
    let mut diagnostics = Vec::new();
    let mut scanned = 0usize;
    let mut truncated = false;
    let mut index = 0usize;
    while index < entry_count {
        let batch_count = POOL_TRACKER_ENTRY_BATCH.min(entry_count - index);
        let Some(offset) = (index as u64)
            .checked_mul(layout.entry_size as u64)
            .and_then(|delta| table_address.checked_add(delta))
        else {
            diagnostics.push("PoolTrackTable entry address overflowed".into());
            return (rows, scanned, true, diagnostics);
        };
        let byte_count = batch_count.saturating_mul(layout.entry_size);
        let bytes = match read_virtual_range_windows_x86_64(image, dtb, offset, byte_count) {
            Ok(bytes) => bytes,
            Err(error) => {
                if diagnostics.len() < MAX_DIAGNOSTICS {
                    diagnostics.push(format!(
                        "could not read PoolTrackTable entries {index}..{}: {error:#}",
                        index + batch_count
                    ));
                }
                index += batch_count;
                continue;
            }
        };
        for slot in 0..batch_count {
            scanned += 1;
            let base = slot * layout.entry_size;
            let Some(key) = read_u32_at(&bytes, base + layout.key) else {
                continue;
            };
            let tag_bytes = key.to_le_bytes();
            let tag = String::from_utf8_lossy(&tag_bytes).into_owned();
            if !tags.is_empty() && !tags.iter().any(|filter| filter == &tag) {
                continue;
            }
            let Some(nonpaged_allocations) =
                read_u32_at(&bytes, base + layout.nonpaged_allocations)
            else {
                continue;
            };
            let Some(nonpaged_frees) = read_u32_at(&bytes, base + layout.nonpaged_frees) else {
                continue;
            };
            let Some(nonpaged_bytes) = read_u64_at(&bytes, base + layout.nonpaged_bytes) else {
                continue;
            };
            let Some(paged_allocations) = read_u32_at(&bytes, base + layout.paged_allocations)
            else {
                continue;
            };
            let Some(paged_frees) = read_u32_at(&bytes, base + layout.paged_frees) else {
                continue;
            };
            let Some(paged_bytes) = read_u64_at(&bytes, base + layout.paged_bytes) else {
                continue;
            };
            if !show_free && paged_bytes == 0 && nonpaged_bytes == 0 {
                continue;
            }
            if rows.len() >= max_results {
                truncated = true;
                return (rows, scanned, truncated, diagnostics);
            }
            rows.push(WindowsPoolTrackerRow {
                tag_hex: tag_bytes.iter().map(|byte| format!("{byte:02x}")).collect(),
                tag,
                nonpaged_allocations,
                nonpaged_frees,
                nonpaged_bytes,
                paged_allocations,
                paged_frees,
                paged_bytes,
            });
        }
        index += batch_count;
    }
    (rows, scanned, truncated, diagnostics)
}

fn make_pool_tracker_layout(
    layout: &crate::windows_symbols::WindowsPdbNamedTypeLayout,
) -> Option<PoolTrackerLayout> {
    let member = |name: &str, width: u64| {
        let offset = layout.members.get(name).copied()?;
        offset
            .checked_add(width)
            .filter(|end| *end <= layout.size)
            .and_then(|_| usize::try_from(offset).ok())
    };
    let entry_size = usize::try_from(layout.size).ok()?;
    if entry_size == 0 || entry_size > 0x100 {
        return None;
    }
    Some(PoolTrackerLayout {
        entry_size,
        key: member("Key", 4)?,
        nonpaged_allocations: member("NonPagedAllocs", 4)?,
        nonpaged_frees: member("NonPagedFrees", 4)?,
        nonpaged_bytes: member("NonPagedBytes", 8)?,
        paged_allocations: member("PagedAllocs", 4)?,
        paged_frees: member("PagedFrees", 4)?,
        paged_bytes: member("PagedBytes", 8)?,
    })
}

fn normalize_tags(tags: &[String]) -> Result<Vec<String>> {
    if tags.len() > 256 {
        anyhow::bail!("at most 256 pool tracker tags may be requested");
    }
    let mut normalized = Vec::with_capacity(tags.len());
    for tag in tags {
        if tag.as_bytes().len() != 4 {
            anyhow::bail!("pool tracker tags must be exactly four UTF-8 bytes: {tag:?}");
        }
        normalized.push(tag.clone());
    }
    normalized.sort();
    normalized.dedup();
    Ok(normalized)
}

fn blocked(
    selected_layout: Option<&'static str>,
    tags: &[String],
    show_free: bool,
    max_results: usize,
    diagnostic: &str,
) -> WindowsPoolTrackerResult {
    WindowsPoolTrackerResult {
        extractor: "windows-pool-tracker",
        status: "blocked",
        selected_layout,
        symbol_source: None,
        kdbg_source: None,
        kdbg_virtual_address: None,
        pool_track_table_address: None,
        pool_track_table_entries: None,
        scanned_entries: 0,
        returned_entries: 0,
        nonpaged_allocations: 0,
        nonpaged_frees: 0,
        nonpaged_bytes: 0,
        paged_allocations: 0,
        paged_frees: 0,
        paged_bytes: 0,
        totals_cover_all_matching_rows: false,
        rows: Vec::new(),
        tag_filter: tags.to_vec(),
        show_free,
        result_limit: max_results,
        truncated: false,
        diagnostics: vec![diagnostic.to_string()],
        completed_checks: Vec::new(),
        limitations: vec![
            "Requires a Windows major version 6 AMD64 full crash dump or Windows 7 SP1 x64 raw image, PID 4 page tables, a validated KDBG, and a matching PDB describing PoolTrackTable and POOL_TRACKER_TABLE.",
            "Volatility image comparison is pending.",
        ],
    }
}

fn is_kernel_pointer(value: u64, alignment: u64) -> bool {
    value >= 0xffff_8000_0000_0000 && value < 0xffff_ffff_ffff_f000 && value % alignment == 0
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

fn read_u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    read_u32(bytes, offset)
}

fn read_u64_at(bytes: &[u8], offset: usize) -> Option<u64> {
    read_u64(bytes, offset)
}
