use anyhow::{Context, Result};
use serde::Serialize;

use crate::image::MemoryImage;
use crate::windows_processes::{is_windows_xp_x86_layout, scan_windows_processes};
use crate::windows_x86_paging::{WindowsX86PagingMode, detect_xp_paging_mode};

const PAGE_SIZE: u64 = 0x1000;
const X64_FRAME_MASK: u64 = 0x000f_ffff_ffff_f000;
const X86_PAE_FRAME_MASK: u64 = 0x0000_000f_ffff_f000;
const MAX_TABLES: usize = 500_000;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsStatisticsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub architecture: &'static str,
    pub directory_table_base: Option<u64>,
    pub valid_mapping_count: u64,
    pub valid_4k_page_count: u64,
    pub large_page_mappings: u64,
    pub nonpresent_mapping_count: u64,
    pub nonpresent_4k_page_count: u64,
    pub unreadable_mapping_count: u64,
    pub unreadable_4k_page_count: u64,
    pub page_tables_read: usize,
    pub truncated: bool,
    pub limitations: Vec<&'static str>,
}

#[derive(Default)]
struct Counts {
    valid_mapping_count: u64,
    valid_4k_page_count: u64,
    large_page_mappings: u64,
    nonpresent_mapping_count: u64,
    nonpresent_4k_page_count: u64,
    unreadable_mapping_count: u64,
    unreadable_4k_page_count: u64,
    page_tables_read: usize,
    truncated: bool,
}

/// Count Windows page-table mapping extents and their covered 4 KiB pages.
/// Nonpresent entries are not split into pagefile, transition, and other states.
pub fn scan_windows_statistics(image: &MemoryImage) -> Result<WindowsStatisticsResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    let system = processes
        .processes
        .iter()
        .find(|process| process.pid == 4)
        .filter(|process| process.directory_table_base != 0);
    let Some(system) = system else {
        return Ok(WindowsStatisticsResult {
            extractor: "windows_statistics",
            status: "blocked",
            architecture: "unknown",
            directory_table_base: None,
            valid_mapping_count: 0,
            valid_4k_page_count: 0,
            large_page_mappings: 0,
            nonpresent_mapping_count: 0,
            nonpresent_4k_page_count: 0,
            unreadable_mapping_count: 0,
            unreadable_4k_page_count: 0,
            page_tables_read: 0,
            truncated: false,
            limitations: vec!["A system-process page-table root could not be recovered."],
        });
    };

    let mut counts = Counts::default();
    let layout = processes.selected_layout.unwrap_or_default();
    let (architecture, limitations) = if matches!(
        layout,
        "Windows 6.1.7601 x64" | "PDB-derived AMD64 EPROCESS"
    ) {
        let root = system.directory_table_base & X64_FRAME_MASK;
        if root == 0 {
            return Ok(blocked_result(
                system.directory_table_base,
                "AMD64",
                "The recovered system directory-table base has no page-table frame.",
            ));
        }
        walk_table(image, root, 4, &mut counts)?;
        (
            "AMD64",
            vec![
                "Nonpresent entries are not split into pagefile, transition, and other states.",
                "Traversal covers canonical four-level AMD64 addresses and is capped at 500,000 page tables.",
            ],
        )
    } else if is_windows_xp_x86_layout(layout) {
        let paging_mode = detect_xp_paging_mode(image, system.directory_table_base)?;
        match paging_mode {
            WindowsX86PagingMode::Pae => {
                let root = system.directory_table_base & 0xffff_ffe0;
                if root == 0 {
                    return Ok(blocked_result(
                        system.directory_table_base,
                        "x86 PAE",
                        "The recovered system directory-table base has no PAE page-table frame.",
                    ));
                }
                walk_pae(image, root, &mut counts)?;
                (
                    "x86 PAE",
                    vec![
                        "Nonpresent entries are not split into pagefile, transition, and other states.",
                        "Traversal uses the KPCR-validated XP PAE mode and is capped at 500,000 page tables.",
                    ],
                )
            }
            WindowsX86PagingMode::NonPae => {
                let root = system.directory_table_base & 0xffff_f000;
                if root == 0 {
                    return Ok(blocked_result(
                        system.directory_table_base,
                        "x86",
                        "The recovered system directory-table base has no page-table frame.",
                    ));
                }
                walk_non_pae(image, root, true, &mut counts)?;
                (
                    "x86",
                    vec![
                        "Nonpresent entries are not split into pagefile, transition, and other states.",
                        "Traversal uses the KPCR-validated XP non-PAE mode and is capped at 500,000 page tables.",
                    ],
                )
            }
        }
    } else {
        return Ok(WindowsStatisticsResult {
            extractor: "windows_statistics",
            status: "unsupported",
            architecture: "unsupported",
            directory_table_base: Some(system.directory_table_base),
            valid_mapping_count: 0,
            valid_4k_page_count: 0,
            large_page_mappings: 0,
            nonpresent_mapping_count: 0,
            nonpresent_4k_page_count: 0,
            unreadable_mapping_count: 0,
            unreadable_4k_page_count: 0,
            page_tables_read: 0,
            truncated: false,
            limitations: vec![
                "Supported Windows layouts are Windows 7 SP1 x64, PDB-derived AMD64, and XP SP2/SP3 x86.",
            ],
        });
    };
    Ok(WindowsStatisticsResult {
        extractor: "windows_statistics",
        status: "partial",
        architecture,
        directory_table_base: Some(system.directory_table_base),
        valid_mapping_count: counts.valid_mapping_count,
        valid_4k_page_count: counts.valid_4k_page_count,
        large_page_mappings: counts.large_page_mappings,
        nonpresent_mapping_count: counts.nonpresent_mapping_count,
        nonpresent_4k_page_count: counts.nonpresent_4k_page_count,
        unreadable_mapping_count: counts.unreadable_mapping_count,
        unreadable_4k_page_count: counts.unreadable_4k_page_count,
        page_tables_read: counts.page_tables_read,
        truncated: counts.truncated,
        limitations,
    })
}

fn blocked_result(
    directory_table_base: u64,
    architecture: &'static str,
    limitation: &'static str,
) -> WindowsStatisticsResult {
    WindowsStatisticsResult {
        extractor: "windows_statistics",
        status: "blocked",
        architecture,
        directory_table_base: Some(directory_table_base),
        valid_mapping_count: 0,
        valid_4k_page_count: 0,
        large_page_mappings: 0,
        nonpresent_mapping_count: 0,
        nonpresent_4k_page_count: 0,
        unreadable_mapping_count: 0,
        unreadable_4k_page_count: 0,
        page_tables_read: 0,
        truncated: false,
        limitations: vec![limitation],
    }
}

fn walk_table(
    image: &MemoryImage,
    table_address: u64,
    level: u8,
    counts: &mut Counts,
) -> Result<()> {
    if counts.page_tables_read >= MAX_TABLES {
        counts.truncated = true;
        counts.unreadable_mapping_count = counts.unreadable_mapping_count.saturating_add(1);
        counts.unreadable_4k_page_count = counts
            .unreadable_4k_page_count
            .saturating_add(table_coverage(level));
        return Ok(());
    }
    counts.page_tables_read += 1;
    let bytes = match image.read_physical_range(table_address, PAGE_SIZE as usize) {
        Ok(bytes) => bytes,
        Err(_) => {
            counts.unreadable_mapping_count = counts.unreadable_mapping_count.saturating_add(1);
            counts.unreadable_4k_page_count = counts
                .unreadable_4k_page_count
                .saturating_add(table_coverage(level));
            return Ok(());
        }
    };

    for (index, raw) in bytes.chunks_exact(8).enumerate() {
        let entry = u64::from_le_bytes(raw.try_into().expect("eight-byte page-table entry"));
        let child_level = level.saturating_sub(1);
        let covered = pages_covered(level);
        if entry & 1 == 0 {
            counts.nonpresent_mapping_count = counts.nonpresent_mapping_count.saturating_add(1);
            counts.nonpresent_4k_page_count =
                counts.nonpresent_4k_page_count.saturating_add(covered);
            continue;
        }
        let is_large = (level == 3 || level == 2) && entry & (1 << 7) != 0;
        if level == 1 || is_large {
            counts.valid_mapping_count = counts.valid_mapping_count.saturating_add(1);
            counts.valid_4k_page_count = counts.valid_4k_page_count.saturating_add(covered);
            if is_large {
                counts.large_page_mappings = counts.large_page_mappings.saturating_add(1);
            }
            continue;
        }
        let child = entry & X64_FRAME_MASK;
        if child == 0 {
            counts.unreadable_mapping_count = counts.unreadable_mapping_count.saturating_add(1);
            counts.unreadable_4k_page_count =
                counts.unreadable_4k_page_count.saturating_add(covered);
            continue;
        }
        walk_table(image, child, child_level, counts)
            .with_context(|| format!("walking AMD64 page-table entry {index} at level {level}"))?;
    }
    Ok(())
}

fn walk_non_pae(
    image: &MemoryImage,
    table_address: u64,
    is_directory: bool,
    counts: &mut Counts,
) -> Result<()> {
    let covered_by_table = if is_directory { 1 << 20 } else { 1 << 10 };
    if counts.page_tables_read >= MAX_TABLES {
        counts.truncated = true;
        counts.unreadable_mapping_count = counts.unreadable_mapping_count.saturating_add(1);
        counts.unreadable_4k_page_count = counts
            .unreadable_4k_page_count
            .saturating_add(covered_by_table);
        return Ok(());
    }
    counts.page_tables_read += 1;
    let bytes = match image.read_physical_range(table_address, PAGE_SIZE as usize) {
        Ok(bytes) => bytes,
        Err(_) => {
            counts.unreadable_mapping_count = counts.unreadable_mapping_count.saturating_add(1);
            counts.unreadable_4k_page_count = counts
                .unreadable_4k_page_count
                .saturating_add(covered_by_table);
            return Ok(());
        }
    };
    for (index, raw) in bytes.chunks_exact(4).enumerate() {
        let entry = u32::from_le_bytes(raw.try_into().expect("four-byte non-PAE entry"));
        let covered = if is_directory { 1 << 10 } else { 1 };
        if entry & 1 == 0 {
            counts.nonpresent_mapping_count = counts.nonpresent_mapping_count.saturating_add(1);
            counts.nonpresent_4k_page_count =
                counts.nonpresent_4k_page_count.saturating_add(covered);
            continue;
        }
        if !is_directory || entry & (1 << 7) != 0 {
            counts.valid_mapping_count = counts.valid_mapping_count.saturating_add(1);
            counts.valid_4k_page_count = counts.valid_4k_page_count.saturating_add(covered);
            if is_directory {
                counts.large_page_mappings = counts.large_page_mappings.saturating_add(1);
            }
            continue;
        }
        let child = u64::from(entry & 0xffff_f000);
        if child == 0 {
            counts.unreadable_mapping_count = counts.unreadable_mapping_count.saturating_add(1);
            counts.unreadable_4k_page_count =
                counts.unreadable_4k_page_count.saturating_add(covered);
            continue;
        }
        walk_non_pae(image, child, false, counts)
            .with_context(|| format!("walking non-PAE Windows table entry {index}"))?;
    }
    Ok(())
}

fn walk_pae(image: &MemoryImage, pdpt_address: u64, counts: &mut Counts) -> Result<()> {
    if counts.page_tables_read >= MAX_TABLES {
        counts.truncated = true;
        counts.unreadable_mapping_count = counts.unreadable_mapping_count.saturating_add(1);
        counts.unreadable_4k_page_count = counts.unreadable_4k_page_count.saturating_add(1 << 20);
        return Ok(());
    }
    counts.page_tables_read += 1;
    let bytes = match image.read_physical_range(pdpt_address, 32) {
        Ok(bytes) => bytes,
        Err(_) => {
            counts.unreadable_mapping_count = counts.unreadable_mapping_count.saturating_add(1);
            counts.unreadable_4k_page_count =
                counts.unreadable_4k_page_count.saturating_add(1 << 20);
            return Ok(());
        }
    };
    for (index, raw) in bytes.chunks_exact(8).enumerate() {
        let entry = u64::from_le_bytes(raw.try_into().expect("eight-byte PAE PDPT entry"));
        if entry & 1 == 0 {
            counts.nonpresent_mapping_count = counts.nonpresent_mapping_count.saturating_add(1);
            counts.nonpresent_4k_page_count =
                counts.nonpresent_4k_page_count.saturating_add(1 << 18);
            continue;
        }
        let directory = entry & X86_PAE_FRAME_MASK;
        if directory == 0 {
            counts.unreadable_mapping_count = counts.unreadable_mapping_count.saturating_add(1);
            counts.unreadable_4k_page_count =
                counts.unreadable_4k_page_count.saturating_add(1 << 18);
            continue;
        }
        walk_pae_directory(image, directory, counts)
            .with_context(|| format!("walking PAE Windows PDPT entry {index}"))?;
    }
    Ok(())
}

fn walk_pae_directory(image: &MemoryImage, address: u64, counts: &mut Counts) -> Result<()> {
    if counts.page_tables_read >= MAX_TABLES {
        counts.truncated = true;
        counts.unreadable_mapping_count = counts.unreadable_mapping_count.saturating_add(1);
        counts.unreadable_4k_page_count = counts.unreadable_4k_page_count.saturating_add(1 << 18);
        return Ok(());
    }
    counts.page_tables_read += 1;
    let bytes = match image.read_physical_range(address, PAGE_SIZE as usize) {
        Ok(bytes) => bytes,
        Err(_) => {
            counts.unreadable_mapping_count = counts.unreadable_mapping_count.saturating_add(1);
            counts.unreadable_4k_page_count =
                counts.unreadable_4k_page_count.saturating_add(1 << 18);
            return Ok(());
        }
    };
    for (index, raw) in bytes.chunks_exact(8).enumerate() {
        let entry = u64::from_le_bytes(raw.try_into().expect("eight-byte PAE directory entry"));
        if entry & 1 == 0 {
            counts.nonpresent_mapping_count = counts.nonpresent_mapping_count.saturating_add(1);
            counts.nonpresent_4k_page_count =
                counts.nonpresent_4k_page_count.saturating_add(1 << 9);
            continue;
        }
        if entry & (1 << 7) != 0 {
            counts.valid_mapping_count = counts.valid_mapping_count.saturating_add(1);
            counts.valid_4k_page_count = counts.valid_4k_page_count.saturating_add(1 << 9);
            counts.large_page_mappings = counts.large_page_mappings.saturating_add(1);
            continue;
        }
        let table = entry & X86_PAE_FRAME_MASK;
        if table == 0 {
            counts.unreadable_mapping_count = counts.unreadable_mapping_count.saturating_add(1);
            counts.unreadable_4k_page_count =
                counts.unreadable_4k_page_count.saturating_add(1 << 9);
            continue;
        }
        walk_pae_table(image, table, counts)
            .with_context(|| format!("walking PAE Windows directory entry {index}"))?;
    }
    Ok(())
}

fn walk_pae_table(image: &MemoryImage, address: u64, counts: &mut Counts) -> Result<()> {
    if counts.page_tables_read >= MAX_TABLES {
        counts.truncated = true;
        counts.unreadable_mapping_count = counts.unreadable_mapping_count.saturating_add(1);
        counts.unreadable_4k_page_count = counts.unreadable_4k_page_count.saturating_add(1 << 9);
        return Ok(());
    }
    counts.page_tables_read += 1;
    let bytes = match image.read_physical_range(address, PAGE_SIZE as usize) {
        Ok(bytes) => bytes,
        Err(_) => {
            counts.unreadable_mapping_count = counts.unreadable_mapping_count.saturating_add(1);
            counts.unreadable_4k_page_count =
                counts.unreadable_4k_page_count.saturating_add(1 << 9);
            return Ok(());
        }
    };
    for raw in bytes.chunks_exact(8) {
        let entry = u64::from_le_bytes(raw.try_into().expect("eight-byte PAE table entry"));
        if entry & 1 == 0 {
            counts.nonpresent_mapping_count = counts.nonpresent_mapping_count.saturating_add(1);
            counts.nonpresent_4k_page_count = counts.nonpresent_4k_page_count.saturating_add(1);
        } else {
            counts.valid_mapping_count = counts.valid_mapping_count.saturating_add(1);
            counts.valid_4k_page_count = counts.valid_4k_page_count.saturating_add(1);
        }
    }
    Ok(())
}

fn pages_covered(level: u8) -> u64 {
    match level {
        0 | 1 => 1,
        2 => 1 << 9,
        3 => 1 << 18,
        _ => 1 << 27,
    }
}

fn table_coverage(level: u8) -> u64 {
    pages_covered(level).saturating_mul(512)
}
