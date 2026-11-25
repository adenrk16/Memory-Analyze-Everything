use anyhow::{Context, Result};
use serde::Serialize;

use crate::image::MemoryImage;
use crate::windows_processes::scan_windows_processes;

const PAGE_SIZE: u64 = 0x1000;
const X64_FRAME_MASK: u64 = 0x000f_ffff_ffff_f000;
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

/// Count AMD64 Windows page-table mapping extents and their covered 4 KiB pages.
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

    if !matches!(
        processes.selected_layout,
        Some("Windows 6.1.7601 x64" | "PDB-derived AMD64 EPROCESS")
    ) {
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
            limitations: vec!["Page-table traversal currently supports AMD64 Windows layouts."],
        });
    }

    let mut counts = Counts::default();
    let root = system.directory_table_base & X64_FRAME_MASK;
    if root == 0 {
        return Ok(WindowsStatisticsResult {
            extractor: "windows_statistics",
            status: "blocked",
            architecture: "AMD64",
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
            limitations: vec!["The recovered system directory-table base has no page-table frame."],
        });
    }
    walk_table(image, root, 4, &mut counts)?;
    Ok(WindowsStatisticsResult {
        extractor: "windows_statistics",
        status: "partial",
        architecture: "AMD64",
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
        limitations: vec![
            "Mapping counts follow page-table extents; they are not counts of individual 4 KiB pages. Nonpresent entries are grouped together rather than split into pagefile, transition, and other invalid states.",
            "The scan covers the canonical AMD64 virtual address space and is capped at 500,000 page tables.",
        ],
    })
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
