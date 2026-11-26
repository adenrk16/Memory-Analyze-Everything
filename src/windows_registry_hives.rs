use anyhow::Result;
use memchr::memmem;
use serde::Serialize;
use std::collections::{HashMap, HashSet};

use crate::image::MemoryImage;
use crate::windows_files::read_unicode_descriptor_with_mode;
use crate::windows_processes::{WindowsProcessResult, scan_windows_processes};
use crate::windows_x86_paging::{WindowsX86PagingMode, detect_xp_paging_mode, read_xp_range};
use crate::x86_paging::{
    map_kernel_physical_addresses_x86_64, map_kernel_physical_addresses_x86_non_pae,
    map_kernel_physical_addresses_x86_pae, read_virtual_range_windows_x86_64,
    translate_windows_x86_64,
};

const WINDOWS_7_X64: &str = "Windows 6.1.7601 x64";
const WINDOWS_XP_SP3_X86: &str = "Windows XP SP3 x86";
const PDB_AMD64: &str = "PDB-derived AMD64 EPROCESS";
const HIVE_POOL_TAG: &[u8; 4] = b"CM10";
const HIVE_SIGNATURE: u32 = 0xbee0_bee0;
const MAX_HIVES: usize = 100_000;
const MAX_BIG_POOL_ENTRIES: usize = 1_000_000;
const MAX_BIG_POOL_ALLOCATION_SIZE: usize = 64 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct WindowsRegistryHive {
    /// Source-file offset of the _CMHIVE body in the captured memory image.
    pub file_offset: u64,
    /// Physical address when supplied by the image format.
    pub physical_address: Option<u64>,
    /// Kernel virtual aliases are derived from the System process page tables.
    pub virtual_address: Option<u64>,
    pub name: Option<String>,
    pub signature: u32,
    pub hive_list_flink: u64,
    pub hive_list_blink: u64,
    pub active_list_member: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pool_header_file_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pool_index: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pool_type: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pool_block_size: Option<u16>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsRegistryHiveResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub page_frame_source: &'static str,
    pub hives: Vec<WindowsRegistryHive>,
    pub active_list_status: &'static str,
    pub active_list_count: Option<usize>,
    pub scanned_pool_tags: usize,
    pub pool_candidates: usize,
    pub rejected_candidates: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HiveView {
    Combined,
    ActiveList,
    PoolScan,
}

impl HiveView {
    fn extractor(self) -> &'static str {
        match self {
            Self::Combined => "windows_registry_hives",
            Self::ActiveList => "windows_hivelist",
            Self::PoolScan => "windows_hivescan",
        }
    }
}

#[derive(Clone, Copy)]
struct HiveLayout {
    pointer_width: usize,
    pool_header_size: usize,
    pool_alignment: usize,
    cmhive_size: usize,
    file_full_path_offset: usize,
    file_user_name_offset: usize,
    hive_root_path_offset: Option<usize>,
    hive_list_offset: usize,
    pool_index_limit: Option<u8>,
}

const WIN7_LAYOUT: HiveLayout = HiveLayout {
    pointer_width: 8,
    pool_header_size: 0x10,
    pool_alignment: 0x10,
    cmhive_size: 0xbe8,
    file_full_path_offset: 0x6d8,
    file_user_name_offset: 0x6e8,
    hive_root_path_offset: Some(0x6f8),
    hive_list_offset: 0x5d8,
    pool_index_limit: Some(5),
};

const XP_LAYOUT: HiveLayout = HiveLayout {
    pointer_width: 4,
    pool_header_size: 8,
    pool_alignment: 8,
    cmhive_size: 0x49c,
    file_full_path_offset: 0x248,
    file_user_name_offset: 0x250,
    hive_root_path_offset: None,
    hive_list_offset: 0x224,
    pool_index_limit: Some(5),
};

fn pdb_hive_layout(
    layout: &crate::windows_symbols::WindowsPdbRegistryLayout,
) -> Option<HiveLayout> {
    let add =
        |left: Option<u64>, right: Option<u64>| usize::try_from(left?.checked_add(right?)?).ok();
    let cmhive_hive = layout.cmhive_hive;
    let cmhive_size = usize::try_from(layout.cmhive_size).ok()?;
    let cmhive_hive_list = add(cmhive_hive, layout.cmhive_hive_list)?;
    let file_full_path_offset = add(cmhive_hive, layout.cmhive_file_full_path)?;
    let file_user_name_offset = add(cmhive_hive, layout.cmhive_file_user_name)?;
    let hive_root_path_offset = add(cmhive_hive, layout.cmhive_hive_root_path)?;
    let hhive_size = usize::try_from(layout.hhive_size).ok()?;
    let hive_baseblock_offset = add(cmhive_hive, layout.hhive_base_block)?;
    let hive_flat_offset = add(cmhive_hive, layout.hhive_flat_offset)?;
    let hive_version_offset = add(cmhive_hive, layout.hhive_version)?;
    let hive_storage_offset = add(cmhive_hive, layout.hhive_storage)?;
    let dual_size = layout.dual_size;
    let cmhive_hive = usize::try_from(cmhive_hive?).ok()?;
    let flat_bit = u8::try_from(layout.hhive_flat_bit?).ok()?;
    if flat_bit > 7
        || !hive_baseblock_offset
            .checked_add(8)
            .is_some_and(|end| end <= cmhive_hive.saturating_add(hhive_size))
        || !hive_flat_offset
            .checked_add(1)
            .is_some_and(|end| end <= cmhive_hive.saturating_add(hhive_size))
        || !hive_version_offset
            .checked_add(4)
            .is_some_and(|end| end <= cmhive_hive.saturating_add(hhive_size))
        || !hive_storage_offset
            .checked_add(usize::try_from(dual_size.checked_mul(2)?).ok()?)
            .is_some_and(|end| end <= cmhive_hive.saturating_add(hhive_size))
        || cmhive_hive_list.checked_add(16)? > cmhive_size
        || file_full_path_offset.checked_add(16)? > cmhive_size
        || file_user_name_offset.checked_add(16)? > cmhive_size
        || hive_root_path_offset.checked_add(16)? > cmhive_size
    {
        return None;
    }
    Some(HiveLayout {
        pointer_width: 8,
        pool_header_size: 0x10,
        pool_alignment: 0x10,
        cmhive_size,
        file_full_path_offset,
        file_user_name_offset,
        hive_root_path_offset: Some(hive_root_path_offset),
        hive_list_offset: cmhive_hive_list,
        pool_index_limit: None,
    })
}

#[derive(Clone)]
struct ScannedHive {
    hive: WindowsRegistryHive,
    mapping_address: u64,
    known_virtual_address: Option<u64>,
    discovery_source: HiveDiscoverySource,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HiveDiscoverySource {
    ActiveList,
    PoolScan,
}

pub fn scan_windows_registry_hives(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsRegistryHiveResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    extract_windows_registry_hives(image, &processes, max_results)
}

pub fn scan_windows_registry_hivelist(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsRegistryHiveResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    extract_windows_registry_hives_view(image, &processes, max_results, HiveView::ActiveList)
}

pub fn scan_windows_registry_hivescan(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsRegistryHiveResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    extract_windows_registry_hives_view(image, &processes, max_results, HiveView::PoolScan)
}

pub fn extract_windows_registry_hives(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    max_results: usize,
) -> Result<WindowsRegistryHiveResult> {
    extract_windows_registry_hives_view(image, processes, max_results, HiveView::Combined)
}

fn extract_windows_registry_hives_view(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    max_results: usize,
    view: HiveView,
) -> Result<WindowsRegistryHiveResult> {
    let mut result = extract_windows_registry_hives_core(image, processes, max_results, view)?;
    result.extractor = view.extractor();
    Ok(result)
}

fn extract_windows_registry_hives_core(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    max_results: usize,
    view: HiveView,
) -> Result<WindowsRegistryHiveResult> {
    let max_results = max_results.clamp(1, MAX_HIVES);
    let (layout_name, layout) = match processes.selected_layout {
        Some(WINDOWS_7_X64) => (WINDOWS_7_X64, WIN7_LAYOUT),
        Some(WINDOWS_XP_SP3_X86) => (WINDOWS_XP_SP3_X86, XP_LAYOUT),
        Some(PDB_AMD64) => match processes.registry_layout.as_ref().and_then(pdb_hive_layout) {
            Some(layout) => (PDB_AMD64, layout),
            None => {
                return Ok(incomplete_result(
                    image,
                    Some(PDB_AMD64),
                    max_results,
                    "The matching kernel PDB does not contain a bounded _CMHIVE/_HHIVE layout.",
                ));
            }
        },
        selected_layout => {
            return Ok(incomplete_result(
                image,
                selected_layout,
                max_results,
                "Registry hive pool scanning supports Windows 7 SP1 x64, XP SP3 x86, and AMD64 images with matching _CMHIVE/_HHIVE PDB layouts.",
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
            "System process directory-table base is unavailable for hive name and virtual-address reads.",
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
    let mut scanned_hives = Vec::new();
    let mut visited = HashSet::new();
    let needs_big_pool = processes.selected_layout == Some(PDB_AMD64)
        && processes.registry_layout.as_ref().is_some_and(|layout| {
            layout.pool_big_page_table_rva.is_some()
                && layout.pool_big_page_table_size_rva.is_some()
                && layout.pool_tracker_big_pages_size.is_some()
                && layout.pool_tracker_big_pages_va.is_some()
                && layout.pool_tracker_big_pages_key.is_some()
                && layout.pool_tracker_big_pages_number_of_bytes.is_some()
        })
        && (image
            .windows_crash_dump_info()
            .is_none_or(|dump| dump.minor_version >= 9600));
    let should_try_direct_list =
        view == HiveView::ActiveList || (view == HiveView::Combined && !needs_big_pool);
    let direct_list_hives =
        if should_try_direct_list && processes.selected_layout == Some(PDB_AMD64) {
            processes
                .registry_layout
                .as_ref()
                .and_then(|pdb_layout| pdb_layout.cmp_hive_list_head_rva)
                .and_then(|list_head_rva| {
                    crate::windows_kernel_modules::discover_pdb_kernel_base(
                        image, processes, system_dtb,
                    )
                    .ok()
                    .flatten()
                    .and_then(|kernel_base| {
                        kernel_base
                            .checked_add(u64::from(list_head_rva))
                            .and_then(|head| {
                                scan_active_hive_list(
                                    image,
                                    system_dtb,
                                    head,
                                    layout_name,
                                    layout,
                                    max_results,
                                )
                            })
                    })
                })
        } else {
            None
        };

    if let Some(active_hives) = direct_list_hives {
        for scanned in active_hives {
            visited.insert(scanned.hive.file_offset);
            scanned_hives.push(scanned);
        }
    } else if needs_big_pool {
        let Some(pdb_layout) = processes.registry_layout.as_ref() else {
            return Ok(incomplete_result(
                image,
                Some(layout_name),
                max_results,
                "the matching kernel PDB does not provide a registry big-page pool layout",
            ));
        };
        let (
            Some(table_rva),
            Some(table_size_rva),
            Some(entry_size),
            Some(va_offset),
            Some(key_offset),
            Some(bytes_offset),
        ) = (
            pdb_layout.pool_big_page_table_rva,
            pdb_layout.pool_big_page_table_size_rva,
            pdb_layout.pool_tracker_big_pages_size,
            pdb_layout.pool_tracker_big_pages_va,
            pdb_layout.pool_tracker_big_pages_key,
            pdb_layout.pool_tracker_big_pages_number_of_bytes,
        )
        else {
            return Ok(incomplete_result(
                image,
                Some(layout_name),
                max_results,
                "the matching kernel PDB is missing PoolBigPageTable, PoolBigPageTableSize, or bounded _POOL_TRACKER_BIG_PAGES fields",
            ));
        };
        let big_pool_layout = BigPoolLayout {
            table_rva,
            table_size_rva,
            entry_size: usize::try_from(entry_size).unwrap_or(usize::MAX),
            va_offset: usize::try_from(va_offset).unwrap_or(usize::MAX),
            key_offset: usize::try_from(key_offset).unwrap_or(usize::MAX),
            number_of_bytes_offset: usize::try_from(bytes_offset).unwrap_or(usize::MAX),
        };
        let scan = scan_big_pool_hives(
            image,
            processes,
            system_dtb,
            layout,
            big_pool_layout,
            max_results,
        );
        let (tags, candidates, rejected, was_truncated, big_hives) = match scan {
            Ok(result) => result,
            Err(error) => {
                return Ok(incomplete_result(
                    image,
                    Some(layout_name),
                    max_results,
                    &format!("Windows big-page pool scan did not complete: {error:#}"),
                ));
            }
        };
        scanned_pool_tags = tags;
        pool_candidates = candidates;
        rejected_candidates = rejected;
        truncated = was_truncated;
        for scanned in big_hives {
            visited.insert(scanned.hive.file_offset);
            scanned_hives.push(scanned);
        }
    } else {
        // CMHIVE is directly allocated from pool, so its body starts immediately
        // after POOL_HEADER. Volatility's hivescan checks the allocation size and
        // signature rather than restricting the pool type.
        image.scan_image_chunks_while(0x2000, |physical_start, file_start, owned_len, bytes| {
            for tag_offset in memmem::find_iter(bytes, HIVE_POOL_TAG) {
                if tag_offset >= owned_len || tag_offset < 4 {
                    continue;
                }
                scanned_pool_tags = scanned_pool_tags.saturating_add(1);
                let pool_header_offset = tag_offset - 4;
                let Some(header_end) = pool_header_offset.checked_add(layout.pool_header_size)
                else {
                    rejected_candidates = rejected_candidates.saturating_add(1);
                    continue;
                };
                let Some(header) = bytes.get(pool_header_offset..header_end) else {
                    rejected_candidates = rejected_candidates.saturating_add(1);
                    continue;
                };
                let (pool_index, block_size, pool_type) = parse_pool_header(header, layout_name);
                let allocation_size = usize::from(block_size).saturating_mul(layout.pool_alignment);
                // Volatility's CM10 pool constraint uses a conservative 800-byte
                // minimum and validates _CMHIVE.Hive by signature. The one-byte
                // POOL_HEADER BlockSize field cannot describe every modern hive
                // allocation, so requiring the complete PDB structure size here
                // drops valid candidates on raw pre-Windows-8.1 captures.
                let minimum_allocation_size = if layout_name == PDB_AMD64 {
                    800
                } else {
                    layout.cmhive_size
                };
                if layout
                    .pool_index_limit
                    .is_some_and(|limit| pool_index >= limit)
                    || allocation_size < minimum_allocation_size
                    || (layout_name == PDB_AMD64 && pool_type != 0 && pool_type.is_multiple_of(2))
                {
                    rejected_candidates = rejected_candidates.saturating_add(1);
                    continue;
                }
                pool_candidates = pool_candidates.saturating_add(1);
                let body_offset = header_end;
                let Some(body_end) = body_offset.checked_add(layout.cmhive_size) else {
                    rejected_candidates = rejected_candidates.saturating_add(1);
                    continue;
                };
                let Some(body) = bytes.get(body_offset..body_end) else {
                    rejected_candidates = rejected_candidates.saturating_add(1);
                    continue;
                };
                let signature = read_u32(body, 0).unwrap_or(0);
                let hive_list_flink =
                    read_pointer(body, layout.hive_list_offset, layout.pointer_width).unwrap_or(0);
                let hive_list_blink = read_pointer(
                    body,
                    layout.hive_list_offset + layout.pointer_width,
                    layout.pointer_width,
                )
                .unwrap_or(0);
                if signature != HIVE_SIGNATURE
                    && !(layout_name == PDB_AMD64
                        && is_kernel_pointer(hive_list_flink)
                        && is_kernel_pointer(hive_list_blink)
                        && hive_list_flink & 7 == 0
                        && hive_list_blink & 7 == 0)
                {
                    rejected_candidates = rejected_candidates.saturating_add(1);
                    continue;
                }
                let file_offset = file_start + body_offset as u64;
                if !visited.insert(file_offset) {
                    continue;
                }
                if scanned_hives.len() >= max_results {
                    truncated = true;
                    return Ok(false);
                }
                let mapping_address = physical_start
                    .map(|start| start + body_offset as u64)
                    .unwrap_or(file_offset);
                let name =
                    read_hive_name(image, system_dtb, body, layout_name, layout, paging_mode);
                scanned_hives.push(ScannedHive {
                    hive: WindowsRegistryHive {
                        file_offset,
                        physical_address: physical_start
                            .map(|start| start + body_offset as u64)
                            .filter(|address| image.physical_to_file_offset(*address).is_some()),
                        virtual_address: None,
                        name,
                        signature,
                        hive_list_flink,
                        hive_list_blink,
                        active_list_member: None,
                        pool_header_file_offset: Some(file_start + pool_header_offset as u64),
                        pool_index: Some(pool_index),
                        pool_type: Some(pool_type),
                        pool_block_size: Some(block_size),
                    },
                    mapping_address,
                    known_virtual_address: None,
                    discovery_source: HiveDiscoverySource::PoolScan,
                });
            }
            Ok(true)
        })?;
    }

    let mappings = map_hive_addresses(image, system_dtb, layout, &scanned_hives, paging_mode)?;
    for scanned in &mut scanned_hives {
        if let Some(virtual_address) = scanned.known_virtual_address {
            scanned.hive.virtual_address = Some(virtual_address);
            continue;
        }
        let mut aliases = mappings
            .get(&scanned.mapping_address)
            .into_iter()
            .flatten()
            .copied()
            .collect::<Vec<_>>();
        aliases.retain(|address| {
            let Ok(header) = read_virtual(image, system_dtb, *address, 4, layout_name, paging_mode)
            else {
                return false;
            };
            if read_u32(&header, 0) == Some(HIVE_SIGNATURE) {
                return true;
            }
            if layout_name != PDB_AMD64 {
                return false;
            }
            let Some(node) = address.checked_add(layout.hive_list_offset as u64) else {
                return false;
            };
            let Ok(links) = read_virtual(
                image,
                system_dtb,
                node,
                layout.pointer_width * 2,
                layout_name,
                paging_mode,
            ) else {
                return false;
            };
            read_pointer(&links, 0, layout.pointer_width) == Some(scanned.hive.hive_list_flink)
                && read_pointer(&links, layout.pointer_width, layout.pointer_width)
                    == Some(scanned.hive.hive_list_blink)
        });
        aliases.sort_unstable();
        aliases.dedup();
        if aliases.len() == 1 {
            scanned.hive.virtual_address = aliases.first().copied();
        }
    }

    let (active_list_status, active_list_members) = validate_active_hive_list(
        image,
        system_dtb,
        layout_name,
        layout,
        &scanned_hives,
        paging_mode,
    );
    if active_list_status == "complete" {
        for scanned in &mut scanned_hives {
            scanned.hive.active_list_member =
                Some(active_list_members.contains(&scanned.hive.file_offset));
        }
    }

    match view {
        HiveView::Combined => {}
        HiveView::ActiveList => {
            scanned_hives.retain(|scanned| scanned.hive.active_list_member == Some(true));
        }
        HiveView::PoolScan => {
            scanned_hives
                .retain(|scanned| scanned.discovery_source == HiveDiscoverySource::PoolScan);
        }
    }
    let mut hives = scanned_hives
        .into_iter()
        .map(|scanned| scanned.hive)
        .collect::<Vec<_>>();
    hives.sort_unstable_by_key(|hive| hive.file_offset);
    let view_incomplete = view == HiveView::ActiveList && active_list_status != "complete";
    let status = if truncated || view_incomplete {
        "incomplete"
    } else if hives.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    let recovered = hives.len();
    Ok(WindowsRegistryHiveResult {
        extractor: "windows_registry_hives",
        status,
        selected_layout: Some(layout_name),
        page_frame_source: image.page_frame_source(),
        hives,
        active_list_status,
        active_list_count: (active_list_status == "complete").then_some(active_list_members.len()),
        scanned_pool_tags,
        pool_candidates,
        rejected_candidates,
        result_limit: max_results,
        truncated,
        completed_checks: {
            let mut checks = vec![match view {
                HiveView::ActiveList => format!(
                    "selected active registry hives after HiveList traversal status={active_list_status}"
                ),
                HiveView::PoolScan if needs_big_pool => {
                    format!("scanned PoolBigPageTable for {HIVE_POOL_TAG:?} live allocations")
                }
                HiveView::PoolScan => {
                    format!("scanned mapped memory for {HIVE_POOL_TAG:?} pool candidates")
                }
                HiveView::Combined if needs_big_pool => {
                    format!("scanned PoolBigPageTable for {HIVE_POOL_TAG:?} live allocations")
                }
                HiveView::Combined => {
                    format!("scanned mapped memory for the {HIVE_POOL_TAG:?} _CMHIVE pool tag")
                }
            }];
            if view != HiveView::ActiveList {
                checks.push(format!(
                    "validated pool allocation bounds and HHIVE signature using {layout_name}"
                ));
            }
            checks.push(
                "read hive names from FileFullPath, FileUserName, or HiveRootPath when mapped"
                    .to_string(),
            );
            if view != HiveView::ActiveList {
                checks.push(format!(
                    "active HiveList traversal status={active_list_status}; members={}",
                    active_list_members.len()
                ));
            }
            checks.push(format!(
                "pool tags scanned={scanned_pool_tags}; eligible allocations={pool_candidates}; registry hives recovered={recovered}"
            ));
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
            "Registry hive discovery uses fixed pool layouts for Windows 7/XP and matching PDB big-pool table layouts for supported Windows 8.1+ AMD64 builds; candidates may be stale or freed.",
            "Active hive-list membership is reported only after the list head and reciprocal links validate; otherwise membership remains unknown.",
            "XP flat VMware page-frame reads are a disclosed hypothesis when no snapshot map exists; physical addresses remain unknown in that case.",
        ],
    })
}

fn scan_active_hive_list(
    image: &MemoryImage,
    dtb: u64,
    head: u64,
    layout_name: &str,
    layout: HiveLayout,
    max_results: usize,
) -> Option<Vec<ScannedHive>> {
    if !is_kernel_pointer(head) || head & 7 != 0 {
        return None;
    }
    let read_link = |address| read_virtual(image, dtb, address, 16, layout_name, None).ok();
    let root = read_link(head)?;
    let first = read_u64(&root, 0)?;
    let last = read_u64(&root, 8)?;
    if !is_kernel_pointer(first) || !is_kernel_pointer(last) {
        return None;
    }
    let mut current = first;
    let mut previous = head;
    let mut scanned = Vec::new();
    let mut seen = HashSet::new();
    while current != head {
        if scanned.len() >= max_results || !is_kernel_pointer(current) || current & 7 != 0 {
            return None;
        }
        let body_va = current.checked_sub(layout.hive_list_offset as u64)?;
        if !seen.insert(body_va) {
            return None;
        }
        let links = read_link(current)?;
        let next = read_u64(&links, 0)?;
        let back = read_u64(&links, 8)?;
        if back != previous || !is_kernel_pointer(next) || next & 7 != 0 {
            return None;
        }
        let body = read_virtual(image, dtb, body_va, layout.cmhive_size, layout_name, None).ok()?;
        if read_u32(&body, 0) != Some(HIVE_SIGNATURE) {
            return None;
        }
        let physical_address = translate_windows_x86_64(image, dtb, body_va)
            .ok()
            .flatten()?;
        let file_offset = image.physical_to_file_offset(physical_address)?;
        let name = read_hive_name(image, dtb, &body, layout_name, layout, None);
        scanned.push(ScannedHive {
            hive: WindowsRegistryHive {
                file_offset,
                physical_address: Some(physical_address),
                virtual_address: Some(body_va),
                name,
                signature: HIVE_SIGNATURE,
                hive_list_flink: next,
                hive_list_blink: back,
                active_list_member: Some(true),
                pool_header_file_offset: None,
                pool_index: None,
                pool_type: None,
                pool_block_size: None,
            },
            mapping_address: physical_address,
            known_virtual_address: Some(body_va),
            discovery_source: HiveDiscoverySource::ActiveList,
        });
        previous = current;
        current = next;
    }
    if previous != last || scanned.is_empty() {
        return None;
    }
    let tail = read_link(last)?;
    if read_u64(&tail, 8)? != previous {
        return None;
    }
    Some(scanned)
}

fn validate_active_hive_list(
    image: &MemoryImage,
    dtb: u64,
    layout_name: &str,
    layout: HiveLayout,
    hives: &[ScannedHive],
    paging_mode: Option<WindowsX86PagingMode>,
) -> (&'static str, HashSet<u64>) {
    let nodes = hives
        .iter()
        .filter_map(|hive| {
            hive.hive
                .virtual_address
                .map(|address| (address + layout.hive_list_offset as u64, hive))
        })
        .collect::<HashMap<_, _>>();
    if nodes.len() != hives.len() || hives.is_empty() {
        return ("incomplete", HashSet::new());
    }
    let roots = hives
        .iter()
        .flat_map(|hive| [hive.hive.hive_list_flink, hive.hive.hive_list_blink])
        .filter(|address| !nodes.contains_key(address))
        .collect::<HashSet<_>>();
    if roots.is_empty() {
        return ("incomplete", HashSet::new());
    }
    let mut valid_lists = Vec::new();
    for head in roots {
        let entry_size = layout.pointer_width * 2;
        let Ok(head_entry) = read_virtual(image, dtb, head, entry_size, layout_name, paging_mode)
        else {
            continue;
        };
        let (Some(first), Some(last)) = (
            read_pointer(&head_entry, 0, layout.pointer_width),
            read_pointer(&head_entry, layout.pointer_width, layout.pointer_width),
        ) else {
            continue;
        };
        if !nodes.contains_key(&first) || !nodes.contains_key(&last) {
            continue;
        }
        let mut members = HashSet::new();
        let mut current = first;
        let mut previous = head;
        let mut valid = true;
        while current != head {
            let Some(scanned) = nodes.get(&current) else {
                valid = false;
                break;
            };
            if !members.insert(scanned.hive.file_offset) || members.len() > hives.len() {
                valid = false;
                break;
            }
            let Ok(entry) = read_virtual(image, dtb, current, entry_size, layout_name, paging_mode)
            else {
                valid = false;
                break;
            };
            let (Some(next), Some(back)) = (
                read_pointer(&entry, 0, layout.pointer_width),
                read_pointer(&entry, layout.pointer_width, layout.pointer_width),
            ) else {
                valid = false;
                break;
            };
            if back != previous
                || next != scanned.hive.hive_list_flink
                || back != scanned.hive.hive_list_blink
                || (next != head && !nodes.contains_key(&next))
            {
                valid = false;
                break;
            }
            previous = current;
            current = next;
        }
        if valid && previous == last && !members.is_empty() {
            valid_lists.push(members);
        }
    }
    if valid_lists.len() == 1 {
        ("complete", valid_lists.pop().unwrap())
    } else {
        ("incomplete", HashSet::new())
    }
}

#[derive(Clone, Copy)]
struct BigPoolLayout {
    table_rva: u32,
    table_size_rva: u32,
    entry_size: usize,
    va_offset: usize,
    key_offset: usize,
    number_of_bytes_offset: usize,
}

fn scan_big_pool_hives(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    system_dtb: u64,
    hive_layout: HiveLayout,
    pool_layout: BigPoolLayout,
    max_results: usize,
) -> Result<(usize, usize, usize, bool, Vec<ScannedHive>)> {
    let kernel_base = if let Some(dump) = image.windows_crash_dump_info() {
        let kdbg =
            read_virtual_range_windows_x86_64(image, system_dtb, dump.debugger_data_block, 0x20)?;
        if read_u32(&kdbg, 0x10) != Some(u32::from_le_bytes(*b"KDBG"))
            || read_u32(&kdbg, 0x14).is_none_or(|size| size < 0x20)
        {
            anyhow::bail!("Windows big-pool registry scan found an invalid KDBG block");
        }
        read_u64(&kdbg, 0x18).filter(|address| is_kernel_pointer(*address))
    } else {
        crate::windows_kernel_modules::discover_pdb_kernel_base(image, processes, system_dtb)?
    }
    .ok_or_else(|| anyhow::anyhow!("Windows big-pool scan could not validate a kernel base"))?;
    let table_pointer_address = kernel_base
        .checked_add(u64::from(pool_layout.table_rva))
        .ok_or_else(|| anyhow::anyhow!("big-pool table pointer address overflows"))?;
    let table_count_address = kernel_base
        .checked_add(u64::from(pool_layout.table_size_rva))
        .ok_or_else(|| anyhow::anyhow!("big-pool table size address overflows"))?;
    let table_pointer_bytes =
        read_virtual_range_windows_x86_64(image, system_dtb, table_pointer_address, 8)?;
    let table_count_bytes =
        read_virtual_range_windows_x86_64(image, system_dtb, table_count_address, 4)?;
    let Some(table_address) = read_u64(&table_pointer_bytes, 0)
        .filter(|address| is_kernel_pointer(*address) && address.is_multiple_of(8))
    else {
        anyhow::bail!("PoolBigPageTable is null, unaligned, or outside kernel address space");
    };
    let Some(table_count) = read_u32(&table_count_bytes, 0).map(|count| count as usize) else {
        anyhow::bail!("PoolBigPageTableSize is unreadable");
    };
    if table_count == 0 || table_count > MAX_BIG_POOL_ENTRIES {
        anyhow::bail!("PoolBigPageTableSize exceeds the one-million-entry bound");
    }
    let Some(table_bytes_size) = table_count.checked_mul(pool_layout.entry_size) else {
        anyhow::bail!("big-pool table byte size overflows");
    };
    let table_bytes =
        read_virtual_range_windows_x86_64(image, system_dtb, table_address, table_bytes_size)?;
    let fields_fit = |offset: usize, width: usize| {
        offset
            .checked_add(width)
            .is_some_and(|end| end <= pool_layout.entry_size)
    };
    if pool_layout.entry_size < 20
        || pool_layout.entry_size > 0x1000
        || !fields_fit(pool_layout.va_offset, 8)
        || !fields_fit(pool_layout.key_offset, 4)
        || !fields_fit(pool_layout.number_of_bytes_offset, 8)
    {
        anyhow::bail!("_POOL_TRACKER_BIG_PAGES fields exceed the validated PDB type size");
    }
    let mut tags = 0usize;
    let mut candidates = 0usize;
    let mut rejected = 0usize;
    let mut truncated = false;
    let mut hives = Vec::new();
    let mut visited = HashSet::new();
    for entry in table_bytes.chunks_exact(pool_layout.entry_size) {
        let (Some(allocation_va), Some(key), Some(allocation_size)) = (
            read_u64(entry, pool_layout.va_offset),
            read_u32(entry, pool_layout.key_offset),
            read_u64(entry, pool_layout.number_of_bytes_offset)
                .and_then(|size| usize::try_from(size).ok()),
        ) else {
            rejected = rejected.saturating_add(1);
            continue;
        };
        if key != u32::from_le_bytes(*HIVE_POOL_TAG) {
            continue;
        }
        tags = tags.saturating_add(1);
        if allocation_va & 1 != 0
            || !is_kernel_pointer(allocation_va)
            || allocation_size < hive_layout.cmhive_size
            || allocation_size > MAX_BIG_POOL_ALLOCATION_SIZE
        {
            rejected = rejected.saturating_add(1);
            continue;
        }
        candidates = candidates.saturating_add(1);
        let body = match read_virtual_range_windows_x86_64(
            image,
            system_dtb,
            allocation_va,
            hive_layout.cmhive_size,
        ) {
            Ok(body) => body,
            Err(_) => {
                rejected = rejected.saturating_add(1);
                continue;
            }
        };
        if read_u32(&body, 0) != Some(HIVE_SIGNATURE) {
            rejected = rejected.saturating_add(1);
            continue;
        }
        let Ok(Some(physical_address)) = translate_windows_x86_64(image, system_dtb, allocation_va)
        else {
            rejected = rejected.saturating_add(1);
            continue;
        };
        let Some(file_offset) = image.physical_to_file_offset(physical_address) else {
            rejected = rejected.saturating_add(1);
            continue;
        };
        if !visited.insert(file_offset) {
            continue;
        }
        if hives.len() >= max_results {
            truncated = true;
            break;
        }
        let name = read_hive_name(image, system_dtb, &body, PDB_AMD64, hive_layout, None);
        hives.push(ScannedHive {
            hive: WindowsRegistryHive {
                file_offset,
                physical_address: Some(physical_address),
                virtual_address: Some(allocation_va),
                name,
                signature: HIVE_SIGNATURE,
                hive_list_flink: read_pointer(
                    &body,
                    hive_layout.hive_list_offset,
                    hive_layout.pointer_width,
                )
                .unwrap_or(0),
                hive_list_blink: read_pointer(
                    &body,
                    hive_layout.hive_list_offset + hive_layout.pointer_width,
                    hive_layout.pointer_width,
                )
                .unwrap_or(0),
                active_list_member: None,
                pool_header_file_offset: None,
                pool_index: None,
                pool_type: None,
                pool_block_size: None,
            },
            mapping_address: physical_address,
            known_virtual_address: Some(allocation_va),
            discovery_source: HiveDiscoverySource::PoolScan,
        });
    }
    Ok((tags, candidates, rejected, truncated, hives))
}

fn is_kernel_pointer(address: u64) -> bool {
    (0xffff_8000_0000_0000..0xffff_ffff_ffff_f000).contains(&address)
}

fn map_hive_addresses(
    image: &MemoryImage,
    dtb: u64,
    layout: HiveLayout,
    hives: &[ScannedHive],
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<HashMap<u64, Vec<u64>>> {
    let addresses = hives
        .iter()
        .filter(|hive| hive.known_virtual_address.is_none())
        .map(|hive| hive.mapping_address)
        .collect::<Vec<_>>();
    if addresses.is_empty() {
        return Ok(HashMap::new());
    }
    if layout.pointer_width == 8 {
        map_kernel_physical_addresses_x86_64(image, dtb, &addresses)
    } else {
        match paging_mode.ok_or_else(|| anyhow::anyhow!("XP paging mode was not validated"))? {
            WindowsX86PagingMode::Pae => {
                map_kernel_physical_addresses_x86_pae(image, dtb, &addresses)
            }
            WindowsX86PagingMode::NonPae => {
                map_kernel_physical_addresses_x86_non_pae(image, dtb, &addresses)
            }
        }
    }
}

fn read_hive_name(
    image: &MemoryImage,
    dtb: u64,
    body: &[u8],
    layout_name: &str,
    layout: HiveLayout,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Option<String> {
    let mut offsets = vec![layout.file_full_path_offset, layout.file_user_name_offset];
    if let Some(root_offset) = layout.hive_root_path_offset {
        offsets.push(root_offset);
    }
    offsets.into_iter().find_map(|offset| {
        let size = if layout.pointer_width == 8 { 16 } else { 8 };
        let descriptor = body.get(offset..offset.checked_add(size)?)?;
        read_unicode_descriptor_with_mode(
            image,
            dtb,
            descriptor,
            layout.pointer_width,
            layout_name,
            paging_mode,
        )
        .filter(|name| !name.is_empty())
    })
}

fn parse_pool_header(bytes: &[u8], layout_name: &str) -> (u8, u16, u8) {
    if layout_name != WINDOWS_XP_SP3_X86 {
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

fn read_virtual(
    image: &MemoryImage,
    dtb: u64,
    address: u64,
    length: usize,
    layout_name: &str,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<Vec<u8>> {
    if layout_name != WINDOWS_XP_SP3_X86 {
        read_virtual_range_windows_x86_64(image, dtb, address, length)
    } else {
        read_xp_range(
            image,
            dtb,
            paging_mode.ok_or_else(|| anyhow::anyhow!("XP paging mode was not validated"))?,
            address,
            length,
        )
    }
}

fn read_pointer(bytes: &[u8], offset: usize, width: usize) -> Option<u64> {
    if width == 8 {
        read_u64(bytes, offset)
    } else {
        read_u32(bytes, offset).map(u64::from)
    }
}

fn incomplete_result(
    image: &MemoryImage,
    selected_layout: Option<&'static str>,
    result_limit: usize,
    diagnostic: &str,
) -> WindowsRegistryHiveResult {
    WindowsRegistryHiveResult {
        extractor: "windows_registry_hives",
        status: "incomplete",
        selected_layout,
        page_frame_source: image.page_frame_source(),
        hives: Vec::new(),
        active_list_status: "unavailable",
        active_list_count: None,
        scanned_pool_tags: 0,
        pool_candidates: 0,
        rejected_candidates: 0,
        result_limit,
        truncated: false,
        completed_checks: vec![diagnostic.to_string()],
        limitations: vec![
            "Registry hive pool scanning supports Windows 7 SP1 x64 and XP SP3 x86 only.",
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
