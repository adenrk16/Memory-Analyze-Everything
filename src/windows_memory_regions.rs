use anyhow::{Context, Result, bail};
use serde::Serialize;
use std::collections::HashSet;

use crate::image::MemoryImage;
use crate::windows_processes::{
    WindowsProcess, WindowsProcessResult, is_windows_xp_x86_layout, scan_windows_processes,
};
use crate::windows_x86_paging::{WindowsX86PagingMode, detect_xp_paging_mode, read_xp_range};
use crate::x86_paging::read_virtual_range_x86_64;

const MAX_REGIONS_PER_PROCESS: usize = 100_000;
const PAGE_SHIFT: u32 = 12;
const PAGE_SIZE: u64 = 1 << PAGE_SHIFT;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct WindowsMemoryRegion {
    pub pid: u64,
    pub process_image_name: String,
    pub process_object_file_offset: u64,
    pub vad_node_virtual_address: u64,
    pub parent_vad_node_virtual_address: Option<u64>,
    pub left_child_virtual_address: Option<u64>,
    pub right_child_virtual_address: Option<u64>,
    pub tree_depth: Option<usize>,
    pub mapped_file_name: Option<String>,
    pub vad_tag: String,
    pub start_address: u64,
    pub end_address: u64,
    pub size_bytes: u64,
    pub protection_code: u8,
    pub protection: String,
    pub vad_type: String,
    pub private_memory: bool,
    pub committed: bool,
    pub commit_charge_pages: u64,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct WindowsProcessRegionScan {
    pub pid: u64,
    pub process_image_name: String,
    pub status: &'static str,
    pub region_count: usize,
    pub detail: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsMemoryRegionResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub address_filter: Option<u64>,
    pub regions: Vec<WindowsMemoryRegion>,
    pub processes: Vec<WindowsProcessRegionScan>,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Walk supported Windows process VAD trees and return virtual memory regions.
pub fn scan_windows_memory_regions(
    image: &MemoryImage,
    pid_filter: Option<u64>,
    max_results: usize,
) -> Result<WindowsMemoryRegionResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    extract_windows_memory_regions_filtered(image, &processes, pid_filter, None, max_results)
}

/// Scan Windows VADs with an optional process virtual-address filter.
pub fn scan_windows_memory_regions_filtered(
    image: &MemoryImage,
    pid_filter: Option<u64>,
    address_filter: Option<u64>,
    max_results: usize,
) -> Result<WindowsMemoryRegionResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    extract_windows_memory_regions_filtered(
        image,
        &processes,
        pid_filter,
        address_filter,
        max_results,
    )
}

/// Return VAD tree nodes in the field layout used by Volatility's VadWalk plugin.
pub fn scan_windows_vad_walk(
    image: &MemoryImage,
    pid_filter: Option<u64>,
    max_results: usize,
) -> Result<WindowsMemoryRegionResult> {
    let mut report = scan_windows_memory_regions_filtered(image, pid_filter, None, max_results)?;
    report.extractor = "windows_vad_walk";
    populate_vad_tree_depths(&mut report.regions);
    report.completed_checks.push(
        "returned VAD node offsets, masked parent pointers, left/right children, computed tree depths, ranges, and pool tags".into(),
    );
    Ok(report)
}

fn populate_vad_tree_depths(regions: &mut [WindowsMemoryRegion]) {
    let parents = regions
        .iter()
        .map(|region| {
            (
                (region.pid, region.vad_node_virtual_address),
                region.parent_vad_node_virtual_address,
            )
        })
        .collect::<std::collections::HashMap<_, _>>();
    let mut depths = std::collections::HashMap::new();
    for region in regions.iter() {
        let start = (region.pid, region.vad_node_virtual_address);
        if depths.contains_key(&start) {
            continue;
        }
        let mut path = Vec::new();
        let mut seen = HashSet::new();
        let mut current = start;
        let base_depth = loop {
            if let Some(depth) = depths.get(&current) {
                break *depth;
            }
            if !seen.insert(current) {
                break None;
            }
            let Some(parent) = parents.get(&current) else {
                break None;
            };
            path.push(current);
            let Some(parent) = parent else {
                depths.insert(current, Some(0usize));
                break Some(0usize);
            };
            current = (current.0, *parent);
        };
        let Some(mut depth) = base_depth else {
            for node in path {
                depths.insert(node, None);
            }
            continue;
        };
        for node in path.into_iter().rev() {
            if depths.contains_key(&node) {
                continue;
            }
            depth = depth.saturating_add(1);
            depths.insert(node, Some(depth));
        }
    }
    for region in regions {
        region.tree_depth = depths
            .get(&(region.pid, region.vad_node_virtual_address))
            .copied()
            .flatten();
    }
}

/// Extract VAD regions from an already completed EPROCESS scan.
pub fn extract_windows_memory_regions(
    image: &MemoryImage,
    process_result: &WindowsProcessResult,
    pid_filter: Option<u64>,
    max_results: usize,
) -> Result<WindowsMemoryRegionResult> {
    extract_windows_memory_regions_filtered(image, process_result, pid_filter, None, max_results)
}

/// Extract VAD regions, optionally returning only the VAD that contains one address.
pub fn extract_windows_memory_regions_filtered(
    image: &MemoryImage,
    process_result: &WindowsProcessResult,
    pid_filter: Option<u64>,
    address_filter: Option<u64>,
    max_results: usize,
) -> Result<WindowsMemoryRegionResult> {
    let max_results = max_results.clamp(1, 100_000);
    let Some(layout) = process_result.selected_layout else {
        return Ok(WindowsMemoryRegionResult {
            extractor: "windows_memory_regions",
            status: "blocked",
            selected_layout: None,
            address_filter,
            regions: Vec::new(),
            processes: Vec::new(),
            result_limit: max_results,
            truncated: false,
            completed_checks: vec!["Windows build context scan completed".into()],
            limitations: vec![
                "VAD layouts and mapped-file filename decoding are supported for Windows 6.1.7601 x64 and Windows XP SP2/SP3 x86 only.",
            ],
        });
    };
    let pdb_vad_layout = process_result.vad_layout.as_ref();
    let pdb_supported =
        layout == "PDB-derived AMD64 EPROCESS" && pdb_vad_layout.is_some_and(pdb_vad_supported);
    let x64 = layout == "Windows 6.1.7601 x64" || layout == "PDB-derived AMD64 EPROCESS";
    if !x64 && !is_windows_xp_x86_layout(layout)
        || (layout == "PDB-derived AMD64 EPROCESS" && !pdb_supported)
    {
        return Ok(WindowsMemoryRegionResult {
            extractor: "windows_memory_regions",
            status: "blocked",
            selected_layout: Some(layout),
            address_filter,
            regions: Vec::new(),
            processes: Vec::new(),
            result_limit: max_results,
            truncated: false,
            completed_checks: vec!["Windows process layout was identified".into()],
            limitations: vec![
                "VAD enumeration requires a supported fixed layout or bounded PDB-derived EPROCESS, AVL-tree, and MMVAD type data.",
            ],
        });
    }

    let paging_mode = if is_windows_xp_x86_layout(layout) {
        process_result
            .processes
            .iter()
            .find(|process| process.pid == 4)
            .map(|process| process.directory_table_base)
            .filter(|dtb| *dtb != 0)
            .and_then(|dtb| detect_xp_paging_mode(image, dtb).ok())
    } else {
        None
    };

    let mut regions = Vec::new();
    let mut process_scans = Vec::new();
    let mut truncated = false;
    for process in process_result
        .processes
        .iter()
        .filter(|process| pid_filter.is_none_or(|pid| process.pid == pid))
    {
        if regions.len() >= max_results {
            truncated = true;
            break;
        }
        if process.peb_address.is_none() {
            process_scans.push(WindowsProcessRegionScan {
                pid: process.pid,
                process_image_name: process.image_name.clone(),
                status: "not_applicable",
                region_count: 0,
                detail: Some(
                    "process has no PEB or user address space to contain a VAD tree".to_string(),
                ),
            });
            continue;
        }
        match walk_process_vads(
            image,
            process,
            x64,
            max_results - regions.len(),
            if layout == "PDB-derived AMD64 EPROCESS" {
                pdb_vad_layout
            } else {
                None
            },
            paging_mode,
            address_filter,
        ) {
            Ok(walk) => {
                let region_count = walk.regions.len();
                regions.extend(walk.regions);
                let incomplete = walk.truncated || !walk.details.is_empty();
                truncated |= walk.truncated;
                process_scans.push(WindowsProcessRegionScan {
                    pid: process.pid,
                    process_image_name: process.image_name.clone(),
                    status: if incomplete { "incomplete" } else { "complete" },
                    region_count,
                    detail: if incomplete {
                        Some(if walk.truncated {
                            "VAD tree reached the configured result limit".to_string()
                        } else {
                            walk.details.join("; ")
                        })
                    } else {
                        None
                    },
                });
            }
            Err(error) => process_scans.push(WindowsProcessRegionScan {
                pid: process.pid,
                process_image_name: process.image_name.clone(),
                status: "incomplete",
                region_count: 0,
                detail: Some(format!("{error:#}")),
            }),
        }
    }
    regions.sort_unstable_by_key(|region| (region.pid, region.start_address));
    let partial_processes = process_scans
        .iter()
        .any(|process| process.status == "incomplete");
    let incomplete_process_scan = process_result.status != "found" || process_result.truncated;
    Ok(WindowsMemoryRegionResult {
        extractor: "windows_memory_regions",
        status: if truncated || incomplete_process_scan || partial_processes {
            "incomplete"
        } else if regions.is_empty() {
            if address_filter.is_some() {
                "not_found"
            } else {
                "incomplete"
            }
        } else {
            "found"
        },
        selected_layout: Some(layout),
        address_filter,
        regions,
        processes: process_scans,
        result_limit: max_results,
        truncated: truncated || process_result.truncated,
        completed_checks: {
            let mut checks = vec![
                "supported Windows EPROCESS candidate scan completed".to_string(),
                "VAD tree pointers, address ranges, and protection fields were checked".to_string(),
                "Mapped-file chains were decoded when their structures and name buffers were available".to_string(),
            ];
            if let Some(vad_layout) = pdb_vad_layout {
                checks.push(format!("VAD layout source: {}", vad_layout.source));
            }
            if let Some(mode) = paging_mode {
                checks.push(format!(
                    "validated XP paging mode: {}",
                    paging_mode_name(mode)
                ));
            } else if is_windows_xp_x86_layout(layout) {
                checks.push(
                    "XP KPCR did not validate uniquely under PAE or non-PAE page tables".into(),
                );
            }
            checks
        },
        limitations: vec![
            "Fixed VAD layouts cover Windows 7 SP1 x64 and XP SP3 x86; other AMD64 builds require matching PDB type data.",
            "The extractor reports VAD metadata; it does not prove every page in a region is resident in the capture.",
            "Mapped filenames are decoded for non-private full _MMVAD layouts on Windows 7/XP and for PDB-described AMD64 backing chains when readable; a missing name can mean an anonymous mapping or an unavailable/corrupt backing-object chain.",
            "Working-set residency and page contents are not included.",
            "Terminated processes may contain stale VAD trees; manually mapped or corrupted nodes may be omitted when traversal cannot validate them.",
            "VAD presence does not by itself establish that its EPROCESS candidate was active; use the reported process-list evidence separately.",
        ],
    })
}

struct VadWalkOutcome {
    regions: Vec<WindowsMemoryRegion>,
    details: Vec<String>,
    truncated: bool,
}

pub(crate) fn pdb_vad_supported(layout: &crate::windows_symbols::WindowsPdbVadLayout) -> bool {
    layout.eprocess_vad_root.is_some()
        && layout.rtl_avl_tree_root.is_some()
        && layout
            .vad_short_size
            .is_some_and(|size| (0x40..=0x1000).contains(&size))
        && layout.node_left.is_some()
        && layout.node_right.is_some()
        && layout.node_parent_value.is_some()
        && layout.starting_vpn.is_some()
        && layout.ending_vpn.is_some()
        && layout.starting_vpn_high.is_some()
        && layout.ending_vpn_high.is_some()
        && layout.commit_charge_high.is_some()
        && layout.flags.is_some()
        && layout.mem_commit_flags.is_some_and(|offset| {
            layout
                .vad_short_size
                .and_then(|size| offset.checked_add(4).map(|end| end <= size))
                .unwrap_or(false)
        })
        && layout.protection_bit.is_some()
        && layout.protection_width.is_some()
        && layout.vad_type_bit.is_some()
        && layout.vad_type_width.is_some()
        && layout.private_memory_bit.is_some()
        && layout.mem_commit_bit.is_some()
        && layout.commit_charge.is_some()
        && layout.pool_header_size.is_some_and(|size| size >= 8)
        && layout
            .pool_tag_offset
            .and_then(|offset| offset.checked_add(4))
            .zip(layout.pool_header_size)
            .is_some_and(|(end, size)| end <= size)
}

fn is_supported_pdb_vad_tag(tag: &[u8]) -> bool {
    matches!(
        tag,
        b"Vad " | b"VadS" | b"Vadl" | b"VadF" | b"Vadm" | b"VadI"
    )
}

fn walk_process_vads_pdb(
    image: &MemoryImage,
    process: &WindowsProcess,
    max_results: usize,
    layout: &crate::windows_symbols::WindowsPdbVadLayout,
    address_filter: Option<u64>,
) -> Result<VadWalkOutcome> {
    let eprocess_vad_root = layout
        .eprocess_vad_root
        .context("PDB EPROCESS has no VadRoot")?;
    let tree_root_offset = layout
        .rtl_avl_tree_root
        .context("PDB AVL tree has no Root")?;
    let root_field = process
        .physical_address
        .checked_add(eprocess_vad_root)
        .and_then(|address| address.checked_add(tree_root_offset))
        .context("EPROCESS VadRoot address overflow")?;
    let root_bytes = image.read_page_frame_range(root_field, 8)?;
    let root = read_pointer(&root_bytes, 0, 8)?;
    let mut pending = (root != 0)
        .then_some((root, 0u64))
        .into_iter()
        .collect::<Vec<_>>();
    let mut visited = HashSet::new();
    let mut regions = Vec::new();
    let mut details = Vec::new();
    let mut truncated = false;
    let max_user_address = 0x0000_7fff_ffff_ffffu64;
    let node_size = usize::try_from(
        layout
            .vad_short_size
            .context("PDB _MMVAD_SHORT size is missing")?,
    )
    .context("PDB _MMVAD_SHORT size is too large")?;
    let left_offset = layout.node_left.context("PDB balanced node has no Left")?;
    let right_offset = layout
        .node_right
        .context("PDB balanced node has no Right")?;
    let parent_offset = layout
        .node_parent_value
        .context("PDB balanced node has no ParentValue")?;
    let start_offset = layout
        .starting_vpn
        .context("PDB _MMVAD_SHORT has no StartingVpn")?;
    let end_offset = layout
        .ending_vpn
        .context("PDB _MMVAD_SHORT has no EndingVpn")?;
    let start_high_offset = layout
        .starting_vpn_high
        .context("PDB _MMVAD_SHORT has no StartingVpnHigh")?;
    let end_high_offset = layout
        .ending_vpn_high
        .context("PDB _MMVAD_SHORT has no EndingVpnHigh")?;
    let charge_high_offset = layout
        .commit_charge_high
        .context("PDB _MMVAD_SHORT has no CommitChargeHigh")?;
    let flags_offset = layout
        .flags
        .context("PDB _MMVAD_SHORT has no flags union")?;
    let mem_commit_flags_offset = layout.mem_commit_flags.unwrap_or(flags_offset);
    let charge_offset = layout
        .commit_charge
        .context("PDB _MMVAD_SHORT has no CommitCharge")?;
    let protection_bit = layout
        .protection_bit
        .context("PDB VAD protection bitfield is unavailable")?;
    let protection_width = layout
        .protection_width
        .context("PDB VAD protection bitfield width is unavailable")?;
    let vad_type_bit = layout
        .vad_type_bit
        .context("PDB VAD type bitfield is unavailable")?;
    let vad_type_width = layout
        .vad_type_width
        .context("PDB VAD type bitfield width is unavailable")?;
    let private_bit = layout
        .private_memory_bit
        .context("PDB VAD private-memory bit is unavailable")?;
    let commit_bit = layout
        .mem_commit_bit
        .context("PDB VAD commit bit is unavailable")?;
    let tag_distance = layout
        .pool_header_size
        .zip(layout.pool_tag_offset)
        .and_then(|(header_size, tag_offset)| header_size.checked_sub(tag_offset))
        .filter(|distance| (1..=64).contains(distance))
        .context("PDB pool header does not provide a bounded PoolTag offset")?;

    while let Some((node, expected_parent)) = pending.pop() {
        if regions.len() >= max_results {
            truncated = true;
            break;
        }
        if !is_aligned_kernel_pointer(node) {
            details.push(format!(
                "PDB VAD tree contains an invalid node pointer 0x{node:x}"
            ));
            continue;
        }
        if !visited.insert(node) {
            details.push(format!(
                "PDB VAD tree contains a cycle or repeated node at 0x{node:x}"
            ));
            continue;
        }
        if visited.len() > MAX_REGIONS_PER_PROCESS {
            truncated = true;
            details.push("PDB VAD tree reached the per-process node bound".to_string());
            break;
        }
        let tag_address = match node.checked_sub(tag_distance) {
            Some(address) => address,
            None => {
                details.push(format!("PDB VAD node 0x{node:x} underflows its pool tag"));
                continue;
            }
        };
        let tag = match read_process_range(image, process, true, tag_address, 4, None) {
            Ok(bytes) => bytes,
            Err(error) => {
                details.push(format!(
                    "PDB VAD pool tag at 0x{tag_address:x} is unreadable: {error:#}"
                ));
                continue;
            }
        };
        if !is_supported_pdb_vad_tag(tag.as_slice()) {
            details.push(format!(
                "PDB-linked node 0x{node:x} has an unexpected VAD pool tag {:?}",
                String::from_utf8_lossy(&tag)
            ));
            continue;
        }
        let bytes = match read_process_range(image, process, true, node, node_size, None) {
            Ok(bytes) => bytes,
            Err(error) => {
                details.push(format!(
                    "PDB VAD node at 0x{node:x} could not be read: {error:#}"
                ));
                continue;
            }
        };
        let left = read_pointer(&bytes, left_offset as usize, 8)?;
        let right = read_pointer(&bytes, right_offset as usize, 8)?;
        let parent_value = read_pointer(&bytes, parent_offset as usize, 8)?;
        if parent_value & !3 != expected_parent {
            details.push(format!(
                "PDB VAD node 0x{node:x} has an unexpected balanced-tree parent 0x{:x}",
                parent_value & !3
            ));
            if !layout.allow_parent_mismatch {
                // Keep walking child links from this already root-reachable,
                // pool-tagged node. Its own backlink can be stale or torn in
                // a live acquisition, but valid children still point back to
                // this node and can be checked independently.
                if left != 0 {
                    pending.push((left, node));
                }
                if right != 0 {
                    pending.push((right, node));
                }
                continue;
            }
        }
        if left != 0 {
            pending.push((left, node));
        }
        if right != 0 {
            pending.push((right, node));
        }

        let starting_vpn = u64::from(read_u32(&bytes, start_offset as usize)?)
            | (u64::from(
                *bytes
                    .get(start_high_offset as usize)
                    .context("StartingVpnHigh is truncated")?,
            ) << 32);
        let ending_vpn = u64::from(read_u32(&bytes, end_offset as usize)?)
            | (u64::from(
                *bytes
                    .get(end_high_offset as usize)
                    .context("EndingVpnHigh is truncated")?,
            ) << 32);
        let Some(start_address) = starting_vpn.checked_mul(PAGE_SIZE) else {
            details.push(format!(
                "PDB VAD at 0x{node:x} has an overflowing start address"
            ));
            continue;
        };
        let Some(end_address) = ending_vpn
            .checked_add(1)
            .and_then(|vpn| vpn.checked_mul(PAGE_SIZE))
            .and_then(|end| end.checked_sub(1))
        else {
            details.push(format!(
                "PDB VAD at 0x{node:x} has an overflowing end address"
            ));
            continue;
        };
        if start_address > end_address || end_address > max_user_address {
            details.push(format!(
                "PDB VAD at 0x{node:x} has an invalid user address range"
            ));
            continue;
        }
        let flags = read_u32(&bytes, flags_offset as usize)? as u64;
        let protection_code = ((flags >> protection_bit) & bit_mask(protection_width)) as u8;
        let vad_type = ((flags >> vad_type_bit) & bit_mask(vad_type_width)) as u8;
        let private_memory = flags & (1u64 << private_bit) != 0;
        let commit_flags = read_u32(&bytes, mem_commit_flags_offset as usize)? as u64;
        let committed = commit_flags & (1u64 << commit_bit) != 0;
        let charge = read_u32(&bytes, charge_offset as usize)?
            & layout.commit_charge_mask.unwrap_or(u32::MAX);
        let commit_charge_pages = u64::from(charge)
            | (u64::from(
                *bytes
                    .get(charge_high_offset as usize)
                    .context("CommitChargeHigh is truncated")?,
            ) << 32);
        if address_filter.is_some_and(|address| address < start_address || address > end_address) {
            continue;
        }
        let vad_tag = String::from_utf8_lossy(&tag).trim().to_string();
        let mapped_file_name = if !private_memory && vad_tag != "VadS" {
            read_pdb_mapped_file_name(image, process, node, layout)
                .ok()
                .flatten()
        } else {
            None
        };
        regions.push(WindowsMemoryRegion {
            pid: process.pid,
            process_image_name: process.image_name.clone(),
            process_object_file_offset: process.file_offset,
            vad_node_virtual_address: node,
            parent_vad_node_virtual_address: (parent_value & !3 != 0).then_some(parent_value & !3),
            left_child_virtual_address: (left != 0).then_some(left),
            right_child_virtual_address: (right != 0).then_some(right),
            tree_depth: None,
            mapped_file_name,
            vad_tag,
            start_address,
            end_address,
            size_bytes: end_address - start_address + 1,
            protection_code,
            protection: protection_name(protection_code).to_string(),
            vad_type: vad_type_name(vad_type).to_string(),
            private_memory,
            committed,
            commit_charge_pages,
        });
    }
    regions.sort_unstable_by_key(|region| region.start_address);
    for pair in regions.windows(2) {
        if pair[0].end_address >= pair[1].start_address {
            details.push(format!(
                "PDB VAD ranges at 0x{:x} and 0x{:x} overlap or are inconsistent",
                pair[0].vad_node_virtual_address, pair[1].vad_node_virtual_address
            ));
            break;
        }
    }
    Ok(VadWalkOutcome {
        regions,
        details,
        truncated,
    })
}

fn bit_mask(width: u64) -> u64 {
    if width >= 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    }
}

fn is_aligned_kernel_pointer(pointer: u64) -> bool {
    pointer >= 0xffff_8000_0000_0000 && pointer & 7 == 0
}

fn read_pdb_mapped_file_name(
    image: &MemoryImage,
    process: &WindowsProcess,
    vad_node: u64,
    layout: &crate::windows_symbols::WindowsPdbVadLayout,
) -> Result<Option<String>> {
    let (Some(type_offset), Some(name_offset)) = (layout.file_object_type, layout.file_object_name)
    else {
        return Ok(None);
    };
    let direct_file_object = layout
        .file_object
        .and_then(|offset| checked_address(vad_node, offset).ok())
        .and_then(|address| read_process_pointer(image, process, address, true, None).ok())
        .unwrap_or_default()
        & !0xf;
    let file_object = if is_aligned_kernel_pointer(direct_file_object) {
        direct_file_object
    } else {
        let (Some(subsection_offset), Some(control_area_offset), Some(file_pointer_offset)) = (
            layout.subsection,
            layout.subsection_control_area,
            layout.control_area_file_pointer,
        ) else {
            return Ok(None);
        };
        let subsection = read_process_pointer(
            image,
            process,
            checked_address(vad_node, subsection_offset)?,
            true,
            None,
        )?;
        if !is_aligned_kernel_pointer(subsection) {
            return Ok(None);
        }
        let control_area = read_process_pointer(
            image,
            process,
            checked_address(subsection, control_area_offset)?,
            true,
            None,
        )?;
        if !is_aligned_kernel_pointer(control_area) {
            return Ok(None);
        }
        read_process_pointer(
            image,
            process,
            checked_address(control_area, file_pointer_offset)?,
            true,
            None,
        )? & !0xf
    };
    if !is_aligned_kernel_pointer(file_object)
        || read_process_u16(
            image,
            process,
            checked_address(file_object, type_offset)?,
            true,
            None,
        )? != 5
    {
        return Ok(None);
    }
    let descriptor = checked_address(file_object, name_offset)?;
    let length = read_process_u16(image, process, descriptor, true, None)? as usize;
    let maximum_length =
        read_process_u16(image, process, checked_address(descriptor, 2)?, true, None)? as usize;
    let buffer = read_process_pointer(image, process, checked_address(descriptor, 8)?, true, None)?;
    if length == 0
        || length > 4096
        || !length.is_multiple_of(2)
        || maximum_length < length
        || maximum_length > 4096
        || buffer == 0
    {
        bail!("PDB FILE_OBJECT.FileName has invalid UNICODE_STRING fields");
    }
    let bytes = read_process_range(image, process, true, buffer, length, None)?;
    let (units, remainder) = bytes.as_chunks::<2>();
    if !remainder.is_empty() {
        bail!("PDB mapped-file name has a truncated UTF-16 code unit");
    }
    let name = String::from_utf16(
        &units
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect::<Vec<_>>(),
    )
    .context("PDB mapped-file name is not valid UTF-16")?;
    if name.is_empty() || name.chars().any(char::is_control) {
        bail!("PDB mapped-file name is empty or contains control characters");
    }
    Ok(Some(name))
}

fn walk_process_vads(
    image: &MemoryImage,
    process: &WindowsProcess,
    x64: bool,
    max_results: usize,
    pdb_layout: Option<&crate::windows_symbols::WindowsPdbVadLayout>,
    paging_mode: Option<WindowsX86PagingMode>,
    address_filter: Option<u64>,
) -> Result<VadWalkOutcome> {
    if let Some(pdb_layout) = pdb_layout {
        return walk_process_vads_pdb(image, process, max_results, pdb_layout, address_filter);
    }
    let (left_offset, right_offset, start_offset, end_offset, flags_offset, eprocess_vad_offset) =
        if x64 {
            (8u64, 16u64, 24u64, 32u64, 40u64, 0x448u64)
        } else {
            (12u64, 16u64, 0u64, 4u64, 20u64, 0x11cu64)
        };

    let roots = if x64 {
        // Win7's VadRoot is an embedded _MM_AVL_TABLE. Its BalancedRoot is a
        // sentinel; the actual tree starts at its left and right children.
        let root = process
            .physical_address
            .checked_add(eprocess_vad_offset)
            .context("EPROCESS VAD root physical address overflow")?;
        let bytes = image.read_page_frame_range(root + 8, 16)?;
        vec![read_pointer(&bytes, 0, 8)?, read_pointer(&bytes, 8, 8)?]
    } else {
        // XP stores a pointer to the VAD tree root in EPROCESS.
        let bytes = image.read_page_frame_range(
            process
                .physical_address
                .checked_add(eprocess_vad_offset)
                .context("EPROCESS VAD root pointer address overflow")?,
            4,
        )?;
        vec![read_pointer(&bytes, 0, 4)?]
    };

    let mut pending = roots
        .into_iter()
        .filter(|root| *root != 0)
        .collect::<Vec<_>>();
    let mut visited = HashSet::new();
    let mut regions = Vec::new();
    let mut details = Vec::new();
    let mut truncated = false;
    let max_user_address = if x64 {
        0x0000_7fff_ffff_ffff
    } else {
        0x7fff_ffff
    };
    while let Some(node) = pending.pop() {
        if regions.len() >= max_results {
            truncated = true;
            break;
        }
        if !visited.insert(node) {
            details.push(format!(
                "VAD tree contains a cycle or repeated node at 0x{node:x}"
            ));
            continue;
        }
        if visited.len() > MAX_REGIONS_PER_PROCESS {
            truncated = true;
            details.push("VAD tree reached the per-process node bound".to_string());
            break;
        }
        let tag_offset = if x64 { 12u64 } else { 4u64 };
        let tag_address = match node.checked_sub(tag_offset) {
            Some(address) => address,
            None => {
                details.push(format!(
                    "VAD node address 0x{node:x} underflows its pool tag"
                ));
                continue;
            }
        };
        let tag = match read_process_range(image, process, x64, tag_address, 4, paging_mode) {
            Ok(bytes) => bytes,
            Err(error) => {
                details.push(format!(
                    "VAD pool tag at 0x{tag_address:x} could not be read: {error:#}"
                ));
                continue;
            }
        };
        if !matches!(
            tag.as_slice(),
            b"Vad " | b"VadS" | b"Vadl" | b"VadF" | b"Vadm"
        ) {
            details.push(format!(
                "VAD node at 0x{node:x} has an unrecognized pool tag {:?}",
                String::from_utf8_lossy(&tag)
            ));
            continue;
        }
        let read_len = if x64 { 0x40 } else { 0x18 };
        let bytes = match read_process_range(image, process, x64, node, read_len, paging_mode) {
            Ok(bytes) => bytes,
            Err(error) => {
                details.push(format!(
                    "VAD node at 0x{node:x} could not be read: {error:#}"
                ));
                continue;
            }
        };
        let left = read_pointer(&bytes, left_offset as usize, if x64 { 8 } else { 4 })?;
        let right = read_pointer(&bytes, right_offset as usize, if x64 { 8 } else { 4 })?;
        if left != 0 {
            pending.push(left);
        }
        if right != 0 {
            pending.push(right);
        }
        let starting_vpn = if x64 {
            read_u64(&bytes, start_offset as usize)?
        } else {
            read_u32(&bytes, start_offset as usize)? as u64
        };
        let ending_vpn = if x64 {
            read_u64(&bytes, end_offset as usize)?
        } else {
            read_u32(&bytes, end_offset as usize)? as u64
        };
        let Some(start_address) = starting_vpn.checked_mul(PAGE_SIZE) else {
            details.push(format!(
                "VAD at 0x{node:x} has an overflowing start address"
            ));
            continue;
        };
        let Some(end_address) = ending_vpn
            .checked_add(1)
            .and_then(|vpn| vpn.checked_mul(PAGE_SIZE))
            .and_then(|end| end.checked_sub(1))
        else {
            details.push(format!("VAD at 0x{node:x} has an overflowing end address"));
            continue;
        };
        if start_address > end_address || end_address > max_user_address {
            details.push(format!(
                "VAD at 0x{node:x} has an invalid user address range"
            ));
            continue;
        }
        let flags = if x64 {
            read_u64(&bytes, flags_offset as usize)?
        } else {
            read_u32(&bytes, flags_offset as usize)? as u64
        };
        let protection_code = if x64 {
            ((flags >> 56) & 0x1f) as u8
        } else {
            ((flags >> 24) & 0x1f) as u8
        };
        let private_memory = if x64 {
            flags >> 63 != 0
        } else {
            flags >> 31 != 0
        };
        let committed = if x64 {
            (flags >> 55) & 1 != 0
        } else {
            (flags >> 30) & 1 != 0
        };
        let commit_charge_pages = if x64 {
            flags & ((1u64 << 51) - 1)
        } else {
            flags & ((1u64 << 19) - 1)
        };
        let vad_type = if x64 {
            vad_type_name(((flags >> 52) & 0x7) as u8).to_string()
        } else if flags & (1 << 20) != 0 {
            "VadImageMap".to_string()
        } else if private_memory {
            "VadPrivate".to_string()
        } else {
            "VadMappedOrUnknown".to_string()
        };
        if address_filter.is_some_and(|address| address < start_address || address > end_address) {
            continue;
        }
        let parent_offset = if x64 { 0 } else { 8 };
        let parent_value = read_pointer(&bytes, parent_offset, if x64 { 8 } else { 4 })?;
        regions.push(WindowsMemoryRegion {
            pid: process.pid,
            process_image_name: process.image_name.clone(),
            process_object_file_offset: process.file_offset,
            vad_node_virtual_address: node,
            parent_vad_node_virtual_address: (parent_value & !3 != 0).then_some(parent_value & !3),
            left_child_virtual_address: (left != 0).then_some(left),
            right_child_virtual_address: (right != 0).then_some(right),
            tree_depth: None,
            mapped_file_name: if !private_memory && tag.as_slice() != b"VadS" {
                read_mapped_file_name(image, process, node, x64, paging_mode)
                    .ok()
                    .flatten()
            } else {
                None
            },
            vad_tag: String::from_utf8_lossy(&tag).trim().to_string(),
            start_address,
            end_address,
            size_bytes: end_address - start_address + 1,
            protection_code,
            protection: protection_name(protection_code).to_string(),
            vad_type,
            private_memory,
            committed,
            commit_charge_pages,
        });
    }
    regions.sort_unstable_by_key(|region| region.start_address);
    for pair in regions.windows(2) {
        if pair[0].end_address >= pair[1].start_address {
            details.push(format!(
                "VAD ranges at 0x{:x} and 0x{:x} overlap or are inconsistent",
                pair[0].vad_node_virtual_address, pair[1].vad_node_virtual_address
            ));
            break;
        }
    }
    Ok(VadWalkOutcome {
        regions,
        details,
        truncated,
    })
}

pub(crate) fn read_process_range(
    image: &MemoryImage,
    process: &WindowsProcess,
    x64: bool,
    address: u64,
    length: usize,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<Vec<u8>> {
    if x64 {
        read_virtual_range_x86_64(image, process.directory_table_base, address, length)
    } else {
        read_xp_range(
            image,
            process.directory_table_base,
            paging_mode.ok_or_else(|| anyhow::anyhow!("XP paging mode was not validated"))?,
            address,
            length,
        )
    }
}

fn read_mapped_file_name(
    image: &MemoryImage,
    process: &WindowsProcess,
    vad_node: u64,
    x64: bool,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<Option<String>> {
    // Win7 x64: _MMVAD.Subsection -> _SUBSECTION.ControlArea.
    // XP x86: _MMVAD.ControlArea is embedded directly in the long VAD.
    let control_area = if x64 {
        let subsection = read_process_pointer(
            image,
            process,
            checked_address(vad_node, 0x48)?,
            true,
            paging_mode,
        )?;
        if subsection == 0 {
            return Ok(None);
        }
        read_process_pointer(image, process, subsection, true, paging_mode)?
    } else {
        read_process_pointer(
            image,
            process,
            checked_address(vad_node, 0x18)?,
            false,
            paging_mode,
        )?
    };
    if control_area == 0 {
        return Ok(None);
    }
    let file_pointer_offset = if x64 { 0x40 } else { 0x24 };
    let file_object_reference = read_process_pointer(
        image,
        process,
        checked_address(control_area, file_pointer_offset)?,
        x64,
        paging_mode,
    )?;
    let file_object = if x64 {
        file_object_reference & !0xf
    } else {
        file_object_reference
    };
    if file_object == 0 {
        return Ok(None);
    }
    let object_type = read_process_u16(image, process, file_object, x64, paging_mode)?;
    if object_type != 5 {
        bail!("mapped-file pointer does not reference an IO_TYPE_FILE object");
    }
    let unicode_string = checked_address(file_object, if x64 { 0x58 } else { 0x30 })?;
    let length = read_process_u16(image, process, unicode_string, x64, paging_mode)? as usize;
    let maximum_length = read_process_u16(
        image,
        process,
        checked_address(unicode_string, 2)?,
        x64,
        paging_mode,
    )? as usize;
    let pointer_width = if x64 { 8 } else { 4 };
    let buffer = read_process_pointer(
        image,
        process,
        checked_address(unicode_string, pointer_width)?,
        x64,
        paging_mode,
    )?;
    if length == 0
        || length > 4096
        || !length.is_multiple_of(2)
        || maximum_length < length
        || maximum_length > 4096
    {
        bail!("mapped-file name has invalid UNICODE_STRING lengths");
    }
    if buffer == 0 {
        bail!("mapped-file name has a null Unicode buffer");
    }
    let bytes = read_process_range(image, process, x64, buffer, length, paging_mode)?;
    let (word_bytes, remainder) = bytes.as_chunks::<2>();
    if !remainder.is_empty() {
        bail!("mapped-file name has a truncated UTF-16 code unit");
    }
    let words = word_bytes
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect::<Vec<_>>();
    let name = String::from_utf16(&words).context("mapped-file name is not valid UTF-16")?;
    if name.is_empty() || name.chars().any(char::is_control) {
        bail!("mapped-file name contains no usable path or has control characters");
    }
    Ok(Some(name))
}

fn read_process_u16(
    image: &MemoryImage,
    process: &WindowsProcess,
    address: u64,
    x64: bool,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<u16> {
    let bytes = read_process_range(image, process, x64, address, 2, paging_mode)?;
    Ok(u16::from_le_bytes(bytes.try_into().unwrap()))
}

fn read_process_pointer(
    image: &MemoryImage,
    process: &WindowsProcess,
    address: u64,
    x64: bool,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<u64> {
    let width = if x64 { 8 } else { 4 };
    let bytes = read_process_range(image, process, x64, address, width, paging_mode)?;
    read_pointer(&bytes, 0, width)
}

fn checked_address(base: u64, offset: u64) -> Result<u64> {
    base.checked_add(offset)
        .context("Windows kernel virtual address overflows")
}

fn read_pointer(bytes: &[u8], offset: usize, width: usize) -> Result<u64> {
    match width {
        4 => Ok(read_u32(bytes, offset)? as u64),
        8 => read_u64(bytes, offset),
        _ => bail!("unsupported Windows pointer width {width}"),
    }
}

fn paging_mode_name(mode: WindowsX86PagingMode) -> &'static str {
    match mode {
        WindowsX86PagingMode::Pae => "PAE",
        WindowsX86PagingMode::NonPae => "non-PAE",
    }
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        bytes
            .get(offset..offset + 4)
            .context("short VAD 32-bit field")?
            .try_into()
            .map_err(|_| anyhow::anyhow!("short VAD 32-bit field"))?,
    ))
}

fn read_u64(bytes: &[u8], offset: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(
        bytes
            .get(offset..offset + 8)
            .context("short VAD 64-bit field")?
            .try_into()
            .map_err(|_| anyhow::anyhow!("short VAD 64-bit field"))?,
    ))
}

fn protection_name(value: u8) -> &'static str {
    const PROTECTIONS: [&str; 32] = [
        "PAGE_NOACCESS",
        "PAGE_READONLY",
        "PAGE_EXECUTE",
        "PAGE_EXECUTE_READ",
        "PAGE_READWRITE",
        "PAGE_WRITECOPY",
        "PAGE_EXECUTE_READWRITE",
        "PAGE_EXECUTE_WRITECOPY",
        "PAGE_NOACCESS",
        "PAGE_NOCACHE | PAGE_READONLY",
        "PAGE_NOCACHE | PAGE_EXECUTE",
        "PAGE_NOCACHE | PAGE_EXECUTE_READ",
        "PAGE_NOCACHE | PAGE_READWRITE",
        "PAGE_NOCACHE | PAGE_WRITECOPY",
        "PAGE_NOCACHE | PAGE_EXECUTE_READWRITE",
        "PAGE_NOCACHE | PAGE_EXECUTE_WRITECOPY",
        "PAGE_NOACCESS",
        "PAGE_GUARD | PAGE_READONLY",
        "PAGE_GUARD | PAGE_EXECUTE",
        "PAGE_GUARD | PAGE_EXECUTE_READ",
        "PAGE_GUARD | PAGE_READWRITE",
        "PAGE_GUARD | PAGE_WRITECOPY",
        "PAGE_GUARD | PAGE_EXECUTE_READWRITE",
        "PAGE_GUARD | PAGE_EXECUTE_WRITECOPY",
        "PAGE_NOACCESS",
        "PAGE_WRITECOMBINE | PAGE_READONLY",
        "PAGE_WRITECOMBINE | PAGE_EXECUTE",
        "PAGE_WRITECOMBINE | PAGE_EXECUTE_READ",
        "PAGE_WRITECOMBINE | PAGE_READWRITE",
        "PAGE_WRITECOMBINE | PAGE_WRITECOPY",
        "PAGE_WRITECOMBINE | PAGE_EXECUTE_READWRITE",
        "PAGE_WRITECOMBINE | PAGE_EXECUTE_WRITECOPY",
    ];
    PROTECTIONS
        .get(value as usize)
        .copied()
        .unwrap_or("unknown")
}

fn vad_type_name(value: u8) -> &'static str {
    [
        "VadNone",
        "VadDevicePhysicalMemory",
        "VadImageMap",
        "VadAwe",
        "VadWriteWatch",
        "VadLargePages",
        "VadRotatePhysical",
        "VadLargePageSection",
    ]
    .get(value as usize)
    .copied()
    .unwrap_or("unknown")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows_processes::WindowsProcess;

    fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
        bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn image_from(bytes: &[u8]) -> (tempfile::TempDir, MemoryImage) {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("vad.raw");
        std::fs::write(&path, bytes).unwrap();
        (directory, MemoryImage::open(path).unwrap())
    }

    #[test]
    fn decodes_windows_protection_and_vad_type_values() {
        assert_eq!(protection_name(7), "PAGE_EXECUTE_WRITECOPY");
        assert_eq!(protection_name(0xff), "unknown");
        assert_eq!(vad_type_name(2), "VadImageMap");
        assert_eq!(vad_type_name(8), "unknown");
    }

    #[test]
    fn accepts_verified_pdb_vad_pool_tags_and_rejects_unrelated_tags() {
        for tag in [
            b"Vad ".as_slice(),
            b"VadS",
            b"Vadl",
            b"VadF",
            b"Vadm",
            b"VadI",
        ] {
            assert!(is_supported_pdb_vad_tag(tag), "{tag:?}");
        }
        assert!(!is_supported_pdb_vad_tag(b"File"));
        assert!(!is_supported_pdb_vad_tag(b"VadX"));
    }

    #[test]
    fn walks_a_windows_7_vad_tree_and_decodes_region_flags() {
        let mut bytes = vec![0; 0xb000];
        put_u64(&mut bytes, 0x1000, 0x2000 | 3);
        put_u64(&mut bytes, 0x2000, 0x3000 | 3);
        put_u64(&mut bytes, 0x3000 + 2 * 8, 0x4000 | 3);
        put_u64(&mut bytes, 0x4000, 0x5000 | 3);
        put_u64(&mut bytes, 0x4000 + 8, 0x6000 | 3);
        put_u64(&mut bytes, 0x4000 + 3 * 8, 0x8000 | 3);
        put_u64(&mut bytes, 0x4000 + 4 * 8, 0x9000 | 3);
        put_u64(&mut bytes, 0x4000 + 5 * 8, 0xa000 | 3);
        put_u64(&mut bytes, 0x4000 + 2 * 8, 0x7000 | 3);
        put_u64(&mut bytes, 0x9000 + 0x448 + 8, 0x0040_1000);
        bytes[0x5ff4..0x5ff8].copy_from_slice(b"Vad ");
        // _MMVAD at VA 0x00401000: a 16-page executable image map.
        put_u64(&mut bytes, 0x6000 + 0x18, 0x100);
        put_u64(&mut bytes, 0x6000 + 0x20, 0x10f);
        put_u64(&mut bytes, 0x6000 + 0x10, 0x0040_2000);
        put_u64(
            &mut bytes,
            0x6000 + 0x28,
            (7u64 << 56) | (2u64 << 52) | (1u64 << 55) | 0x40,
        );
        // VAD -> subsection -> control area -> fast reference -> file object.
        put_u64(&mut bytes, 0x6000 + 0x48, 0x0040_4000);
        put_u64(&mut bytes, 0x9000, 0x0040_2000);
        put_u64(&mut bytes, 0x7000 + 0x40, 0x0040_3005);
        bytes[0x8000..0x8002].copy_from_slice(&5u16.to_le_bytes());
        let mapped_name = r"\Device\HarddiskVolume1\Windows\sample.dll";
        let mapped_name_bytes = mapped_name
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        bytes[0x8058..0x805a].copy_from_slice(&(mapped_name_bytes.len() as u16).to_le_bytes());
        bytes[0x805a..0x805c].copy_from_slice(&(mapped_name_bytes.len() as u16).to_le_bytes());
        put_u64(&mut bytes, 0x8060, 0x0040_5000);
        bytes[0xa000..0xa000 + mapped_name_bytes.len()].copy_from_slice(&mapped_name_bytes);
        bytes[0x6ff4..0x6ff8].copy_from_slice(b"VadS");
        put_u64(&mut bytes, 0x7000 + 0x18, 0x200);
        put_u64(&mut bytes, 0x7000 + 0x20, 0x20f);
        put_u64(&mut bytes, 0x7000 + 0x28, 4u64 << 56);
        let (_directory, image) = image_from(&bytes);
        let process = WindowsProcess {
            file_offset: 0x9000,
            physical_address: 0x9000,
            pid: 1234,
            parent_pid: 4,
            create_time_filetime: None,
            exit_time_filetime: None,
            active_threads: None,
            wow64: None,
            image_name: "sample.exe".to_string(),
            active_links: [0, 0],
            directory_table_base: 0x1000,
            peb_address: None,
            kernel_virtual_address: None,
            physical_candidate_scan_member: None,
            active_list_member: None,
        };
        let regions = walk_process_vads(&image, &process, true, 10, None, None, None)
            .unwrap()
            .regions;
        assert_eq!(regions.len(), 2);
        assert_eq!(regions[0].start_address, 0x0010_0000);
        assert_eq!(regions[0].end_address, 0x0010_ffff);
        assert_eq!(regions[0].size_bytes, 0x1_0000);
        assert_eq!(regions[0].protection, "PAGE_EXECUTE_WRITECOPY");
        assert_eq!(regions[0].vad_type, "VadImageMap");
        assert_eq!(regions[0].mapped_file_name.as_deref(), Some(mapped_name));
        assert!(!regions[0].private_memory);
        assert!(regions[0].committed);
        assert_eq!(regions[0].commit_charge_pages, 0x40);
        let limited = walk_process_vads(&image, &process, true, 1, None, None, None).unwrap();
        assert_eq!(limited.regions.len(), 1);
        assert!(limited.truncated);
    }

    #[test]
    fn decodes_an_xp_x86_mapped_file_object_name() {
        let mut bytes = vec![0; 0x10_000];
        put_u32(&mut bytes, 0x1000 + 4, 0x2003);
        for (page_index, physical_page) in (1u32..=4).zip([0x5000u32, 0x6000, 0x7000, 0x8000]) {
            put_u32(
                &mut bytes,
                0x2000 + page_index as usize * 4,
                physical_page | 3,
            );
        }
        // _MMVAD.ControlArea -> _CONTROL_AREA.FilePointer -> _FILE_OBJECT.FileName.
        put_u32(&mut bytes, 0x5000 + 0x18, 0x0040_2000);
        put_u32(&mut bytes, 0x6000 + 0x24, 0x0040_3000);
        put_u16(&mut bytes, 0x7000, 5);
        let name = r"\WINDOWS\system32\ntdll.dll";
        let name_bytes = name
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        bytes[0x7000 + 0x30..0x7000 + 0x32]
            .copy_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        bytes[0x7000 + 0x32..0x7000 + 0x34]
            .copy_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        bytes[0x7000 + 0x34..0x7000 + 0x38].copy_from_slice(&0x0040_4000u32.to_le_bytes());
        bytes[0x8000..0x8000 + name_bytes.len()].copy_from_slice(&name_bytes);
        let (_directory, image) = image_from(&bytes);
        let process = WindowsProcess {
            file_offset: 0,
            physical_address: 0,
            pid: 1640,
            parent_pid: 1484,
            create_time_filetime: None,
            exit_time_filetime: None,
            active_threads: None,
            wow64: None,
            image_name: "reader_sl.exe".to_string(),
            active_links: [0, 0],
            directory_table_base: 0x1000,
            peb_address: None,
            kernel_virtual_address: None,
            physical_candidate_scan_member: None,
            active_list_member: None,
        };
        assert_eq!(
            read_mapped_file_name(
                &image,
                &process,
                0x0040_1000,
                false,
                Some(WindowsX86PagingMode::NonPae),
            )
            .unwrap(),
            Some(name.to_string())
        );
    }

    fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
        bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
}
