use anyhow::Result;
use serde::Serialize;
use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::image::MemoryImage;
use crate::linux_banner::extract_linux_banners;
use crate::linux_dmesg::{
    read_kernel_virtual_range, resolve_kernel_symbol_runtime, resolve_kernel_symbol_runtime_x86,
};
use crate::linux_process_memory::{
    dwarf_member_offset, dwarf_structure_size, infer_direct_map_base, isf_member_offset,
    isf_structure_size, read_pointer,
};
use crate::linux_processes::{
    LinuxProcessResult, LinuxProfile, isf_pointer_width, linux_symbol_address,
    parse_task_layout_from_profile, scan_linux_processes, visit_linux_profiles_with,
};
use crate::x86_paging::read_virtual_range_x86_auto;

const MAX_TABLES: usize = 64;
const MAX_BUCKETS: usize = 50_000;
const MAX_NEIGHBORS_PER_BUCKET: usize = 1024;
const MAX_NEIGHBORS: usize = 100_000;
const MAX_HW_ADDRESS_BYTES: usize = 32;
const MAX_DEVICE_NAME_BYTES: usize = 64;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxArpEntry {
    pub ip_address: String,
    pub mac_address: String,
    pub device: String,
    pub family: &'static str,
    pub neighbor_kernel_address: u64,
    pub device_kernel_address: u64,
    pub status: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxArpResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub table_count: usize,
    pub bucket_count: usize,
    pub neighbor_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub entries: Vec<LinuxArpEntry>,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ArpLayout {
    pointer_width: usize,
    table_size: usize,
    table_next: Option<usize>,
    table_family: usize,
    table_nht: Option<usize>,
    table_hash_mask: Option<usize>,
    table_hash_shift: Option<usize>,
    table_hash_buckets: Option<usize>,
    nht_size: Option<usize>,
    nht_hash_mask: Option<usize>,
    nht_hash_shift: Option<usize>,
    nht_hash_buckets: Option<usize>,
    neighbor_size: usize,
    neighbor_next: usize,
    neighbor_device: usize,
    neighbor_primary_key: usize,
    neighbor_hardware_address: usize,
    device_size: usize,
    device_name: usize,
    device_name_len: usize,
    device_address_len: usize,
}

pub fn scan_linux_arp(image: &MemoryImage, max_results: usize) -> Result<LinuxArpResult> {
    let tasks = scan_linux_processes(image, 100_000)?;
    scan_linux_arp_with_tasks(image, &tasks, max_results)
}

pub(crate) fn scan_linux_arp_with_tasks(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    max_results: usize,
) -> Result<LinuxArpResult> {
    let max_results = max_results.clamp(1, MAX_NEIGHBORS);
    let Some(release) = tasks.kernel_release.as_deref() else {
        return Ok(empty(
            tasks,
            max_results,
            "blocked",
            "Linux kernel release is unavailable",
        ));
    };
    let Some(banner) = extract_linux_banners(image, 100)?
        .banners
        .into_iter()
        .find(|banner| banner.banner.split_whitespace().nth(2) == Some(release))
    else {
        return Ok(empty(
            tasks,
            max_results,
            "blocked",
            "Linux banner is unavailable for exact-profile matching",
        ));
    };
    let Some(direct_map) = infer_direct_map_base(&tasks.tasks) else {
        return Ok(empty(
            tasks,
            max_results,
            "incomplete",
            "kernel direct-map base could not be inferred",
        ));
    };
    let mut selected = None;
    visit_linux_profiles_with(release, &banner.banner, parse_layout, |profile, layout| {
        if tasks.profile_source.as_deref() != Some(profile.source.as_str()) {
            return Ok(false);
        }
        let candidate = scan_profile(image, tasks, &profile, layout, direct_map, max_results);
        let retry = candidate.status == "unsupported";
        selected = Some(candidate);
        Ok(!retry)
    })?;
    Ok(selected.unwrap_or_else(|| {
        empty(
            tasks,
            max_results,
            "unsupported",
            "no exact-release profile provides the neigh_tables and neighbour layouts",
        )
    }))
}

fn parse_layout(profile: &LinuxProfile) -> Option<ArpLayout> {
    let pointer_width = profile
        .isf
        .as_ref()
        .and_then(isf_pointer_width)
        .or_else(|| parse_task_layout_from_profile(profile).map(|layout| layout.pointer_width))?;
    if !matches!(pointer_width, 4 | 8) || linux_symbol_address(profile, "neigh_tables").is_none() {
        return None;
    }
    let get = |structure: &str, member: &str| {
        profile
            .isf
            .as_ref()
            .and_then(|isf| isf_member_offset(isf, structure, member))
            .or_else(|| dwarf_member_offset(&profile.dwarf, structure, member))
    };
    let size = |structure: &str| {
        profile
            .isf
            .as_ref()
            .and_then(|isf| isf_structure_size(isf, structure))
            .or_else(|| dwarf_structure_size(&profile.dwarf, structure))
    };
    let name_len = profile
        .isf
        .as_ref()
        .and_then(|isf| {
            isf.pointer("/user_types/net_device/fields/name/type/count")
                .and_then(serde_json::Value::as_u64)
                .and_then(|count| usize::try_from(count).ok())
        })
        .unwrap_or(16)
        .clamp(1, MAX_DEVICE_NAME_BYTES);
    let layout = ArpLayout {
        pointer_width,
        table_size: size("neigh_table")?,
        table_next: get("neigh_table", "next"),
        table_family: get("neigh_table", "family")?,
        table_nht: get("neigh_table", "nht"),
        table_hash_mask: get("neigh_table", "hash_mask"),
        table_hash_shift: get("neigh_table", "hash_shift"),
        table_hash_buckets: get("neigh_table", "hash_buckets"),
        nht_size: size("neigh_hash_table"),
        nht_hash_mask: get("neigh_hash_table", "hash_mask"),
        nht_hash_shift: get("neigh_hash_table", "hash_shift"),
        nht_hash_buckets: get("neigh_hash_table", "hash_buckets"),
        neighbor_size: size("neighbour")?,
        neighbor_next: get("neighbour", "next")?,
        neighbor_device: get("neighbour", "dev")?,
        neighbor_primary_key: get("neighbour", "primary_key")?,
        neighbor_hardware_address: get("neighbour", "ha")?,
        device_size: size("net_device")?,
        device_name: get("net_device", "name")?,
        device_name_len: name_len,
        device_address_len: get("net_device", "addr_len")?,
    };
    if layout.table_family.checked_add(2)? > layout.table_size
        || layout
            .neighbor_next
            .checked_add(pointer_width)?
            .max(layout.neighbor_device.checked_add(pointer_width)?)
            > layout.neighbor_size
        || layout.neighbor_primary_key >= layout.neighbor_size
        || layout
            .neighbor_hardware_address
            .checked_add(MAX_HW_ADDRESS_BYTES)?
            > layout.neighbor_size
        || layout.device_name.checked_add(layout.device_name_len)? > layout.device_size
        || layout.device_address_len >= layout.device_size
    {
        return None;
    }
    Some(layout)
}

fn scan_profile(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    profile: &LinuxProfile,
    layout: ArpLayout,
    direct_map: u64,
    result_limit: usize,
) -> LinuxArpResult {
    let resolved = if layout.pointer_width == 4 {
        resolve_kernel_symbol_runtime_x86(
            image,
            profile,
            &tasks.tasks,
            Some(direct_map),
            "neigh_tables",
        )
    } else {
        resolve_kernel_symbol_runtime(
            image,
            profile,
            &tasks.tasks,
            Some(direct_map),
            "neigh_tables",
        )
    };
    let Some((root, tables_address)) = resolved else {
        return empty(
            tasks,
            result_limit,
            "incomplete",
            "neigh_tables could not be relocated through validated kernel page tables",
        );
    };
    let (table_addresses, table_walk_complete, table_diag) =
        read_table_addresses(image, root, direct_map, tables_address, layout);
    let mut entries = Vec::new();
    let mut diagnostics = Vec::new();
    if let Some(diagnostic) = table_diag {
        diagnostics.push(diagnostic);
    }
    let mut bucket_count = 0usize;
    let mut truncated = false;
    for table_address in table_addresses.iter().copied().take(MAX_TABLES) {
        if entries.len() >= result_limit {
            truncated = true;
            break;
        }
        let Some(table) = read_kernel_virtual_range_for_arch(
            image,
            root,
            Some(direct_map),
            layout.pointer_width,
            table_address,
            layout.table_size,
        ) else {
            diagnostics.push(format!("neigh_table 0x{table_address:x} is unreadable"));
            continue;
        };
        let family = read_u16(&table, layout.table_family).unwrap_or(0);
        if family != 2 && family != 10 {
            continue;
        }
        let (buckets_address, bucket_len) =
            match read_bucket_layout(image, root, direct_map, &table, layout) {
                Some(layout) => layout,
                None => {
                    diagnostics.push(format!(
                        "neigh_table 0x{table_address:x} has an unsupported or invalid hash table"
                    ));
                    continue;
                }
            };
        bucket_count = bucket_count.saturating_add(bucket_len);
        let Some(bucket_bytes_len) = bucket_len.checked_mul(layout.pointer_width) else {
            diagnostics.push(format!(
                "neigh_table 0x{table_address:x} bucket array size overflowed"
            ));
            continue;
        };
        let Some(buckets) = read_kernel_virtual_range_for_arch(
            image,
            root,
            Some(direct_map),
            layout.pointer_width,
            buckets_address,
            bucket_bytes_len,
        ) else {
            diagnostics.push(format!(
                "neigh_table 0x{table_address:x} bucket array is unreadable"
            ));
            continue;
        };
        let mut seen_neighbors = HashSet::new();
        for bucket_index in 0..bucket_len {
            let Some(mut neighbor_address) = read_pointer(
                &buckets,
                bucket_index * layout.pointer_width,
                layout.pointer_width,
            ) else {
                diagnostics.push(format!(
                    "neigh_table 0x{table_address:x} bucket {bucket_index} is unreadable"
                ));
                continue;
            };
            let mut chain_steps = 0usize;
            while neighbor_address != 0 {
                if !seen_neighbors.insert(neighbor_address) {
                    break;
                }
                if chain_steps >= MAX_NEIGHBORS_PER_BUCKET || entries.len() >= result_limit {
                    truncated = true;
                    break;
                }
                chain_steps += 1;
                let Some(neighbor) = read_kernel_virtual_range_for_arch(
                    image,
                    root,
                    Some(direct_map),
                    layout.pointer_width,
                    neighbor_address,
                    layout.neighbor_size,
                ) else {
                    diagnostics.push(format!("neighbour 0x{neighbor_address:x} is unreadable"));
                    break;
                };
                let next = read_pointer(&neighbor, layout.neighbor_next, layout.pointer_width)
                    .unwrap_or(0);
                let device_address =
                    read_pointer(&neighbor, layout.neighbor_device, layout.pointer_width)
                        .unwrap_or(0);
                if device_address != 0 {
                    if let Some(entry) = read_entry(
                        image,
                        root,
                        direct_map,
                        neighbor_address,
                        device_address,
                        family,
                        &neighbor,
                        layout,
                    ) {
                        entries.push(entry);
                    } else {
                        diagnostics.push(format!(
                            "neighbour 0x{neighbor_address:x} could not be decoded"
                        ));
                    }
                }
                neighbor_address = next;
            }
            if truncated {
                break;
            }
        }
    }
    if table_addresses.len() > MAX_TABLES {
        truncated = true;
    }
    let status = if truncated || !table_walk_complete || !diagnostics.is_empty() {
        "incomplete"
    } else {
        "complete"
    };
    LinuxArpResult {
        extractor: "linux_arp",
        status,
        kernel_release: tasks.kernel_release.clone(),
        profile_source: Some(profile.source.clone()),
        table_count: table_addresses.len().min(MAX_TABLES),
        bucket_count,
        neighbor_count: entries.len(),
        result_limit,
        truncated,
        entries,
        diagnostics,
        completed_checks: vec![
            "matched neigh_tables and neighbour layouts from the exact-release profile".into(),
            "relocated neigh_tables through the captured kernel page tables".into(),
            format!(
                "walked supported IPv4 and IPv6 neighbour hash buckets using {} paging",
                if layout.pointer_width == 4 { "x86" } else { "x86_64" }
            ),
        ],
        limitations: vec![
            "Currently supports x86 and x86_64 profiles with linked neigh_table lists or the legacy four-pointer table array.".into(),
            "Neighbor hash layouts are bounded to 50,000 buckets and 1,024 chain entries per bucket.".into(),
            "Only AF_INET and AF_INET6 entries with a readable net_device are returned; incomplete reads are reported.".into(),
            "Image comparison with Volatility remains pending.".into(),
        ],
    }
}

fn read_kernel_virtual_range_for_arch(
    image: &MemoryImage,
    root: u64,
    direct_map: Option<u64>,
    pointer_width: usize,
    address: u64,
    length: usize,
) -> Option<Vec<u8>> {
    if pointer_width == 4 {
        read_virtual_range_x86_auto(image, root, address, length).ok()
    } else {
        read_kernel_virtual_range(image, root, direct_map, address, length)
    }
}

fn read_table_addresses(
    image: &MemoryImage,
    root: u64,
    direct_map: u64,
    address: u64,
    layout: ArpLayout,
) -> (Vec<u64>, bool, Option<String>) {
    if let Some(next_offset) = layout.table_next {
        let Some(first_pointer) = read_kernel_virtual_range_for_arch(
            image,
            root,
            Some(direct_map),
            layout.pointer_width,
            address,
            layout.pointer_width,
        )
        .and_then(|bytes| read_pointer(&bytes, 0, layout.pointer_width)) else {
            return (
                Vec::new(),
                false,
                Some("neigh_tables head pointer is unreadable".into()),
            );
        };
        let mut current = first_pointer;
        let mut seen = HashSet::new();
        let mut tables = Vec::new();
        while current != 0 && tables.len() < MAX_TABLES {
            if !seen.insert(current) {
                return (
                    tables,
                    false,
                    Some("neigh_table next list contains a cycle".into()),
                );
            }
            tables.push(current);
            let Some(next_address) = current.checked_add(next_offset as u64) else {
                return (
                    tables,
                    false,
                    Some("neigh_table next address overflowed".into()),
                );
            };
            let Some(next) = read_kernel_virtual_range_for_arch(
                image,
                root,
                Some(direct_map),
                layout.pointer_width,
                next_address,
                layout.pointer_width,
            )
            .and_then(|bytes| read_pointer(&bytes, 0, layout.pointer_width)) else {
                return (
                    tables,
                    false,
                    Some("neigh_table next pointer is unreadable".into()),
                );
            };
            current = next;
        }
        return (tables, current == 0, None);
    }
    let Some(bytes) = read_kernel_virtual_range_for_arch(
        image,
        root,
        Some(direct_map),
        layout.pointer_width,
        address,
        4 * layout.pointer_width,
    ) else {
        return (
            Vec::new(),
            false,
            Some("legacy neigh_tables array is unreadable".into()),
        );
    };
    let tables = (0..4)
        .filter_map(|index| {
            read_pointer(&bytes, index * layout.pointer_width, layout.pointer_width)
        })
        .filter(|address| *address != 0)
        .collect();
    (tables, true, None)
}

fn read_bucket_layout(
    image: &MemoryImage,
    root: u64,
    direct_map: u64,
    table: &[u8],
    layout: ArpLayout,
) -> Option<(u64, usize)> {
    let direct_table_hash = layout.table_hash_buckets.is_some()
        && (layout.table_hash_mask.is_some() || layout.table_hash_shift.is_some());
    let (hash_bytes, mask_offset, shift_offset, buckets_offset) = if direct_table_hash {
        (
            table.to_vec(),
            layout.table_hash_mask,
            layout.table_hash_shift,
            layout.table_hash_buckets,
        )
    } else if let Some(nht_offset) = layout.table_nht {
        let nht_address = read_pointer(table, nht_offset, layout.pointer_width)?;
        if nht_address == 0 {
            return None;
        }
        let nht_size = layout.nht_size?;
        let bytes = read_kernel_virtual_range_for_arch(
            image,
            root,
            Some(direct_map),
            layout.pointer_width,
            nht_address,
            nht_size,
        )?;
        (
            bytes,
            layout.nht_hash_mask,
            layout.nht_hash_shift,
            layout.nht_hash_buckets,
        )
    } else {
        return None;
    };
    let buckets_offset = buckets_offset?;
    let buckets_address = read_pointer(&hash_bytes, buckets_offset, layout.pointer_width)?;
    if buckets_address == 0 {
        return None;
    }
    let count = if let Some(mask) = mask_offset.and_then(|offset| read_u32(&hash_bytes, offset)) {
        usize::try_from(mask).ok()?.checked_add(1)?
    } else {
        let shift = shift_offset.and_then(|offset| read_u32(&hash_bytes, offset))?;
        if shift >= usize::BITS {
            return None;
        }
        1usize.checked_shl(shift)?
    };
    (count > 0 && count <= MAX_BUCKETS).then_some((buckets_address, count))
}

fn read_entry(
    image: &MemoryImage,
    root: u64,
    direct_map: u64,
    neighbor_address: u64,
    device_address: u64,
    family: u16,
    neighbor: &[u8],
    layout: ArpLayout,
) -> Option<LinuxArpEntry> {
    let device = read_kernel_virtual_range_for_arch(
        image,
        root,
        Some(direct_map),
        layout.pointer_width,
        device_address,
        layout.device_size,
    )?;
    let name_bytes = device.get(layout.device_name..layout.device_name + layout.device_name_len)?;
    let device_name = decode_c_string(name_bytes);
    if device_name.is_empty() {
        return None;
    }
    let hardware_len = *device.get(layout.device_address_len)? as usize;
    if hardware_len == 0 || hardware_len > MAX_HW_ADDRESS_BYTES {
        return None;
    }
    let hardware = neighbor
        .get(layout.neighbor_hardware_address..layout.neighbor_hardware_address + hardware_len)?;
    let mac_address = hardware
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":");
    let (family_name, ip_address) = match family {
        2 => {
            let key = read_kernel_virtual_range_for_arch(
                image,
                root,
                Some(direct_map),
                layout.pointer_width,
                neighbor_address.checked_add(layout.neighbor_primary_key as u64)?,
                4,
            )?;
            let bytes: [u8; 4] = key.as_slice().try_into().ok()?;
            ("IPv4", Ipv4Addr::from(bytes).to_string())
        }
        10 => {
            let key = read_kernel_virtual_range_for_arch(
                image,
                root,
                Some(direct_map),
                layout.pointer_width,
                neighbor_address.checked_add(layout.neighbor_primary_key as u64)?,
                16,
            )?;
            let bytes: [u8; 16] = key.as_slice().try_into().ok()?;
            ("IPv6", Ipv6Addr::from(bytes).to_string())
        }
        _ => return None,
    };
    Some(LinuxArpEntry {
        ip_address,
        mac_address,
        device: device_name,
        family: family_name,
        neighbor_kernel_address: neighbor_address,
        device_kernel_address: device_address,
        status: "found",
    })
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

fn decode_c_string(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).trim().to_string()
}

fn empty(
    tasks: &LinuxProcessResult,
    result_limit: usize,
    status: &'static str,
    diagnostic: &str,
) -> LinuxArpResult {
    LinuxArpResult {
        extractor: "linux_arp",
        status,
        kernel_release: tasks.kernel_release.clone(),
        profile_source: tasks.profile_source.clone(),
        table_count: 0,
        bucket_count: 0,
        neighbor_count: 0,
        result_limit,
        truncated: false,
        entries: Vec::new(),
        diagnostics: vec![diagnostic.into()],
        completed_checks: Vec::new(),
        limitations: vec![diagnostic.into()],
    }
}
