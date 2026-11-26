use anyhow::Result;
use serde::Serialize;
use std::collections::HashSet;
use std::net::Ipv4Addr;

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

const MAX_BUCKETS: usize = 50_000;
const MAX_ROUTES_PER_BUCKET: usize = 4096;
const MAX_ROUTES: usize = 100_000;
const MAX_DEVICE_NAME_BYTES: usize = 64;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxRouteCacheEntry {
    pub device: Option<String>,
    pub destination: String,
    pub gateway: String,
    pub route_kernel_address: u64,
    pub status: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxRouteCacheResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub hash_mask: Option<u32>,
    pub bucket_count: usize,
    pub route_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub entries: Vec<LinuxRouteCacheEntry>,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RouteLayout {
    pointer_width: usize,
    bucket_size: usize,
    bucket_chain: usize,
    route_size: usize,
    route_next: usize,
    route_device: usize,
    route_destination: usize,
    route_gateway: usize,
    device_size: usize,
    device_name: usize,
    device_name_len: usize,
}

pub fn scan_linux_route_cache(
    image: &MemoryImage,
    max_results: usize,
) -> Result<LinuxRouteCacheResult> {
    let tasks = scan_linux_processes(image, 100_000)?;
    scan_linux_route_cache_with_tasks(image, &tasks, max_results)
}

pub(crate) fn scan_linux_route_cache_with_tasks(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    max_results: usize,
) -> Result<LinuxRouteCacheResult> {
    let max_results = max_results.clamp(1, MAX_ROUTES);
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
            "the matched profile does not contain the legacy IPv4 route-cache symbols or layouts",
        )
    }))
}

fn parse_layout(profile: &LinuxProfile) -> Option<RouteLayout> {
    let pointer_width = profile
        .isf
        .as_ref()
        .and_then(isf_pointer_width)
        .or_else(|| parse_task_layout_from_profile(profile).map(|layout| layout.pointer_width))?;
    if !matches!(pointer_width, 4 | 8)
        || linux_symbol_address(profile, "rt_hash_mask").is_none()
        || linux_symbol_address(profile, "rt_hash_table").is_none()
    {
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
    let layout = RouteLayout {
        pointer_width,
        bucket_size: size("rt_hash_bucket")?,
        bucket_chain: get("rt_hash_bucket", "chain")?,
        route_size: size("rtable")?,
        route_next: get("rtable", "rt_next")?,
        route_device: get("rtable", "dev")?,
        route_destination: get("rtable", "rt_dst")?,
        route_gateway: get("rtable", "rt_gateway")?,
        device_size: size("net_device")?,
        device_name: get("net_device", "name")?,
        device_name_len: name_len,
    };
    if layout.bucket_chain.checked_add(pointer_width)? > layout.bucket_size
        || layout.route_next.checked_add(pointer_width)? > layout.route_size
        || layout.route_device.checked_add(pointer_width)? > layout.route_size
        || layout.route_destination.checked_add(4)? > layout.route_size
        || layout.route_gateway.checked_add(4)? > layout.route_size
        || layout.device_name.checked_add(layout.device_name_len)? > layout.device_size
    {
        return None;
    }
    Some(layout)
}

fn scan_profile(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    profile: &LinuxProfile,
    layout: RouteLayout,
    direct_map: u64,
    result_limit: usize,
) -> LinuxRouteCacheResult {
    let resolved = if layout.pointer_width == 4 {
        resolve_kernel_symbol_runtime_x86(
            image,
            profile,
            &tasks.tasks,
            Some(direct_map),
            "rt_hash_table",
        )
    } else {
        resolve_kernel_symbol_runtime(
            image,
            profile,
            &tasks.tasks,
            Some(direct_map),
            "rt_hash_table",
        )
    };
    let Some((root, table_symbol_runtime)) = resolved else {
        return empty(
            tasks,
            result_limit,
            "incomplete",
            "rt_hash_table could not be relocated through validated kernel page tables",
        );
    };
    let Some(table_symbol_profile) = linux_symbol_address(profile, "rt_hash_table") else {
        return empty(
            tasks,
            result_limit,
            "unsupported",
            "rt_hash_table symbol is unavailable",
        );
    };
    let Some(slide) = signed_delta(table_symbol_runtime, table_symbol_profile) else {
        return empty(
            tasks,
            result_limit,
            "incomplete",
            "kernel relocation cannot be represented as a signed 64-bit value",
        );
    };
    let Some(mask_symbol) = linux_symbol_address(profile, "rt_hash_mask")
        .and_then(|address| apply_delta(address, slide))
    else {
        return empty(
            tasks,
            result_limit,
            "unsupported",
            "rt_hash_mask symbol is unavailable or could not be relocated",
        );
    };
    let Some(mask_bytes) = read_kernel_range_for_arch(
        image,
        root,
        Some(direct_map),
        layout.pointer_width,
        mask_symbol,
        4,
    ) else {
        return empty(
            tasks,
            result_limit,
            "incomplete",
            "rt_hash_mask is unreadable",
        );
    };
    let Some(hash_mask) = read_u32(&mask_bytes, 0) else {
        return empty(
            tasks,
            result_limit,
            "incomplete",
            "rt_hash_mask value is malformed",
        );
    };
    let bucket_count = hash_mask as usize;
    if bucket_count == 0 || bucket_count > MAX_BUCKETS {
        return empty(
            tasks,
            result_limit,
            "incomplete",
            "rt_hash_mask is outside the supported bucket bound",
        );
    }
    let Some(table_pointer_bytes) = read_kernel_range_for_arch(
        image,
        root,
        Some(direct_map),
        layout.pointer_width,
        table_symbol_runtime,
        layout.pointer_width,
    ) else {
        return empty(
            tasks,
            result_limit,
            "incomplete",
            "rt_hash_table pointer is unreadable",
        );
    };
    let Some(table_address) = read_pointer(&table_pointer_bytes, 0, layout.pointer_width)
        .filter(|p| is_kernel_pointer(*p, layout.pointer_width))
    else {
        return empty(
            tasks,
            result_limit,
            "incomplete",
            "rt_hash_table pointer is null or malformed",
        );
    };
    let Some(bucket_bytes_len) = bucket_count.checked_mul(layout.bucket_size) else {
        return empty(
            tasks,
            result_limit,
            "incomplete",
            "route-cache bucket array size overflowed",
        );
    };
    let Some(bucket_bytes) = read_kernel_range_for_arch(
        image,
        root,
        Some(direct_map),
        layout.pointer_width,
        table_address,
        bucket_bytes_len,
    ) else {
        return empty(
            tasks,
            result_limit,
            "incomplete",
            "route-cache bucket array is unreadable",
        );
    };
    let mut entries = Vec::new();
    let mut diagnostics = Vec::new();
    let mut seen_routes = HashSet::new();
    let mut truncated = false;
    for bucket in 0..bucket_count {
        let bucket_offset = bucket * layout.bucket_size;
        let Some(mut route_address) = read_pointer(
            &bucket_bytes,
            bucket_offset + layout.bucket_chain,
            layout.pointer_width,
        ) else {
            diagnostics.push(format!(
                "route-cache bucket {bucket} chain pointer is malformed"
            ));
            continue;
        };
        if route_address != 0 && !is_kernel_pointer(route_address, layout.pointer_width) {
            diagnostics.push(format!(
                "route-cache bucket {bucket} has an invalid chain pointer"
            ));
            continue;
        }
        let mut chain_length = 0usize;
        while route_address != 0 {
            if !seen_routes.insert(route_address) {
                diagnostics.push(format!(
                    "route-cache traversal encountered a repeated route at 0x{route_address:x}"
                ));
                break;
            }
            if chain_length >= MAX_ROUTES_PER_BUCKET || entries.len() >= result_limit {
                truncated = true;
                break;
            }
            chain_length += 1;
            let Some(route) = read_kernel_range_for_arch(
                image,
                root,
                Some(direct_map),
                layout.pointer_width,
                route_address,
                layout.route_size,
            ) else {
                diagnostics.push(format!("route entry 0x{route_address:x} is unreadable"));
                break;
            };
            let Some(next) = read_pointer(&route, layout.route_next, layout.pointer_width) else {
                diagnostics.push(format!(
                    "route entry 0x{route_address:x} has a malformed next pointer"
                ));
                break;
            };
            let Some(device_address) =
                read_pointer(&route, layout.route_device, layout.pointer_width)
            else {
                diagnostics.push(format!(
                    "route entry 0x{route_address:x} has a malformed device pointer"
                ));
                break;
            };
            let destination = route.get(layout.route_destination..layout.route_destination + 4);
            let gateway = route.get(layout.route_gateway..layout.route_gateway + 4);
            if let (Some(destination), Some(gateway)) = (destination, gateway) {
                let destination: [u8; 4] = destination.try_into().unwrap_or_default();
                let gateway: [u8; 4] = gateway.try_into().unwrap_or_default();
                let device = if device_address == 0 {
                    None
                } else if !is_kernel_pointer(device_address, layout.pointer_width) {
                    diagnostics.push(format!(
                        "route entry 0x{route_address:x} has an invalid device pointer"
                    ));
                    None
                } else {
                    let device = read_kernel_range_for_arch(
                        image,
                        root,
                        Some(direct_map),
                        layout.pointer_width,
                        device_address,
                        layout.device_size,
                    )
                    .and_then(|device| {
                        device
                            .get(layout.device_name..layout.device_name + layout.device_name_len)
                            .map(decode_c_string)
                    });
                    if device.is_none() {
                        diagnostics.push(format!(
                            "route entry 0x{route_address:x} device name is unreadable"
                        ));
                    }
                    device
                };
                entries.push(LinuxRouteCacheEntry {
                    device,
                    destination: Ipv4Addr::from(destination).to_string(),
                    gateway: Ipv4Addr::from(gateway).to_string(),
                    route_kernel_address: route_address,
                    status: "found",
                });
            } else {
                diagnostics.push(format!(
                    "route entry 0x{route_address:x} has malformed addresses"
                ));
            }
            if next != 0 && !is_kernel_pointer(next, layout.pointer_width) {
                diagnostics.push(format!(
                    "route entry 0x{route_address:x} has an invalid next pointer"
                ));
                break;
            }
            route_address = next;
        }
        if truncated {
            break;
        }
    }
    let status = if truncated || !diagnostics.is_empty() {
        "incomplete"
    } else {
        "complete"
    };
    LinuxRouteCacheResult {
        extractor: "linux_route_cache",
        status,
        kernel_release: tasks.kernel_release.clone(),
        profile_source: Some(profile.source.clone()),
        hash_mask: Some(hash_mask),
        bucket_count,
        route_count: entries.len(),
        result_limit,
        truncated,
        entries,
        diagnostics,
        completed_checks: vec![
            "matched the legacy rt_hash_mask and rt_hash_table symbols".into(),
            "relocated route-cache structures through validated kernel page tables".into(),
            "walked bounded route chains and recovered IPv4 destination/gateway values".into(),
        ],
        limitations: vec![
            "Linux removed the routing cache in kernel 3.6; modern profiles return unsupported because the symbols are absent.".into(),
            "Supports x86 and x86_64 exact profiles with rt_hash_bucket and rtable layouts.".into(),
            "This returns IPv4 destinations, gateways, and device names; optional DNS resolution from Volatility is not performed.".into(),
            "Image comparison with Volatility remains pending.".into(),
        ],
    }
}

fn signed_delta(left: u64, right: u64) -> Option<i64> {
    i64::try_from(i128::from(left) - i128::from(right)).ok()
}

fn apply_delta(address: u64, delta: i64) -> Option<u64> {
    u64::try_from(i128::from(address) + i128::from(delta)).ok()
}

fn is_kernel_pointer(address: u64, pointer_width: usize) -> bool {
    match pointer_width {
        4 => (0x8000_0000..=u32::MAX as u64).contains(&address),
        8 => address >= 0xffff_8000_0000_0000,
        _ => false,
    }
}

fn read_kernel_range_for_arch(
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
) -> LinuxRouteCacheResult {
    LinuxRouteCacheResult {
        extractor: "linux_route_cache",
        status,
        kernel_release: tasks.kernel_release.clone(),
        profile_source: tasks.profile_source.clone(),
        hash_mask: None,
        bucket_count: 0,
        route_count: 0,
        result_limit,
        truncated: false,
        entries: Vec::new(),
        diagnostics: vec![diagnostic.into()],
        completed_checks: Vec::new(),
        limitations: vec![diagnostic.into()],
    }
}
