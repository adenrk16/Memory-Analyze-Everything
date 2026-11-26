use anyhow::Result;
use serde::Serialize;
use serde_json::Value;
use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::image::MemoryImage;
use crate::linux_dmesg::{resolve_kernel_symbol_runtime, resolve_kernel_symbol_runtime_x86};
use crate::linux_process_memory::infer_direct_map_base;
use crate::linux_process_memory::{
    dwarf_member_array_count, dwarf_member_offset, dwarf_structure_size,
};
use crate::linux_processes::{
    LinuxProcessResult, LinuxProfile, LinuxTask, isf_pointer_width, linux_symbol_address,
    parse_task_layout_from_profile, scan_linux_processes, visit_linux_profiles_with,
};
use crate::x86_paging::{
    read_virtual_range_x86_64, read_virtual_range_x86_64_la57, read_virtual_range_x86_auto,
};

const MAX_INTERFACES: usize = 10_000;
const MAX_ADDRESSES: usize = 100_000;
const MAX_LINKS_PER_LIST: usize = 100_000;
const MAX_IPV4_PER_DEVICE: usize = 128;
const MAX_NAME_BYTES: usize = 64;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxInterfaceAddress {
    pub kernel_virtual_address: u64,
    pub family: &'static str,
    pub address: String,
    pub prefix_length: u32,
    pub scope: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxNetworkInterface {
    pub kernel_virtual_address: u64,
    pub network_namespace_id: Option<u64>,
    pub ifindex: i32,
    pub name: String,
    pub mac_address: Option<String>,
    pub promiscuous: bool,
    pub operational_state: Option<String>,
    pub mtu: u32,
    pub qdisc: Option<String>,
    pub transmit_queue_length: u32,
    pub flags: Vec<String>,
    pub addresses: Vec<LinuxInterfaceAddress>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxNetworkInterfacesResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub profile_symbol_address: Option<u64>,
    pub runtime_symbol_address: Option<u64>,
    pub interfaces: Vec<LinuxNetworkInterface>,
    pub interface_count: usize,
    pub address_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub ipv4_supported: bool,
    pub ipv6_supported: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Layout {
    pointer_width: usize,
    list_next: usize,
    list_prev: usize,
    namespace_size: usize,
    namespace_list: usize,
    namespace_devices: usize,
    namespace_id: Option<usize>,
    device_size: usize,
    device_name: usize,
    device_name_len: usize,
    device_list: usize,
    device_ifindex: usize,
    device_flags: usize,
    device_gflags: Option<usize>,
    device_state: Option<usize>,
    device_operstate: Option<usize>,
    device_mtu: usize,
    device_qdisc: Option<usize>,
    device_tx_queue_len: Option<usize>,
    device_addr_len: Option<usize>,
    device_perm_addr: Option<usize>,
    device_addr_count: Option<usize>,
    device_dev_addr: Option<usize>,
    device_dev_addr_count: Option<usize>,
    device_ip_ptr: Option<usize>,
    device_ip6_ptr: Option<usize>,
    qdisc_ops: Option<usize>,
    qdisc_ops_id: Option<usize>,
    qdisc_id_len: Option<usize>,
    in_device_ifa_list: Option<usize>,
    in_ifaddr_next: Option<usize>,
    in_ifaddr_address: Option<usize>,
    in_ifaddr_prefix_len: Option<usize>,
    in_ifaddr_scope: Option<usize>,
    inet6_dev_addr_list: Option<usize>,
    inet6_ifaddr_list: Option<usize>,
    inet6_ifaddr_addr: Option<usize>,
    inet6_ifaddr_prefix_len: Option<usize>,
    inet6_ifaddr_scope: Option<usize>,
    in6_addr_bytes: Option<usize>,
    netdev_flags: Vec<(String, u64)>,
    netdev_state_start: Option<u32>,
    netdev_state_nocarrier: Option<u32>,
    netdev_state_dormant: Option<u32>,
}

/// Recover Linux link-layer interface details and IPv4/IPv6 address lists.
pub fn scan_linux_network_interfaces(
    image: &MemoryImage,
    max_interfaces: usize,
) -> Result<LinuxNetworkInterfacesResult> {
    let max_interfaces = max_interfaces.clamp(1, MAX_INTERFACES);
    let process_scan = scan_linux_processes(image, 100_000)?;
    scan_linux_network_interfaces_with_tasks(image, &process_scan, max_interfaces)
}

/// Reuse an existing process scan when general analysis already has one.
pub fn scan_linux_network_interfaces_with_tasks(
    image: &MemoryImage,
    process_scan: &LinuxProcessResult,
    max_interfaces: usize,
) -> Result<LinuxNetworkInterfacesResult> {
    let max_interfaces = max_interfaces.clamp(1, MAX_INTERFACES);
    let Some(release) = process_scan.kernel_release.clone() else {
        return Ok(empty_result(
            process_scan.status,
            None,
            process_scan.profile_source.clone(),
            max_interfaces,
            process_scan
                .limitations
                .iter()
                .map(|item| (*item).to_string())
                .collect(),
        ));
    };
    let banners = crate::linux_banner::extract_linux_banners(image, 100)?;
    let Some(banner) = banners.banners.first().map(|item| item.banner.as_str()) else {
        return Ok(empty_result(
            "blocked",
            Some(release),
            process_scan.profile_source.clone(),
            max_interfaces,
            vec!["Linux banner was not available for exact profile selection".into()],
        ));
    };
    let direct_map = infer_direct_map_base(&process_scan.tasks);
    let mut selected = None;
    visit_linux_profiles_with(&release, banner, parse_layout, |profile, layout| {
        let candidate = extract_interfaces(
            image,
            &process_scan.tasks,
            direct_map,
            &profile,
            &layout,
            &release,
            max_interfaces,
            process_scan.status,
            &process_scan.limitations,
        );
        let retry = candidate.status == "unsupported";
        selected = Some(candidate);
        Ok(!retry)
    })?;
    Ok(selected.unwrap_or_else(|| {
        empty_result(
            "blocked",
            Some(release),
            process_scan.profile_source.clone(),
            max_interfaces,
            vec![
                "no exact-release profile contains net_namespace_list and a supported network interface layout".into(),
            ],
        )
    }))
}

fn parse_layout(profile: &LinuxProfile) -> Option<Layout> {
    let isf = profile.isf.as_ref();
    let pointer_width = isf
        .and_then(isf_pointer_width)
        .or_else(|| parse_task_layout_from_profile(profile).map(|layout| layout.pointer_width))?;
    if !matches!(pointer_width, 4 | 8)
        || linux_symbol_address(profile, "net_namespace_list").is_none()
    {
        return None;
    }
    let offset = |structure: &str, member: &str| -> Option<usize> {
        profile_offset(profile, structure, member)
    };
    let optional_offset = |structure: &str, member: &str| offset(structure, member);
    let size = |structure: &str| -> Option<usize> { profile_size(profile, structure) };
    let name_len = profile_array_count(profile, "net_device", "name").unwrap_or(16);
    let addr_count = profile_array_count(profile, "net_device", "perm_addr");
    let is_list_head = |structure: &str, member: &str| {
        isf.and_then(|isf| {
            isf.pointer(&format!(
                "/user_types/{structure}/fields/{member}/type/name"
            ))
        })
        .and_then(Value::as_str)
            == Some("list_head")
    };
    let ipv6_lists_supported =
        is_list_head("inet6_dev", "addr_list") && is_list_head("inet6_ifaddr", "if_list");
    let list_next = offset("list_head", "next")?;
    let list_prev = offset("list_head", "prev")?;
    let list_head_size = size("list_head")?;
    if list_next
        .checked_add(pointer_width)
        .is_none_or(|end| end > list_head_size)
        || list_prev
            .checked_add(pointer_width)
            .is_none_or(|end| end > list_head_size)
    {
        return None;
    }
    let namespace_id = optional_offset("net", "proc_inum")
        .or_else(|| optional_offset("net", "ns")?.checked_add(offset("ns_common", "inum")?));
    let namespace_list = offset("net", "list")?;
    let namespace_devices = offset("net", "dev_base_head")?;
    let device_name = offset("net_device", "name")?;
    let device_name_len = name_len.clamp(1, MAX_NAME_BYTES);
    let device_addr_count = addr_count.filter(|count| *count > 0 && *count <= 64);
    let layout = Layout {
        pointer_width,
        list_next,
        list_prev,
        namespace_size: size("net")?,
        namespace_list,
        namespace_devices,
        namespace_id,
        device_size: size("net_device")?,
        device_name,
        device_name_len,
        device_list: offset("net_device", "dev_list")?,
        device_ifindex: offset("net_device", "ifindex")?,
        device_flags: offset("net_device", "flags")?,
        device_gflags: optional_offset("net_device", "gflags"),
        device_state: optional_offset("net_device", "state"),
        device_operstate: optional_offset("net_device", "operstate"),
        device_mtu: offset("net_device", "mtu")?,
        device_qdisc: optional_offset("net_device", "qdisc"),
        device_tx_queue_len: optional_offset("net_device", "tx_queue_len"),
        device_addr_len: optional_offset("net_device", "addr_len"),
        device_perm_addr: optional_offset("net_device", "perm_addr"),
        device_addr_count,
        device_dev_addr: optional_offset("net_device", "dev_addr"),
        device_dev_addr_count: profile_array_count(profile, "net_device", "dev_addr"),
        device_ip_ptr: optional_offset("net_device", "ip_ptr"),
        device_ip6_ptr: optional_offset("net_device", "ip6_ptr"),
        qdisc_ops: optional_offset("Qdisc", "ops"),
        qdisc_ops_id: optional_offset("Qdisc_ops", "id"),
        qdisc_id_len: profile_array_count(profile, "Qdisc_ops", "id"),
        in_device_ifa_list: optional_offset("in_device", "ifa_list"),
        in_ifaddr_next: optional_offset("in_ifaddr", "ifa_next"),
        in_ifaddr_address: optional_offset("in_ifaddr", "ifa_address"),
        in_ifaddr_prefix_len: optional_offset("in_ifaddr", "ifa_prefixlen"),
        in_ifaddr_scope: optional_offset("in_ifaddr", "ifa_scope"),
        inet6_dev_addr_list: ipv6_lists_supported
            .then(|| optional_offset("inet6_dev", "addr_list"))
            .flatten(),
        inet6_ifaddr_list: ipv6_lists_supported
            .then(|| optional_offset("inet6_ifaddr", "if_list"))
            .flatten(),
        inet6_ifaddr_addr: optional_offset("inet6_ifaddr", "addr"),
        inet6_ifaddr_prefix_len: optional_offset("inet6_ifaddr", "prefix_len"),
        inet6_ifaddr_scope: optional_offset("inet6_ifaddr", "scope"),
        in6_addr_bytes: optional_offset("in6_addr", "in6_u"),
        netdev_flags: isf.map_or_else(Vec::new, |isf| enum_constants(isf, "net_device_flags")),
        netdev_state_start: isf
            .map_or_else(Vec::new, |isf| enum_constants(isf, "netdev_state_t"))
            .iter()
            .find(|(name, _)| name == "__LINK_STATE_START")
            .map(|(_, value)| *value as u32),
        netdev_state_nocarrier: isf
            .map_or_else(Vec::new, |isf| enum_constants(isf, "netdev_state_t"))
            .iter()
            .find(|(name, _)| name == "__LINK_STATE_NOCARRIER")
            .map(|(_, value)| *value as u32),
        netdev_state_dormant: isf
            .map_or_else(Vec::new, |isf| enum_constants(isf, "netdev_state_t"))
            .iter()
            .find(|(name, _)| name == "__LINK_STATE_DORMANT")
            .map(|(_, value)| *value as u32),
    };
    let namespace_required = [
        (layout.namespace_list, layout.pointer_width * 2),
        (layout.namespace_devices, layout.pointer_width * 2),
    ];
    let device_required = [
        (layout.device_name, layout.device_name_len),
        (layout.device_list, layout.pointer_width * 2),
        (layout.device_ifindex, 4),
        (layout.device_flags, 4),
        (layout.device_mtu, 4),
    ];
    let fits = |offset: Option<usize>, length: usize, object_size: usize| {
        offset.is_none_or(|offset| {
            offset
                .checked_add(length)
                .is_some_and(|end| end <= object_size)
        })
    };
    let ipv6_address_bytes = layout
        .inet6_ifaddr_addr
        .zip(layout.in6_addr_bytes)
        .and_then(|(address, bytes)| address.checked_add(bytes));
    if layout.namespace_size > 65_536
        || layout.device_size > 16_384
        || namespace_required.into_iter().any(|(offset, length)| {
            offset
                .checked_add(length)
                .is_none_or(|end| end > layout.namespace_size)
        })
        || device_required.into_iter().any(|(offset, length)| {
            offset
                .checked_add(length)
                .is_none_or(|end| end > layout.device_size)
        })
        || !fits(layout.namespace_id, 4, layout.namespace_size)
        || !fits(layout.device_gflags, 2, layout.device_size)
        || !fits(layout.device_state, 8, layout.device_size)
        || !fits(layout.device_operstate, 1, layout.device_size)
        || !fits(layout.device_qdisc, pointer_width, layout.device_size)
        || !fits(layout.device_tx_queue_len, 4, layout.device_size)
        || !fits(layout.device_addr_len, 1, layout.device_size)
        || !fits(
            layout.device_perm_addr,
            layout.device_addr_count.unwrap_or(0),
            layout.device_size,
        )
        || !fits(layout.device_dev_addr, pointer_width, layout.device_size)
        || !fits(layout.device_ip_ptr, pointer_width, layout.device_size)
        || !fits(layout.device_ip6_ptr, pointer_width, layout.device_size)
        || !fits(layout.qdisc_ops, pointer_width, size("Qdisc").unwrap_or(0))
        || !fits(
            layout.qdisc_ops_id,
            layout.qdisc_id_len.unwrap_or(0),
            size("Qdisc_ops").unwrap_or(0),
        )
        || !fits(
            layout.in_device_ifa_list,
            pointer_width,
            size("in_device").unwrap_or(0),
        )
        || !fits(
            layout.in_ifaddr_next,
            pointer_width,
            size("in_ifaddr").unwrap_or(0),
        )
        || !fits(layout.in_ifaddr_address, 4, size("in_ifaddr").unwrap_or(0))
        || !fits(
            layout.in_ifaddr_prefix_len,
            1,
            size("in_ifaddr").unwrap_or(0),
        )
        || !fits(layout.in_ifaddr_scope, 1, size("in_ifaddr").unwrap_or(0))
        || !fits(
            layout.inet6_dev_addr_list,
            list_head_size,
            size("inet6_dev").unwrap_or(0),
        )
        || !fits(
            layout.inet6_ifaddr_list,
            list_head_size,
            size("inet6_ifaddr").unwrap_or(0),
        )
        || !fits(ipv6_address_bytes, 16, size("inet6_ifaddr").unwrap_or(0))
        || !fits(
            layout.inet6_ifaddr_prefix_len,
            4,
            size("inet6_ifaddr").unwrap_or(0),
        )
        || !fits(
            layout.inet6_ifaddr_scope,
            2,
            size("inet6_ifaddr").unwrap_or(0),
        )
        || !fits(layout.in6_addr_bytes, 16, size("in6_addr").unwrap_or(0))
    {
        return None;
    }
    if size("net_device").is_none() {
        return None;
    }
    Some(layout)
}

fn profile_offset(profile: &LinuxProfile, structure: &str, member: &str) -> Option<usize> {
    if let Some(isf) = &profile.isf {
        return isf
            .pointer(&format!("/user_types/{structure}/fields/{member}/offset"))?
            .as_u64()
            .and_then(|value| usize::try_from(value).ok());
    }
    dwarf_member_offset(&profile.dwarf, structure, member)
}

fn profile_size(profile: &LinuxProfile, structure: &str) -> Option<usize> {
    if let Some(isf) = &profile.isf {
        return isf
            .pointer(&format!("/user_types/{structure}/size"))?
            .as_u64()
            .and_then(|value| usize::try_from(value).ok());
    }
    dwarf_structure_size(&profile.dwarf, structure)
}

fn profile_array_count(profile: &LinuxProfile, structure: &str, member: &str) -> Option<usize> {
    if let Some(isf) = &profile.isf {
        return isf
            .pointer(&format!(
                "/user_types/{structure}/fields/{member}/type/count"
            ))?
            .as_u64()
            .and_then(|value| usize::try_from(value).ok());
    }
    dwarf_member_array_count(&profile.dwarf, structure, member)
}

#[allow(clippy::too_many_arguments)]
fn extract_interfaces(
    image: &MemoryImage,
    tasks: &[LinuxTask],
    direct_map: Option<u64>,
    profile: &LinuxProfile,
    layout: &Layout,
    release: &str,
    max_interfaces: usize,
    source_status: &'static str,
    source_limitations: &[&'static str],
) -> LinuxNetworkInterfacesResult {
    let symbol = linux_symbol_address(profile, "net_namespace_list");
    let resolved = symbol.and_then(|_| {
        if layout.pointer_width == 4 {
            resolve_kernel_symbol_runtime_x86(
                image,
                profile,
                tasks,
                direct_map,
                "net_namespace_list",
            )
        } else {
            resolve_kernel_symbol_runtime(image, profile, tasks, direct_map, "net_namespace_list")
        }
    });
    let Some((root, runtime_symbol)) = resolved else {
        return result(
            "incomplete",
            Some(release.to_string()),
            Some(profile.source.clone()),
            symbol,
            None,
            Vec::new(),
            max_interfaces,
            false,
            layout,
            vec!["could not resolve net_namespace_list through the captured kernel page tables and KASLR slide".into()],
            Vec::new(),
        );
    };
    let read_virtual = |address, length| {
        read_kernel_virtual(
            image,
            root,
            direct_map,
            layout.pointer_width,
            address,
            length,
        )
    };
    let mut limitations = Vec::new();
    if !matches!(source_status, "found" | "complete") {
        limitations.extend(source_limitations.iter().map(|item| (*item).to_string()));
        limitations.push(format!(
            "supporting Linux process/profile discovery reported status={source_status}"
        ));
    }
    let mut interfaces = Vec::new();
    let list_head_length = layout
        .list_next
        .max(layout.list_prev)
        .checked_add(layout.pointer_width)
        .unwrap_or(usize::MAX);
    let namespace_head_bytes = match read_virtual(runtime_symbol, list_head_length) {
        Some(bytes) => bytes,
        None => {
            return result(
                "incomplete",
                Some(release.to_string()),
                Some(profile.source.clone()),
                symbol,
                Some(runtime_symbol),
                Vec::new(),
                max_interfaces,
                false,
                layout,
                vec!["net_namespace_list head is unreadable".into()],
                vec!["resolved the net_namespace_list symbol".into()],
            );
        }
    };
    let first_namespace_node = read_uint(
        &namespace_head_bytes,
        layout.list_next,
        layout.pointer_width,
    )
    .unwrap_or(0);
    let expected_namespace_tail = read_uint(
        &namespace_head_bytes,
        layout.list_prev,
        layout.pointer_width,
    )
    .unwrap_or(0);
    let mut namespace_node = first_namespace_node;
    let mut previous_namespace_node = runtime_symbol;
    let mut seen_namespaces = HashSet::new();
    let mut truncated = false;
    let mut total_addresses = 0usize;
    while namespace_node != 0 && namespace_node != runtime_symbol {
        if !seen_namespaces.insert(namespace_node) {
            limitations.push(format!(
                "network namespace list repeated node 0x{namespace_node:x}"
            ));
            break;
        }
        if seen_namespaces.len() > MAX_LINKS_PER_LIST {
            limitations.push("network namespace list exceeded its 100,000 node bound".into());
            truncated = true;
            break;
        }
        let Some(prev_address) = namespace_node.checked_add(layout.list_prev as u64) else {
            limitations.push("network namespace previous-pointer address overflows".into());
            break;
        };
        let Some(prev_bytes) = read_virtual(prev_address, layout.pointer_width) else {
            limitations.push(format!(
                "previous namespace pointer at 0x{prev_address:x} is unreadable"
            ));
            break;
        };
        let actual_previous = read_uint(&prev_bytes, 0, layout.pointer_width).unwrap_or(0);
        if actual_previous != previous_namespace_node {
            limitations.push(format!("network namespace node 0x{namespace_node:x} has prev=0x{actual_previous:x}, expected 0x{previous_namespace_node:x}"));
        }
        previous_namespace_node = namespace_node;
        let Some(namespace_address) = namespace_node.checked_sub(layout.namespace_list as u64)
        else {
            limitations.push(format!(
                "invalid network namespace list node 0x{namespace_node:x}"
            ));
            break;
        };
        let Some(namespace_bytes) = read_virtual(namespace_address, layout.namespace_size) else {
            limitations.push(format!(
                "network namespace at 0x{namespace_address:x} is unreadable"
            ));
            break;
        };
        let namespace_id = layout
            .namespace_id
            .and_then(|offset| read_uint(&namespace_bytes, offset, 4));
        let device_head = match namespace_address.checked_add(layout.namespace_devices as u64) {
            Some(address) => address,
            None => {
                limitations.push("network namespace device-list address overflows".into());
                break;
            }
        };
        let Some(head_bytes) = read_virtual(device_head, list_head_length) else {
            limitations.push(format!(
                "device-list head for namespace 0x{namespace_address:x} is unreadable"
            ));
            break;
        };
        let mut device_node =
            read_uint(&head_bytes, layout.list_next, layout.pointer_width).unwrap_or(0);
        let expected_device_tail =
            read_uint(&head_bytes, layout.list_prev, layout.pointer_width).unwrap_or(0);
        let mut previous_device_node = device_head;
        let mut seen_devices = HashSet::new();
        while device_node != 0 && device_node != device_head {
            if !seen_devices.insert(device_node) {
                limitations.push(format!("device list for namespace 0x{namespace_address:x} repeated node 0x{device_node:x}"));
                break;
            }
            if seen_devices.len() > MAX_LINKS_PER_LIST {
                limitations.push("network interface list exceeded its 100,000 node bound".into());
                truncated = true;
                break;
            }
            let Some(prev_address) = device_node.checked_add(layout.list_prev as u64) else {
                limitations.push("device-list previous-pointer address overflows".into());
                break;
            };
            let Some(prev_bytes) = read_virtual(prev_address, layout.pointer_width) else {
                limitations.push(format!(
                    "previous device pointer at 0x{prev_address:x} is unreadable"
                ));
                break;
            };
            let actual_previous = read_uint(&prev_bytes, 0, layout.pointer_width).unwrap_or(0);
            if actual_previous != previous_device_node {
                limitations.push(format!("device-list node 0x{device_node:x} has prev=0x{actual_previous:x}, expected 0x{previous_device_node:x}"));
            }
            previous_device_node = device_node;
            if interfaces.len() >= max_interfaces {
                truncated = true;
                break;
            }
            let Some(device_address) = device_node.checked_sub(layout.device_list as u64) else {
                limitations.push(format!("invalid net_device list node 0x{device_node:x}"));
                break;
            };
            let Some(device_bytes) = read_virtual(device_address, layout.device_size) else {
                limitations.push(format!("net_device at 0x{device_address:x} is unreadable"));
                break;
            };
            let Some(interface) = parse_interface(
                device_address,
                namespace_id,
                &device_bytes,
                layout,
                &read_virtual,
                &mut limitations,
                MAX_ADDRESSES.saturating_sub(total_addresses),
            ) else {
                limitations.push(format!(
                    "net_device at 0x{device_address:x} did not match the profile field bounds"
                ));
                break;
            };
            total_addresses = total_addresses.saturating_add(interface.addresses.len());
            interfaces.push(interface);
            if total_addresses >= MAX_ADDRESSES {
                limitations.push(
                    "interface address enumeration reached the 100,000 record safety bound".into(),
                );
                truncated = true;
                break;
            }
            let Some(next_address) = device_node.checked_add(layout.list_next as u64) else {
                limitations.push("device list next pointer address overflows".into());
                break;
            };
            let Some(next_bytes) = read_virtual(next_address, layout.pointer_width) else {
                limitations.push(format!(
                    "next device-list pointer at 0x{next_address:x} is unreadable"
                ));
                break;
            };
            device_node = read_uint(&next_bytes, 0, layout.pointer_width).unwrap_or(0);
        }
        if device_node == 0 {
            limitations.push(format!(
                "device list for namespace 0x{namespace_address:x} reached a null pointer before its sentinel"
            ));
        } else if device_node == device_head && previous_device_node != expected_device_tail {
            limitations.push(format!(
                "device-list tail is 0x{:x}, but the head points back to 0x{:x}",
                previous_device_node, expected_device_tail
            ));
        }
        if truncated {
            break;
        }
        let Some(next_address) = namespace_node.checked_add(layout.list_next as u64) else {
            limitations.push("network namespace next-pointer address overflows".into());
            break;
        };
        let Some(next_bytes) = read_virtual(next_address, layout.pointer_width) else {
            limitations.push(format!(
                "next network namespace pointer at 0x{next_address:x} is unreadable"
            ));
            break;
        };
        namespace_node = read_uint(&next_bytes, 0, layout.pointer_width).unwrap_or(0);
    }
    if namespace_node == 0 {
        limitations
            .push("network namespace list reached a null pointer before its sentinel".into());
    } else if namespace_node == runtime_symbol && previous_namespace_node != expected_namespace_tail
    {
        limitations.push(format!("network namespace tail is 0x{previous_namespace_node:x}, but the head points back to 0x{expected_namespace_tail:x}"));
    }
    if !layout.ipv4_supported() {
        limitations.push("profile has no supported IPv4 in_device/in_ifaddr layout".into());
    }
    if !layout.ipv6_supported() {
        limitations.push("profile has no supported IPv6 inet6_dev/inet6_ifaddr layout".into());
    }
    if truncated {
        limitations.push(format!(
            "result or list bound stopped interface enumeration at {max_interfaces} interfaces"
        ));
    }
    let status = if limitations.is_empty() && !truncated {
        "complete"
    } else {
        "incomplete"
    };
    result(
        status,
        Some(release.to_string()),
        Some(profile.source.clone()),
        symbol,
        Some(runtime_symbol),
        interfaces,
        max_interfaces,
        truncated,
        layout,
        limitations,
        vec![
            "matched the exact Linux release profile".into(),
            format!("supporting Linux task/profile discovery status={source_status}; used task mappings to infer the kernel page-table base"),
            "resolved net_namespace_list through the captured kernel page tables and KASLR slide".into(),
            "walked namespace and net_device list_head links with repeat and result bounds".into(),
            "decoded interface flags, link addresses, qdisc names, and available IPv4/IPv6 address lists".into(),
        ],
    )
}

fn parse_interface(
    address: u64,
    namespace_id: Option<u64>,
    bytes: &[u8],
    layout: &Layout,
    read_virtual: &impl Fn(u64, usize) -> Option<Vec<u8>>,
    limitations: &mut Vec<String>,
    max_addresses: usize,
) -> Option<LinuxNetworkInterface> {
    let name_bytes =
        bytes.get(layout.device_name..layout.device_name.checked_add(layout.device_name_len)?)?;
    let name = c_string(name_bytes);
    let ifindex = read_uint(bytes, layout.device_ifindex, 4)? as i32;
    let raw_flags = read_uint(bytes, layout.device_flags, 4)?;
    let gflags = layout
        .device_gflags
        .and_then(|offset| read_uint(bytes, offset, 2))
        .unwrap_or(0);
    let state_bits = layout
        .device_state
        .and_then(|offset| read_uint(bytes, offset, 8))
        .unwrap_or(0);
    let operstate = layout
        .device_operstate
        .and_then(|offset| read_uint(bytes, offset, 1))
        .map(operstate_name);
    let mtu = read_uint(bytes, layout.device_mtu, 4)? as u32;
    let qdisc = read_qdisc_name(bytes, layout, read_virtual);
    let tx_queue_length = layout
        .device_tx_queue_len
        .and_then(|offset| read_uint(bytes, offset, 4))
        .unwrap_or(0) as u32;
    let mac_address = read_mac_address(bytes, layout, read_virtual);
    let flags = decode_flags(raw_flags, gflags, state_bits, operstate.as_deref(), layout);
    let promiscuous = raw_flags & flag_value(layout, "IFF_PROMISC", 0x100) != 0;
    let addresses =
        read_interface_addresses(bytes, layout, read_virtual, limitations, max_addresses);
    Some(LinuxNetworkInterface {
        kernel_virtual_address: address,
        network_namespace_id: namespace_id,
        ifindex,
        name,
        mac_address,
        promiscuous,
        operational_state: operstate,
        mtu,
        qdisc,
        transmit_queue_length: tx_queue_length,
        flags,
        addresses,
    })
}

fn read_interface_addresses(
    device: &[u8],
    layout: &Layout,
    read_virtual: &impl Fn(u64, usize) -> Option<Vec<u8>>,
    limitations: &mut Vec<String>,
    max_addresses: usize,
) -> Vec<LinuxInterfaceAddress> {
    let mut output = Vec::new();
    if max_addresses == 0 {
        limitations.push("interface address output reached the 100,000 record bound".into());
        return output;
    }
    if let (
        Some(ip_ptr_offset),
        Some(ifa_list),
        Some(ifa_next),
        Some(ifa_address),
        Some(prefix),
        Some(scope),
    ) = (
        layout.device_ip_ptr,
        layout.in_device_ifa_list,
        layout.in_ifaddr_next,
        layout.in_ifaddr_address,
        layout.in_ifaddr_prefix_len,
        layout.in_ifaddr_scope,
    ) {
        let in_device = read_uint(device, ip_ptr_offset, layout.pointer_width).unwrap_or(0);
        if in_device != 0 {
            let list_address = in_device.saturating_add(ifa_list as u64);
            if let Some(bytes) = read_virtual(list_address, layout.pointer_width) {
                let mut current = read_uint(&bytes, 0, layout.pointer_width).unwrap_or(0);
                let mut seen = HashSet::new();
                let per_device_limit = max_addresses.min(MAX_IPV4_PER_DEVICE);
                while current != 0 && output.len() < per_device_limit {
                    if !seen.insert(current) {
                        limitations.push(format!("IPv4 address list repeated node 0x{current:x}"));
                        break;
                    }
                    let required = [ifa_next, ifa_address, prefix, scope]
                        .into_iter()
                        .max()
                        .unwrap_or(0)
                        .saturating_add(4);
                    let Some(record) = read_virtual(current, required) else {
                        limitations.push(format!("IPv4 ifaddr at 0x{current:x} is unreadable"));
                        break;
                    };
                    let Some(addr_bytes) = record.get(ifa_address..ifa_address.saturating_add(4))
                    else {
                        break;
                    };
                    let address =
                        Ipv4Addr::new(addr_bytes[0], addr_bytes[1], addr_bytes[2], addr_bytes[3])
                            .to_string();
                    let prefix_length = record.get(prefix).copied().unwrap_or(0) as u32;
                    let scope_value = record.get(scope).copied().unwrap_or(255);
                    output.push(LinuxInterfaceAddress {
                        kernel_virtual_address: current,
                        family: "IPv4",
                        address,
                        prefix_length,
                        scope: ipv4_scope(scope_value).into(),
                    });
                    current = read_uint(&record, ifa_next, layout.pointer_width).unwrap_or(0);
                }
                if current != 0 && output.len() >= per_device_limit {
                    limitations.push(format!(
                        "IPv4 address list for interface stopped at its {per_device_limit} record bound"
                    ));
                }
            } else {
                limitations.push(format!(
                    "IPv4 address-list head at 0x{list_address:x} is unreadable"
                ));
            }
        }
    }
    if output.len() >= max_addresses {
        return output;
    }
    if let (
        Some(ip6_ptr_offset),
        Some(addr_list),
        Some(if_list),
        Some(addr),
        Some(prefix),
        Some(scope),
        Some(addr_bytes_offset),
    ) = (
        layout.device_ip6_ptr,
        layout.inet6_dev_addr_list,
        layout.inet6_ifaddr_list,
        layout.inet6_ifaddr_addr,
        layout.inet6_ifaddr_prefix_len,
        layout.inet6_ifaddr_scope,
        layout.in6_addr_bytes,
    ) {
        let inet6_dev = read_uint(device, ip6_ptr_offset, layout.pointer_width).unwrap_or(0);
        if inet6_dev != 0 {
            let head = inet6_dev.saturating_add(addr_list as u64);
            if let Some(head_bytes) = read_virtual(head, layout.list_next + layout.pointer_width) {
                let mut node =
                    read_uint(&head_bytes, layout.list_next, layout.pointer_width).unwrap_or(0);
                let mut seen = HashSet::new();
                while node != 0 && node != head && output.len() < max_addresses {
                    if !seen.insert(node) {
                        limitations.push(format!("IPv6 address list repeated node 0x{node:x}"));
                        break;
                    }
                    let Some(record_address) = node.checked_sub(if_list as u64) else {
                        limitations.push(format!("invalid IPv6 list node 0x{node:x}"));
                        break;
                    };
                    let Some(address_offset) = addr.checked_add(addr_bytes_offset) else {
                        limitations.push("IPv6 address field offset overflows".into());
                        break;
                    };
                    let length = [address_offset, prefix, scope, if_list]
                        .into_iter()
                        .max()
                        .unwrap_or(0)
                        .saturating_add(layout.pointer_width * 2)
                        .max(address_offset.saturating_add(16));
                    let Some(record) = read_virtual(record_address, length) else {
                        limitations
                            .push(format!("IPv6 ifaddr at 0x{record_address:x} is unreadable"));
                        break;
                    };
                    let Some(raw) = record.get(address_offset..address_offset.saturating_add(16))
                    else {
                        break;
                    };
                    let Ok(address_bytes) = <[u8; 16]>::try_from(raw) else {
                        limitations.push(format!(
                            "IPv6 address bytes at 0x{record_address:x} are truncated"
                        ));
                        break;
                    };
                    let address = Ipv6Addr::from(address_bytes).to_string();
                    let prefix_length = read_uint(&record, prefix, 4).unwrap_or(0) as u32;
                    let scope_value = read_uint(&record, scope, 2).unwrap_or(0) as u16;
                    output.push(LinuxInterfaceAddress {
                        kernel_virtual_address: record_address,
                        family: "IPv6",
                        address,
                        prefix_length,
                        scope: ipv6_scope(scope_value).into(),
                    });
                    node = read_virtual(node, layout.pointer_width)
                        .and_then(|bytes| read_uint(&bytes, 0, layout.pointer_width))
                        .unwrap_or(0);
                }
            } else {
                limitations.push(format!(
                    "IPv6 address-list head at 0x{head:x} is unreadable"
                ));
            }
        }
    }
    output
}

fn read_mac_address(
    device: &[u8],
    layout: &Layout,
    read_virtual: &impl Fn(u64, usize) -> Option<Vec<u8>>,
) -> Option<String> {
    let length = layout
        .device_addr_len
        .and_then(|offset| device.get(offset).copied())? as usize;
    if length == 0 || length > 32 {
        return None;
    }
    let perm =
        if let (Some(offset), Some(count)) = (layout.device_perm_addr, layout.device_addr_count) {
            device
                .get(offset..offset.checked_add(count)?)?
                .get(..length)?
                .to_vec()
        } else {
            Vec::new()
        };
    let bytes = if !perm.is_empty() && perm.iter().any(|byte| *byte != 0) {
        perm
    } else {
        if let (Some(offset), Some(count)) = (layout.device_dev_addr, layout.device_dev_addr_count)
        {
            device
                .get(offset..offset.checked_add(count)?)?
                .get(..length)?
                .to_vec()
        } else {
            let pointer = layout
                .device_dev_addr
                .and_then(|offset| read_uint(device, offset, layout.pointer_width))?;
            read_virtual(pointer, length)?
        }
    };
    Some(
        bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<_>>()
            .join(":"),
    )
}

fn read_qdisc_name(
    device: &[u8],
    layout: &Layout,
    read_virtual: &impl Fn(u64, usize) -> Option<Vec<u8>>,
) -> Option<String> {
    let qdisc = read_uint(device, layout.device_qdisc?, layout.pointer_width)?;
    if qdisc == 0 {
        return None;
    }
    let ops_offset = layout.qdisc_ops?;
    let qdisc_bytes = read_virtual(qdisc, ops_offset.checked_add(layout.pointer_width)?)?;
    let ops = read_uint(&qdisc_bytes, ops_offset, layout.pointer_width)?;
    if ops == 0 {
        return None;
    }
    let id_offset = layout.qdisc_ops_id?;
    let id_length = layout.qdisc_id_len?.clamp(1, MAX_NAME_BYTES);
    let id_bytes = read_virtual(ops.checked_add(id_offset as u64)?, id_length)?;
    Some(c_string(&id_bytes))
}

fn decode_flags(
    flags: u64,
    gflags: u64,
    state: u64,
    operstate: Option<&str>,
    layout: &Layout,
) -> Vec<String> {
    let clear = flag_value(layout, "IFF_PROMISC", 0x100)
        | flag_value(layout, "IFF_ALLMULTI", 0x200)
        | flag_value(layout, "IFF_RUNNING", 0x40)
        | flag_value(layout, "IFF_LOWER_UP", 0x1_0000)
        | flag_value(layout, "IFF_DORMANT", 0x2_0000);
    let global_clear =
        flag_value(layout, "IFF_PROMISC", 0x100) | flag_value(layout, "IFF_ALLMULTI", 0x200);
    let mut combined = (flags & !clear) | (gflags & !global_clear);
    let start = layout.netdev_state_start.unwrap_or(0);
    let nocarrier = layout.netdev_state_nocarrier.unwrap_or(2);
    let dormant = layout.netdev_state_dormant.unwrap_or(4);
    if state & 1u64.checked_shl(start).unwrap_or(0) != 0 {
        if matches!(operstate, Some("UP" | "UNKNOWN")) {
            combined |= flag_value(layout, "IFF_RUNNING", 0x40);
        }
        if state & 1u64.checked_shl(nocarrier).unwrap_or(0) == 0 {
            combined |= flag_value(layout, "IFF_LOWER_UP", 0x1_0000);
        }
        if state & 1u64.checked_shl(dormant).unwrap_or(0) != 0 {
            combined |= flag_value(layout, "IFF_DORMANT", 0x2_0000);
        }
    }
    let mut output = layout
        .netdev_flags
        .iter()
        .filter(|(_, value)| *value != 0 && combined & *value != 0)
        .map(|(name, _)| name.strip_prefix("IFF_").unwrap_or(name).to_string())
        .filter(|name| name != "RUNNING")
        .collect::<Vec<_>>();
    output.sort();
    output.dedup();
    output
}

fn flag_value(layout: &Layout, name: &str, fallback: u64) -> u64 {
    layout
        .netdev_flags
        .iter()
        .find(|(candidate, _)| candidate == name)
        .map_or(fallback, |(_, value)| *value)
}

fn operstate_name(value: u64) -> String {
    match value {
        0 => "UNKNOWN",
        1 => "NOTPRESENT",
        2 => "DOWN",
        3 => "LOWERLAYERDOWN",
        4 => "TESTING",
        5 => "DORMANT",
        6 => "UP",
        _ => return format!("UNKNOWN({value})"),
    }
    .to_string()
}

fn ipv4_scope(value: u8) -> &'static str {
    match value {
        0 => "global",
        200 => "site",
        253 => "link",
        254 => "host",
        255 => "nowhere",
        _ => "unknown",
    }
}

fn ipv6_scope(value: u16) -> &'static str {
    if value & 0x10 != 0 {
        "host"
    } else if value & 0x20 != 0 {
        "link"
    } else if value & 0x40 != 0 {
        "site"
    } else {
        "global"
    }
}

fn enum_constants(isf: &Value, name: &str) -> Vec<(String, u64)> {
    isf.pointer(&format!("/enums/{name}/constants"))
        .and_then(Value::as_object)
        .map(|items| {
            items
                .iter()
                .filter_map(|(name, value)| value.as_u64().map(|value| (name.clone(), value)))
                .collect()
        })
        .unwrap_or_default()
}

fn read_uint(bytes: &[u8], offset: usize, width: usize) -> Option<u64> {
    let raw = bytes.get(offset..offset.checked_add(width)?)?;
    match width {
        1 => Some(raw[0] as u64),
        2 => Some(u16::from_le_bytes(raw.try_into().ok()?) as u64),
        4 => Some(u32::from_le_bytes(raw.try_into().ok()?) as u64),
        8 => Some(u64::from_le_bytes(raw.try_into().ok()?)),
        _ => None,
    }
}

fn c_string(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn read_kernel_virtual(
    image: &MemoryImage,
    root: u64,
    direct_map: Option<u64>,
    pointer_width: usize,
    address: u64,
    length: usize,
) -> Option<Vec<u8>> {
    if pointer_width == 4 {
        read_virtual_range_x86_auto(image, root, address, length).ok()
    } else if direct_map
        .is_some_and(|base| (0xff00_0000_0000_0000..0xff80_0000_0000_0000).contains(&base))
    {
        read_virtual_range_x86_64_la57(image, root, address, length).ok()
    } else {
        read_virtual_range_x86_64(image, root, address, length).ok()
    }
}

#[allow(clippy::too_many_arguments)]
fn result(
    status: &'static str,
    kernel_release: Option<String>,
    profile_source: Option<String>,
    profile_symbol_address: Option<u64>,
    runtime_symbol_address: Option<u64>,
    interfaces: Vec<LinuxNetworkInterface>,
    result_limit: usize,
    truncated: bool,
    layout: &Layout,
    limitations: Vec<String>,
    completed_checks: Vec<String>,
) -> LinuxNetworkInterfacesResult {
    let address_count = interfaces.iter().map(|item| item.addresses.len()).sum();
    LinuxNetworkInterfacesResult {
        extractor: "linux_network_interfaces",
        status,
        kernel_release,
        profile_source,
        profile_symbol_address,
        runtime_symbol_address,
        interface_count: interfaces.len(),
        address_count,
        result_limit,
        truncated,
        ipv4_supported: layout.ipv4_supported(),
        ipv6_supported: layout.ipv6_supported(),
        interfaces,
        completed_checks,
        limitations,
    }
}

fn empty_result(
    status: &'static str,
    kernel_release: Option<String>,
    profile_source: Option<String>,
    max_results: usize,
    limitations: Vec<String>,
) -> LinuxNetworkInterfacesResult {
    LinuxNetworkInterfacesResult {
        extractor: "linux_network_interfaces",
        status,
        kernel_release,
        profile_source,
        profile_symbol_address: None,
        runtime_symbol_address: None,
        interfaces: Vec::new(),
        interface_count: 0,
        address_count: 0,
        result_limit: max_results,
        truncated: false,
        ipv4_supported: false,
        ipv6_supported: false,
        completed_checks: Vec::new(),
        limitations,
    }
}

impl Layout {
    fn ipv4_supported(&self) -> bool {
        self.device_ip_ptr.is_some()
            && self.in_device_ifa_list.is_some()
            && self.in_ifaddr_next.is_some()
            && self.in_ifaddr_address.is_some()
            && self.in_ifaddr_prefix_len.is_some()
            && self.in_ifaddr_scope.is_some()
    }

    fn ipv6_supported(&self) -> bool {
        self.device_ip6_ptr.is_some()
            && self.inet6_dev_addr_list.is_some()
            && self.inet6_ifaddr_list.is_some()
            && self.inet6_ifaddr_addr.is_some()
            && self.inet6_ifaddr_prefix_len.is_some()
            && self.inet6_ifaddr_scope.is_some()
            && self.in6_addr_bytes.is_some()
    }
}
