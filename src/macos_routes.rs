use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_processes::{
    load_isf, read_virtual_bytes, read_virtual_u64, scan_macos_processes,
};

const MAX_ROUTES: usize = 100_000;
const MAX_TREE_NODES: usize = 1_000_000;
const MAX_STRUCTURE_SIZE: usize = 16 * 1024;
const KERNEL_BASE: u64 = 0xffff_ff80_0000_0000;
const RT_TABLE_INET: usize = 2;
const RNF_ROOT: u8 = 2;

#[derive(Clone, Debug, Serialize)]
pub struct MacosRoute {
    pub route_address: u64,
    pub destination: Option<String>,
    pub gateway: Option<String>,
    pub interface: Option<String>,
    pub flags: u32,
    pub sent_packets: Option<u64>,
    pub received_packets: Option<u64>,
    pub expires_at: u64,
    pub calendar_time: u64,
    pub base_uptime: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosRoutesResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub symbol_source: Option<String>,
    pub route_count: usize,
    pub tree_node_count: usize,
    pub declared_route_count: Option<i32>,
    pub result_limit: usize,
    pub truncated: bool,
    pub routes: Vec<MacosRoute>,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Copy)]
pub(crate) struct Layout {
    pub(crate) pointer_width: usize,
    root_pointer: u64,
    root_count: u64,
    node_size: usize,
    node_bit: u64,
    node_flags: u64,
    node_union: u64,
    node_left: u64,
    node_right: u64,
    node_duped_key: u64,
    route_size: usize,
    route_flags: u64,
    route_gateway: u64,
    route_interface: u64,
    route_key: u64,
    route_metrics: u64,
    metrics_sent: u64,
    metrics_sent_width: usize,
    route_stats: u64,
    stats_recv: u64,
    route_expire: u64,
    route_calendar_time: u64,
    route_uptime: u64,
    sockaddr_size: usize,
    sockaddr_family: u64,
    sockaddr_data: u64,
    sockaddr_dl_size: usize,
    sockaddr_dl_nlen: u64,
    sockaddr_dl_alen: u64,
    sockaddr_dl_data: u64,
    ifnet_name: u64,
    ifnet_unit: u64,
}

/// Walk the IPv4 radix routing tree described by the matched macOS ISF.
pub fn scan_macos_routes(
    image: &MemoryImage,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosRoutesResult> {
    let max_results = max_results.clamp(1, MAX_ROUTES);
    let process_scan = scan_macos_processes(image, MAX_ROUTES, symbols_path)?;
    let (Some(symbol_source), Some(kernel_root), Some(slide)) = (
        process_scan.symbol_source.clone(),
        process_scan.kernel_page_table_root,
        process_scan.kaslr_slide,
    ) else {
        return Ok(blocked_result(
            &process_scan,
            max_results,
            "Requires exact-banner macOS symbols and captured x86_64 kernel page tables.",
        ));
    };
    let isf = load_isf(Path::new(&symbol_source))?;
    let layout = derive_layout(&isf)?;
    if !isf
        .pointer("/symbols/rt_tables/type/count")
        .and_then(Value::as_u64)
        .is_some_and(|count| count > RT_TABLE_INET as u64 && count <= 256)
    {
        bail!("ISF rt_tables array does not include the IPv4 slot");
    }
    let symbol = isf
        .pointer("/symbols/rt_tables/address")
        .and_then(Value::as_u64)
        .context("matched ISF has no rt_tables global")?;
    let table_address = symbol
        .checked_add(slide)
        .and_then(|address| address.checked_add((RT_TABLE_INET * layout.pointer_width) as u64))
        .context("IPv4 radix-table address overflows")?;
    let root = read_virtual_u64(image, kernel_root, table_address)
        .context("cannot read IPv4 radix_node_head pointer")?;
    if !is_kernel_pointer(root) {
        bail!("IPv4 radix_node_head pointer is outside the kernel address range");
    }
    let tree_top = read_virtual_u64(
        image,
        kernel_root,
        root.checked_add(layout.root_pointer)
            .context("radix root field address overflows")?,
    )
    .context("cannot read IPv4 radix tree root")?;
    let declared_route_count = read_virtual_bytes(
        image,
        kernel_root,
        root.checked_add(layout.root_count)
            .context("radix route count field address overflows")?,
        4,
    )
    .ok()
    .map(|bytes| i32::from_le_bytes(bytes.try_into().unwrap_or([0; 4])));

    let mut routes = Vec::new();
    let mut diagnostics = Vec::new();
    let mut visited_nodes = HashSet::new();
    let mut visited_routes = HashSet::new();
    let mut stack = vec![tree_top];
    let mut truncated = false;
    while let Some(node_address) = stack.pop() {
        if node_address == 0 {
            continue;
        }
        if routes.len() >= max_results || visited_nodes.len() >= MAX_TREE_NODES {
            truncated = true;
            break;
        }
        if !is_kernel_pointer(node_address)
            || node_address % layout.pointer_width as u64 != 0
            || !visited_nodes.insert(node_address)
        {
            add_diagnostic(
                &mut diagnostics,
                format!("radix tree contains invalid or repeated node 0x{node_address:x}"),
            );
            truncated = true;
            continue;
        }
        let node = match read_virtual_bytes(image, kernel_root, node_address, layout.node_size) {
            Ok(node) => node,
            Err(error) => {
                add_diagnostic(
                    &mut diagnostics,
                    format!("radix node 0x{node_address:x} is unreadable: {error:#}"),
                );
                truncated = true;
                continue;
            }
        };
        let bit = read_i16(&node, layout.node_bit)?;
        let flags = read_u8(&node, layout.node_flags)?;
        if bit >= 0 {
            let left = read_virtual_u64(
                image,
                kernel_root,
                node_address
                    .checked_add(layout.node_union)
                    .and_then(|address| address.checked_add(layout.node_left))
                    .context("radix left-child address overflows")?,
            )?;
            let right = read_virtual_u64(
                image,
                kernel_root,
                node_address
                    .checked_add(layout.node_union)
                    .and_then(|address| address.checked_add(layout.node_right))
                    .context("radix right-child address overflows")?,
            )?;
            if right != 0 {
                stack.push(right);
            }
            if left != 0 {
                stack.push(left);
            }
            continue;
        }

        let mut route_address = node_address;
        let mut duplicate_seen = HashSet::new();
        while route_address != 0 {
            if duplicate_seen.len() >= MAX_ROUTES {
                add_diagnostic(
                    &mut diagnostics,
                    format!(
                        "radix duplicate-key chain at 0x{node_address:x} exceeded the safety bound"
                    ),
                );
                truncated = true;
                break;
            }
            if !is_kernel_pointer(route_address)
                || route_address % layout.pointer_width as u64 != 0
                || !duplicate_seen.insert(route_address)
            {
                add_diagnostic(
                    &mut diagnostics,
                    format!("radix duplicate-key chain at 0x{node_address:x} is invalid or cyclic"),
                );
                truncated = true;
                break;
            }
            let route_flags = read_virtual_bytes(
                image,
                kernel_root,
                route_address
                    .checked_add(layout.node_flags)
                    .context("route flag address overflows")?,
                1,
            )
            .ok()
            .and_then(|bytes| bytes.first().copied())
            .unwrap_or(flags);
            if visited_routes.insert(route_address) && route_flags & RNF_ROOT == 0 {
                match read_route(image, kernel_root, route_address, &layout) {
                    Ok(route) => routes.push(route),
                    Err(error) => {
                        add_diagnostic(
                            &mut diagnostics,
                            format!("route entry 0x{route_address:x} is incomplete: {error:#}"),
                        );
                    }
                }
            }
            route_address = read_virtual_u64(
                image,
                kernel_root,
                route_address
                    .checked_add(layout.node_union)
                    .and_then(|address| address.checked_add(layout.node_duped_key))
                    .context("route duplicate link address overflows")?,
            )
            .unwrap_or_else(|error| {
                add_diagnostic(
                    &mut diagnostics,
                    format!("route duplicate link is unreadable: {error:#}"),
                );
                truncated = true;
                0
            });
            if routes.len() >= max_results {
                truncated = true;
                break;
            }
        }
    }
    let status = if truncated || !diagnostics.is_empty() {
        "incomplete"
    } else if routes.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    Ok(MacosRoutesResult {
        extractor: "macos_routes",
        status,
        kernel_banner: process_scan.kernel_banner,
        symbol_source: Some(symbol_source),
        route_count: routes.len(),
        tree_node_count: visited_nodes.len(),
        declared_route_count,
        result_limit: max_results,
        truncated,
        routes,
        diagnostics,
        limitations: vec![
            "Walks the IPv4 radix_node_head selected from rt_tables[2]; IPv6 route trees are not included.",
            "Reports destination, gateway, interface, packet counters, and raw XNU route time values; Volatility's formatted Time/Exp./Delta fields are not normalized yet.",
            "The initial profile path covers Mavericks 10.9.3 x64; other releases and image comparison remain pending.",
        ],
    })
}

pub(crate) fn derive_layout(isf: &Value) -> Result<Layout> {
    let pointer_width = isf
        .pointer("/base_types/pointer/size")
        .and_then(Value::as_u64)
        .and_then(|size| usize::try_from(size).ok())
        .context("ISF does not describe pointer width")?;
    if pointer_width != 8 {
        bail!("macOS route-table walk currently requires 64-bit pointers");
    }
    let head = type_info(isf, "radix_node_head")?;
    let node = type_info(isf, "radix_node")?;
    let route = type_info(isf, "rtentry")?;
    let sockaddr = type_info(isf, "sockaddr")?;
    let sockaddr_dl = type_info(isf, "sockaddr_dl")?;
    let ifnet = type_info(isf, "ifnet")?;
    let node_union_name = field_type(node, "rn_u")?
        .get("name")
        .and_then(Value::as_str)
        .context("radix_node.rn_u has no ISF union type")?;
    let node_union = type_info(isf, node_union_name)?;
    let left_name = field_type(node_union, "rn_node")?
        .get("name")
        .and_then(Value::as_str)
        .context("radix_node.rn_u.rn_node has no ISF type")?;
    let left_type = type_info(isf, left_name)?;
    let leaf_name = field_type(node_union, "rn_leaf")?
        .get("name")
        .and_then(Value::as_str)
        .context("radix_node.rn_u.rn_leaf has no ISF type")?;
    let leaf_type = type_info(isf, leaf_name)?;
    let route_metrics = field_offset(route, "rt_rmx")?;
    let route_key = field_offset(route, "rt_nodes")?
        .checked_add(field_offset(node, "rn_u")?)
        .and_then(|offset| {
            field_offset(leaf_type, "rn_Key")
                .ok()
                .and_then(|key| offset.checked_add(key))
        })
        .context("rtentry radix key offset overflows")?;
    let metrics = type_info(
        isf,
        field_type(route, "rt_rmx")?
            .get("name")
            .and_then(Value::as_str)
            .context("rtentry.rt_rmx has no ISF type")?,
    )?;
    let route_stats_type = field_type(route, "rt_stats")?
        .get("subtype")
        .and_then(|ty| ty.get("name"))
        .and_then(Value::as_str)
        .context("rtentry.rt_stats has no ISF target type")?;
    let stats = type_info(isf, route_stats_type)?;
    let layout = Layout {
        pointer_width,
        root_pointer: field_offset(head, "rnh_treetop")?,
        root_count: field_offset(head, "rnh_cnt")?,
        node_size: structure_size(node, "radix_node")?,
        node_bit: field_offset(node, "rn_bit")?,
        node_flags: field_offset(node, "rn_flags")?,
        node_union: field_offset(node, "rn_u")?,
        node_left: field_offset(left_type, "rn_L")?,
        node_right: field_offset(left_type, "rn_R")?,
        node_duped_key: field_offset(leaf_type, "rn_Dupedkey")?,
        route_size: structure_size(route, "rtentry")?,
        route_flags: field_offset(route, "rt_flags")?,
        route_gateway: field_offset(route, "rt_gateway")?,
        route_interface: field_offset(route, "rt_ifp")?,
        route_key,
        route_metrics,
        metrics_sent: field_offset(metrics, "rmx_pksent")?,
        metrics_sent_width: field_width(isf, metrics, "rmx_pksent")?,
        route_stats: field_offset(route, "rt_stats")?,
        stats_recv: field_offset(stats, "nstat_rxpackets")?,
        route_expire: field_offset(route, "rt_expire")?,
        route_calendar_time: field_offset(route, "base_calendartime")?,
        route_uptime: field_offset(route, "base_uptime")?,
        sockaddr_size: structure_size(sockaddr, "sockaddr")?,
        sockaddr_family: field_offset(sockaddr, "sa_family")?,
        sockaddr_data: field_offset(sockaddr, "sa_data")?,
        sockaddr_dl_size: structure_size(sockaddr_dl, "sockaddr_dl")?,
        sockaddr_dl_nlen: field_offset(sockaddr_dl, "sdl_nlen")?,
        sockaddr_dl_alen: field_offset(sockaddr_dl, "sdl_alen")?,
        sockaddr_dl_data: field_offset(sockaddr_dl, "sdl_data")?,
        ifnet_name: field_offset(ifnet, "if_name")?,
        ifnet_unit: field_offset(ifnet, "if_unit")?,
    };
    for (offset, width, limit, name) in [
        (
            layout.node_bit,
            2,
            layout.node_size as u64,
            "radix_node.rn_bit",
        ),
        (
            layout.node_flags,
            1,
            layout.node_size as u64,
            "radix_node.rn_flags",
        ),
        (
            layout.node_union,
            24,
            layout.node_size as u64,
            "radix_node.rn_u",
        ),
        (
            layout.node_union + layout.node_left,
            8,
            layout.node_size as u64,
            "radix_node.rn_u.rn_node.rn_L",
        ),
        (
            layout.node_union + layout.node_right,
            8,
            layout.node_size as u64,
            "radix_node.rn_u.rn_node.rn_R",
        ),
        (
            layout.node_union + layout.node_duped_key,
            8,
            layout.node_size as u64,
            "radix_node.rn_u.rn_leaf.rn_Dupedkey",
        ),
        (
            layout.root_count,
            4,
            structure_size(head, "radix_node_head")? as u64,
            "radix_node_head.rnh_cnt",
        ),
        (
            layout.route_flags,
            4,
            layout.route_size as u64,
            "rtentry.rt_flags",
        ),
        (
            layout.route_gateway,
            8,
            layout.route_size as u64,
            "rtentry.rt_gateway",
        ),
        (
            layout.route_interface,
            8,
            layout.route_size as u64,
            "rtentry.rt_ifp",
        ),
        (
            layout.route_key,
            8,
            layout.route_size as u64,
            "rtentry radix key",
        ),
        (
            layout.route_metrics + layout.metrics_sent,
            layout.metrics_sent_width as u64,
            layout.route_size as u64,
            "rt_metrics.rmx_pksent",
        ),
        (
            layout.route_stats,
            8,
            layout.route_size as u64,
            "rtentry.rt_stats",
        ),
        (
            layout.route_expire,
            8,
            layout.route_size as u64,
            "rtentry.rt_expire",
        ),
        (
            layout.route_calendar_time,
            8,
            layout.route_size as u64,
            "rtentry.base_calendartime",
        ),
        (
            layout.route_uptime,
            8,
            layout.route_size as u64,
            "rtentry.base_uptime",
        ),
        (
            layout.sockaddr_family,
            1,
            layout.sockaddr_size as u64,
            "sockaddr.sa_family",
        ),
        (
            layout.sockaddr_data,
            14,
            layout.sockaddr_size as u64,
            "sockaddr.sa_data",
        ),
        (
            layout.sockaddr_dl_nlen,
            1,
            layout.sockaddr_dl_size as u64,
            "sockaddr_dl.sdl_nlen",
        ),
        (
            layout.sockaddr_dl_alen,
            1,
            layout.sockaddr_dl_size as u64,
            "sockaddr_dl.sdl_alen",
        ),
        (
            layout.sockaddr_dl_data,
            12,
            layout.sockaddr_dl_size as u64,
            "sockaddr_dl.sdl_data",
        ),
        (
            layout.ifnet_name,
            8,
            structure_size(ifnet, "ifnet")? as u64,
            "ifnet.if_name",
        ),
        (
            layout.ifnet_unit,
            2,
            structure_size(ifnet, "ifnet")? as u64,
            "ifnet.if_unit",
        ),
    ] {
        if offset.checked_add(width).is_none_or(|end| end > limit) {
            bail!("ISF field {name} exceeds its containing structure");
        }
    }
    Ok(layout)
}

pub(crate) fn read_route(
    image: &MemoryImage,
    root: u64,
    route_address: u64,
    layout: &Layout,
) -> Result<MacosRoute> {
    let bytes = read_virtual_bytes(image, root, route_address, layout.route_size)?;
    let gateway_address = read_u64(&bytes, layout.route_gateway)?;
    let interface_address = read_u64(&bytes, layout.route_interface)?;
    let key_address = read_u64(&bytes, layout.route_key)?;
    let stats_address = read_u64(&bytes, layout.route_stats)?;
    let destination = read_sockaddr(image, root, key_address, layout)
        .ok()
        .flatten();
    let gateway = read_sockaddr(image, root, gateway_address, layout)
        .ok()
        .flatten();
    let interface = read_interface(image, root, interface_address, layout)
        .ok()
        .flatten();
    let sent_packets = read_integer(
        &bytes,
        layout.route_metrics + layout.metrics_sent,
        layout.metrics_sent_width,
    )
    .ok();
    let received_packets = if is_kernel_pointer(stats_address) {
        read_virtual_bytes(image, root, stats_address + layout.stats_recv, 8)
            .ok()
            .and_then(|bytes| read_u64(&bytes, 0).ok())
    } else {
        None
    };
    Ok(MacosRoute {
        route_address,
        destination,
        gateway,
        interface,
        flags: read_u32(&bytes, layout.route_flags)?,
        sent_packets,
        received_packets,
        expires_at: read_u64(&bytes, layout.route_expire).unwrap_or(0),
        calendar_time: read_u64(&bytes, layout.route_calendar_time).unwrap_or(0),
        base_uptime: read_u64(&bytes, layout.route_uptime).unwrap_or(0),
    })
}

fn read_sockaddr(
    image: &MemoryImage,
    root: u64,
    address: u64,
    layout: &Layout,
) -> Result<Option<String>> {
    if !is_kernel_pointer(address) {
        return Ok(None);
    }
    let bytes = read_virtual_bytes(image, root, address, layout.sockaddr_size)?;
    let family = *bytes
        .get(layout.sockaddr_family as usize)
        .context("sockaddr family is truncated")?;
    match family {
        2 => {
            let data = bytes
                .get(layout.sockaddr_data as usize..layout.sockaddr_data as usize + 14)
                .context("IPv4 sockaddr data is truncated")?;
            Ok(Some(
                Ipv4Addr::new(data[2], data[3], data[4], data[5]).to_string(),
            ))
        }
        30 => {
            let ipv6 = read_virtual_bytes(image, root, address, 28)?;
            let octets: [u8; 16] = ipv6
                .get(8..24)
                .context("IPv6 sockaddr address is truncated")?
                .try_into()?;
            Ok(Some(Ipv6Addr::from(octets).to_string()))
        }
        18 => {
            let link = read_virtual_bytes(image, root, address, layout.sockaddr_dl_size)?;
            let name_len = usize::from(read_u8(&link, layout.sockaddr_dl_nlen)?);
            let address_len = usize::from(read_u8(&link, layout.sockaddr_dl_alen)?);
            if address_len == 0 || address_len > 32 {
                return Ok(None);
            }
            let start = usize::try_from(layout.sockaddr_dl_data)?
                .checked_add(name_len)
                .context("link-layer address offset overflows")?;
            let end = start
                .checked_add(address_len)
                .context("link-layer address extent overflows")?;
            let bytes = link
                .get(start..end)
                .context("link-layer address exceeds sockaddr_dl")?;
            Ok(Some(
                bytes
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<Vec<_>>()
                    .join(":"),
            ))
        }
        _ => Ok(None),
    }
}

fn read_interface(
    image: &MemoryImage,
    root: u64,
    address: u64,
    layout: &Layout,
) -> Result<Option<String>> {
    if !is_kernel_pointer(address) {
        return Ok(None);
    }
    let interface = read_virtual_bytes(image, root, address, layout.ifnet_name as usize + 8)?;
    let name_address = read_u64(&interface, layout.ifnet_name)?;
    if !is_kernel_pointer(name_address) {
        return Ok(None);
    }
    let name_bytes = read_virtual_bytes(image, root, name_address, 32)?;
    let end = name_bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(name_bytes.len());
    let name = String::from_utf8_lossy(&name_bytes[..end])
        .trim()
        .to_string();
    let unit_bytes = read_virtual_bytes(image, root, address + layout.ifnet_unit, 2)?;
    let unit = i16::from_le_bytes(unit_bytes.as_slice().try_into()?);
    Ok(Some(format!("{name}{unit}")))
}

fn field_type<'a>(info: &'a Value, name: &str) -> Result<&'a Value> {
    info.pointer(&format!("/fields/{name}/type"))
        .with_context(|| format!("ISF field {name} has no type"))
}

fn type_info<'a>(isf: &'a Value, name: &str) -> Result<&'a Value> {
    isf.pointer(&format!("/user_types/{name}"))
        .with_context(|| format!("ISF does not describe {name}"))
}

fn structure_size(info: &Value, name: &str) -> Result<usize> {
    info.get("size")
        .and_then(Value::as_u64)
        .and_then(|size| usize::try_from(size).ok())
        .filter(|size| (1..=MAX_STRUCTURE_SIZE).contains(size))
        .with_context(|| format!("ISF {name} structure size is invalid"))
}

fn field_offset(info: &Value, name: &str) -> Result<u64> {
    info.pointer(&format!("/fields/{name}/offset"))
        .and_then(Value::as_u64)
        .with_context(|| format!("ISF does not describe {name} offset"))
}

fn field_width(isf: &Value, info: &Value, name: &str) -> Result<usize> {
    let type_name = field_type(info, name)?
        .get("name")
        .and_then(Value::as_str)
        .context("ISF field base type has no name")?;
    isf.pointer(&format!("/base_types/{type_name}/size"))
        .and_then(Value::as_u64)
        .and_then(|width| usize::try_from(width).ok())
        .context("ISF field width is unavailable")
}

fn read_u8(bytes: &[u8], offset: u64) -> Result<u8> {
    bytes
        .get(usize::try_from(offset)?)
        .copied()
        .context("byte field is truncated")
}

fn read_i16(bytes: &[u8], offset: u64) -> Result<i16> {
    let start = usize::try_from(offset)?;
    let bytes: [u8; 2] = bytes
        .get(start..start + 2)
        .context("short field is truncated")?
        .try_into()?;
    Ok(i16::from_le_bytes(bytes))
}

fn read_u32(bytes: &[u8], offset: u64) -> Result<u32> {
    let start = usize::try_from(offset)?;
    let bytes: [u8; 4] = bytes
        .get(start..start + 4)
        .context("integer field is truncated")?
        .try_into()?;
    Ok(u32::from_le_bytes(bytes))
}

fn read_u64(bytes: &[u8], offset: u64) -> Result<u64> {
    let start = usize::try_from(offset)?;
    let bytes: [u8; 8] = bytes
        .get(start..start + 8)
        .context("long field is truncated")?
        .try_into()?;
    Ok(u64::from_le_bytes(bytes))
}

fn read_integer(bytes: &[u8], offset: u64, width: usize) -> Result<u64> {
    if width == 0 || width > 8 {
        bail!("unsupported ISF integer width {width}");
    }
    let start = usize::try_from(offset)?;
    let end = start
        .checked_add(width)
        .context("integer field extent overflows")?;
    let mut padded = [0u8; 8];
    padded[..width].copy_from_slice(
        bytes
            .get(start..end)
            .context("integer field is truncated")?,
    );
    Ok(u64::from_le_bytes(padded))
}

fn is_kernel_pointer(address: u64) -> bool {
    address >= KERNEL_BASE && address != u64::MAX
}

fn add_diagnostic(diagnostics: &mut Vec<String>, diagnostic: String) {
    if diagnostics.len() < 100 {
        diagnostics.push(diagnostic);
    }
}

fn blocked_result(
    process_scan: &crate::macos_processes::MacosProcessResult,
    max_results: usize,
    limitation: &'static str,
) -> MacosRoutesResult {
    MacosRoutesResult {
        extractor: "macos_routes",
        status: process_scan.status,
        kernel_banner: process_scan.kernel_banner.clone(),
        symbol_source: process_scan.symbol_source.clone(),
        route_count: 0,
        tree_node_count: 0,
        declared_route_count: None,
        result_limit: max_results,
        truncated: process_scan.truncated,
        routes: Vec::new(),
        diagnostics: process_scan
            .limitations
            .iter()
            .map(|value| (*value).to_string())
            .collect(),
        limitations: vec![limitation],
    }
}
