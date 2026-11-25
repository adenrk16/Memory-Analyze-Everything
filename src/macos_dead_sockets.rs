use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashSet;
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_list_zones::scan_macos_list_zones_with_process_scan;
use crate::macos_network::{derive_layout, read_connection};
use crate::macos_processes::{
    MacosProcessResult, load_isf, read_virtual_bytes, read_virtual_u32, read_virtual_u64,
    scan_macos_processes,
};

const MAX_SOCKETS: usize = 100_000;
const MAX_SOCKETS_PER_ZONE: usize = 100_000;
const MAX_SOCKET_BYTES: u64 = 16 * 1024;
const MAX_UNIX_PATH_BYTES: usize = 104;
const KERNEL_BASE: u64 = 0xffff_ff80_0000_0000;

#[derive(Clone, Debug, Serialize)]
pub struct MacosDeadSocket {
    pub zone_address: u64,
    pub socket_address: u64,
    pub free_list_index: usize,
    pub address_family: Option<i32>,
    pub protocol: Option<String>,
    pub local_address: Option<String>,
    pub local_port: Option<u16>,
    pub remote_address: Option<String>,
    pub remote_port: Option<u16>,
    pub unix_path: Option<String>,
    pub tcp_state: Option<String>,
    pub socket_type: Option<u16>,
    pub socket_state: Option<u16>,
    pub pcb_address: Option<u64>,
    pub status: &'static str,
    pub diagnostics: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosDeadSocketsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub symbol_source: Option<String>,
    pub socket_zone_count: usize,
    pub socket_count: usize,
    pub sockets: Vec<MacosDeadSocket>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<String>,
}

/// Recover candidate terminated sockets from the allocator's free `socket` zone.
pub fn scan_macos_dead_sockets(
    image: &MemoryImage,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosDeadSocketsResult> {
    let process_scan = scan_macos_processes(image, 100_000, symbols_path)?;
    scan_macos_dead_sockets_with_process_scan(image, &process_scan, max_results)
}

pub(crate) fn scan_macos_dead_sockets_with_process_scan(
    image: &MemoryImage,
    process_scan: &MacosProcessResult,
    max_results: usize,
) -> Result<MacosDeadSocketsResult> {
    let max_results = max_results.clamp(1, MAX_SOCKETS);
    let (Some(source), Some(root)) = (
        process_scan.symbol_source.as_deref(),
        process_scan.kernel_page_table_root,
    ) else {
        return Ok(blocked(process_scan, max_results));
    };
    let zone_scan = scan_macos_list_zones_with_process_scan(image, process_scan, 4096)?;
    let socket_zones = zone_scan
        .zones
        .iter()
        .filter(|zone| zone.name.as_deref() == Some("socket"))
        .collect::<Vec<_>>();
    if socket_zones.is_empty() {
        return Ok(MacosDeadSocketsResult {
            extractor: "macos_dead_sockets",
            status: if zone_scan.status == "complete" {
                "not_found"
            } else {
                zone_scan.status
            },
            kernel_banner: process_scan.kernel_banner.clone(),
            symbol_source: process_scan.symbol_source.clone(),
            socket_zone_count: 0,
            socket_count: 0,
            sockets: Vec::new(),
            result_limit: max_results,
            truncated: zone_scan.truncated,
            diagnostics: zone_scan.diagnostics,
            limitations: vec![
                "No `socket` allocator zone was present in the matched profile's zone list.".into(),
            ],
        });
    }
    let isf = load_isf(Path::new(source))?;
    let layout = derive_layout(&isf)?;
    let zone_fields = fields(&isf, "zone")?;
    let free_head_offset = field(zone_fields, "free_elements")?;
    let free_next_offset = field(fields(&isf, "zone_free_element")?, "next")?;
    let free_element_size = structure_size(&isf, "zone_free_element")?;
    anyhow::ensure!(
        free_next_offset
            .checked_add(8)
            .is_some_and(|end| end <= free_element_size),
        "zone free-element next field exceeds its structure"
    );
    let socket_fields = fields(&isf, "socket")?;
    let socket_size = structure_size(&isf, "socket")?;
    anyhow::ensure!(
        socket_size <= MAX_SOCKET_BYTES,
        "ISF socket structure exceeds supported size"
    );
    let pcb_offset = field(socket_fields, "so_pcb")?;
    let proto_offset = field(socket_fields, "so_proto")?;
    let type_offset = field(socket_fields, "so_type")?;
    let state_offset = field(socket_fields, "so_state")?;
    for (name, offset, width) in [
        ("so_pcb", pcb_offset, 8),
        ("so_proto", proto_offset, 8),
        ("so_type", type_offset, 2),
        ("so_state", state_offset, 2),
    ] {
        anyhow::ensure!(
            offset
                .checked_add(width)
                .is_some_and(|end| end <= socket_size),
            "ISF socket.{name} exceeds socket structure"
        );
    }
    let protocol_fields = fields(&isf, "protosw")?;
    let domain_fields = fields(&isf, "domain")?;
    let protocol_offset = field(protocol_fields, "pr_protocol")?;
    let domain_offset = field(protocol_fields, "pr_domain")?;
    let family_offset = field(domain_fields, "dom_family")?;
    let unpcb_fields = fields(&isf, "unpcb")?;
    let unpcb_address_offset = field(unpcb_fields, "unp_addr")?;
    let sockaddr_fields = fields(&isf, "sockaddr_un")?;
    let unix_path_offset = field(sockaddr_fields, "sun_path")?;
    let unix_path_len = sockaddr_fields
        .pointer("/sun_path/type/count")
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(MAX_UNIX_PATH_BYTES)
        .min(MAX_UNIX_PATH_BYTES);

    let mut sockets = Vec::new();
    let mut diagnostics = zone_scan.diagnostics.clone();
    let mut truncated = zone_scan.truncated;
    let mut seen_all = HashSet::new();
    'zones: for zone in &socket_zones {
        if zone.element_size < socket_size {
            diagnostics.push(format!("socket zone at 0x{:x} element size {} is smaller than socket structure size {socket_size}", zone.kernel_virtual_address, zone.element_size));
            continue;
        }
        let Some(head_address) = zone.kernel_virtual_address.checked_add(free_head_offset) else {
            diagnostics.push(format!(
                "socket zone at 0x{:x} free-list address overflows",
                zone.kernel_virtual_address
            ));
            continue;
        };
        let mut current = match read_virtual_u64(image, root, head_address) {
            Ok(address) => address,
            Err(error) => {
                diagnostics.push(format!(
                    "socket zone free-list head is unreadable: {error:#}"
                ));
                continue;
            }
        };
        let mut seen_zone = HashSet::new();
        let mut index = 0usize;
        while current != 0 {
            if sockets.len() >= max_results {
                truncated = true;
                break 'zones;
            }
            if index >= MAX_SOCKETS_PER_ZONE
                || !kernel_pointer(current)
                || !seen_zone.insert(current)
            {
                diagnostics.push(format!("socket free-element chain is cyclic, invalid, or exceeded its {MAX_SOCKETS_PER_ZONE}-entry bound at 0x{current:x}"));
                break;
            }
            let Some(next_address) = current.checked_add(free_next_offset) else {
                diagnostics.push(format!(
                    "free socket 0x{current:x} next-field address overflows"
                ));
                break;
            };
            let next = match read_virtual_u64(image, root, next_address) {
                Ok(address) => address,
                Err(error) => {
                    diagnostics.push(format!(
                        "free socket 0x{current:x} next pointer is unreadable: {error:#}"
                    ));
                    break;
                }
            };
            if seen_all.insert(current) {
                sockets.push(read_socket(
                    image,
                    root,
                    zone.kernel_virtual_address,
                    current,
                    index,
                    pcb_offset,
                    proto_offset,
                    type_offset,
                    state_offset,
                    protocol_offset,
                    domain_offset,
                    family_offset,
                    unpcb_address_offset,
                    unix_path_offset,
                    unix_path_len,
                    layout,
                ));
            } else {
                diagnostics.push(format!(
                    "free socket 0x{current:x} appears in multiple zone lists"
                ));
            }
            current = next;
            index += 1;
        }
    }
    let partial = sockets.iter().any(|socket| socket.status != "complete");
    let status = if truncated
        || !diagnostics.is_empty()
        || partial
        || zone_scan.status != "complete"
        || process_scan.status != "complete"
    {
        "incomplete"
    } else if sockets.is_empty() {
        "not_found"
    } else {
        "complete"
    };
    let mut limitations = zone_scan.limitations;
    limitations.push("Free socket objects may be stale, reused, or partially overwritten. Internet endpoint details reuse the active PCB decoder; AF_UNIX paths are read from residual unpcb/sockaddr_un memory.".into());
    limitations.push("Requires exact-banner macOS symbols and captured x86_64 kernel page tables. The initial profile path covers Mavericks 10.9.3 x64; broader releases and image comparison remain pending.".into());
    Ok(MacosDeadSocketsResult {
        extractor: "macos_dead_sockets",
        status,
        kernel_banner: process_scan.kernel_banner.clone(),
        symbol_source: process_scan.symbol_source.clone(),
        socket_zone_count: socket_zones.len(),
        socket_count: sockets.len(),
        sockets,
        result_limit: max_results,
        truncated,
        diagnostics,
        limitations,
    })
}

#[allow(clippy::too_many_arguments)]
fn read_socket(
    image: &MemoryImage,
    root: u64,
    zone: u64,
    address: u64,
    index: usize,
    pcb_offset: u64,
    proto_offset: u64,
    type_offset: u64,
    state_offset: u64,
    protocol_offset: u64,
    domain_offset: u64,
    family_offset: u64,
    unpcb_address_offset: u64,
    unix_path_offset: u64,
    unix_path_len: usize,
    layout: crate::macos_network::Layout,
) -> MacosDeadSocket {
    let mut diagnostics = Vec::new();
    let pcb = read_virtual_u64(image, root, address.saturating_add(pcb_offset))
        .ok()
        .filter(|p| kernel_pointer(*p));
    let so_proto = read_virtual_u64(image, root, address.saturating_add(proto_offset));
    let socket_type = read_u16_at(
        image,
        root,
        address.saturating_add(type_offset),
        "so_type",
        &mut diagnostics,
    );
    let socket_state = read_u16_at(
        image,
        root,
        address.saturating_add(state_offset),
        "so_state",
        &mut diagnostics,
    );
    let mut family = None;
    let mut protocol = None;
    let mut local_address = None;
    let mut local_port = None;
    let mut remote_address = None;
    let mut remote_port = None;
    let mut unix_path = None;
    let mut tcp_state = None;
    match so_proto {
        Ok(protosw) if kernel_pointer(protosw) => {
            let protocol_number = read_u16_at(
                image,
                root,
                protosw.saturating_add(protocol_offset),
                "pr_protocol",
                &mut diagnostics,
            );
            let domain = read_virtual_u64(image, root, protosw.saturating_add(domain_offset));
            if let Some(domain) = domain.ok().filter(|p| kernel_pointer(*p)) {
                family = read_virtual_u32(image, root, domain.saturating_add(family_offset))
                    .ok()
                    .map(|n| n as i32);
            }
            match family {
                Some(1) => {
                    protocol = Some("UNIX".into());
                    if let Some(pcb) = pcb {
                        match read_virtual_u64(
                            image,
                            root,
                            pcb.saturating_add(unpcb_address_offset),
                        ) {
                            Ok(sockaddr) if kernel_pointer(sockaddr) => match read_virtual_bytes(
                                image,
                                root,
                                sockaddr.saturating_add(unix_path_offset),
                                unix_path_len,
                            ) {
                                Ok(bytes) => {
                                    let end = bytes
                                        .iter()
                                        .position(|byte| *byte == 0)
                                        .unwrap_or(bytes.len());
                                    unix_path =
                                        Some(String::from_utf8_lossy(&bytes[..end]).into_owned());
                                }
                                Err(error) => diagnostics
                                    .push(format!("sockaddr_un.sun_path is unreadable: {error:#}")),
                            },
                            Ok(_) => unix_path = Some(String::new()),
                            Err(error) => {
                                diagnostics.push(format!("unpcb.unp_addr is unreadable: {error:#}"))
                            }
                        }
                    } else {
                        diagnostics.push("UNIX socket so_pcb is null or invalid".into());
                    }
                }
                Some(2 | 30) => {
                    let label = match protocol_number {
                        Some(6) => "TCP",
                        Some(17) => "UDP",
                        _ => "",
                    };
                    protocol = Some(label.to_string());
                    if let Some(pcb) = pcb {
                        match read_connection(image, root, pcb, "", layout) {
                            Ok(connection) => {
                                local_address = Some(connection.local_address);
                                local_port = Some(connection.local_port);
                                remote_address = Some(connection.remote_address);
                                remote_port = Some(connection.remote_port);
                                if !connection.state.is_empty() {
                                    tcp_state = Some(connection.state);
                                }
                            }
                            Err(error) => diagnostics
                                .push(format!("Internet socket PCB is unreadable: {error:#}")),
                        }
                    } else {
                        diagnostics.push("Internet socket so_pcb is null or invalid".into());
                    }
                }
                Some(other) => {
                    family = Some(other);
                    protocol = Some(format!("AF_{other}"));
                }
                None => diagnostics.push("socket domain family is unavailable".into()),
            }
        }
        Ok(_) => diagnostics.push("socket.so_proto is null or invalid".into()),
        Err(error) => diagnostics.push(format!("socket.so_proto is unreadable: {error:#}")),
    }
    let status = if diagnostics.is_empty() {
        "complete"
    } else {
        "partial"
    };
    MacosDeadSocket {
        zone_address: zone,
        socket_address: address,
        free_list_index: index,
        address_family: family,
        protocol,
        local_address,
        local_port,
        remote_address,
        remote_port,
        unix_path,
        tcp_state,
        socket_type,
        socket_state,
        pcb_address: pcb,
        status,
        diagnostics,
    }
}

fn read_u16_at(
    image: &MemoryImage,
    root: u64,
    address: u64,
    label: &str,
    diagnostics: &mut Vec<String>,
) -> Option<u16> {
    match read_virtual_bytes(image, root, address, 2) {
        Ok(bytes) => Some(u16::from_le_bytes(bytes[..2].try_into().ok()?)),
        Err(error) => {
            diagnostics.push(format!("{label} is unreadable: {error:#}"));
            None
        }
    }
}
fn fields<'a>(isf: &'a Value, name: &str) -> Result<&'a Value> {
    isf.pointer(&format!("/user_types/{name}/fields"))
        .with_context(|| format!("ISF does not describe {name}"))
}
fn structure_size(isf: &Value, name: &str) -> Result<u64> {
    isf.pointer(&format!("/user_types/{name}/size"))
        .and_then(Value::as_u64)
        .with_context(|| format!("ISF {name} structure size is missing"))
}
fn field(fields: &Value, name: &str) -> Result<u64> {
    fields
        .pointer(&format!("/{name}/offset"))
        .and_then(Value::as_u64)
        .with_context(|| format!("ISF field {name} offset is missing"))
}
fn kernel_pointer(address: u64) -> bool {
    (KERNEL_BASE..0xffff_ffff_ffff_f000).contains(&address)
}
fn blocked(process_scan: &MacosProcessResult, max_results: usize) -> MacosDeadSocketsResult {
    MacosDeadSocketsResult {
        extractor: "macos_dead_sockets", status: process_scan.status,
        kernel_banner: process_scan.kernel_banner.clone(), symbol_source: process_scan.symbol_source.clone(),
        socket_zone_count: 0, socket_count: 0, sockets: Vec::new(), result_limit: max_results,
        truncated: false, diagnostics: process_scan.limitations.clone(),
        limitations: vec!["Requires matching macOS zone/socket/PCB layouts and captured x86_64 kernel page tables.".into()],
    }
}
