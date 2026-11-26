use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_list_raw::{MacosSocketDescriptorOwner, scan_macos_socket_descriptors};
use crate::macos_processes::{
    load_isf, read_virtual_bytes, read_virtual_u32, read_virtual_u64, scan_macos_processes,
};

const MAX_CONNECTIONS: usize = 100_000;
const MAX_HASH_BUCKETS: u64 = 1 << 20;
const TCP_STATES: [&str; 11] = [
    "CLOSED",
    "LISTEN",
    "SYN_SENT",
    "SYN_RECV",
    "ESTABLISHED",
    "CLOSE_WAIT",
    "FIN_WAIT1",
    "CLOSING",
    "LAST_ACK",
    "FIN_WAIT2",
    "TIME_WAIT",
];

#[derive(Clone, Debug, Serialize, PartialEq, Eq, Hash)]
pub struct MacosNetworkConnection {
    /// Socket address shown by Volatility's `mac.netstat` Offset column.
    pub kernel_virtual_address: u64,
    /// Profile-described protocol-control-block address, when present.
    pub pcb_kernel_virtual_address: Option<u64>,
    pub protocol: String,
    pub address_family: i32,
    pub local_address: String,
    pub local_port: u16,
    pub remote_address: String,
    pub remote_port: u16,
    pub state: String,
    pub owners: Vec<MacosNetworkOwner>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq, Hash)]
pub struct MacosNetworkOwner {
    pub process_id: i32,
    pub process_name: String,
    pub file_descriptor: usize,
}

impl From<MacosSocketDescriptorOwner> for MacosNetworkOwner {
    fn from(owner: MacosSocketDescriptorOwner) -> Self {
        Self {
            process_id: owner.process_id,
            process_name: owner.process_name,
            file_descriptor: owner.file_descriptor,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosNetworkResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub symbol_source: Option<String>,
    pub connections: Vec<MacosNetworkConnection>,
    pub connection_count: usize,
    pub tcp_count: usize,
    pub udp_count: usize,
    pub raw_count: usize,
    pub unix_count: usize,
    pub pid_filter: Option<i32>,
    pub task_count: usize,
    pub socket_descriptor_count: usize,
    pub pcb_table_counts: Vec<MacosPcbTableCount>,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct MacosPcbTableCount {
    pub protocol: String,
    pub declared_count: u32,
    pub recovered_count: usize,
}

#[derive(Clone, Copy)]
pub(crate) struct Layout {
    info_list_head: u64,
    info_count: u64,
    info_hash_base: u64,
    info_hash_mask: u64,
    head_first: u64,
    inpcb_list: u64,
    inpcb_hash: u64,
    list_next: u64,
    hash_next: u64,
    inpcb_socket: u64,
    inpcb_ppcb: u64,
    inpcb_local_port: u64,
    inpcb_foreign_port: u64,
    inpcb_local_v4_address: u64,
    inpcb_foreign_v4_address: u64,
    inpcb_local_v6_address: u64,
    inpcb_foreign_v6_address: u64,
    socket_size: usize,
    socket_protocol: u64,
    socket_domain: u64,
    socket_pcb: u64,
    protocol_number: u64,
    domain_family: u64,
    tcp_state: u64,
    unpcb_address: Option<u64>,
    unix_path: Option<u64>,
    unix_path_length: Option<usize>,
}

/// Recover TCP, UDP, and raw Internet PCB records from the profile-described kernel tables.
pub fn scan_macos_network(
    image: &MemoryImage,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosNetworkResult> {
    scan_macos_network_filtered(image, None, max_results, symbols_path)
}

pub fn scan_macos_network_filtered(
    image: &MemoryImage,
    pid_filter: Option<i32>,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosNetworkResult> {
    let max_results = max_results.clamp(1, MAX_CONNECTIONS);
    let process_scan = scan_macos_processes(image, MAX_CONNECTIONS, symbols_path)?;
    let (Some(symbol_source), Some(kernel_root), Some(slide)) = (
        process_scan.symbol_source.clone(),
        process_scan.kernel_page_table_root,
        process_scan.kaslr_slide,
    ) else {
        return Ok(empty_result(
            process_scan.status,
            process_scan.kernel_banner,
            max_results,
            pid_filter,
            process_scan.limitations,
        ));
    };
    let isf = load_isf(Path::new(&symbol_source))?;
    let layout = derive_layout(&isf)?;
    let descriptor_scan = scan_macos_socket_descriptors(image, &process_scan, pid_filter)?;
    let mut owners_by_socket = HashMap::<u64, Vec<MacosSocketDescriptorOwner>>::new();
    for owner in &descriptor_scan.owners {
        owners_by_socket
            .entry(owner.socket_address)
            .or_default()
            .push(owner.clone());
    }
    for owners in owners_by_socket.values_mut() {
        owners.sort_by_key(|owner| (owner.process_id, owner.file_descriptor));
    }
    let mut connections = Vec::new();
    let mut diagnostics = Vec::new();
    let mut seen = HashSet::new();
    let mut seen_socket_owners = HashSet::new();
    let mut pcb_table_counts = Vec::new();
    let mut truncated = false;
    for (symbol, fallback_protocol) in
        [("tcbinfo", "TCP"), ("udbinfo", "UDP"), ("ripcbinfo", "RAW")]
    {
        let info = match symbol_address(&isf, symbol).and_then(|address| {
            address
                .checked_add(slide)
                .context("kernel symbol address overflow")
        }) {
            Ok(address) => address,
            Err(error) => {
                diagnostics.push(format!("cannot resolve {symbol}: {error:#}"));
                continue;
            }
        };
        let walk = match walk_pcbinfo(image, kernel_root, info, layout) {
            Ok(entries) => entries,
            Err(error) => {
                diagnostics.push(format!("cannot walk {symbol}: {error:#}"));
                continue;
            }
        };
        if walk.entries.len() != walk.declared_count as usize {
            diagnostics.push(format!(
                "{symbol} inpcbinfo declares {} PCBs but its list/hash views yielded {}",
                walk.declared_count,
                walk.entries.len()
            ));
        }
        pcb_table_counts.push(MacosPcbTableCount {
            protocol: fallback_protocol.to_string(),
            declared_count: walk.declared_count,
            recovered_count: walk.entries.len(),
        });
        for pcb in walk.entries {
            if !seen.insert(pcb) {
                continue;
            }
            if connections.len() >= max_results {
                truncated = true;
                break;
            }
            match read_connection(image, kernel_root, pcb, fallback_protocol, layout) {
                Ok(connection) => {
                    let owners = owners_by_socket
                        .get(&connection.kernel_virtual_address)
                        .cloned()
                        .unwrap_or_default();
                    if owners.is_empty() {
                        if pid_filter.is_none() {
                            connections.push(connection);
                        }
                    } else {
                        for owner in owners {
                            if connections.len() >= max_results {
                                truncated = true;
                                break;
                            }
                            seen_socket_owners.insert((
                                connection.kernel_virtual_address,
                                owner.process_id,
                                owner.file_descriptor,
                            ));
                            let mut owned = connection.clone();
                            owned.owners.push(owner.into());
                            connections.push(owned);
                        }
                    }
                }
                Err(error) => diagnostics.push(format!(
                    "unreadable {fallback_protocol} PCB 0x{pcb:x}: {error:#}"
                )),
            }
        }
        if truncated {
            break;
        }
    }
    let mut descriptor_owners = descriptor_scan.owners.clone();
    descriptor_owners.sort_by_key(|owner| {
        (
            owner.socket_address,
            owner.process_id,
            owner.file_descriptor,
        )
    });
    for owner in descriptor_owners {
        let identity = (
            owner.socket_address,
            owner.process_id,
            owner.file_descriptor,
        );
        if seen_socket_owners.contains(&identity) {
            continue;
        }
        if connections.len() >= max_results {
            truncated = true;
            break;
        }
        match read_descriptor_connection(image, kernel_root, &owner, layout) {
            Ok(Some(mut connection)) => {
                connection.owners.push(owner.into());
                seen_socket_owners.insert(identity);
                connections.push(connection);
            }
            Ok(None) => {}
            Err(error) => diagnostics.push(format!(
                "PID {} fd {} socket 0x{:x} could not be decoded: {error:#}",
                owner.process_id, owner.file_descriptor, owner.socket_address
            )),
        }
    }
    let tcp_count = connections
        .iter()
        .filter(|connection| connection.protocol == "TCP")
        .count();
    let udp_count = connections
        .iter()
        .filter(|connection| connection.protocol == "UDP")
        .count();
    let raw_count = connections
        .iter()
        .filter(|connection| connection.protocol == "RAW")
        .count();
    let unix_count = connections
        .iter()
        .filter(|connection| connection.protocol == "UNIX")
        .count();
    let mut limitations = process_scan.limitations;
    limitations.extend(descriptor_scan.diagnostics.iter().take(64).cloned());
    if descriptor_scan.truncated {
        limitations.push("process socket-descriptor scan was truncated or incomplete".into());
    }
    if !diagnostics.is_empty() {
        limitations.extend(diagnostics.iter().take(64).cloned());
        limitations.push(format!(
            "{} PCB table or record checks were incomplete",
            diagnostics.len()
        ));
    }
    let pcb_truncated = truncated;
    truncated |= descriptor_scan.truncated;
    if pcb_truncated {
        limitations.push(format!(
            "connection result limit {max_results} truncated the PCB records"
        ));
    }
    limitations.push("Process owners are recovered from active task file descriptors; global PCB records without an open descriptor have no owner. PCB and descriptor records can be stale or incomplete in a damaged capture.".into());
    let status = if process_scan.status == "complete"
        && diagnostics.is_empty()
        && !descriptor_scan.truncated
        && !truncated
    {
        "complete"
    } else {
        "incomplete"
    };
    Ok(MacosNetworkResult {
        extractor: "macos_network",
        status,
        kernel_banner: process_scan.kernel_banner,
        symbol_source: Some(symbol_source),
        connection_count: connections.len(),
        tcp_count,
        udp_count,
        raw_count,
        unix_count,
        pid_filter,
        task_count: descriptor_scan.task_count,
        socket_descriptor_count: descriptor_scan.scanned_descriptors,
        pcb_table_counts,
        connections,
        result_limit: max_results,
        truncated,
        completed_checks: vec![
            "selected the exact-banner kernel ISF and captured kernel page-table root".into(),
            "resolved TCP, UDP, and raw inpcbinfo globals through the image KASLR slide".into(),
            "walked profile-described PCB lists and hash buckets with cycle detection and cross-view deduplication".into(),
            "walked active task file descriptors to associate socket owners and recover UNIX-domain socket paths".into(),
            "decoded endpoint addresses, ports, protocol, and TCP state using ISF field offsets".into(),
        ],
        limitations,
    })
}

pub(crate) fn derive_layout(isf: &Value) -> Result<Layout> {
    let info = fields(isf, "inpcbinfo")?;
    let pcb = fields(isf, "inpcb")?;
    let head = fields(isf, "inpcbhead")?;
    let list_type = aggregate_subtype_name(pcb, "inp_list")?;
    let hash_type = aggregate_subtype_name(pcb, "inp_hash")?;
    let info_list_head = field_offset(info, "ipi_listhead")?;
    let info_count = field_offset(info, "ipi_count")?;
    let info_hash_base = field_offset(info, "ipi_hashbase")?;
    let info_hash_mask = field_offset(info, "ipi_hashmask")?;
    let head_first = field_offset(head, "lh_first")?;
    let list_fields = fields(isf, &list_type)?;
    let hash_fields = fields(isf, &hash_type)?;
    let list_next = field_offset(list_fields, "le_next")?;
    let hash_next = field_offset(hash_fields, "le_next")?;
    let local_union = aggregate_subtype_name(pcb, "inp_dependladdr")?;
    let foreign_union = aggregate_subtype_name(pcb, "inp_dependfaddr")?;
    let local_fields = fields(isf, &local_union)?;
    let foreign_fields = fields(isf, &foreign_union)?;
    let local_base = field_offset(pcb, "inp_dependladdr")?;
    let foreign_base = field_offset(pcb, "inp_dependfaddr")?;
    let local_v4 = local_base
        + field_offset(local_fields, "inp46_local")?
        + field_offset(fields(isf, "in_addr_4in6")?, "ia46_addr4")?
        + field_offset(fields(isf, "in_addr")?, "s_addr")?;
    let foreign_v4 = foreign_base
        + field_offset(foreign_fields, "inp46_foreign")?
        + field_offset(fields(isf, "in_addr_4in6")?, "ia46_addr4")?
        + field_offset(fields(isf, "in_addr")?, "s_addr")?;
    let local_v6 = local_base + field_offset(local_fields, "inp6_local")?;
    let foreign_v6 = foreign_base + field_offset(foreign_fields, "inp6_foreign")?;
    let socket_fields = fields(isf, "socket")?;
    let protocol_fields = fields(isf, "protosw")?;
    let domain_fields = fields(isf, "domain")?;
    let tcp_fields = fields(isf, "tcpcb")?;
    let unix_path_layout = fields(isf, "unpcb")
        .ok()
        .and_then(|unpcb| field_offset(unpcb, "unp_addr").ok())
        .zip(
            fields(isf, "sockaddr_un")
                .ok()
                .and_then(|sun| field_offset(sun, "sun_path").ok())
                .zip(fields(isf, "sockaddr_un").ok().and_then(|sun| {
                    sun.pointer("/sun_path/type/count")
                        .and_then(Value::as_u64)
                        .and_then(|count| usize::try_from(count).ok())
                })),
        );
    Ok(Layout {
        info_list_head,
        info_count,
        info_hash_base,
        info_hash_mask,
        head_first,
        inpcb_list: field_offset(pcb, "inp_list")?,
        inpcb_hash: field_offset(pcb, "inp_hash")?,
        list_next,
        hash_next,
        inpcb_socket: field_offset(pcb, "inp_socket")?,
        inpcb_ppcb: field_offset(pcb, "inp_ppcb")?,
        inpcb_local_port: field_offset(pcb, "inp_lport")?,
        inpcb_foreign_port: field_offset(pcb, "inp_fport")?,
        inpcb_local_v4_address: local_v4,
        inpcb_foreign_v4_address: foreign_v4,
        inpcb_local_v6_address: local_v6,
        inpcb_foreign_v6_address: foreign_v6,
        socket_size: isf
            .pointer("/user_types/socket/size")
            .and_then(Value::as_u64)
            .and_then(|size| usize::try_from(size).ok())
            .context("ISF socket structure size is unavailable")?,
        socket_protocol: field_offset(socket_fields, "so_proto")?,
        socket_domain: field_offset(protocol_fields, "pr_domain")?,
        socket_pcb: field_offset(socket_fields, "so_pcb")?,
        protocol_number: field_offset(protocol_fields, "pr_protocol")?,
        domain_family: field_offset(domain_fields, "dom_family")?,
        tcp_state: field_offset(tcp_fields, "t_state")?,
        unpcb_address: unix_path_layout.map(|(address, _)| address),
        unix_path: unix_path_layout.map(|(_, (path, _))| path),
        unix_path_length: unix_path_layout.map(|(_, (_, length))| length),
    })
}

struct PcbInfoWalk {
    entries: Vec<u64>,
    declared_count: u32,
}

fn walk_pcbinfo(image: &MemoryImage, root: u64, info: u64, layout: Layout) -> Result<PcbInfoWalk> {
    let mut result = Vec::new();
    let mut seen = HashSet::new();
    let list_head = read_virtual_u64(image, root, info + layout.info_list_head)
        .context("cannot read inpcbinfo.ipi_listhead")?;
    let mut pcb = read_virtual_u64(image, root, list_head + layout.head_first)
        .context("cannot read inpcbhead.lh_first")?;
    walk_chain(
        image,
        root,
        pcb,
        layout.inpcb_list,
        layout.list_next,
        &mut seen,
        &mut result,
    )?;

    let hash_base = read_virtual_u64(image, root, info + layout.info_hash_base)
        .context("cannot read inpcbinfo.ipi_hashbase")?;
    let hash_mask = read_virtual_u64(image, root, info + layout.info_hash_mask)
        .context("cannot read inpcbinfo.ipi_hashmask")?;
    anyhow::ensure!(
        hash_mask < MAX_HASH_BUCKETS,
        "inpcbinfo.ipi_hashmask {hash_mask} exceeds the safety bound"
    );
    if hash_base != 0 {
        for bucket in 0..=hash_mask {
            pcb = read_virtual_u64(image, root, hash_base + bucket * 8 + layout.head_first)
                .with_context(|| format!("cannot read inpcb hash bucket {bucket} head"))?;
            walk_chain(
                image,
                root,
                pcb,
                layout.inpcb_hash,
                layout.hash_next,
                &mut seen,
                &mut result,
            )?;
        }
    }
    let declared_count = read_virtual_u32(image, root, info + layout.info_count)
        .context("cannot read inpcbinfo.ipi_count")?;
    Ok(PcbInfoWalk {
        entries: result,
        declared_count,
    })
}

fn walk_chain(
    image: &MemoryImage,
    root: u64,
    mut pcb: u64,
    link_offset: u64,
    next_offset: u64,
    seen: &mut HashSet<u64>,
    result: &mut Vec<u64>,
) -> Result<()> {
    let mut local = HashSet::new();
    while pcb != 0 {
        anyhow::ensure!(local.insert(pcb), "inpcb chain repeated address 0x{pcb:x}");
        if seen.insert(pcb) {
            result.push(pcb);
            anyhow::ensure!(
                result.len() <= MAX_CONNECTIONS,
                "inpcb records exceed the {MAX_CONNECTIONS} entry safety bound"
            );
        }
        pcb = read_virtual_u64(image, root, pcb + link_offset + next_offset)
            .context("cannot read inpcb chain next pointer")?;
    }
    Ok(())
}

pub(crate) fn read_connection(
    image: &MemoryImage,
    root: u64,
    pcb: u64,
    fallback_protocol: &str,
    layout: Layout,
) -> Result<MacosNetworkConnection> {
    let socket = read_virtual_u64(image, root, pcb + layout.inpcb_socket)
        .context("cannot read inpcb.inp_socket")?;
    anyhow::ensure!(socket != 0, "inpcb.inp_socket is null");
    let protosw = read_virtual_u64(image, root, socket + layout.socket_protocol)
        .context("cannot read socket.so_proto")?;
    anyhow::ensure!(protosw != 0, "socket.so_proto is null");
    let protocol_bytes = read_virtual_bytes(image, root, protosw + layout.protocol_number, 2)
        .context("cannot read protosw.pr_protocol")?;
    let protocol_number = u16::from_le_bytes(protocol_bytes.try_into().expect("two-byte protocol"));
    let protocol = match protocol_number {
        6 => "TCP",
        17 => "UDP",
        _ => fallback_protocol,
    };
    let domain = read_virtual_u64(image, root, protosw + layout.socket_domain)
        .context("cannot read protosw.pr_domain")?;
    anyhow::ensure!(domain != 0, "protosw.pr_domain is null");
    let family = read_virtual_u32(image, root, domain + layout.domain_family)
        .context("cannot read domain.dom_family")? as i32;
    let (local_address_offset, foreign_address_offset, address_length) = match family {
        2 => (
            layout.inpcb_local_v4_address,
            layout.inpcb_foreign_v4_address,
            4,
        ),
        30 => (
            layout.inpcb_local_v6_address,
            layout.inpcb_foreign_v6_address,
            16,
        ),
        _ => anyhow::bail!("unsupported Internet address family {family}"),
    };
    let local = read_virtual_bytes(image, root, pcb + local_address_offset, address_length)
        .context("cannot read local inpcb address")?;
    let remote = read_virtual_bytes(image, root, pcb + foreign_address_offset, address_length)
        .context("cannot read foreign inpcb address")?;
    let local_port = read_virtual_bytes(image, root, pcb + layout.inpcb_local_port, 2)
        .context("cannot read inpcb.inp_lport")?;
    let remote_port = read_virtual_bytes(image, root, pcb + layout.inpcb_foreign_port, 2)
        .context("cannot read inpcb.inp_fport")?;
    let state = if protocol == "TCP" {
        let tcp = read_virtual_u64(image, root, pcb + layout.inpcb_ppcb)
            .context("cannot read inpcb.inp_ppcb")?;
        if tcp == 0 {
            String::new()
        } else {
            match read_virtual_u32(image, root, tcp + layout.tcp_state)
                .context("cannot read tcpcb.t_state")? as usize
            {
                0 => String::new(),
                value if value < TCP_STATES.len() => TCP_STATES[value].to_string(),
                value => anyhow::bail!("invalid TCP state {value}"),
            }
        }
    } else {
        String::new()
    };
    Ok(MacosNetworkConnection {
        kernel_virtual_address: socket,
        pcb_kernel_virtual_address: Some(pcb),
        protocol: protocol.to_string(),
        address_family: family,
        local_address: format_address(family, &local)?,
        local_port: u16::from_be_bytes(local_port.try_into().expect("two-byte local port")),
        remote_address: format_address(family, &remote)?,
        remote_port: u16::from_be_bytes(remote_port.try_into().expect("two-byte remote port")),
        state,
        owners: Vec::new(),
    })
}

fn read_descriptor_connection(
    image: &MemoryImage,
    root: u64,
    owner: &MacosSocketDescriptorOwner,
    layout: Layout,
) -> Result<Option<MacosNetworkConnection>> {
    let socket = owner.socket_address;
    anyhow::ensure!(
        is_kernel_pointer(socket),
        "socket address is not a kernel pointer"
    );
    let socket_bytes = read_virtual_bytes(image, root, socket, layout.socket_size)
        .context("cannot read socket structure")?;
    let protosw = read_virtual_u64(image, root, socket + layout.socket_protocol)
        .context("cannot read socket.so_proto")?;
    anyhow::ensure!(is_kernel_pointer(protosw), "socket.so_proto is invalid");
    let domain = read_virtual_u64(image, root, protosw + layout.socket_domain)
        .context("cannot read protosw.pr_domain")?;
    anyhow::ensure!(is_kernel_pointer(domain), "protosw.pr_domain is invalid");
    let family = read_virtual_u32(image, root, domain + layout.domain_family)
        .context("cannot read domain.dom_family")? as i32;
    let pcb = read_virtual_u64(image, root, socket + layout.socket_pcb)
        .context("cannot read socket.so_pcb")?;
    if family == 1 {
        let (Some(unpcb_address), Some(path_offset), Some(path_len)) = (
            layout.unpcb_address,
            layout.unix_path,
            layout.unix_path_length,
        ) else {
            anyhow::bail!("matched ISF does not describe unpcb.unp_addr and sockaddr_un.sun_path");
        };
        anyhow::ensure!(is_kernel_pointer(pcb), "UNIX socket so_pcb is invalid");
        let sockaddr = read_virtual_u64(image, root, pcb + unpcb_address)
            .context("cannot read unpcb.unp_addr")?;
        anyhow::ensure!(is_kernel_pointer(sockaddr), "unpcb.unp_addr is invalid");
        let path = read_virtual_bytes(image, root, sockaddr + path_offset, path_len)
            .context("cannot read sockaddr_un.sun_path")?;
        let end = path
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(path.len());
        return Ok(Some(MacosNetworkConnection {
            kernel_virtual_address: socket,
            pcb_kernel_virtual_address: Some(pcb),
            protocol: "UNIX".into(),
            address_family: family,
            local_address: String::from_utf8_lossy(&path[..end]).into_owned(),
            local_port: 0,
            remote_address: String::new(),
            remote_port: 0,
            state: String::new(),
            owners: Vec::new(),
        }));
    }
    if !matches!(family, 2 | 30) || !is_kernel_pointer(pcb) {
        return Ok(None);
    }
    let protocol_bytes = read_virtual_bytes(image, root, protosw + layout.protocol_number, 2)
        .context("cannot read protosw.pr_protocol")?;
    let protocol_number = u16::from_le_bytes(protocol_bytes.try_into().expect("two-byte protocol"));
    let fallback_protocol = match protocol_number {
        6 => "TCP",
        17 => "UDP",
        _ => "RAW",
    };
    let connection = read_connection(image, root, pcb, fallback_protocol, layout)?;
    anyhow::ensure!(
        connection.kernel_virtual_address == socket,
        "inpcb points to a different socket object"
    );
    let _ = socket_bytes;
    Ok(Some(connection))
}

fn is_kernel_pointer(address: u64) -> bool {
    address >= 0xffff_ff80_0000_0000 && address != u64::MAX
}

fn format_address(family: i32, bytes: &[u8]) -> Result<String> {
    match family {
        2 => Ok(
            Ipv4Addr::from(<[u8; 4]>::try_from(bytes).context("invalid IPv4 address width")?)
                .to_string(),
        ),
        30 => Ok(Ipv6Addr::from(
            <[u8; 16]>::try_from(bytes).context("invalid IPv6 address width")?,
        )
        .to_string()),
        _ => anyhow::bail!("unsupported address family {family}"),
    }
}

fn empty_result(
    status: &'static str,
    kernel_banner: Option<String>,
    result_limit: usize,
    pid_filter: Option<i32>,
    limitations: Vec<String>,
) -> MacosNetworkResult {
    MacosNetworkResult {
        extractor: "macos_network",
        status,
        kernel_banner,
        symbol_source: None,
        connections: Vec::new(),
        connection_count: 0,
        tcp_count: 0,
        udp_count: 0,
        raw_count: 0,
        unix_count: 0,
        pid_filter,
        task_count: 0,
        socket_descriptor_count: 0,
        pcb_table_counts: Vec::new(),
        result_limit,
        truncated: false,
        completed_checks: Vec::new(),
        limitations,
    }
}

fn fields<'a>(isf: &'a Value, name: &str) -> Result<&'a Value> {
    isf.pointer(&format!("/user_types/{name}/fields"))
        .with_context(|| format!("ISF does not describe {name} fields"))
}

fn field_offset(fields: &Value, name: &str) -> Result<u64> {
    fields
        .get(name)
        .and_then(|field| field.get("offset"))
        .and_then(Value::as_u64)
        .with_context(|| format!("ISF does not describe field {name}"))
}

fn aggregate_subtype_name(fields: &Value, name: &str) -> Result<String> {
    fields
        .pointer(&format!("/{name}/type/name"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .with_context(|| format!("ISF field {name} has no aggregate type"))
}

fn symbol_address(isf: &Value, name: &str) -> Result<u64> {
    isf.pointer(&format!("/symbols/{name}/address"))
        .and_then(Value::as_u64)
        .with_context(|| format!("ISF does not define symbol {name}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derives_nested_pcb_address_offsets_from_isf() {
        let isf = serde_json::json!({
            "user_types": {
                "inpcbinfo": {"fields": {
                    "ipi_listhead":{"offset":64},"ipi_count":{"offset":72},
                    "ipi_hashbase":{"offset":104},"ipi_hashmask":{"offset":112}
                }},
                "inpcbhead": {"fields":{"lh_first":{"offset":0}}},
                "inpcb": {"fields": {
                    "inp_list":{"offset":32,"type":{"name":"list_entry"}},
                    "inp_hash":{"offset":16,"type":{"name":"hash_entry"}},
                    "inp_dependladdr":{"offset":196,"type":{"name":"local_union"}},
                    "inp_dependfaddr":{"offset":180,"type":{"name":"foreign_union"}},
                    "inp_socket":{"offset":64},"inp_ppcb":{"offset":48},
                    "inp_lport":{"offset":142},"inp_fport":{"offset":140}
                }},
                "list_entry":{"fields":{"le_next":{"offset":0}}},
                "hash_entry":{"fields":{"le_next":{"offset":0}}},
                "local_union":{"fields":{"inp46_local":{"offset":0},"inp6_local":{"offset":0}}},
                "foreign_union":{"fields":{"inp46_foreign":{"offset":0},"inp6_foreign":{"offset":0}}},
                "in_addr_4in6":{"fields":{"ia46_addr4":{"offset":12}}},
                "in_addr":{"fields":{"s_addr":{"offset":0}}},
                "socket":{"fields":{"so_proto":{"offset":24}}},
                "protosw":{"fields":{"pr_domain":{"offset":16},"pr_protocol":{"offset":34}}},
                "domain":{"fields":{"dom_family":{"offset":0}}},
                "tcpcb":{"fields":{"t_state":{"offset":72}}}
            }
        });

        let layout = derive_layout(&isf).expect("complete synthetic ISF");
        assert_eq!(layout.inpcb_local_v4_address, 208);
        assert_eq!(layout.inpcb_foreign_v4_address, 192);
        assert_eq!(layout.inpcb_local_v6_address, 196);
        assert_eq!(layout.inpcb_foreign_v6_address, 180);
    }

    #[test]
    fn formats_ipv4_and_ipv6_pcb_addresses() {
        assert_eq!(format_address(2, &[127, 0, 0, 1]).unwrap(), "127.0.0.1");
        assert_eq!(format_address(30, &[0; 16]).unwrap(), "::");
        assert!(format_address(2, &[1, 2]).is_err());
    }
}
