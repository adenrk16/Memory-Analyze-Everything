use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

use crate::image::MemoryImage;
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
    pub kernel_virtual_address: u64,
    pub protocol: String,
    pub address_family: i32,
    pub local_address: String,
    pub local_port: u16,
    pub remote_address: String,
    pub remote_port: u16,
    pub state: String,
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
    socket_protocol: u64,
    socket_domain: u64,
    protocol_number: u64,
    domain_family: u64,
    tcp_state: u64,
}

/// Recover TCP, UDP, and raw Internet PCB records from the profile-described kernel tables.
pub fn scan_macos_network(
    image: &MemoryImage,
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
            process_scan.limitations,
        ));
    };
    let isf = load_isf(Path::new(&symbol_source))?;
    let layout = derive_layout(&isf)?;
    let mut connections = Vec::new();
    let mut diagnostics = Vec::new();
    let mut seen = HashSet::new();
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
                Ok(connection) => connections.push(connection),
                Err(error) => diagnostics.push(format!(
                    "unreadable {fallback_protocol} PCB 0x{pcb:x}: {error:#}"
                )),
            }
        }
        if truncated {
            break;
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
    let mut limitations = process_scan.limitations;
    if !diagnostics.is_empty() {
        limitations.extend(diagnostics.iter().take(64).cloned());
        limitations.push(format!(
            "{} PCB table or record checks were incomplete",
            diagnostics.len()
        ));
    }
    if truncated {
        limitations.push(format!(
            "connection result limit {max_results} truncated the PCB records"
        ));
    }
    limitations.push("Kernel PCB records do not identify the owning process; pool, list, and hash entries can be stale or incomplete in a damaged capture.".into());
    let status = if process_scan.status == "complete" && diagnostics.is_empty() && !truncated {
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
        pcb_table_counts,
        connections,
        result_limit: max_results,
        truncated,
        completed_checks: vec![
            "selected the exact-banner kernel ISF and captured kernel page-table root".into(),
            "resolved TCP, UDP, and raw inpcbinfo globals through the image KASLR slide".into(),
            "walked profile-described PCB lists and hash buckets with cycle detection and cross-view deduplication".into(),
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
        socket_protocol: field_offset(socket_fields, "so_proto")?,
        socket_domain: field_offset(protocol_fields, "pr_domain")?,
        protocol_number: field_offset(protocol_fields, "pr_protocol")?,
        domain_family: field_offset(domain_fields, "dom_family")?,
        tcp_state: field_offset(tcp_fields, "t_state")?,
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
        kernel_virtual_address: pcb,
        protocol: protocol.to_string(),
        address_family: family,
        local_address: format_address(family, &local)?,
        local_port: u16::from_be_bytes(local_port.try_into().expect("two-byte local port")),
        remote_address: format_address(family, &remote)?,
        remote_port: u16::from_be_bytes(remote_port.try_into().expect("two-byte remote port")),
        state,
    })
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
