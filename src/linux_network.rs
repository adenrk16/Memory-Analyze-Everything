use crate::image::MemoryImage;
use crate::linux_banner::extract_linux_banners;
use crate::linux_file_descriptors::{LinuxFileDescriptorResult, scan_linux_file_descriptors};
use crate::linux_process_memory::infer_direct_map_base;
use crate::linux_processes::{
    LinuxProcessResult, LinuxProfile, attribute_text, attribute_usize, dwarf_type_size,
    is_kernel_pointer, linux_symbol_address, linux_symbol_runtime_matches, scan_linux_processes,
    type_reference, visit_linux_profiles_with,
};
use anyhow::Result;
use serde::Serialize;
use std::collections::{HashMap, HashSet};

const MAX_CONNECTIONS: usize = 100_000;
const MAX_ACTIVE_TCP_BUCKETS: usize = 1_000_000;
const MAX_ACTIVE_UDP_BUCKETS: usize = 4096;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxTcpSocket {
    pub file_offset: u64,
    pub physical_address: Option<u64>,
    pub local_address: String,
    pub local_port: u16,
    pub remote_address: String,
    pub remote_port: u16,
    pub state: String,
    pub validation: &'static str,
    pub owners: Vec<LinuxSocketOwner>,
    pub owner_status: &'static str,
    pub active_list_member: Option<bool>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxUdpSocket {
    pub file_offset: u64,
    pub physical_address: Option<u64>,
    pub local_address: String,
    pub local_port: u16,
    pub remote_address: String,
    pub remote_port: u16,
    pub state: String,
    pub validation: &'static str,
    pub owners: Vec<LinuxSocketOwner>,
    pub owner_status: &'static str,
    pub active_list_member: Option<bool>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxIpSocket {
    pub file_offset: u64,
    pub physical_address: Option<u64>,
    pub protocol_number: u8,
    pub socket_type: u16,
    pub local_address: String,
    pub remote_address: String,
    pub local_port: u16,
    pub remote_port: u16,
    pub validation: &'static str,
    pub owners: Vec<LinuxSocketOwner>,
    pub owner_status: &'static str,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct LinuxSocketOwner {
    pub pid: u32,
    pub tgid: u32,
    pub comm: String,
    pub fd: u32,
    pub file_object: u64,
}

struct SocketOwnerContext {
    direct_map_base: Option<u64>,
    owners_by_socket: HashMap<u64, Vec<LinuxSocketOwner>>,
    available: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxTcpResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub ipv6_supported: bool,
    pub active_list_status: &'static str,
    pub active_list_count: Option<usize>,
    pub sockets: Vec<LinuxTcpSocket>,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxUdpResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub ipv6_supported: bool,
    pub active_list_status: &'static str,
    pub active_list_count: Option<usize>,
    pub sockets: Vec<LinuxUdpSocket>,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxNetworkResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub ipv6_supported: bool,
    pub tcp_active_list_status: &'static str,
    pub tcp_active_list_count: Option<usize>,
    pub udp_active_list_status: &'static str,
    pub udp_active_list_count: Option<usize>,
    pub tcp_sockets: Vec<LinuxTcpSocket>,
    pub udp_sockets: Vec<LinuxUdpSocket>,
    pub ip_sockets: Vec<LinuxIpSocket>,
    pub result_limit: usize,
    pub truncated: bool,
    pub tcp_truncated: bool,
    pub udp_truncated: bool,
    pub ip_truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TcpLayout {
    size: usize,
    alignment: usize,
    pointer_width: usize,
    socket_sk_offset: usize,
    family: usize,
    state: usize,
    refcount: usize,
    protocol: usize,
    socket_type: usize,
    protocol_pointer: usize,
    remote_address: usize,
    local_address: usize,
    remote_address_v6: Option<usize>,
    local_address_v6: Option<usize>,
    remote_port: usize,
    local_port: usize,
    local_port_network: usize,
    active_tables: Option<ActiveTcpLayout>,
    active_modern_tables: Option<ActiveTcpModernLayout>,
    active_udp_table: Option<ActiveUdpLayout>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ActiveTcpLayout {
    inet_hashinfo_size: usize,
    ehash_pointer: usize,
    ehash_count: usize,
    listening_hash: usize,
    listening_count: usize,
    bucket_size: usize,
    bucket_chain: usize,
    bucket_twchain: usize,
    head_size: usize,
    head_first: usize,
    node_size: usize,
    node_next: usize,
    node_pprev: usize,
    socket_node: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ActiveUdpLayout {
    table_size: usize,
    table_hash: usize,
    table_hash2: usize,
    table_mask: usize,
    slot_size: usize,
    head_size: usize,
    head_first: usize,
    node_size: usize,
    node_next: usize,
    node_pprev: usize,
    socket_hash_node: usize,
    socket_portaddr_node: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ActiveTcpModernLayout {
    hashinfo_size: usize,
    ehash_pointer: usize,
    ehash_mask: usize,
    listen_pointer: usize,
    listen_mask: usize,
    ehash_bucket_size: usize,
    ehash_head: usize,
    listen_bucket_size: usize,
    listen_head: usize,
    head_size: usize,
    head_first: usize,
    node_size: usize,
    node_next: usize,
    node_pprev: usize,
    socket_node: usize,
}

struct ActiveSocketTableCheck {
    status: &'static str,
    count: Option<usize>,
    socket_addresses: std::collections::HashSet<u64>,
    diagnostic: String,
}

/// Recover structurally validated IPv4/IPv6 TCP inet_sock records using the exact
/// banner-matched Linux profile and cross-check TCP table membership when supported.
pub fn scan_linux_tcp(image: &MemoryImage, max_results: usize) -> Result<LinuxTcpResult> {
    let network = scan_linux_network(image, max_results)?;
    Ok(LinuxTcpResult {
        extractor: "linux_tcp",
        status: if network.status == "blocked" {
            "blocked"
        } else if network.tcp_truncated || network.tcp_sockets.is_empty() {
            "incomplete"
        } else {
            "found"
        },
        kernel_release: network.kernel_release,
        profile_source: network.profile_source,
        ipv6_supported: network.ipv6_supported,
        active_list_status: network.tcp_active_list_status,
        active_list_count: network.tcp_active_list_count,
        sockets: network.tcp_sockets,
        result_limit: network.result_limit,
        truncated: network.tcp_truncated,
        completed_checks: network.completed_checks,
        limitations: network.limitations,
    })
}

pub fn scan_linux_udp(image: &MemoryImage, max_results: usize) -> Result<LinuxUdpResult> {
    let network = scan_linux_network(image, max_results)?;
    Ok(LinuxUdpResult {
        extractor: "linux_udp",
        status: if network.status == "blocked" {
            "blocked"
        } else if network.udp_truncated || network.udp_sockets.is_empty() {
            "incomplete"
        } else {
            "found"
        },
        kernel_release: network.kernel_release,
        profile_source: network.profile_source,
        ipv6_supported: network.ipv6_supported,
        active_list_status: network.udp_active_list_status,
        active_list_count: network.udp_active_list_count,
        sockets: network.udp_sockets,
        result_limit: network.result_limit,
        truncated: network.udp_truncated,
        completed_checks: network.completed_checks,
        limitations: network.limitations,
    })
}

/// Scan profile-described IPv4/IPv6 TCP, UDP, and raw-IP inet_sock candidates in one image pass.
pub fn scan_linux_network(image: &MemoryImage, max_results: usize) -> Result<LinuxNetworkResult> {
    scan_linux_network_with_context(image, max_results, None, None)
}

/// Scan the network using process and descriptor results already recovered by general analysis.
pub fn scan_linux_network_with_context(
    image: &MemoryImage,
    max_results: usize,
    existing_tasks: Option<&LinuxProcessResult>,
    existing_descriptors: Option<&LinuxFileDescriptorResult>,
) -> Result<LinuxNetworkResult> {
    let max_results = max_results.clamp(1, MAX_CONNECTIONS);
    let banners = extract_linux_banners(image, 100)?;
    let Some(banner) = banners.banners.first() else {
        return Ok(blocked_network_result(
            None,
            None,
            max_results,
            "Linux kernel version banner was not recovered",
        ));
    };
    let release = banner
        .banner
        .split_whitespace()
        .nth(2)
        .unwrap_or_default()
        .to_string();
    if release.is_empty() {
        return Ok(blocked_network_result(
            None,
            None,
            max_results,
            "Linux banner did not include a parseable kernel release",
        ));
    }
    let mut attempts = 0usize;
    let mut last_result = None;
    let mut attempt_history = Vec::new();
    let discovered_tasks = if existing_tasks.is_none() {
        Some(scan_linux_processes(image, 100_000)?)
    } else {
        None
    };
    let tasks = existing_tasks.or(discovered_tasks.as_ref()).unwrap();
    let discovered_descriptors = if existing_descriptors.is_none() && tasks.profile_source.is_some()
    {
        Some(scan_linux_file_descriptors(image, tasks, None, 100_000)?)
    } else {
        None
    };
    let descriptor_result = existing_descriptors.or(discovered_descriptors.as_ref());
    let owner_context = SocketOwnerContext {
        direct_map_base: infer_direct_map_base(&tasks.tasks),
        owners_by_socket: index_socket_owners(descriptor_result),
        available: descriptor_result.is_some_and(|result| result.profile_source.is_some()),
    };
    visit_linux_profiles_with(
        &release,
        &banner.banner,
        |profile| parse_tcp_layout(&profile.dwarf, profile.isf.as_ref()),
        |profile, layout| {
            attempts += 1;
            let result = scan_linux_network_with_profile(
                image,
                max_results,
                &release,
                profile,
                layout,
                &owner_context,
                tasks,
            )?;
            let found = result.truncated
                || !result.tcp_sockets.is_empty()
                || !result.udp_sockets.is_empty()
                || !result.ip_sockets.is_empty();
            attempt_history.push(format!(
                "network profile scan source={} TCP candidates={} UDP candidates={} raw-IP candidates={} truncated={}",
                result.profile_source.as_deref().unwrap_or("unknown"),
                result.tcp_sockets.len(),
                result.udp_sockets.len(),
                result.ip_sockets.len(),
                result.truncated
            ));
            last_result = Some(result);
            Ok(found)
        },
    )?;
    if let Some(mut result) = last_result {
        if attempts > 1 {
            result.completed_checks.push(format!(
                "retried {attempts} extractor-compatible profile layouts after earlier scans found no TCP or UDP candidates"
            ));
            result.completed_checks.extend(attempt_history);
        }
        if result.tcp_sockets.is_empty()
            && result.udp_sockets.is_empty()
            && result.ip_sockets.is_empty()
            && !result.truncated
        {
            result.completed_checks.push(format!(
                "no TCP, UDP, or raw-IP candidates recovered after {attempts} compatible profile layout scans; absence is not established"
            ));
        }
        return Ok(result);
    }
    Ok(blocked_network_result(
        Some(release),
        None,
        max_results,
        "no exact-release local profile or exact-banner ISF provided the required inet_sock fields",
    ))
}

fn scan_linux_network_with_profile(
    image: &MemoryImage,
    max_results: usize,
    release: &str,
    profile: crate::linux_processes::LinuxProfile,
    layout: TcpLayout,
    owner_context: &SocketOwnerContext,
    tasks: &LinuxProcessResult,
) -> Result<LinuxNetworkResult> {
    let ipv6_supported = layout
        .remote_address_v6
        .zip(layout.local_address_v6)
        .is_some_and(|(remote, local)| {
            remote.checked_add(16).is_some_and(|end| end <= layout.size)
                && local.checked_add(16).is_some_and(|end| end <= layout.size)
        });

    let mut tcp_sockets = Vec::new();
    let mut udp_sockets = Vec::new();
    let mut ip_sockets = Vec::new();
    let mut tcp_truncated = false;
    let mut udp_truncated = false;
    let mut ip_truncated = false;
    image.scan_image_chunks_while(
        layout.size,
        |physical_start, file_start, owned_len, bytes| {
            let address_base = physical_start.unwrap_or(file_start);
            let mut relative = (layout.alignment as u64 - address_base % layout.alignment as u64)
                % layout.alignment as u64;
            while relative < owned_len as u64 {
                let base = relative as usize;
                if let Some(socket) = parse_network_candidate(
                    bytes,
                    base,
                    file_start + relative,
                    physical_start.map(|start| start + relative),
                    &layout,
                ) {
                    match socket {
                        NetworkCandidate::Tcp(socket) => {
                            if tcp_sockets.len() == max_results {
                                tcp_truncated = true;
                            } else {
                                tcp_sockets.push(socket);
                            }
                        }
                        NetworkCandidate::Udp(socket) => {
                            if udp_sockets.len() == max_results {
                                udp_truncated = true;
                            } else {
                                udp_sockets.push(socket);
                            }
                        }
                        NetworkCandidate::Ip(socket) => {
                            if ip_sockets.len() == max_results {
                                ip_truncated = true;
                            } else {
                                ip_sockets.push(socket);
                            }
                        }
                    }
                }
                relative += layout.alignment as u64;
            }
            Ok(true)
        },
    )?;
    tcp_sockets.sort_unstable_by_key(|socket| {
        (
            socket.local_address.clone(),
            socket.local_port,
            socket.remote_address.clone(),
            socket.remote_port,
            socket.file_offset,
        )
    });
    tcp_sockets.dedup_by(|left, right| left.file_offset == right.file_offset);
    udp_sockets.sort_unstable_by_key(|socket| {
        (
            socket.local_address.clone(),
            socket.local_port,
            socket.remote_address.clone(),
            socket.remote_port,
            socket.file_offset,
        )
    });
    udp_sockets.dedup_by(|left, right| left.file_offset == right.file_offset);
    ip_sockets.sort_unstable_by_key(|socket| {
        (
            socket.protocol_number,
            socket.local_address.clone(),
            socket.remote_address.clone(),
            socket.file_offset,
        )
    });
    ip_sockets.dedup_by(|left, right| left.file_offset == right.file_offset);
    for socket in &mut tcp_sockets {
        attach_socket_owners(
            &mut socket.owners,
            &mut socket.owner_status,
            socket.physical_address,
            owner_context.direct_map_base,
            layout.socket_sk_offset,
            &owner_context.owners_by_socket,
            owner_context.available,
        );
    }
    for socket in &mut udp_sockets {
        attach_socket_owners(
            &mut socket.owners,
            &mut socket.owner_status,
            socket.physical_address,
            owner_context.direct_map_base,
            layout.socket_sk_offset,
            &owner_context.owners_by_socket,
            owner_context.available,
        );
    }
    for socket in &mut ip_sockets {
        attach_socket_owners(
            &mut socket.owners,
            &mut socket.owner_status,
            socket.physical_address,
            owner_context.direct_map_base,
            layout.socket_sk_offset,
            &owner_context.owners_by_socket,
            owner_context.available,
        );
    }
    let active_tcp = check_active_tcp_tables(
        image,
        &profile,
        &layout,
        owner_context.direct_map_base,
        tasks,
    );
    if active_tcp.status == "complete" {
        for socket in &mut tcp_sockets {
            socket.active_list_member = socket
                .physical_address
                .and_then(|address| owner_context.direct_map_base?.checked_add(address))
                .map(|base| active_tcp.socket_addresses.contains(&base));
        }
    }
    let active_udp = check_active_udp_table(
        image,
        &profile,
        &layout,
        owner_context.direct_map_base,
        tasks,
    );
    if active_udp.status == "complete" {
        for socket in &mut udp_sockets {
            socket.active_list_member = socket
                .physical_address
                .and_then(|address| owner_context.direct_map_base?.checked_add(address))
                .map(|base| active_udp.socket_addresses.contains(&base));
        }
    }
    let truncated = tcp_truncated || udp_truncated || ip_truncated;
    let status =
        if truncated || tcp_sockets.is_empty() && udp_sockets.is_empty() && ip_sockets.is_empty() {
            "incomplete"
        } else {
            "found"
        };
    let mut completed_checks = vec![
        "Linux kernel banner detection".into(),
        if profile.isf.is_some() {
            "extractor-compatible exact-banner Linux ISF loaded".into()
        } else {
            "extractor-compatible exact-release local profile loaded".into()
        },
        "aligned profile-derived IPv4/IPv6 TCP, UDP, and raw-IP inet_sock structure scan".into(),
        "address family, protocol, socket type, protocol pointer, and reference count validation"
            .into(),
    ];
    let mut limitations = vec![
        "The scan covers profile-described IPv4/IPv6 TCP, UDP, and non-TCP/UDP Internet socket candidates in inet_sock records; Unix sockets, packet sockets, and other protocols are not included.",
        "TCP/UDP list membership is established only when the exact-profile table bounds and every chain validate.",
        "No-candidate results remain incomplete because this extractor does not cover all network object types; complete table walks do not prove all socket candidates were recovered.",
        "Reported offsets are file offsets and mapped physical addresses, not kernel virtual addresses.",
    ];
    completed_checks.push(format!(
        "TCP active-table traversal status={} count={}",
        active_tcp.status,
        active_tcp
            .count
            .map_or_else(|| "unknown".to_string(), |count| count.to_string())
    ));
    completed_checks.push(active_tcp.diagnostic);
    completed_checks.push(format!(
        "UDP active-table traversal status={} count={}",
        active_udp.status,
        active_udp
            .count
            .map_or_else(|| "unknown".to_string(), |count| count.to_string())
    ));
    completed_checks.push(active_udp.diagnostic);
    let linked_owners = tcp_sockets
        .iter()
        .map(|socket| socket.owners.len())
        .sum::<usize>()
        + udp_sockets
            .iter()
            .map(|socket| socket.owners.len())
            .sum::<usize>()
        + ip_sockets
            .iter()
            .map(|socket| socket.owners.len())
            .sum::<usize>();
    if owner_context.available && owner_context.direct_map_base.is_some() {
        completed_checks.push(format!(
            "checked exact socket.sk pointer matches against recovered process descriptors; linked {linked_owners} owner records"
        ));
    } else {
        completed_checks.push(
            "process ownership was not checked because direct-map translation or descriptor scanning was unavailable".into(),
        );
        limitations.push("Process ownership remains unknown when the exact direct-map address or descriptor table cannot be recovered.");
    }
    if linked_owners == 0 {
        limitations.push("No owner pointer match was recovered; this does not establish that sockets have no owning process.");
    }
    if ipv6_supported {
        completed_checks
            .push("matched profile provides IPv6 source and destination address fields".into());
    } else {
        completed_checks.push(
            "matched profile does not expose IPv6 source and destination address fields".into(),
        );
        limitations.push("IPv6 sockets cannot be recovered because the matched profile lacks the required address fields.");
    }
    Ok(LinuxNetworkResult {
        extractor: "linux_network",
        status,
        kernel_release: Some(release.to_string()),
        profile_source: Some(profile.source),
        ipv6_supported,
        tcp_active_list_status: active_tcp.status,
        tcp_active_list_count: active_tcp.count,
        udp_active_list_status: active_udp.status,
        udp_active_list_count: active_udp.count,
        completed_checks,
        tcp_sockets,
        udp_sockets,
        ip_sockets,
        result_limit: max_results,
        truncated,
        tcp_truncated,
        udp_truncated,
        ip_truncated,
        limitations,
    })
}

fn index_socket_owners(
    descriptors: Option<&LinuxFileDescriptorResult>,
) -> HashMap<u64, Vec<LinuxSocketOwner>> {
    let mut owners: HashMap<u64, Vec<LinuxSocketOwner>> = HashMap::new();
    if let Some(descriptors) = descriptors {
        for process in &descriptors.processes {
            for descriptor in &process.descriptors {
                let Some(socket) = descriptor.socket_kernel_address else {
                    continue;
                };
                owners.entry(socket).or_default().push(LinuxSocketOwner {
                    pid: process.pid,
                    tgid: process.tgid,
                    comm: process.comm.clone(),
                    fd: descriptor.fd,
                    file_object: descriptor.file_object,
                });
            }
        }
    }
    owners
}

fn attach_socket_owners(
    owners: &mut Vec<LinuxSocketOwner>,
    owner_status: &mut &'static str,
    physical_address: Option<u64>,
    direct_map_base: Option<u64>,
    socket_sk_offset: usize,
    owner_index: &HashMap<u64, Vec<LinuxSocketOwner>>,
    owner_link_available: bool,
) {
    let (Some(physical_address), Some(direct_map_base)) = (physical_address, direct_map_base)
    else {
        *owner_status = "unknown";
        return;
    };
    if !owner_link_available {
        *owner_status = "unknown";
        return;
    }
    let Some(kernel_address) = direct_map_base
        .checked_add(physical_address)
        .and_then(|address| address.checked_add(socket_sk_offset as u64))
    else {
        *owner_status = "unknown";
        return;
    };
    if let Some(matches) = owner_index.get(&kernel_address) {
        *owners = matches.clone();
        *owner_status = "matched";
    } else {
        *owner_status = "unmatched";
    }
}

fn check_active_tcp_tables(
    image: &MemoryImage,
    profile: &LinuxProfile,
    layout: &TcpLayout,
    direct_map_base: Option<u64>,
    tasks: &LinuxProcessResult,
) -> ActiveSocketTableCheck {
    let incomplete = |diagnostic: String| ActiveSocketTableCheck {
        status: "incomplete",
        count: None,
        socket_addresses: HashSet::new(),
        diagnostic,
    };
    let not_attempted = |diagnostic: String| ActiveSocketTableCheck {
        status: "not_attempted",
        count: None,
        socket_addresses: HashSet::new(),
        diagnostic,
    };
    if let Some(active) = layout.active_modern_tables.as_ref() {
        return check_active_tcp_modern_tables(
            image,
            profile,
            layout,
            active,
            direct_map_base,
            tasks,
        );
    }
    let Some(table_address) = linux_symbol_address(profile, "tcp_hashinfo") else {
        return not_attempted("the exact profile does not expose tcp_hashinfo".into());
    };
    let Some(direct_map_base) = direct_map_base else {
        return incomplete(
            "the kernel direct-map base is unavailable for tcp_hashinfo translation".into(),
        );
    };
    let Some(active) = layout.active_tables.as_ref() else {
        return not_attempted(
            "the exact profile lacks the TCP hash table or hlist field layout".into(),
        );
    };
    let width = layout.pointer_width;
    if active.ehash_count > MAX_ACTIVE_TCP_BUCKETS
        || active.ehash_count == 0
        || active.bucket_size == 0
        || active.head_size == 0
        || active.node_size == 0
        || active
            .bucket_chain
            .checked_add(active.head_size)
            .is_none_or(|end| end > active.bucket_size)
        || active
            .bucket_twchain
            .checked_add(active.head_size)
            .is_none_or(|end| end > active.bucket_size)
        || active
            .head_first
            .checked_add(width)
            .is_none_or(|end| end > active.head_size)
        || active
            .node_next
            .checked_add(width)
            .is_none_or(|end| end > active.node_size)
        || active
            .node_pprev
            .checked_add(width)
            .is_none_or(|end| end > active.node_size)
        || active
            .socket_node
            .checked_add(active.node_size)
            .is_none_or(|end| end > layout.size)
    {
        return not_attempted("TCP hash table layout fields failed bounds validation".into());
    }
    let Some(table_bytes) = read_tcp_virtual(
        image,
        table_address,
        active.inet_hashinfo_size,
        direct_map_base,
    ) else {
        return incomplete("tcp_hashinfo structure is outside mapped memory or unreadable".into());
    };
    let Some(ehash) = read_pointer(&table_bytes, active.ehash_pointer, width) else {
        return incomplete("tcp_hashinfo ehash pointer is truncated".into());
    };
    let Some(ehash_count) = read_u32(&table_bytes, active.ehash_count).map(|count| count as usize)
    else {
        return incomplete("tcp_hashinfo ehash_size field is truncated".into());
    };
    if !is_kernel_pointer(ehash, width) || ehash_count == 0 || ehash_count > MAX_ACTIVE_TCP_BUCKETS
    {
        return incomplete(format!(
            "tcp_hashinfo contains invalid ehash pointer/count (0x{ehash:x}, {ehash_count})"
        ));
    }
    let Some(bucket_bytes_len) = ehash_count.checked_mul(active.bucket_size) else {
        return incomplete("TCP ehash byte length overflowed".into());
    };
    if read_tcp_virtual(image, ehash, bucket_bytes_len, direct_map_base).is_none() {
        return incomplete("TCP ehash buckets are outside mapped memory or unreadable".into());
    }
    let mut visited = HashSet::new();
    let mut socket_addresses = HashSet::new();
    let mut entries = 0usize;
    let mut walk_head = |head_address: u64| -> Result<(), String> {
        let head = read_tcp_virtual(image, head_address, active.head_size, direct_map_base)
            .ok_or_else(|| format!("TCP list head at 0x{head_address:x} is unreadable"))?;
        let mut node = read_pointer(&head, active.head_first, width)
            .ok_or_else(|| "TCP list head is truncated".to_string())?;
        let mut previous_pointer = head_address
            .checked_add(active.head_first as u64)
            .ok_or_else(|| "TCP list backlink address overflowed".to_string())?;
        let mut chain_length = 0usize;
        while node != 0 {
            if !is_kernel_pointer(node, width)
                || node % width as u64 != 0
                || !visited.insert(node)
                || visited.len() > MAX_CONNECTIONS
                || chain_length >= MAX_CONNECTIONS
            {
                return Err(format!(
                    "TCP list at 0x{head_address:x} contains an invalid, duplicate, or over-limit node 0x{node:x}"
                ));
            }
            let node_bytes = read_tcp_virtual(image, node, active.node_size, direct_map_base)
                .ok_or_else(|| format!("TCP hlist node 0x{node:x} is unreadable"))?;
            let next = read_pointer(&node_bytes, active.node_next, width)
                .ok_or_else(|| format!("TCP hlist node 0x{node:x} is truncated"))?;
            let pprev = read_pointer(&node_bytes, active.node_pprev, width)
                .ok_or_else(|| format!("TCP hlist node 0x{node:x} is truncated"))?;
            if pprev != previous_pointer {
                return Err(format!("TCP hlist backlink mismatch at node 0x{node:x}"));
            }
            if next != 0 && !is_kernel_pointer(next, width) {
                return Err(format!(
                    "TCP hlist node 0x{node:x} has invalid next pointer 0x{next:x}"
                ));
            }
            let Some(socket_address) = node.checked_sub(active.socket_node as u64) else {
                return Err(format!(
                    "TCP node 0x{node:x} underflows its containing socket"
                ));
            };
            socket_addresses.insert(socket_address);
            previous_pointer = node
                .checked_add(active.node_next as u64)
                .ok_or_else(|| "TCP hlist backlink address overflowed".to_string())?;
            node = next;
            entries += 1;
            chain_length += 1;
        }
        Ok(())
    };
    for bucket in 0..active.listening_count {
        let head_address = match table_address
            .checked_add(active.listening_hash as u64)
            .and_then(|address| address.checked_add((bucket * active.head_size) as u64))
        {
            Some(address) => address,
            None => return incomplete("TCP listener bucket address overflowed".into()),
        };
        if let Err(error) = walk_head(head_address) {
            return incomplete(error);
        }
    }
    for bucket in 0..ehash_count {
        for member in [active.bucket_chain, active.bucket_twchain] {
            let Some(head_address) =
                ehash.checked_add((bucket * active.bucket_size + member) as u64)
            else {
                return incomplete("TCP ehash bucket address overflowed".into());
            };
            if let Err(error) = walk_head(head_address) {
                return incomplete(error);
            }
        }
    }
    ActiveSocketTableCheck {
        status: "complete",
        count: Some(socket_addresses.len()),
        socket_addresses,
        diagnostic: format!(
            "walked {} TCP listener buckets and {ehash_count} established/time-wait hash buckets; validated {entries} nodes and reciprocal hlist links",
            active.listening_count
        ),
    }
}

fn read_tcp_virtual(
    image: &MemoryImage,
    address: u64,
    length: usize,
    direct_map_base: u64,
) -> Option<Vec<u8>> {
    let physical = address.checked_sub(direct_map_base)?;
    image.read_physical_range(physical, length).ok()
}

fn check_active_tcp_modern_tables(
    image: &MemoryImage,
    profile: &LinuxProfile,
    layout: &TcpLayout,
    active: &ActiveTcpModernLayout,
    direct_map_base: Option<u64>,
    tasks: &LinuxProcessResult,
) -> ActiveSocketTableCheck {
    let incomplete = |diagnostic: String| ActiveSocketTableCheck {
        status: "incomplete",
        count: None,
        socket_addresses: HashSet::new(),
        diagnostic,
    };
    let not_attempted = |diagnostic: String| ActiveSocketTableCheck {
        status: "not_attempted",
        count: None,
        socket_addresses: HashSet::new(),
        diagnostic,
    };
    let Some(table_symbol) = linux_symbol_address(profile, "tcp_hashinfo") else {
        return not_attempted("the exact profile does not expose tcp_hashinfo".into());
    };
    let Some(direct_map_base) = direct_map_base else {
        return incomplete("the kernel direct-map base is unavailable".into());
    };
    let Some(table_physical) =
        profile_symbol_physical(image, profile, tasks, table_symbol, direct_map_base)
    else {
        return incomplete("tcp_hashinfo symbol could not be mapped to captured memory".into());
    };
    let Some(table) = image
        .read_physical_range(table_physical, active.hashinfo_size)
        .ok()
    else {
        return incomplete("tcp_hashinfo structure is unreadable".into());
    };
    let (Some(ehash), Some(ehash_mask), Some(listen), Some(listen_mask)) = (
        read_pointer(&table, active.ehash_pointer, layout.pointer_width),
        read_u32(&table, active.ehash_mask),
        read_pointer(&table, active.listen_pointer, layout.pointer_width),
        read_u32(&table, active.listen_mask),
    ) else {
        return incomplete("tcp_hashinfo array pointers or masks are truncated".into());
    };
    let (Some(ehash_count), Some(listen_count)) = (
        (ehash_mask as usize).checked_add(1),
        (listen_mask as usize).checked_add(1),
    ) else {
        return incomplete("TCP table bucket count overflowed".into());
    };
    if ehash_count == 0
        || ehash_count > MAX_ACTIVE_TCP_BUCKETS
        || listen_count == 0
        || listen_count > MAX_ACTIVE_TCP_BUCKETS
        || !is_kernel_pointer(ehash, layout.pointer_width)
        || !is_kernel_pointer(listen, layout.pointer_width)
    {
        return incomplete(format!(
            "tcp_hashinfo has invalid table pointers or bucket counts (ehash=0x{ehash:x}/{ehash_count}, lhash2=0x{listen:x}/{listen_count})"
        ));
    }
    let mut visited_nodes = HashSet::new();
    let (established, established_count) = match walk_tcp_nulls_array(
        image,
        ehash,
        ehash_count,
        active.ehash_bucket_size,
        active.ehash_head,
        active,
        0,
        direct_map_base,
        layout.pointer_width,
        &mut visited_nodes,
    ) {
        Ok(result) => result,
        Err(error) => return incomplete(format!("TCP ehash traversal failed: {error}")),
    };
    const LISTENING_NULLS_BASE: u64 = 1 << 29;
    let (listeners, listener_count) = match walk_tcp_nulls_array(
        image,
        listen,
        listen_count,
        active.listen_bucket_size,
        active.listen_head,
        active,
        LISTENING_NULLS_BASE,
        direct_map_base,
        layout.pointer_width,
        &mut visited_nodes,
    ) {
        Ok(result) => result,
        Err(error) => return incomplete(format!("TCP listener-table traversal failed: {error}")),
    };
    if !established.is_disjoint(&listeners) {
        return incomplete(
            "TCP ehash and listener tables contain overlapping socket addresses".into(),
        );
    }
    let mut socket_addresses = established;
    socket_addresses.extend(listeners);
    ActiveSocketTableCheck {
        status: "complete",
        count: Some(socket_addresses.len()),
        socket_addresses,
        diagnostic: format!(
            "walked {ehash_count} TCP ehash buckets ({established_count} nodes) and {listen_count} listener buckets ({listener_count} nodes); validated bucket-specific nulls markers and reciprocal hlist links"
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_tcp_nulls_array(
    image: &MemoryImage,
    array: u64,
    bucket_count: usize,
    bucket_size: usize,
    head_offset: usize,
    layout: &ActiveTcpModernLayout,
    marker_base: u64,
    direct_map_base: u64,
    pointer_width: usize,
    visited_nodes: &mut HashSet<u64>,
) -> Result<(HashSet<u64>, usize), String> {
    let incomplete = |reason: String| Err(reason);
    let Some(array_physical) = array.checked_sub(direct_map_base) else {
        return incomplete("array is not in the inferred direct map".into());
    };
    let Some(array_size) = bucket_count.checked_mul(bucket_size) else {
        return incomplete("array byte length overflowed".into());
    };
    if image
        .read_physical_range(array_physical, array_size)
        .is_err()
    {
        return incomplete("array backing bytes are unreadable".into());
    }
    let mut sockets = HashSet::new();
    let mut entry_count = 0usize;
    for bucket in 0..bucket_count {
        let Some(head_address) = array.checked_add((bucket * bucket_size + head_offset) as u64)
        else {
            return incomplete("bucket head address overflowed".into());
        };
        let Some(head_physical) = head_address.checked_sub(direct_map_base) else {
            return incomplete(format!("bucket {bucket} head is not in the direct map"));
        };
        let Some(head) = image
            .read_physical_range(head_physical, layout.head_size)
            .ok()
        else {
            return incomplete(format!("bucket {bucket} head is unreadable"));
        };
        let Some(mut node) = read_pointer(&head, layout.head_first, pointer_width) else {
            return incomplete(format!("bucket {bucket} head is truncated"));
        };
        let marker_value = marker_base + bucket as u64;
        let expected_marker = (marker_value << 1) | 1;
        let Some(mut previous_pointer) = head_address.checked_add(layout.head_first as u64) else {
            return incomplete("bucket backlink address overflowed".into());
        };
        let mut chain_length = 0usize;
        loop {
            if node & 1 != 0 {
                if node != expected_marker {
                    return incomplete(format!(
                        "bucket {bucket} ended at nulls marker 0x{node:x}, expected 0x{expected_marker:x}"
                    ));
                }
                break;
            }
            if !is_kernel_pointer(node, pointer_width)
                || node % pointer_width as u64 != 0
                || !visited_nodes.insert(node)
                || visited_nodes.len() > MAX_CONNECTIONS
                || chain_length >= MAX_CONNECTIONS
            {
                return incomplete(format!(
                    "bucket {bucket} contains an invalid, duplicate, or over-limit node 0x{node:x}"
                ));
            }
            let Some(node_physical) = node.checked_sub(direct_map_base) else {
                return incomplete(format!("node 0x{node:x} is not in the direct map"));
            };
            let Some(node_bytes) = image
                .read_physical_range(node_physical, layout.node_size)
                .ok()
            else {
                return incomplete(format!("node 0x{node:x} is unreadable"));
            };
            let (Some(next), Some(pprev)) = (
                read_pointer(&node_bytes, layout.node_next, pointer_width),
                read_pointer(&node_bytes, layout.node_pprev, pointer_width),
            ) else {
                return incomplete(format!("node 0x{node:x} is truncated"));
            };
            if pprev != previous_pointer || next == 0 {
                return incomplete(format!(
                    "node 0x{node:x} has an invalid backlink or null next pointer"
                ));
            }
            let Some(socket) = node.checked_sub(layout.socket_node as u64) else {
                return incomplete(format!("node 0x{node:x} underflows its containing socket"));
            };
            sockets.insert(socket);
            previous_pointer = node
                .checked_add(layout.node_next as u64)
                .ok_or_else(|| "node backlink address overflowed".to_string())?;
            node = next;
            entry_count += 1;
            chain_length += 1;
        }
    }
    Ok((sockets, entry_count))
}

fn check_active_udp_table(
    image: &MemoryImage,
    profile: &LinuxProfile,
    layout: &TcpLayout,
    direct_map_base: Option<u64>,
    tasks: &LinuxProcessResult,
) -> ActiveSocketTableCheck {
    let incomplete = |diagnostic: String| ActiveSocketTableCheck {
        status: "incomplete",
        count: None,
        socket_addresses: HashSet::new(),
        diagnostic,
    };
    let not_attempted = |diagnostic: String| ActiveSocketTableCheck {
        status: "not_attempted",
        count: None,
        socket_addresses: HashSet::new(),
        diagnostic,
    };
    let Some(active) = layout.active_udp_table.as_ref() else {
        if linux_symbol_address(profile, "udp_hash").is_some() {
            return check_legacy_udp_hash_table(image, profile, layout, direct_map_base);
        }
        return not_attempted("the exact profile lacks udp_table or hlist layout fields".into());
    };
    let Some(table_symbol) = linux_symbol_address(profile, "udp_table") else {
        return not_attempted("the exact profile does not expose the udp_table symbol".into());
    };
    let Some(direct_map_base) = direct_map_base else {
        return incomplete("the kernel direct-map base is unavailable".into());
    };
    let Some(table_physical) =
        profile_symbol_physical(image, profile, tasks, table_symbol, direct_map_base)
    else {
        return incomplete("udp_table symbol could not be mapped to captured memory".into());
    };
    let Some(table) = image
        .read_physical_range(table_physical, active.table_size)
        .ok()
    else {
        return incomplete("udp_table structure is unreadable".into());
    };
    let (Some(hash), Some(hash2), Some(mask)) = (
        read_pointer(&table, active.table_hash, layout.pointer_width),
        read_pointer(&table, active.table_hash2, layout.pointer_width),
        read_u32(&table, active.table_mask),
    ) else {
        return incomplete("udp_table hash pointers or mask are truncated".into());
    };
    let Some(bucket_count) = (mask as usize).checked_add(1) else {
        return incomplete("UDP table bucket count overflowed".into());
    };
    if bucket_count == 0 || bucket_count > MAX_ACTIVE_UDP_BUCKETS {
        return not_attempted(format!(
            "UDP table bucket count {bucket_count} exceeds the supported bound"
        ));
    }
    let Some(hash2_expected) = hash.checked_add((bucket_count * active.slot_size) as u64) else {
        return incomplete("UDP hash2 address overflowed".into());
    };
    if !is_kernel_pointer(hash, layout.pointer_width)
        || hash2 != hash2_expected
        || active.socket_hash_node + active.node_size > layout.size
        || active.socket_portaddr_node + active.node_size > layout.size
    {
        return incomplete(format!(
            "udp_table pointers or socket node offsets are inconsistent (hash=0x{hash:x}, hash2=0x{hash2:x}, expected hash2=0x{hash2_expected:x})"
        ));
    }
    let mut visited_nodes = HashSet::new();
    let mut table_members = Vec::with_capacity(2);
    let mut entries = 0usize;
    for (table_name, array, node_offset) in [
        ("hash", hash, active.socket_hash_node),
        ("hash2", hash2, active.socket_portaddr_node),
    ] {
        let mut socket_addresses = HashSet::new();
        let Some(array_physical) = array.checked_sub(direct_map_base) else {
            return incomplete(format!("UDP {table_name} array is not in the direct map"));
        };
        let Some(array_len) = bucket_count.checked_mul(active.slot_size) else {
            return incomplete("UDP bucket array size overflowed".into());
        };
        if image
            .read_physical_range(array_physical, array_len)
            .is_err()
        {
            return incomplete(format!("UDP {table_name} buckets are unreadable"));
        }
        for bucket in 0..bucket_count {
            let Some(head_address) = array.checked_add((bucket * active.slot_size) as u64) else {
                return incomplete("UDP bucket address overflowed".into());
            };
            let Some(head_physical) = head_address.checked_sub(direct_map_base) else {
                return incomplete(format!("UDP {table_name} bucket is not in direct map"));
            };
            let Some(head) = image
                .read_physical_range(head_physical, active.head_size)
                .ok()
            else {
                return incomplete(format!("UDP {table_name} bucket {bucket} is unreadable"));
            };
            let Some(mut node) = read_pointer(&head, active.head_first, layout.pointer_width)
            else {
                return incomplete(format!("UDP {table_name} bucket head is truncated"));
            };
            let Some(mut previous_pointer) = head_address.checked_add(active.head_first as u64)
            else {
                return incomplete("UDP hlist backlink address overflowed".into());
            };
            let mut chain_length = 0usize;
            while node != 0 {
                if !is_kernel_pointer(node, layout.pointer_width)
                    || node % layout.pointer_width as u64 != 0
                    || !visited_nodes.insert((table_name, node))
                    || visited_nodes.len() > MAX_CONNECTIONS * 2
                    || chain_length >= MAX_CONNECTIONS
                {
                    return incomplete(format!(
                        "UDP {table_name} bucket {bucket} contains an invalid, duplicate, or over-limit node 0x{node:x}"
                    ));
                }
                let Some(node_physical) = node.checked_sub(direct_map_base) else {
                    return incomplete(format!("UDP node 0x{node:x} is not in the direct map"));
                };
                let Some(node_bytes) = image
                    .read_physical_range(node_physical, active.node_size)
                    .ok()
                else {
                    return incomplete(format!("UDP hlist node 0x{node:x} is unreadable"));
                };
                let (Some(next), Some(pprev)) = (
                    read_pointer(&node_bytes, active.node_next, layout.pointer_width),
                    read_pointer(&node_bytes, active.node_pprev, layout.pointer_width),
                ) else {
                    return incomplete(format!("UDP hlist node 0x{node:x} is truncated"));
                };
                if pprev != previous_pointer
                    || (next != 0 && !is_kernel_pointer(next, layout.pointer_width))
                {
                    return incomplete(format!(
                        "UDP hlist links are inconsistent at node 0x{node:x}"
                    ));
                }
                let Some(socket_address) = node.checked_sub(node_offset as u64) else {
                    return incomplete(format!("UDP node 0x{node:x} underflows its socket"));
                };
                socket_addresses.insert(socket_address);
                previous_pointer = node
                    .checked_add(active.node_next as u64)
                    .ok_or_else(|| "UDP hlist backlink address overflowed".to_string())
                    .unwrap_or(0);
                if previous_pointer == 0 {
                    return incomplete("UDP hlist backlink address overflowed".into());
                }
                node = next;
                entries += 1;
                chain_length += 1;
            }
        }
        table_members.push(socket_addresses);
    }
    let primary_members = &table_members[0];
    let secondary_members = &table_members[1];
    if primary_members != secondary_members {
        let overlap = primary_members.intersection(secondary_members).count();
        return incomplete(format!(
            "UDP primary and secondary tables disagree on socket membership (primary={}, secondary={}, overlap={overlap})",
            primary_members.len(),
            secondary_members.len()
        ));
    }
    let socket_addresses = table_members.pop().unwrap_or_default();
    ActiveSocketTableCheck {
        status: "complete",
        count: Some(socket_addresses.len()),
        socket_addresses,
        diagnostic: format!(
            "walked all {bucket_count} buckets in both udp_table hash arrays; validated {entries} nodes and reciprocal hlist links"
        ),
    }
}

fn check_legacy_udp_hash_table(
    image: &MemoryImage,
    profile: &LinuxProfile,
    layout: &TcpLayout,
    direct_map_base: Option<u64>,
) -> ActiveSocketTableCheck {
    let incomplete = |diagnostic: String| ActiveSocketTableCheck {
        status: "incomplete",
        count: None,
        socket_addresses: HashSet::new(),
        diagnostic,
    };
    let not_attempted = |diagnostic: String| ActiveSocketTableCheck {
        status: "not_attempted",
        count: None,
        socket_addresses: HashSet::new(),
        diagnostic,
    };
    let Some(table_address) = linux_symbol_address(profile, "udp_hash") else {
        return not_attempted("the exact profile does not expose udp_hash".into());
    };
    let Some(direct_map_base) = direct_map_base else {
        return incomplete(
            "the kernel direct-map base is unavailable for udp_hash translation".into(),
        );
    };
    let Some(active) = layout.active_tables.as_ref() else {
        return not_attempted("the exact profile lacks the shared UDP hlist fields".into());
    };
    let Some(bucket_count) = profile.system_map.as_deref().and_then(|map| {
        system_map_array_length(map, "udp_hash", "udp_memory_allocated", active.head_size)
    }) else {
        return not_attempted(
            "UDP hash extent is unknown because adjacent exact System.map symbols are unavailable"
                .into(),
        );
    };
    if bucket_count == 0 || bucket_count > MAX_ACTIVE_UDP_BUCKETS {
        return not_attempted(format!(
            "inferred UDP hash bucket count {bucket_count} is outside the supported bound"
        ));
    }
    let mut socket_addresses = HashSet::new();
    let mut visited = HashSet::new();
    let mut entries = 0usize;
    for bucket in 0..bucket_count {
        let Some(head_address) = table_address.checked_add((bucket * active.head_size) as u64)
        else {
            return incomplete("UDP bucket address overflowed".into());
        };
        let Some(head) = read_tcp_virtual(image, head_address, active.head_size, direct_map_base)
        else {
            return incomplete(format!("UDP bucket {bucket} is unreadable"));
        };
        let Some(mut node) = read_pointer(&head, active.head_first, layout.pointer_width) else {
            return incomplete(format!("UDP bucket {bucket} head is truncated"));
        };
        let Some(mut previous_pointer) = head_address.checked_add(active.head_first as u64) else {
            return incomplete("UDP hlist backlink address overflowed".into());
        };
        while node != 0 {
            if !is_kernel_pointer(node, layout.pointer_width)
                || node % layout.pointer_width as u64 != 0
                || !visited.insert(node)
                || visited.len() > MAX_CONNECTIONS
            {
                return incomplete(format!(
                    "UDP bucket {bucket} contains an invalid, duplicate, or over-limit node 0x{node:x}"
                ));
            }
            let Some(bytes) = read_tcp_virtual(image, node, active.node_size, direct_map_base)
            else {
                return incomplete(format!("UDP hlist node 0x{node:x} is unreadable"));
            };
            let (Some(next), Some(pprev)) = (
                read_pointer(&bytes, active.node_next, layout.pointer_width),
                read_pointer(&bytes, active.node_pprev, layout.pointer_width),
            ) else {
                return incomplete(format!("UDP hlist node 0x{node:x} is truncated"));
            };
            if pprev != previous_pointer
                || (next != 0 && !is_kernel_pointer(next, layout.pointer_width))
            {
                return incomplete(format!(
                    "UDP hlist links are inconsistent at node 0x{node:x}"
                ));
            }
            let Some(socket) = node.checked_sub(active.socket_node as u64) else {
                return incomplete(format!("UDP node 0x{node:x} underflows its socket"));
            };
            socket_addresses.insert(socket);
            let Some(backlink) = node.checked_add(active.node_next as u64) else {
                return incomplete("UDP hlist backlink address overflowed".into());
            };
            previous_pointer = backlink;
            node = next;
            entries += 1;
        }
    }
    ActiveSocketTableCheck {
        status: "complete",
        count: Some(entries),
        socket_addresses,
        diagnostic: format!(
            "walked all {bucket_count} UDP hash buckets inferred from adjacent exact System.map symbols; validated {entries} nodes and reciprocal hlist links"
        ),
    }
}

fn profile_symbol_physical(
    image: &MemoryImage,
    profile: &LinuxProfile,
    tasks: &LinuxProcessResult,
    symbol: u64,
    direct_map_base: u64,
) -> Option<u64> {
    if let Some(physical) = symbol.checked_sub(direct_map_base)
        && image.read_physical_range(physical, 8).is_ok()
    {
        return Some(physical);
    }
    let init_symbol = linux_symbol_address(profile, "init_task")?;
    let root = tasks.tasks.iter().find(|task| {
        task.pid == 0
            && task.tgid == 0
            && task.comm == "swapper/0"
            && task.physical_address.is_some()
            && linux_symbol_runtime_matches(init_symbol, task.real_parent_pointer)
    })?;
    let root_physical = root.physical_address?;
    let relocated = if symbol >= init_symbol {
        root_physical.checked_add(symbol - init_symbol)?
    } else {
        root_physical.checked_sub(init_symbol - symbol)?
    };
    image.read_physical_range(relocated, 8).ok()?;
    Some(relocated)
}

fn system_map_array_length(
    system_map: &str,
    array_symbol: &str,
    following_symbol: &str,
    element_size: usize,
) -> Option<usize> {
    if element_size == 0 {
        return None;
    }
    let symbols = system_map
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let address = u64::from_str_radix(fields.next()?, 16).ok()?;
            let _kind = fields.next()?;
            let name = fields.next()?;
            Some((address, name))
        })
        .collect::<Vec<_>>();
    let start = symbols
        .iter()
        .find_map(|(address, name)| (*name == array_symbol).then_some(*address))?;
    let end = symbols
        .iter()
        .find_map(|(address, name)| (*name == following_symbol).then_some(*address))?;
    let (next_address, next_name) = symbols
        .iter()
        .filter(|(address, _)| *address > start)
        .min_by_key(|(address, _)| *address)?;
    if *next_name != following_symbol || *next_address != end {
        return None;
    }
    let byte_length = end.checked_sub(start)?;
    let element_size = u64::try_from(element_size).ok()?;
    if byte_length == 0 || byte_length % element_size != 0 {
        return None;
    }
    usize::try_from(byte_length / element_size).ok()
}

fn blocked_network_result(
    release: Option<String>,
    source: Option<String>,
    max_results: usize,
    reason: &'static str,
) -> LinuxNetworkResult {
    LinuxNetworkResult {
        extractor: "linux_network",
        status: "blocked",
        kernel_release: release,
        profile_source: source,
        ipv6_supported: false,
        tcp_active_list_status: "not_attempted",
        tcp_active_list_count: None,
        udp_active_list_status: "not_attempted",
        udp_active_list_count: None,
        tcp_sockets: Vec::new(),
        udp_sockets: Vec::new(),
        ip_sockets: Vec::new(),
        result_limit: max_results,
        truncated: false,
        tcp_truncated: false,
        udp_truncated: false,
        ip_truncated: false,
        completed_checks: vec![reason.into()],
        limitations: vec![
            "This extractor covers profile-described IPv4/IPv6 TCP, UDP, and raw-IP inet_sock records only.",
        ],
    }
}

fn parse_tcp_layout(dwarf: &str, isf: Option<&serde_json::Value>) -> Option<TcpLayout> {
    let get_offset = |structure: &str, member: &str| {
        isf.and_then(|value| isf_member_offset(value, structure, member))
            .or_else(|| dwarf_member_offset(dwarf, structure, member))
    };
    let get_size = |structure: &str| {
        isf.and_then(|value| isf_structure_size(value, structure))
            .or_else(|| dwarf_structure_size(dwarf, structure))
    };
    let pointer_width = isf.and_then(isf_pointer_width).or_else(|| {
        let id = dwarf_member_type(dwarf, "sock_common", "skc_prot")?;
        dwarf_type_size(&dwarf.lines().collect::<Vec<_>>(), id, 0)
    })?;
    let inet_sk = get_offset("inet_sock", "sk")?;
    let sock_common = inet_sk.checked_add(get_offset("sock", "__sk_common")?)?;
    let ref_count_member = get_offset("sock_common", "skc_refcnt")?;
    let ref_count_counter = isf
        .and_then(|value| isf_member_offset(value, "atomic_t", "counter"))
        .or_else(|| dwarf_member_offset(dwarf, "atomic_t", "counter"))
        .unwrap_or(0);
    let remote_address = get_offset("inet_sock", "daddr")
        .or_else(|| sock_common.checked_add(get_offset("sock_common", "skc_daddr")?))?;
    let local_address = get_offset("inet_sock", "rcv_saddr")
        .or_else(|| sock_common.checked_add(get_offset("sock_common", "skc_rcv_saddr")?))?;
    let remote_port = get_offset("inet_sock", "dport")
        .or_else(|| sock_common.checked_add(get_offset("sock_common", "skc_dport")?))?;
    let local_port = get_offset("inet_sock", "num")
        .or_else(|| sock_common.checked_add(get_offset("sock_common", "skc_num")?))?;
    let local_port_network =
        get_offset("inet_sock", "sport").or_else(|| get_offset("inet_sock", "inet_sport"))?;
    let mut layout = TcpLayout {
        size: get_size("inet_sock")?,
        alignment: isf.map(|_| pointer_width).unwrap_or_else(|| {
            dwarf_structure_alignment(dwarf, "inet_sock").unwrap_or(pointer_width)
        }),
        pointer_width,
        socket_sk_offset: inet_sk,
        family: sock_common.checked_add(get_offset("sock_common", "skc_family")?)?,
        state: sock_common.checked_add(get_offset("sock_common", "skc_state")?)?,
        refcount: sock_common
            .checked_add(ref_count_member)?
            .checked_add(ref_count_counter)?,
        protocol: inet_sk.checked_add(get_offset("sock", "sk_protocol")?)?,
        socket_type: inet_sk.checked_add(get_offset("sock", "sk_type")?)?,
        protocol_pointer: sock_common.checked_add(get_offset("sock_common", "skc_prot")?)?,
        remote_address,
        local_address,
        remote_address_v6: get_offset("sock_common", "skc_v6_daddr")
            .and_then(|offset| sock_common.checked_add(offset)),
        local_address_v6: get_offset("sock_common", "skc_v6_rcv_saddr")
            .and_then(|offset| sock_common.checked_add(offset)),
        remote_port,
        local_port,
        local_port_network,
        active_tables: parse_active_tcp_layout(dwarf, isf, pointer_width, inet_sk),
        active_modern_tables: parse_active_tcp_modern_layout(dwarf, isf, pointer_width, inet_sk),
        active_udp_table: parse_active_udp_layout(dwarf, isf, pointer_width, inet_sk),
    };
    if !matches!(layout.pointer_width, 4 | 8)
        || layout.size < 64
        || layout.size > 1024 * 1024
        || layout.alignment == 0
        || !layout.alignment.is_power_of_two()
        || [
            layout.family,
            layout.state,
            layout.refcount,
            layout.protocol,
            layout.socket_type,
            layout.protocol_pointer,
            layout.remote_address,
            layout.local_address,
            layout.remote_port,
            layout.local_port,
            layout.local_port_network,
        ]
        .into_iter()
        .any(|offset| offset >= layout.size)
    {
        return None;
    }
    layout.remote_address_v6 = layout
        .remote_address_v6
        .filter(|offset| offset.checked_add(16).is_some_and(|end| end <= layout.size));
    layout.local_address_v6 = layout
        .local_address_v6
        .filter(|offset| offset.checked_add(16).is_some_and(|end| end <= layout.size));
    Some(layout)
}

fn parse_active_tcp_layout(
    dwarf: &str,
    isf: Option<&serde_json::Value>,
    pointer_width: usize,
    inet_sk: usize,
) -> Option<ActiveTcpLayout> {
    let offset = |structure: &str, member: &str| {
        isf.and_then(|value| isf_member_offset(value, structure, member))
            .or_else(|| dwarf_member_offset(dwarf, structure, member))
    };
    let size = |structure: &str| {
        isf.and_then(|value| isf_structure_size(value, structure))
            .or_else(|| dwarf_structure_size(dwarf, structure))
    };
    let listening_count = isf
        .and_then(|value| {
            value
                .pointer("/user_types/inet_hashinfo/fields/listening_hash/type/count")
                .and_then(serde_json::Value::as_u64)
                .and_then(|count| usize::try_from(count).ok())
        })
        .or_else(|| dwarf_member_array_length(dwarf, "inet_hashinfo", "listening_hash"))?;
    let sock_common = offset("sock", "__sk_common").unwrap_or(0);
    let layout = ActiveTcpLayout {
        inet_hashinfo_size: size("inet_hashinfo")?,
        ehash_pointer: offset("inet_hashinfo", "ehash")?,
        ehash_count: offset("inet_hashinfo", "ehash_size")?,
        listening_hash: offset("inet_hashinfo", "listening_hash")?,
        listening_count,
        bucket_size: size("inet_ehash_bucket")?,
        bucket_chain: offset("inet_ehash_bucket", "chain")?,
        bucket_twchain: offset("inet_ehash_bucket", "twchain")?,
        head_size: size("hlist_head")?,
        head_first: offset("hlist_head", "first")?,
        node_size: size("hlist_node")?,
        node_next: offset("hlist_node", "next")?,
        node_pprev: offset("hlist_node", "pprev")?,
        socket_node: inet_sk
            .checked_add(sock_common)?
            .checked_add(offset("sock_common", "skc_node")?)?,
    };
    if !matches!(pointer_width, 4 | 8)
        || layout.inet_hashinfo_size == 0
        || layout.bucket_size == 0
        || layout.head_size == 0
        || layout.node_size == 0
        || layout.listening_count == 0
        || layout.listening_count > 4096
        || layout.ehash_pointer + pointer_width > layout.inet_hashinfo_size
        || layout.ehash_count + 4 > layout.inet_hashinfo_size
        || layout
            .listening_hash
            .checked_add(layout.listening_count.checked_mul(layout.head_size)?)
            .is_none_or(|end| end > layout.inet_hashinfo_size)
    {
        return None;
    }
    Some(layout)
}

fn parse_active_udp_layout(
    dwarf: &str,
    isf: Option<&serde_json::Value>,
    pointer_width: usize,
    inet_sk: usize,
) -> Option<ActiveUdpLayout> {
    let offset = |structure: &str, member: &str| {
        isf.and_then(|value| isf_member_offset(value, structure, member))
            .or_else(|| dwarf_member_offset(dwarf, structure, member))
    };
    let size = |structure: &str| {
        isf.and_then(|value| isf_structure_size(value, structure))
            .or_else(|| dwarf_structure_size(dwarf, structure))
    };
    let common = offset("sock", "__sk_common").unwrap_or(0);
    let layout = ActiveUdpLayout {
        table_size: size("udp_table")?,
        table_hash: offset("udp_table", "hash")?,
        table_hash2: offset("udp_table", "hash2")?,
        table_mask: offset("udp_table", "mask")?,
        slot_size: size("udp_hslot")?,
        head_size: size("hlist_head")?,
        head_first: offset("hlist_head", "first")?,
        node_size: size("hlist_node")?,
        node_next: offset("hlist_node", "next")?,
        node_pprev: offset("hlist_node", "pprev")?,
        socket_hash_node: inet_sk
            .checked_add(common)?
            .checked_add(offset("sock_common", "skc_node")?)?,
        socket_portaddr_node: inet_sk
            .checked_add(common)?
            .checked_add(offset("sock_common", "skc_portaddr_node")?)?,
    };
    if !matches!(pointer_width, 4 | 8)
        || layout.table_size == 0
        || layout.slot_size == 0
        || layout.head_size != pointer_width
        || layout.node_size == 0
        || layout.head_first + pointer_width > layout.head_size
        || layout.node_next + pointer_width > layout.node_size
        || layout.node_pprev + pointer_width > layout.node_size
        || layout.table_hash + pointer_width > layout.table_size
        || layout.table_hash2 + pointer_width > layout.table_size
        || layout.table_mask + 4 > layout.table_size
        || layout.slot_size < layout.head_size
    {
        return None;
    }
    Some(layout)
}

fn parse_active_tcp_modern_layout(
    dwarf: &str,
    isf: Option<&serde_json::Value>,
    pointer_width: usize,
    inet_sk: usize,
) -> Option<ActiveTcpModernLayout> {
    let offset = |structure: &str, member: &str| {
        isf.and_then(|value| isf_member_offset(value, structure, member))
            .or_else(|| dwarf_member_offset(dwarf, structure, member))
    };
    let size = |structure: &str| {
        isf.and_then(|value| isf_structure_size(value, structure))
            .or_else(|| dwarf_structure_size(dwarf, structure))
    };
    let common = offset("sock", "__sk_common").unwrap_or(0);
    let layout = ActiveTcpModernLayout {
        hashinfo_size: size("inet_hashinfo")?,
        ehash_pointer: offset("inet_hashinfo", "ehash")?,
        ehash_mask: offset("inet_hashinfo", "ehash_mask")?,
        listen_pointer: offset("inet_hashinfo", "lhash2")?,
        listen_mask: offset("inet_hashinfo", "lhash2_mask")?,
        ehash_bucket_size: size("inet_ehash_bucket")?,
        ehash_head: offset("inet_ehash_bucket", "chain")?,
        listen_bucket_size: size("inet_listen_hashbucket")?,
        listen_head: offset("inet_listen_hashbucket", "nulls_head")?,
        head_size: size("hlist_nulls_head")?,
        head_first: offset("hlist_nulls_head", "first")?,
        node_size: size("hlist_nulls_node")?,
        node_next: offset("hlist_nulls_node", "next")?,
        node_pprev: offset("hlist_nulls_node", "pprev")?,
        socket_node: inet_sk
            .checked_add(common)?
            .checked_add(offset("sock_common", "skc_nulls_node")?)?,
    };
    if !matches!(pointer_width, 4 | 8)
        || layout.hashinfo_size == 0
        || layout.ehash_bucket_size == 0
        || layout.listen_bucket_size == 0
        || layout.head_size != pointer_width
        || layout.node_size < pointer_width * 2
        || layout.ehash_pointer + pointer_width > layout.hashinfo_size
        || layout.ehash_mask + 4 > layout.hashinfo_size
        || layout.listen_pointer + pointer_width > layout.hashinfo_size
        || layout.listen_mask + 4 > layout.hashinfo_size
        || layout.ehash_head + layout.head_size > layout.ehash_bucket_size
        || layout.listen_head + layout.head_size > layout.listen_bucket_size
        || layout.head_first + pointer_width > layout.head_size
        || layout.node_next + pointer_width > layout.node_size
        || layout.node_pprev + pointer_width > layout.node_size
        || layout.socket_node + layout.node_size > size("inet_sock")?
    {
        return None;
    }
    Some(layout)
}

fn dwarf_member_array_length(dwarf: &str, structure: &str, member: &str) -> Option<usize> {
    let type_id = dwarf_member_type(dwarf, structure, member)?;
    let wanted = format!("0x{type_id:x}");
    let lines = dwarf.lines().collect::<Vec<_>>();
    let start = lines.iter().position(|line| {
        line.starts_with("<1><")
            && line.contains("DW_TAG_array_type")
            && crate::linux_processes::die_identifier(line) == Some(wanted.as_str())
    })?;
    for line in &lines[start + 1..] {
        if line.starts_with("<1>") {
            break;
        }
        if let Some(upper_bound) = attribute_usize(line, "DW_AT_upper_bound") {
            return upper_bound.checked_add(1);
        }
    }
    None
}

enum NetworkCandidate {
    Tcp(LinuxTcpSocket),
    Udp(LinuxUdpSocket),
    Ip(LinuxIpSocket),
}

fn parse_network_candidate(
    bytes: &[u8],
    base: usize,
    file_offset: u64,
    physical_address: Option<u64>,
    layout: &TcpLayout,
) -> Option<NetworkCandidate> {
    let family = read_u16(bytes, base.checked_add(layout.family)?)?;
    let state = *bytes.get(base.checked_add(layout.state)?)?;
    let protocol = *bytes.get(base.checked_add(layout.protocol)?)?;
    let socket_type = read_u16(bytes, base.checked_add(layout.socket_type)?)?;
    let refcount = read_u32(bytes, base.checked_add(layout.refcount)?)?;
    let protocol_pointer = read_pointer(
        bytes,
        base.checked_add(layout.protocol_pointer)?,
        layout.pointer_width,
    )?;
    if !matches!(family, 2 | 10)
        || refcount == 0
        || refcount > 100_000
        || !is_kernel_pointer(protocol_pointer, layout.pointer_width)
    {
        return None;
    }
    let (remote_address, local_address) = match family {
        2 => (
            read_ipv4(bytes, base.checked_add(layout.remote_address)?)?,
            read_ipv4(bytes, base.checked_add(layout.local_address)?)?,
        ),
        10 => (
            read_ipv6(bytes, base.checked_add(layout.remote_address_v6?)?)?,
            read_ipv6(bytes, base.checked_add(layout.local_address_v6?)?)?,
        ),
        _ => return None,
    };
    let remote_port = read_be_u16(bytes, base.checked_add(layout.remote_port)?)?;
    let local_port_host = read_u16(bytes, base.checked_add(layout.local_port)?)?;
    let local_port = if local_port_host != 0 {
        local_port_host
    } else {
        read_be_u16(bytes, base.checked_add(layout.local_port_network)?)?
    };
    match protocol {
        6 if socket_type == 1
            && local_port != 0
            && (1..=12).contains(&state)
            && (state == 10 || remote_port != 0) =>
        {
            Some(NetworkCandidate::Tcp(LinuxTcpSocket {
                file_offset,
                physical_address,
                local_address,
                local_port,
                remote_address,
                remote_port,
                state: tcp_state_name(state),
                validation: "structure_validated",
                owners: Vec::new(),
                owner_status: "unknown",
                active_list_member: None,
            }))
        }
        17 if socket_type == 2
            && local_port != 0
            && state <= 12
            && ((remote_port == 0) == address_is_unspecified(&remote_address)) =>
        {
            let state = if remote_port == 0 {
                "BOUND"
            } else {
                "CONNECTED"
            };
            Some(NetworkCandidate::Udp(LinuxUdpSocket {
                file_offset,
                physical_address,
                local_address,
                local_port,
                remote_address,
                remote_port,
                state: state.into(),
                validation: "structure_validated",
                owners: Vec::new(),
                owner_status: "unknown",
                active_list_member: None,
            }))
        }
        protocol_number if !matches!(protocol_number, 6 | 17) && matches!(socket_type, 2 | 3) => {
            Some(NetworkCandidate::Ip(LinuxIpSocket {
                file_offset,
                physical_address,
                protocol_number,
                socket_type,
                local_address,
                remote_address,
                local_port,
                remote_port,
                validation: "structure_validated",
                owners: Vec::new(),
                owner_status: "unknown",
            }))
        }
        _ => None,
    }
}

fn tcp_state_name(state: u8) -> String {
    match state {
        1 => "ESTABLISHED",
        2 => "SYN_SENT",
        3 => "SYN_RECV",
        4 => "FIN_WAIT1",
        5 => "FIN_WAIT2",
        6 => "TIME_WAIT",
        7 => "CLOSE",
        8 => "CLOSE_WAIT",
        9 => "LAST_ACK",
        10 => "LISTEN",
        11 => "CLOSING",
        12 => "NEW_SYN_RECV",
        _ => "UNKNOWN",
    }
    .into()
}

pub(crate) fn isf_member_offset(
    isf: &serde_json::Value,
    structure: &str,
    member: &str,
) -> Option<usize> {
    isf_member_offset_recursive(isf, structure, member, 0)
}

fn isf_member_offset_recursive(
    isf: &serde_json::Value,
    structure: &str,
    member: &str,
    depth: usize,
) -> Option<usize> {
    if depth > 8 {
        return None;
    }
    let fields = isf
        .pointer(&format!("/user_types/{structure}/fields"))?
        .as_object()?;
    for (field_name, field) in fields {
        let Some(offset) = field
            .get("offset")
            .and_then(serde_json::Value::as_u64)
            .and_then(|value| usize::try_from(value).ok())
        else {
            continue;
        };
        if field_name == member {
            return Some(offset);
        }
        let Some(field_type) = field.get("type") else {
            continue;
        };
        if matches!(
            field_type.get("kind").and_then(serde_json::Value::as_str),
            Some("struct" | "union")
        ) {
            let Some(nested_name) = field_type.get("name").and_then(serde_json::Value::as_str)
            else {
                continue;
            };
            if let Some(nested_offset) =
                isf_member_offset_recursive(isf, nested_name, member, depth + 1)
            {
                return offset.checked_add(nested_offset);
            }
        }
    }
    None
}

pub(crate) fn isf_structure_size(isf: &serde_json::Value, structure: &str) -> Option<usize> {
    usize::try_from(
        isf.pointer(&format!("/user_types/{structure}/size"))?
            .as_u64()?,
    )
    .ok()
}

pub(crate) fn isf_pointer_width(isf: &serde_json::Value) -> Option<usize> {
    usize::try_from(isf.pointer("/base_types/pointer/size")?.as_u64()?).ok()
}

pub(crate) fn dwarf_member_offset(dwarf: &str, structure: &str, member: &str) -> Option<usize> {
    let lines = dwarf.lines().collect::<Vec<_>>();
    let type_id = lines.iter().find_map(|line| {
        (line.starts_with("<1>")
            && line.contains("DW_TAG_structure_type")
            && attribute_text(line, "DW_AT_name") == Some(structure))
        .then(|| crate::linux_processes::die_identifier(line))
        .flatten()
        .and_then(|id| usize::from_str_radix(id.strip_prefix("0x")?, 16).ok())
    })?;
    dwarf_member_offset_in_type(&lines, type_id, member, 0)
}

fn dwarf_member_offset_in_type(
    lines: &[&str],
    type_id: usize,
    member: &str,
    depth: usize,
) -> Option<usize> {
    if depth > 8 {
        return None;
    }
    let wanted = format!("0x{type_id:x}");
    let start = lines.iter().position(|line| {
        line.starts_with("<1><")
            && crate::linux_processes::die_identifier(line) == Some(wanted.as_str())
    })?;
    let die = lines[start];
    if die.contains("DW_TAG_typedef") {
        return type_reference(die, "DW_AT_type")
            .and_then(|next| dwarf_member_offset_in_type(lines, next, member, depth + 1));
    }
    if !die.contains("DW_TAG_structure_type") && !die.contains("DW_TAG_union_type") {
        return None;
    }
    for line in &lines[start + 1..] {
        if line.starts_with("<1>") {
            break;
        }
        if !line.contains("DW_TAG_member") {
            continue;
        }
        let offset = attribute_usize(line, "DW_AT_data_member_location").unwrap_or(0);
        if attribute_text(line, "DW_AT_name") == Some(member) {
            return Some(offset);
        }
        if let Some(nested_type) = type_reference(line, "DW_AT_type")
            && let Some(nested_offset) =
                dwarf_member_offset_in_type(lines, nested_type, member, depth + 1)
        {
            return offset.checked_add(nested_offset);
        }
    }
    None
}

pub(crate) fn dwarf_member_type(dwarf: &str, structure: &str, member: &str) -> Option<usize> {
    let mut in_structure = false;
    for line in dwarf.lines() {
        if line.starts_with("<1>") && line.contains("DW_TAG_structure_type") {
            in_structure = attribute_text(line, "DW_AT_name") == Some(structure);
            continue;
        }
        if in_structure && line.starts_with("<1>") {
            in_structure = false;
        }
        if in_structure
            && line.contains("DW_TAG_member")
            && attribute_text(line, "DW_AT_name") == Some(member)
        {
            return type_reference(line, "DW_AT_type");
        }
    }
    None
}

pub(crate) fn dwarf_structure_size(dwarf: &str, structure: &str) -> Option<usize> {
    dwarf.lines().find_map(|line| {
        (line.starts_with("<1>")
            && line.contains("DW_TAG_structure_type")
            && attribute_text(line, "DW_AT_name") == Some(structure))
        .then(|| attribute_usize(line, "DW_AT_byte_size"))
        .flatten()
    })
}

pub(crate) fn dwarf_structure_alignment(dwarf: &str, structure: &str) -> Option<usize> {
    dwarf.lines().find_map(|line| {
        (line.starts_with("<1>")
            && line.contains("DW_TAG_structure_type")
            && attribute_text(line, "DW_AT_name") == Some(structure))
        .then(|| attribute_usize(line, "DW_AT_alignment"))
        .flatten()
    })
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn read_be_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes(
        bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn read_pointer(bytes: &[u8], offset: usize, width: usize) -> Option<u64> {
    match width {
        4 => Some(read_u32(bytes, offset)? as u64),
        8 => Some(u64::from_le_bytes(
            bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?,
        )),
        _ => None,
    }
}

fn read_ipv4(bytes: &[u8], offset: usize) -> Option<String> {
    let octets: [u8; 4] = bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?;
    Some(std::net::Ipv4Addr::from(octets).to_string())
}

fn read_ipv6(bytes: &[u8], offset: usize) -> Option<String> {
    let octets: [u8; 16] = bytes
        .get(offset..offset.checked_add(16)?)?
        .try_into()
        .ok()?;
    Some(std::net::Ipv6Addr::from(octets).to_string())
}

fn address_is_unspecified(address: &str) -> bool {
    address == "0.0.0.0" || address == "::"
}

#[cfg(test)]
mod tests {
    use super::*;

    const DWARF: &str = "\
<1><0x10><DW_TAG_structure_type> DW_AT_name<inet_sock> DW_AT_byte_size<512> DW_AT_alignment<4>
<2><0x11><DW_TAG_member> DW_AT_name<sk> DW_AT_type<<0x20>> DW_AT_data_member_location<0>
<2><0x12><DW_TAG_member> DW_AT_name<daddr> DW_AT_data_member_location<380>
<2><0x13><DW_TAG_member> DW_AT_name<rcv_saddr> DW_AT_data_member_location<384>
<2><0x14><DW_TAG_member> DW_AT_name<dport> DW_AT_data_member_location<388>
<2><0x15><DW_TAG_member> DW_AT_name<num> DW_AT_data_member_location<390>
<2><0x16><DW_TAG_member> DW_AT_name<sport> DW_AT_data_member_location<404>
<1><0x20><DW_TAG_structure_type> DW_AT_name<sock> DW_AT_byte_size<376>
<2><0x21><DW_TAG_member> DW_AT_name<__sk_common> DW_AT_type<<0x30>> DW_AT_data_member_location<0>
<2><0x22><DW_TAG_member> DW_AT_name<sk_protocol> DW_AT_data_member_location<37>
<2><0x23><DW_TAG_member> DW_AT_name<sk_type> DW_AT_data_member_location<38>
<1><0x30><DW_TAG_structure_type> DW_AT_name<sock_common> DW_AT_byte_size<88>
<2><0x31><DW_TAG_member> DW_AT_name<skc_family> DW_AT_data_member_location<0>
<2><0x32><DW_TAG_member> DW_AT_name<skc_state> DW_AT_data_member_location<2>
<2><0x33><DW_TAG_member> DW_AT_name<skc_refcnt> DW_AT_data_member_location<24>
<2><0x34><DW_TAG_member> DW_AT_name<skc_prot> DW_AT_type<<0x40>> DW_AT_data_member_location<32>
<2><0x35><DW_TAG_member> DW_AT_name<skc_v6_daddr> DW_AT_data_member_location<56>
<2><0x36><DW_TAG_member> DW_AT_name<skc_v6_rcv_saddr> DW_AT_data_member_location<72>
<1><0x40><DW_TAG_pointer_type> DW_AT_byte_size<4>
<1><0x50><DW_TAG_structure_type> DW_AT_name<atomic_t> DW_AT_byte_size<4>
<2><0x51><DW_TAG_member> DW_AT_name<counter> DW_AT_data_member_location<0>
";

    #[test]
    fn parses_and_extracts_legacy_ipv4_tcp_socket() {
        let layout = parse_tcp_layout(DWARF, None).unwrap();
        assert_eq!(layout.pointer_width, 4);
        assert_eq!(layout.family, 0);
        assert_eq!(layout.state, 2);
        let mut bytes = vec![0; layout.size];
        bytes[0..2].copy_from_slice(&2u16.to_le_bytes());
        bytes[2] = 1;
        bytes[24..28].copy_from_slice(&1u32.to_le_bytes());
        bytes[32..36].copy_from_slice(&0xc036_52a0u32.to_le_bytes());
        bytes[37] = 6;
        bytes[38..40].copy_from_slice(&1u16.to_le_bytes());
        bytes[380..384].copy_from_slice(&[192, 168, 56, 1]);
        bytes[384..388].copy_from_slice(&[192, 168, 56, 102]);
        bytes[388..390].copy_from_slice(&4444u16.to_be_bytes());
        bytes[390..392].copy_from_slice(&43327u16.to_le_bytes());
        bytes[404..406].copy_from_slice(&43327u16.to_be_bytes());
        let NetworkCandidate::Tcp(socket) =
            parse_network_candidate(&bytes, 0, 0x1000, Some(0x2000), &layout).unwrap()
        else {
            panic!("expected TCP candidate")
        };
        assert_eq!(socket.local_address, "192.168.56.102");
        assert_eq!(socket.local_port, 43327);
        assert_eq!(socket.remote_address, "192.168.56.1");
        assert_eq!(socket.remote_port, 4444);
        assert_eq!(socket.state, "ESTABLISHED");
    }

    #[test]
    fn parses_bound_and_connected_ipv4_udp_sockets() {
        let layout = parse_tcp_layout(DWARF, None).unwrap();
        let mut bytes = vec![0; layout.size];
        bytes[0..2].copy_from_slice(&2u16.to_le_bytes());
        bytes[2] = 7;
        bytes[24..28].copy_from_slice(&1u32.to_le_bytes());
        bytes[32..36].copy_from_slice(&0xc036_52a0u32.to_le_bytes());
        bytes[37] = 17;
        bytes[38..40].copy_from_slice(&2u16.to_le_bytes());
        bytes[380..384].copy_from_slice(&[0, 0, 0, 0]);
        bytes[384..388].copy_from_slice(&[192, 168, 56, 102]);
        bytes[390..392].copy_from_slice(&5353u16.to_le_bytes());
        bytes[404..406].copy_from_slice(&5353u16.to_be_bytes());
        let NetworkCandidate::Udp(bound) =
            parse_network_candidate(&bytes, 0, 0x1000, Some(0x2000), &layout).unwrap()
        else {
            panic!("expected UDP candidate")
        };
        assert_eq!(bound.local_address, "192.168.56.102");
        assert_eq!(bound.local_port, 5353);
        assert_eq!(bound.state, "BOUND");

        bytes[380..384].copy_from_slice(&[8, 8, 8, 8]);
        bytes[388..390].copy_from_slice(&53u16.to_be_bytes());
        let NetworkCandidate::Udp(connected) =
            parse_network_candidate(&bytes, 0, 0x1000, Some(0x2000), &layout).unwrap()
        else {
            panic!("expected connected UDP candidate")
        };
        assert_eq!(connected.remote_address, "8.8.8.8");
        assert_eq!(connected.remote_port, 53);
        assert_eq!(connected.state, "CONNECTED");
    }

    #[test]
    fn parses_ipv6_tcp_and_udp_sockets_from_sock_common_addresses() {
        let layout = parse_tcp_layout(DWARF, None).unwrap();
        assert_eq!(layout.remote_address_v6, Some(56));
        assert_eq!(layout.local_address_v6, Some(72));
        let mut bytes = vec![0; layout.size];
        bytes[0..2].copy_from_slice(&10u16.to_le_bytes());
        bytes[2] = 1;
        bytes[24..28].copy_from_slice(&1u32.to_le_bytes());
        bytes[32..36].copy_from_slice(&0xc036_52a0u32.to_le_bytes());
        bytes[37] = 6;
        bytes[38..40].copy_from_slice(&1u16.to_le_bytes());
        bytes[56..72].copy_from_slice(
            &"2001:db8::1"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        bytes[72..88].copy_from_slice(
            &"2001:db8::2"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        bytes[388..390].copy_from_slice(&443u16.to_be_bytes());
        bytes[390..392].copy_from_slice(&51000u16.to_le_bytes());
        bytes[404..406].copy_from_slice(&51000u16.to_be_bytes());
        let NetworkCandidate::Tcp(tcp) =
            parse_network_candidate(&bytes, 0, 0x1000, Some(0x2000), &layout).unwrap()
        else {
            panic!("expected IPv6 TCP candidate")
        };
        assert_eq!(tcp.local_address, "2001:db8::2");
        assert_eq!(tcp.local_port, 51000);
        assert_eq!(tcp.remote_address, "2001:db8::1");
        assert_eq!(tcp.remote_port, 443);

        bytes[2] = 7;
        bytes[37] = 17;
        bytes[38..40].copy_from_slice(&2u16.to_le_bytes());
        bytes[56..72].fill(0);
        bytes[72..88].copy_from_slice(&"fe80::1".parse::<std::net::Ipv6Addr>().unwrap().octets());
        bytes[388..390].fill(0);
        bytes[390..392].copy_from_slice(&5353u16.to_le_bytes());
        bytes[404..406].copy_from_slice(&5353u16.to_be_bytes());
        let NetworkCandidate::Udp(udp) =
            parse_network_candidate(&bytes, 0, 0x1000, Some(0x2000), &layout).unwrap()
        else {
            panic!("expected IPv6 UDP candidate")
        };
        assert_eq!(udp.local_address, "fe80::1");
        assert_eq!(udp.remote_address, "::");
        assert_eq!(udp.local_port, 5353);
        assert_eq!(udp.state, "BOUND");
    }

    #[test]
    fn ipv6_candidate_requires_profile_address_members() {
        let mut layout = parse_tcp_layout(DWARF, None).unwrap();
        layout.remote_address_v6 = None;
        layout.local_address_v6 = None;
        let mut bytes = vec![0; layout.size];
        bytes[0..2].copy_from_slice(&10u16.to_le_bytes());
        assert!(parse_network_candidate(&bytes, 0, 0x1000, None, &layout).is_none());
    }

    #[test]
    fn parses_linux_isf_socket_layout_and_width() {
        let isf = serde_json::json!({
            "base_types": {
                "pointer": {"size": 4},
                "unsigned int": {"size": 4}
            },
            "user_types": {
                "inet_sock": {"size": 508, "fields": {
                    "sk": {"offset": 0, "type": {"kind": "struct", "name": "sock"}},
                    "inet_sport": {"offset": 404}
                }},
                "sock": {"size": 376, "fields": {
                    "__sk_common": {"offset": 0, "type": {"kind": "struct", "name": "sock_common"}},
                    "sk_protocol": {"offset": 37}, "sk_type": {"offset": 38}
                }},
                "sock_common": {"size": 36, "fields": {
                    "unnamed_field_0": {"offset": 0, "anonymous": true, "type": {"kind": "union", "name": "address_pair"}},
                    "unnamed_field_1": {"offset": 8, "anonymous": true, "type": {"kind": "union", "name": "port_pair"}},
                    "skc_family": {"offset": 16}, "skc_state": {"offset": 18},
                    "skc_refcnt": {"offset": 24, "type": {"kind": "struct", "name": "atomic_t"}},
                    "skc_prot": {"offset": 32, "type": {"kind": "pointer"}}
                }},
                "address_pair": {"size": 8, "fields": {
                    "unnamed_field_0": {"offset": 0, "anonymous": true, "type": {"kind": "struct", "name": "address_values"}}
                }},
                "address_values": {"size": 8, "fields": {"skc_daddr": {"offset": 0}, "skc_rcv_saddr": {"offset": 4}}},
                "port_pair": {"size": 4, "fields": {
                    "unnamed_field_0": {"offset": 0, "anonymous": true, "type": {"kind": "struct", "name": "port_values"}}
                }},
                "port_values": {"size": 4, "fields": {"skc_dport": {"offset": 0}, "skc_num": {"offset": 2}}},
                "atomic_t": {"size": 4, "fields": {"counter": {"offset": 0}}}
            }
        });
        let layout = parse_tcp_layout("", Some(&isf)).unwrap();
        assert_eq!(layout.pointer_width, 4);
        assert_eq!(layout.family, 16);
        assert_eq!(layout.protocol_pointer, 32);
        assert_eq!(layout.remote_address, 0);
        assert_eq!(layout.local_address, 4);
        assert_eq!(layout.remote_port, 8);
        assert_eq!(layout.local_port, 10);
    }

    #[test]
    fn links_owner_only_on_exact_socket_pointer_and_keeps_unmatched_unknown() {
        let owner = LinuxSocketOwner {
            pid: 1687,
            tgid: 1687,
            comm: "sshd".into(),
            fd: 3,
            file_object: 0xc123_4000,
        };
        let mut index = HashMap::new();
        index.insert(0xc036_6010, vec![owner.clone()]);
        let mut owners = Vec::new();
        let mut status = "unknown";

        attach_socket_owners(
            &mut owners,
            &mut status,
            Some(0x2000),
            Some(0xc036_4000),
            0x10,
            &index,
            true,
        );
        assert_eq!(status, "matched");
        assert_eq!(owners, vec![owner]);

        owners.clear();
        status = "unknown";
        attach_socket_owners(
            &mut owners,
            &mut status,
            Some(0x3000),
            Some(0xc036_4000),
            0x10,
            &index,
            true,
        );
        assert_eq!(status, "unmatched");
        assert!(owners.is_empty());

        status = "unknown";
        attach_socket_owners(
            &mut owners,
            &mut status,
            None,
            Some(0xc036_4000),
            0x10,
            &index,
            true,
        );
        assert_eq!(status, "unknown");
    }

    #[test]
    fn infers_udp_array_extent_only_from_immediately_following_symbol() {
        let system_map =
            "c1000000 B udp_hash\nc1000200 B udp_memory_allocated\nc1000204 B udplite_hash\n";
        assert_eq!(
            system_map_array_length(system_map, "udp_hash", "udp_memory_allocated", 4),
            Some(128)
        );

        let intervening_symbol =
            "c1000000 B udp_hash\nc1000100 B unrelated\nc1000200 B udp_memory_allocated\n";
        assert_eq!(
            system_map_array_length(intervening_symbol, "udp_hash", "udp_memory_allocated", 4),
            None
        );

        let unaligned_extent = "c1000000 B udp_hash\nc1000202 B udp_memory_allocated\n";
        assert_eq!(
            system_map_array_length(unaligned_extent, "udp_hash", "udp_memory_allocated", 4),
            None
        );
    }
}
