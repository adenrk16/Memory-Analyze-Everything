use anyhow::{Context, Result, bail};
use memchr::memmem;
use serde::Serialize;
use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::image::MemoryImage;
use crate::windows_processes::{WindowsProcessResult, scan_windows_processes};
use crate::windows_x86_paging::{
    WindowsX86PagingMode, detect_xp_paging_mode, read_xp_range, translate_xp_address,
};
use crate::x86_paging::read_virtual_range_x86_64;

const TCP_ENDPOINT_TAG: &[u8; 4] = b"TcpE";
const TCP_LISTENER_TAG: &[u8; 4] = b"TcpL";
const UDP_ENDPOINT_TAG: &[u8; 4] = b"UdpA";
const XP_TCP_CONNECTION_TAG: &[u8; 4] = b"TCPT";
const XP_ADDRESS_OBJECT_TAG: &[u8; 4] = b"TCPA";
const POOL_HEADER_SIZE: u64 = 0x10;
const X64_PROCESS_ID_OFFSET: u64 = 0x180;
const X64_IMAGE_NAME_OFFSET: u64 = 0x2e0;
const MAX_PID: u64 = 1_000_000;
const XP_KPCR_ADDRESS: u64 = 0xffdf_f000;
const XP_KDBG_OWNER_TAG: u32 = u32::from_le_bytes(*b"KDBG");
const MAX_XP_CONNECTION_BUCKETS: u32 = 65_536;
const MAX_XP_MODULES: usize = 4096;
const MAX_XP_CONNECTION_CHAIN: usize = 65_536;
const MAX_XP_CONNECTION_OBJECTS: usize = 100_000;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct WindowsNetworkEndpoint {
    pub object_file_offset: u64,
    pub object_physical_address: u64,
    pub pool_tag: String,
    pub protocol: String,
    pub local_address: String,
    pub local_port: u16,
    pub foreign_address: String,
    pub foreign_port: u16,
    pub state: Option<&'static str>,
    pub pid: Option<u64>,
    pub process_name: Option<String>,
    pub created_time_filetime: Option<u64>,
    /// `Some(true/false)` when an XP TCP or address-object table was traversed;
    /// pool-only records and Windows 7 endpoints remain `None`.
    pub active_table_member: Option<bool>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsNetworkResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub strategy: &'static str,
    pub selected_layout: Option<&'static str>,
    pub active_tcp_table_status: &'static str,
    pub active_tcp_table_detail: Option<String>,
    pub active_socket_table_status: &'static str,
    pub active_socket_table_detail: Option<String>,
    pub endpoints: Vec<WindowsNetworkEndpoint>,
    pub scanned_pool_tags: usize,
    pub pool_candidates: usize,
    pub rejected_candidates: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<&'static str>,
    pub limitations: Vec<&'static str>,
}

/// Scan a supported Windows image for pool-tagged TCP and UDP endpoints.
pub fn scan_windows_network(
    image: &MemoryImage,
    pid_filter: Option<u64>,
    max_results: usize,
) -> Result<WindowsNetworkResult> {
    let process_result = scan_windows_processes(image, 100_000)?;
    extract_windows_network(image, &process_result, pid_filter, max_results)
}

/// Recover only active Windows XP TCP connections, matching Volatility 2's
/// `connections` view. Pool candidates must also be reachable from tcpip.sys's
/// active TCP control-block table.
pub fn scan_windows_connections(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsNetworkResult> {
    let mut report = scan_windows_network(image, None, 100_000)?;
    report.extractor = "windows_connections";
    if report.selected_layout != Some("Windows XP SP3 x86") {
        report.status = "blocked";
        report.strategy = "unsupported_layout";
        report.endpoints.clear();
        report.completed_checks.clear();
        report.limitations.push(
            "Volatility 2 connections compatibility currently supports Windows XP SP3 x86 only.",
        );
        report.result_limit = max_results.clamp(1, 100_000);
        report.truncated = false;
        return Ok(report);
    }
    report.endpoints.retain(|endpoint| {
        endpoint.pool_tag == "TCPT" && endpoint.active_table_member == Some(true)
    });
    report.active_socket_table_status = "not_applicable";
    report.strategy = "windows_xp_active_tcp_connection_table";
    report.status = if report.active_tcp_table_status == "found" {
        "found"
    } else {
        "incomplete"
    };
    report
        .completed_checks
        .push("returned only TCPT pool records confirmed in the active tcpip.sys connection table");
    report.limitations.push(
        "This Volatility 2 connections view is limited to Windows XP SP3 x86; Windows 2003 and other XP profiles are not yet handled.",
    );
    limit_network_report(&mut report, max_results);
    Ok(report)
}

/// Recover Windows XP TCP connection pool candidates, matching Volatility 2's
/// `connscan` view while retaining MAE's active-table cross-check as evidence.
pub fn scan_windows_connscan(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsNetworkResult> {
    let mut report = scan_windows_network(image, None, 100_000)?;
    report.extractor = "windows_connscan";
    if report.selected_layout != Some("Windows XP SP3 x86") {
        report.status = "blocked";
        report.strategy = "unsupported_layout";
        report.endpoints.clear();
        report.completed_checks.clear();
        report.limitations.push(
            "Volatility 2 connscan compatibility currently supports Windows XP SP3 x86 only.",
        );
        report.result_limit = max_results.clamp(1, 100_000);
        report.truncated = false;
        return Ok(report);
    }
    report
        .endpoints
        .retain(|endpoint| endpoint.pool_tag == "TCPT");
    report.strategy = "windows_xp_tcp_connection_pool_scan";
    report
        .completed_checks
        .push("returned only structurally validated legacy TCPT TCP connection pool records");
    report.limitations.push(
        "This Volatility 2 connscan compatibility currently supports Windows XP SP3 x86 only; Windows 2003 and other XP profiles are not yet handled.",
    );
    limit_network_report(&mut report, max_results);
    Ok(report)
}

fn limit_network_report(report: &mut WindowsNetworkResult, max_results: usize) {
    let max_results = max_results.clamp(1, 100_000);
    report.result_limit = max_results;
    if report.endpoints.len() > max_results {
        report.endpoints.truncate(max_results);
        report.truncated = true;
        report.status = "incomplete";
    }
}

/// Run the Windows network pool scanner using an existing EPROCESS scan.
pub fn extract_windows_network(
    image: &MemoryImage,
    process_result: &WindowsProcessResult,
    pid_filter: Option<u64>,
    max_results: usize,
) -> Result<WindowsNetworkResult> {
    let max_results = max_results.clamp(1, 100_000);
    if process_result.selected_layout == Some("Windows XP SP3 x86") {
        return extract_windows_xp_connections(image, process_result, pid_filter, max_results);
    }
    if process_result.selected_layout == Some("PDB-derived AMD64 EPROCESS")
        && image
            .windows_crash_dump_info()
            .is_some_and(|dump| dump.major_version == 15 && dump.minor_version == 26100)
    {
        return extract_windows_11_24h2_network(image, process_result, pid_filter, max_results);
    }
    if process_result.selected_layout != Some("Windows 6.1.7601 x64") {
        return Ok(WindowsNetworkResult {
            extractor: "windows_network",
            status: "blocked",
            strategy: "unsupported_layout",
            selected_layout: process_result.selected_layout,
            active_tcp_table_status: "not_applicable",
            active_tcp_table_detail: None,
            active_socket_table_status: "not_applicable",
            active_socket_table_detail: None,
            endpoints: Vec::new(),
            scanned_pool_tags: 0,
            pool_candidates: 0,
            rejected_candidates: 0,
            result_limit: max_results,
            truncated: false,
            completed_checks: vec!["Windows build context scan completed"],
            limitations: vec![
                "Pool-tagged Windows network extraction currently supports Windows 6.1.7601 x64 only; the Volatility netscan layout is not applicable to XP SP3.",
            ],
        });
    }
    let kernel_dtb = process_result
        .processes
        .iter()
        .map(|process| process.directory_table_base)
        .find(|dtb| *dtb != 0)
        .context("no nonzero Windows process directory table base is available")?;

    let mut endpoints = Vec::new();
    let mut scanned_pool_tags = 0usize;
    let mut pool_candidates = 0usize;
    let mut rejected_candidates = 0usize;
    let mut truncated = false;
    let mut visited_objects = HashSet::new();
    image.scan_image_chunks_while(0x200, |physical_start, file_start, owned_len, bytes| {
        for (tag, kind, minimum_pool_size) in [
            (
                TCP_ENDPOINT_TAG.as_slice(),
                PoolObjectKind::TcpEndpoint,
                0x1f0u64,
            ),
            (
                TCP_LISTENER_TAG.as_slice(),
                PoolObjectKind::TcpListener,
                0xa8u64,
            ),
            (
                UDP_ENDPOINT_TAG.as_slice(),
                PoolObjectKind::UdpEndpoint,
                0xa8u64,
            ),
        ] {
            for tag_offset in memmem::find_iter(bytes, tag) {
                if tag_offset >= owned_len || tag_offset < 4 {
                    continue;
                }
                scanned_pool_tags = scanned_pool_tags.saturating_add(1);
                let pool_header_offset = tag_offset - 4;
                let Some(pool_header_end) = pool_header_offset.checked_add(8) else {
                    rejected_candidates = rejected_candidates.saturating_add(1);
                    continue;
                };
                let Some(header) = bytes.get(pool_header_offset..pool_header_end) else {
                    rejected_candidates = rejected_candidates.saturating_add(1);
                    continue;
                };
                let header_word = u32::from_le_bytes(header[..4].try_into().unwrap());
                let pool_index = (header_word >> 8) & 0xff;
                let block_size = ((header_word >> 16) & 0xff) as u64;
                let pool_type = (header_word >> 24) as u8;
                let allocation_size = block_size * 16;
                let free_pool = pool_type == 0;
                let non_paged_pool = pool_type > 0 && pool_type.is_multiple_of(2);
                if pool_index >= 5
                    || (!free_pool && !non_paged_pool)
                    || allocation_size < minimum_pool_size
                    || allocation_size <= POOL_HEADER_SIZE
                {
                    rejected_candidates = rejected_candidates.saturating_add(1);
                    continue;
                }
                let Some(physical_start) = physical_start else {
                    rejected_candidates = rejected_candidates.saturating_add(1);
                    continue;
                };
                let Some(pool_header_address) =
                    physical_start.checked_add(pool_header_offset as u64)
                else {
                    rejected_candidates = rejected_candidates.saturating_add(1);
                    continue;
                };
                let Some(object_address) = pool_header_address.checked_add(POOL_HEADER_SIZE) else {
                    rejected_candidates = rejected_candidates.saturating_add(1);
                    continue;
                };
                if !visited_objects.insert(object_address) {
                    continue;
                }
                pool_candidates = pool_candidates.saturating_add(1);
                let object_file_offset = file_start + pool_header_offset as u64 + POOL_HEADER_SIZE;
                let mut object = match parse_pool_object(
                    image,
                    kernel_dtb,
                    object_address,
                    object_file_offset,
                    tag,
                    kind,
                ) {
                    Ok(Some(endpoint)) => endpoint,
                    Ok(None) => {
                        rejected_candidates = rejected_candidates.saturating_add(1);
                        continue;
                    }
                    Err(_) => {
                        rejected_candidates = rejected_candidates.saturating_add(1);
                        continue;
                    }
                };
                if let Some(pid) = pid_filter {
                    object.retain(|endpoint| endpoint.pid == Some(pid));
                }
                if object.is_empty() {
                    continue;
                }
                let available = max_results - endpoints.len();
                if object.len() > available {
                    endpoints.extend(object.into_iter().take(available));
                    truncated = true;
                    return Ok(false);
                }
                endpoints.extend(object);
            }
        }
        Ok(true)
    })?;
    endpoints.sort_unstable_by_key(|endpoint| {
        (endpoint.object_physical_address, endpoint.protocol.clone())
    });
    let status = if truncated || endpoints.is_empty() {
        "incomplete"
    } else {
        "found"
    };
    Ok(WindowsNetworkResult {
        extractor: "windows_network",
        status,
        strategy: "windows_7_x64_pool_tag_scan",
        selected_layout: process_result.selected_layout,
        active_tcp_table_status: "not_applicable",
        active_tcp_table_detail: None,
        active_socket_table_status: "not_applicable",
        active_socket_table_detail: None,
        endpoints,
        scanned_pool_tags,
        pool_candidates,
        rejected_candidates,
        result_limit: max_results,
        truncated,
        completed_checks: vec![
            "complete mapped-memory scan for TcpE, TcpL, and UdpA pool tags",
            "pool type, index, block size, address family, endpoint fields, and owner fields were checked",
        ],
        limitations: vec![
            "The pool scanner currently supports the Windows 6.1.7601 x64 TCP/IP structure layout only.",
            "IPv4 and IPv6 TCP endpoints, TCP listeners, and UDP endpoints are covered; SYN and TIME_WAIT-specific pool objects are not scanned.",
            "Pool scanning can recover stale or freed objects; pool allocation state and endpoint fields are evidence, not proof of a live socket.",
            "Process ownership is reported only when the owner EPROCESS is mapped and structurally plausible; socket-list membership and process ownership are not independently established.",
            "XP SP3 legacy connection-list layouts, other Windows builds, packet contents, and Unix sockets are outside this extractor.",
        ],
    })
}

/// Recover Windows 11 24H2 (build 26100) network objects. The matching
/// tcpip.sys PDB is public but has no type records, so this layout is tied to
/// the dump build and validated field-by-field before a row is returned.
fn extract_windows_11_24h2_network(
    image: &MemoryImage,
    process_result: &WindowsProcessResult,
    pid_filter: Option<u64>,
    max_results: usize,
) -> Result<WindowsNetworkResult> {
    let kernel_dtb = process_result
        .processes
        .iter()
        .map(|process| process.directory_table_base)
        .find(|dtb| *dtb != 0)
        .context("no nonzero Windows process directory table base is available")?;
    let mut endpoints = Vec::new();
    let mut scanned_pool_tags = 0usize;
    let mut pool_candidates = 0usize;
    let mut rejected_candidates = 0usize;
    let mut truncated = false;
    let mut visited_objects = HashSet::new();
    image.scan_image_chunks_while(0x208, |physical_start, file_start, owned_len, bytes| {
        for (tag, minimum_pool_size, kind) in [
            (b"TcpE".as_slice(), 0x360u64, PoolObjectKind::TcpEndpoint),
            (b"TTcb".as_slice(), 0x360u64, PoolObjectKind::TcpEndpoint),
            (b"TcpL".as_slice(), 0xa8u64, PoolObjectKind::TcpListener),
            (b"UdpA".as_slice(), 0xa8u64, PoolObjectKind::UdpEndpoint),
        ] {
            for tag_offset in memmem::find_iter(bytes, tag) {
                if tag_offset >= owned_len || tag_offset < 4 {
                    continue;
                }
                scanned_pool_tags = scanned_pool_tags.saturating_add(1);
                let header_offset = tag_offset - 4;
                let Some(header_end) = header_offset.checked_add(8) else {
                    rejected_candidates = rejected_candidates.saturating_add(1);
                    continue;
                };
                let Some(header) = bytes.get(header_offset..header_end) else {
                    rejected_candidates = rejected_candidates.saturating_add(1);
                    continue;
                };
                let header_word = u32::from_le_bytes(header[..4].try_into().unwrap());
                let block_size = ((header_word >> 16) & 0xff) as u64;
                let pool_type = (header_word >> 24) as u8;
                let allocation_size = block_size * 16;
                if pool_type != 0 && !pool_type.is_multiple_of(2)
                    || allocation_size < minimum_pool_size
                {
                    rejected_candidates = rejected_candidates.saturating_add(1);
                    continue;
                }
                let Some(physical_start) = physical_start else {
                    rejected_candidates = rejected_candidates.saturating_add(1);
                    continue;
                };
                let Some(object_address) = physical_start
                    .checked_add(header_offset as u64)
                    .and_then(|value| value.checked_add(POOL_HEADER_SIZE + 8))
                else {
                    rejected_candidates = rejected_candidates.saturating_add(1);
                    continue;
                };
                if !visited_objects.insert(object_address) {
                    continue;
                }
                pool_candidates = pool_candidates.saturating_add(1);
                let object_file_offset = file_start + header_offset as u64 + POOL_HEADER_SIZE + 8;
                let parsed = match kind {
                    PoolObjectKind::TcpEndpoint => parse_windows_11_tcp_endpoint(
                        image,
                        kernel_dtb,
                        object_address,
                        object_file_offset,
                        tag,
                        process_result,
                    ),
                    PoolObjectKind::TcpListener => parse_windows_11_tcp_listener(
                        image,
                        kernel_dtb,
                        object_address,
                        object_file_offset,
                        tag,
                        process_result,
                    ),
                    PoolObjectKind::UdpEndpoint => parse_windows_11_udp_endpoint(
                        image,
                        kernel_dtb,
                        object_address,
                        object_file_offset,
                        tag,
                        process_result,
                    ),
                };
                let mut object = match parsed {
                    Ok(Some(object)) => object,
                    Ok(None) => {
                        rejected_candidates = rejected_candidates.saturating_add(1);
                        continue;
                    }
                    Err(_) => {
                        rejected_candidates = rejected_candidates.saturating_add(1);
                        continue;
                    }
                };
                if let Some(pid) = pid_filter {
                    object.retain(|endpoint| endpoint.pid == Some(pid));
                }
                if object.is_empty() {
                    continue;
                }
                let available = max_results - endpoints.len();
                if object.len() > available {
                    endpoints.extend(object.into_iter().take(available));
                    truncated = true;
                    return Ok(false);
                }
                endpoints.extend(object);
            }
        }
        Ok(true)
    })?;
    endpoints.sort_unstable_by_key(|endpoint| {
        (endpoint.object_physical_address, endpoint.protocol.clone())
    });
    let status = if truncated || endpoints.is_empty() {
        "incomplete"
    } else {
        "found"
    };
    Ok(WindowsNetworkResult {
        extractor: "windows_network",
        status,
        strategy: "windows_11_24h2_build_26100_pool_scan",
        selected_layout: process_result.selected_layout,
        active_tcp_table_status: "not_applicable",
        active_tcp_table_detail: None,
        active_socket_table_status: "not_applicable",
        active_socket_table_detail: None,
        endpoints,
        scanned_pool_tags,
        pool_candidates,
        rejected_candidates,
        result_limit: max_results,
        truncated,
        completed_checks: vec![
            "complete mapped-memory scan for TcpE, TTcb, TcpL, and UdpA pool tags",
            "Windows 11 build 26100 pool object shift, pool type/index/size, address family, endpoint fields, and owner references were checked",
        ],
        limitations: vec![
            "TCP/IP field offsets follow the documented Windows 11 build 26100 layouts; tcpip.pdb exposes no type records for independent type extraction.",
            "Known 26100.1742 and later serviced builds differ in TCP endpoint owner and creation-time offsets; both published variants are attempted, and owner/time are omitted when neither variant validates.",
            "Pool scanning can recover stale or freed objects; pool allocation state and endpoint fields are evidence, not proof of a live socket.",
            "Owner names and PIDs are attached only when the endpoint owner pointer matches a process candidate from the verified kernel-PDB scan.",
        ],
    })
}

fn process_for_windows_11_owner(
    owner_pointer: u64,
    process_result: &WindowsProcessResult,
) -> Option<&crate::windows_processes::WindowsProcess> {
    (owner_pointer != 0).then_some(())?;
    process_result
        .processes
        .iter()
        .find(|process| process.kernel_virtual_address == Some(owner_pointer))
}

fn decode_network_filetime(value: u64) -> Option<u64> {
    (0x0100_0000_0000_0000..0x0300_0000_0000_0000)
        .contains(&value)
        .then_some(value)
}

fn parse_windows_11_tcp_endpoint(
    image: &MemoryImage,
    kernel_dtb: u64,
    object_address: u64,
    object_file_offset: u64,
    tag: &[u8],
    process_result: &WindowsProcessResult,
) -> Result<Option<Vec<WindowsNetworkEndpoint>>> {
    let inet_af = read_object_pointer(image, object_address, 0x10)?;
    let af = read_kernel_u16(image, kernel_dtb, checked_address(inet_af, 0x18)?)?;
    let Some((protocol, address_width)) = address_family(af) else {
        return Ok(None);
    };
    let addr_info = read_object_pointer(image, object_address, 0x18)?;
    let local_object = read_kernel_pointer(image, kernel_dtb, addr_info)?;
    let remote_object = read_kernel_pointer(image, kernel_dtb, checked_address(addr_info, 0x10)?)?;
    let local_address = read_local_address(image, kernel_dtb, local_object, address_width)?;
    let remote_address = read_kernel_range(image, kernel_dtb, remote_object, address_width)?;
    let state = read_object_u32(image, object_address, 0x68)?;
    let Some(state) = tcp_state(state) else {
        return Ok(None);
    };
    let local_port = read_object_be_u16(image, object_address, 0x6c)?;
    let remote_port = read_object_be_u16(image, object_address, 0x6e)?;
    let owner = [0x348, 0x340]
        .into_iter()
        .filter_map(|offset| read_object_pointer(image, object_address, offset).ok())
        .find_map(|pointer| process_for_windows_11_owner(pointer, process_result));
    let created_time_filetime = [0x358, 0x350]
        .into_iter()
        .filter_map(|offset| read_object_u64(image, object_address, offset).ok())
        .find_map(decode_network_filetime);
    if local_address.iter().all(|byte| *byte == 0) && owner.is_none() {
        return Ok(None);
    }
    Ok(Some(vec![endpoint_row(
        object_address,
        object_file_offset,
        tag,
        format!("TCP{protocol}"),
        format_ip(&local_address),
        local_port,
        format_ip(&remote_address),
        remote_port,
        state,
        owner.map(|process| process.pid),
        owner.map(|process| process.image_name.clone()),
        created_time_filetime,
    )]))
}

fn parse_windows_11_tcp_listener(
    image: &MemoryImage,
    kernel_dtb: u64,
    object_address: u64,
    object_file_offset: u64,
    tag: &[u8],
    process_result: &WindowsProcessResult,
) -> Result<Option<Vec<WindowsNetworkEndpoint>>> {
    let inet_af = read_object_pointer(image, object_address, 0x28)?;
    let af = read_kernel_u16(image, kernel_dtb, checked_address(inet_af, 0x18)?)?;
    let Some((suffix, address_width)) = address_family(af) else {
        return Ok(None);
    };
    let local_object = read_object_pointer(image, object_address, 0x60)?;
    let local = if local_object == 0 {
        None
    } else {
        Some(read_local_address(
            image,
            kernel_dtb,
            local_object,
            address_width,
        )?)
    };
    let port = read_object_be_u16(image, object_address, 0x72)?;
    let owner_pointer = read_object_pointer(image, object_address, 0x30)?;
    let owner = process_for_windows_11_owner(owner_pointer, process_result);
    let created = read_object_u64(image, object_address, 0x40)
        .ok()
        .and_then(decode_network_filetime);
    let protocols = match local {
        Some(address) => vec![(format!("TCP{suffix}"), format_ip(&address))],
        None if address_width == 16 => vec![
            ("TCPv4".to_string(), "0.0.0.0".to_string()),
            ("TCPv6".to_string(), "::".to_string()),
        ],
        None => vec![("TCPv4".to_string(), "0.0.0.0".to_string())],
    };
    Ok(Some(
        protocols
            .into_iter()
            .map(|(protocol, local_address)| {
                let any = if protocol == "TCPv4" { "0.0.0.0" } else { "::" };
                endpoint_row(
                    object_address,
                    object_file_offset,
                    tag,
                    protocol,
                    local_address,
                    port,
                    any.to_string(),
                    0,
                    "LISTENING",
                    owner.map(|process| process.pid),
                    owner.map(|process| process.image_name.clone()),
                    created,
                )
            })
            .collect(),
    ))
}

fn parse_windows_11_udp_endpoint(
    image: &MemoryImage,
    kernel_dtb: u64,
    object_address: u64,
    object_file_offset: u64,
    tag: &[u8],
    process_result: &WindowsProcessResult,
) -> Result<Option<Vec<WindowsNetworkEndpoint>>> {
    let inet_af = read_object_pointer(image, object_address, 0x20)?;
    let af = read_kernel_u16(image, kernel_dtb, checked_address(inet_af, 0x18)?)?;
    let Some((suffix, address_width)) = address_family(af) else {
        return Ok(None);
    };
    let local_object = read_object_pointer(image, object_address, 0xa8)?;
    let local = if local_object == 0 {
        None
    } else {
        let data_pointer = read_kernel_pointer(image, kernel_dtb, local_object)?;
        read_kernel_range(image, kernel_dtb, data_pointer, address_width).ok()
    };
    let port = read_object_be_u16(image, object_address, 0xa0)?;
    let owner_pointer = read_object_pointer(image, object_address, 0x28)?;
    let owner = process_for_windows_11_owner(owner_pointer, process_result);
    let created = read_object_u64(image, object_address, 0x58)
        .ok()
        .and_then(decode_network_filetime);
    let addresses = match (local_object == 0, local) {
        (false, Some(address)) => vec![(format!("UDP{suffix}"), format_ip(&address))],
        (_, None) if address_width == 16 => vec![
            ("UDPv4".to_string(), "0.0.0.0".to_string()),
            ("UDPv6".to_string(), "::".to_string()),
        ],
        _ => vec![("UDPv4".to_string(), "0.0.0.0".to_string())],
    };
    Ok(Some(
        addresses
            .into_iter()
            .map(|(protocol, address)| {
                endpoint_row(
                    object_address,
                    object_file_offset,
                    tag,
                    protocol,
                    address,
                    port,
                    "*".to_string(),
                    0,
                    "",
                    owner.map(|process| process.pid),
                    owner.map(|process| process.image_name.clone()),
                    created,
                )
            })
            .collect(),
    ))
}

/// Recover legacy XP TCP connections and local TCP/UDP sockets from pool records,
/// then cross-check TCPT candidates against the active TCP table when available.
fn extract_windows_xp_connections(
    image: &MemoryImage,
    process_result: &WindowsProcessResult,
    pid_filter: Option<u64>,
    max_results: usize,
) -> Result<WindowsNetworkResult> {
    extract_windows_xp_pool_records(image, process_result, pid_filter, max_results, false)
}

pub(crate) fn extract_windows_xp_sockscan(
    image: &MemoryImage,
    process_result: &WindowsProcessResult,
    max_results: usize,
) -> Result<WindowsNetworkResult> {
    extract_windows_xp_pool_records(image, process_result, None, max_results, true)
}

fn extract_windows_xp_pool_records(
    image: &MemoryImage,
    process_result: &WindowsProcessResult,
    pid_filter: Option<u64>,
    max_results: usize,
    sockets_only: bool,
) -> Result<WindowsNetworkResult> {
    let process_names = process_result
        .processes
        .iter()
        .map(|process| (process.pid, process.image_name.clone()))
        .collect::<std::collections::HashMap<_, _>>();
    let kernel_dtb = process_result
        .processes
        .iter()
        .find(|process| process.pid == 4)
        .map(|process| process.directory_table_base)
        .filter(|dtb| *dtb != 0);
    let paging_mode = kernel_dtb.and_then(|dtb| detect_xp_paging_mode(image, dtb).ok());
    let (
        active_tcp_table,
        active_tcp_table_detail,
        active_socket_table,
        active_socket_table_detail,
    ) = if sockets_only {
        (None, None, None, None)
    } else {
        match kernel_dtb.zip(paging_mode) {
            Some((dtb, mode)) => match find_xp_tcpip_module_base(image, dtb, mode) {
                Ok(tcpip_base) => {
                    let tcp = scan_xp_active_tcp_table(image, dtb, tcpip_base, mode);
                    let sockets = scan_xp_active_socket_table(image, dtb, tcpip_base, mode);
                    let (tcp_table, tcp_detail) = match tcp {
                        Ok(table) => (Some(table), None),
                        Err(error) => (None, Some(format!("{error:#}"))),
                    };
                    let (socket_table, socket_detail) = match sockets {
                        Ok(table) => (Some(table), None),
                        Err(error) => (None, Some(format!("{error:#}"))),
                    };
                    (tcp_table, tcp_detail, socket_table, socket_detail)
                }
                Err(error) => {
                    let detail = Some(format!("{error:#}"));
                    (None, detail.clone(), None, detail)
                }
            },
            None => {
                let detail = Some(String::from(
                    "no XP System process directory table base or uniquely validated paging mode is available",
                ));
                (None, detail.clone(), None, detail)
            }
        }
    };
    let mut endpoints = Vec::new();
    let mut scanned_pool_tags = 0usize;
    let mut pool_candidates = 0usize;
    let mut rejected_candidates = 0usize;
    let mut truncated = false;
    let mut visited_objects = HashSet::new();

    image.scan_image_chunks_while(0x1f0, |physical_start, file_start, owned_len, bytes| {
        let pool_object_kinds = if sockets_only {
            vec![(
                XP_ADDRESS_OBJECT_TAG.as_slice(),
                0x15cu64,
                XpPoolObjectKind::AddressObject,
            )]
        } else {
            vec![
                (
                    XP_TCP_CONNECTION_TAG.as_slice(),
                    0x198u64,
                    XpPoolObjectKind::TcpConnection,
                ),
                (
                    XP_ADDRESS_OBJECT_TAG.as_slice(),
                    0x15cu64,
                    XpPoolObjectKind::AddressObject,
                ),
            ]
        };
        for (tag, minimum_allocation, object_kind) in pool_object_kinds {
            for tag_offset in memmem::find_iter(bytes, tag) {
                if tag_offset >= owned_len || tag_offset < 4 {
                    continue;
                }
                scanned_pool_tags = scanned_pool_tags.saturating_add(1);
                let header_offset = tag_offset - 4;
                let Some(header_end) = header_offset.checked_add(4) else {
                    rejected_candidates = rejected_candidates.saturating_add(1);
                    continue;
                };
                let Some(header) = bytes.get(header_offset..header_end) else {
                    rejected_candidates = rejected_candidates.saturating_add(1);
                    continue;
                };
                let previous_and_index = u16::from_le_bytes(header[..2].try_into().unwrap());
                let type_and_size = u16::from_le_bytes(header[2..4].try_into().unwrap());
                let pool_index = previous_and_index >> 9;
                let pool_type = type_and_size >> 9;
                let block_size = (type_and_size & 0x01ff) as u64;
                let allocation_size = block_size.saturating_mul(8);
                if pool_index >= 5
                    || (pool_type != 0 && pool_type & 1 == 0)
                    || allocation_size < minimum_allocation
                {
                    rejected_candidates = rejected_candidates.saturating_add(1);
                    continue;
                }
                let object_offset = match tag_offset.checked_add(4) {
                    Some(offset) => offset,
                    None => {
                        rejected_candidates = rejected_candidates.saturating_add(1);
                        continue;
                    }
                };
                let object_size = match object_kind {
                    XpPoolObjectKind::TcpConnection => 0x20,
                    XpPoolObjectKind::AddressObject => 0x160,
                };
                if object_offset
                    .checked_add(object_size)
                    .is_none_or(|end| end > bytes.len())
                {
                    rejected_candidates = rejected_candidates.saturating_add(1);
                    continue;
                }
                let physical_start = physical_start.or_else(|| {
                    image
                        .uses_flat_vmware_page_frame_hypothesis()
                        .then_some(file_start)
                });
                let Some(physical_start) = physical_start else {
                    rejected_candidates = rejected_candidates.saturating_add(1);
                    continue;
                };
                let Some(object_address) = physical_start.checked_add(object_offset as u64) else {
                    rejected_candidates = rejected_candidates.saturating_add(1);
                    continue;
                };
                if !visited_objects.insert(object_address) {
                    continue;
                }
                pool_candidates = pool_candidates.saturating_add(1);
                let parsed = match object_kind {
                    XpPoolObjectKind::TcpConnection => parse_xp_tcpt_object(
                        image,
                        object_address,
                        file_start + object_offset as u64,
                        &process_names,
                    ),
                    XpPoolObjectKind::AddressObject => parse_xp_address_object(
                        image,
                        object_address,
                        file_start + object_offset as u64,
                        &process_names,
                    ),
                };
                match parsed {
                    Ok(Some(mut endpoint)) => {
                        let active_table = match endpoint.pool_tag.as_str() {
                            "TCPT" => active_tcp_table.as_ref(),
                            "TCPA" => active_socket_table.as_ref(),
                            _ => None,
                        };
                        endpoint.active_table_member = active_table
                            .map(|active| active.contains(&endpoint.object_file_offset));
                        if pid_filter.is_some_and(|pid| endpoint.pid != Some(pid)) {
                            continue;
                        }
                        if endpoints.len() == max_results {
                            truncated = true;
                            return Ok(false);
                        }
                        endpoints.push(endpoint);
                    }
                    Ok(None) | Err(_) => {
                        rejected_candidates = rejected_candidates.saturating_add(1);
                    }
                }
            }
        }
        Ok(true)
    })?;
    endpoints.sort_unstable_by_key(|endpoint| endpoint.object_physical_address);
    let status = if truncated || endpoints.is_empty() {
        "incomplete"
    } else {
        "found"
    };
    let mut completed_checks = if sockets_only {
        vec![
            "complete mapped-memory scan for legacy TCPA address-object pool tags",
            "x86 pool index, type, allocation size, local protocol/address/port, and PID were checked",
        ]
    } else {
        vec![
            "complete mapped-memory scan for legacy TCPT and TCPA pool tags",
            "x86 pool index, type, allocation size, protocol, endpoint fields, and PID were checked",
        ]
    };
    if active_tcp_table.is_some() {
        completed_checks.push(
            "XP active TCP control-block table was traversed and TCPT pool rows were cross-checked by physical location",
        );
    }
    if active_socket_table.is_some() {
        completed_checks.push(
            "XP active address-object table was traversed and TCPA pool rows were cross-checked by physical location",
        );
    }
    if paging_mode.is_some() {
        completed_checks
            .push("XP PAE/non-PAE mode was selected by validating the KPCR self pointer");
    }
    let mut limitations = Vec::new();
    if active_tcp_table.is_none() && !sockets_only {
        limitations.push(
            "TCPT active tcpip.sys connection-table membership could not be validated; see active_tcp_table_detail.",
        );
    }
    if active_socket_table.is_none() && !sockets_only {
        limitations.push(
            "TCPA active tcpip.sys address-object table membership could not be validated; see active_socket_table_detail.",
        );
    }
    if sockets_only {
        limitations.push("The pool candidate parser requires structurally valid TCPA address-object fields and may reject candidates Volatility reports from pool checks alone.");
    }
    limitations.extend([
        "Pool scanning can recover freed or stale objects; a reported row is not proof of a live connection or socket.",
        "Only legacy IPv4 TCP connections and TCP/UDP local address objects are covered; IPv6 and other Windows builds are not covered.",
    ]);
    Ok(WindowsNetworkResult {
        extractor: "windows_network",
        status,
        strategy: "windows_xp_x86_pool_tag_scan",
        selected_layout: process_result.selected_layout,
        active_tcp_table_status: if active_tcp_table.is_some() {
            "found"
        } else {
            "incomplete"
        },
        active_tcp_table_detail,
        active_socket_table_status: if active_socket_table.is_some() {
            "found"
        } else {
            "incomplete"
        },
        active_socket_table_detail,
        endpoints,
        scanned_pool_tags,
        pool_candidates,
        rejected_candidates,
        result_limit: max_results,
        truncated,
        completed_checks,
        limitations,
    })
}

/// Follow the XP KdVersionBlock -> KDBG -> PsLoadedModuleList path, find
/// tcpip.sys, then traverse known XP TCP control-block table layouts. A pool
/// candidate is active only when its translated physical location is reached
/// through that table.
fn find_xp_tcpip_module_base(
    image: &MemoryImage,
    directory_table_base: u64,
    mode: WindowsX86PagingMode,
) -> Result<u64> {
    let kpcr = read_xp_u32(image, directory_table_base, XP_KPCR_ADDRESS + 0x1c, mode)? as u64;
    if kpcr != XP_KPCR_ADDRESS {
        bail!("XP KPCR self pointer is invalid");
    }
    let kd_version_block =
        read_xp_u32(image, directory_table_base, XP_KPCR_ADDRESS + 0x34, mode)? as u64;
    if !is_xp_kernel_pointer(kd_version_block) {
        bail!("XP KPCR has no valid KdVersionBlock pointer");
    }
    let debugger_data_pointer =
        read_xp_u32(image, directory_table_base, kd_version_block + 0x20, mode)? as u64;
    if !is_xp_kernel_pointer(debugger_data_pointer) {
        bail!("XP debugger data pointer is invalid");
    }
    let kdbg = read_xp_u32(image, directory_table_base, debugger_data_pointer, mode)? as u64;
    if !is_xp_kernel_pointer(kdbg) {
        bail!("XP KDBG pointer is invalid");
    }
    let header = read_xp_range(image, directory_table_base, mode, kdbg, 0x18)?;
    let owner_tag = u32::from_le_bytes(header[0x10..0x14].try_into().unwrap());
    if owner_tag != XP_KDBG_OWNER_TAG {
        bail!("XP KDBG owner tag is invalid");
    }
    let module_list = read_xp_u32(image, directory_table_base, kdbg + 0x48, mode)? as u64;
    find_xp_tcpip_module(image, directory_table_base, module_list, mode)
}

fn scan_xp_active_tcp_table(
    image: &MemoryImage,
    directory_table_base: u64,
    tcpip_base: u64,
    mode: WindowsX86PagingMode,
) -> Result<HashSet<u64>> {
    // Volatility 2's supported XP tcpip.sys offsets, in its probe order.
    const XP_TCP_TABLE_LAYOUTS: &[(u64, u64)] = &[
        (0x497e8, 0x3f7c8),
        (0x495e8, 0x3f5bc),
        (0x493e8, 0x3f3b0),
        (0x496e8, 0x3f6bc),
        (0x49768, 0x3f73c),
        (0x49ae8, 0x3fac8),
        (0x49a68, 0x3fa48),
    ];
    let mut active_offsets = HashSet::new();
    for (table_pointer_offset, size_offset) in XP_TCP_TABLE_LAYOUTS {
        let table_size = read_xp_u32(image, directory_table_base, tcpip_base + size_offset, mode)?;
        if table_size == 0 || table_size > MAX_XP_CONNECTION_BUCKETS {
            continue;
        }
        let table_address = read_xp_u32(
            image,
            directory_table_base,
            tcpip_base + table_pointer_offset,
            mode,
        )? as u64;
        if !is_xp_kernel_pointer(table_address) || table_address & 3 != 0 {
            continue;
        }
        let table_bytes = read_xp_range(
            image,
            directory_table_base,
            mode,
            table_address,
            table_size as usize * 4,
        );
        let Ok(table_bytes) = table_bytes else {
            continue;
        };
        let mut layout_members = 0usize;
        let mut layout_objects = 0usize;
        for bucket in table_bytes.chunks(4) {
            let mut object = u32::from_le_bytes(bucket.try_into().unwrap()) as u64;
            let mut seen = HashSet::new();
            while is_xp_kernel_pointer(object)
                && object & 3 == 0
                && seen.len() < MAX_XP_CONNECTION_CHAIN
                && layout_objects < MAX_XP_CONNECTION_OBJECTS
                && seen.insert(object)
            {
                layout_objects += 1;
                let bytes = match read_xp_range(image, directory_table_base, mode, object, 0x20) {
                    Ok(bytes) => bytes,
                    Err(_) => break,
                };
                let local = &bytes[0x10..0x14];
                let remote = &bytes[0x0c..0x10];
                let local_port = u16::from_be_bytes(bytes[0x16..0x18].try_into().unwrap());
                let remote_port = u16::from_be_bytes(bytes[0x14..0x16].try_into().unwrap());
                let pid = u32::from_le_bytes(bytes[0x18..0x1c].try_into().unwrap()) as u64;
                if local_port != 0
                    && remote_port != 0
                    && local.iter().any(|byte| *byte != 0)
                    && remote.iter().any(|byte| *byte != 0)
                    && pid != 0
                    && pid <= MAX_PID
                    && let Some(physical) =
                        translate_xp_address(image, directory_table_base, mode, object)?
                    && let Some(file_offset) = image.page_frame_to_file_offset(physical)
                {
                    active_offsets.insert(file_offset);
                    layout_members += 1;
                }
                object = u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as u64;
            }
        }
        if layout_members > 0 {
            break;
        }
    }
    if active_offsets.is_empty() {
        bail!("no supported XP tcpip.sys control-block table yielded validated connections");
    }
    Ok(active_offsets)
}

fn scan_xp_active_socket_table(
    image: &MemoryImage,
    directory_table_base: u64,
    tcpip_base: u64,
    mode: WindowsX86PagingMode,
) -> Result<HashSet<u64>> {
    // Volatility 2's XP ADDRESS_OBJECT table offsets, paired as table and size.
    const XP_ADDRESS_TABLE_LAYOUTS: &[(u64, u64)] = &[
        (0x48760, 0x48764),
        (0x48560, 0x48564),
        (0x48360, 0x48364),
        (0x48660, 0x48664),
        (0x486e0, 0x486e4),
        (0x48a60, 0x48a64),
        (0x489e0, 0x489e4),
    ];
    let mut active_offsets = HashSet::new();
    for (table_pointer_offset, size_offset) in XP_ADDRESS_TABLE_LAYOUTS {
        let table_size = read_xp_u32(image, directory_table_base, tcpip_base + size_offset, mode)?;
        if table_size == 0 || table_size > MAX_XP_CONNECTION_BUCKETS {
            continue;
        }
        let table_address = read_xp_u32(
            image,
            directory_table_base,
            tcpip_base + table_pointer_offset,
            mode,
        )? as u64;
        if !is_xp_kernel_pointer(table_address) || table_address & 3 != 0 {
            continue;
        }
        let table_bytes = read_xp_range(
            image,
            directory_table_base,
            mode,
            table_address,
            table_size as usize * 4,
        );
        let Ok(table_bytes) = table_bytes else {
            continue;
        };
        let mut layout_members = 0usize;
        let mut layout_objects = 0usize;
        for bucket in table_bytes.chunks(4) {
            let mut object = u32::from_le_bytes(bucket.try_into().unwrap()) as u64;
            let mut seen = HashSet::new();
            while is_xp_kernel_pointer(object)
                && object & 3 == 0
                && seen.len() < MAX_XP_CONNECTION_CHAIN
                && layout_objects < MAX_XP_CONNECTION_OBJECTS
                && seen.insert(object)
            {
                layout_objects += 1;
                let bytes = match read_xp_range(image, directory_table_base, mode, object, 0x160) {
                    Ok(bytes) => bytes,
                    Err(_) => break,
                };
                let protocol = u16::from_le_bytes(bytes[0x32..0x34].try_into().unwrap());
                let pid = u32::from_le_bytes(bytes[0x148..0x14c].try_into().unwrap()) as u64;
                if matches!(protocol, 6 | 17 | 255)
                    && pid != 0
                    && pid <= MAX_PID
                    && let Some(physical) =
                        translate_xp_address(image, directory_table_base, mode, object)?
                    && let Some(file_offset) = image.page_frame_to_file_offset(physical)
                {
                    active_offsets.insert(file_offset);
                    layout_members += 1;
                }
                object = u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as u64;
            }
        }
        if layout_members > 0 {
            break;
        }
    }
    if active_offsets.is_empty() {
        bail!("no supported XP tcpip.sys address-object table yielded validated sockets");
    }
    Ok(active_offsets)
}

fn find_xp_tcpip_module(
    image: &MemoryImage,
    directory_table_base: u64,
    module_list: u64,
    mode: WindowsX86PagingMode,
) -> Result<u64> {
    if !is_xp_kernel_pointer(module_list) || module_list & 3 != 0 {
        bail!("XP loaded-module list pointer is invalid");
    }
    let head = read_xp_range(image, directory_table_base, mode, module_list, 8)?;
    let first = u32::from_le_bytes(head[0..4].try_into().unwrap()) as u64;
    let last = u32::from_le_bytes(head[4..8].try_into().unwrap()) as u64;
    let mut current = first;
    let mut previous = module_list;
    let mut visited = HashSet::new();
    while current != module_list && visited.len() < MAX_XP_MODULES {
        if !is_xp_kernel_pointer(current) || current & 3 != 0 || !visited.insert(current) {
            bail!("XP loaded-module list contains an invalid or repeated link");
        }
        let entry = read_xp_range(image, directory_table_base, mode, current, 0x50)?;
        let next = u32::from_le_bytes(entry[0..4].try_into().unwrap()) as u64;
        let previous_link = u32::from_le_bytes(entry[4..8].try_into().unwrap()) as u64;
        if previous_link != previous || !is_xp_kernel_pointer(next) || next & 3 != 0 {
            bail!("XP loaded-module list links are inconsistent");
        }
        let base = u32::from_le_bytes(entry[0x18..0x1c].try_into().unwrap()) as u64;
        let image_size = u32::from_le_bytes(entry[0x20..0x24].try_into().unwrap());
        let name_len = u16::from_le_bytes(entry[0x2c..0x2e].try_into().unwrap()) as usize;
        let name_buffer = u32::from_le_bytes(entry[0x30..0x34].try_into().unwrap()) as u64;
        if name_len > 0
            && name_len <= 512
            && name_len.is_multiple_of(2)
            && is_xp_kernel_pointer(name_buffer)
        {
            let name = read_xp_range(image, directory_table_base, mode, name_buffer, name_len)?;
            let name = String::from_utf16_lossy(
                &name
                    .chunks(2)
                    .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                    .collect::<Vec<_>>(),
            );
            if name
                .rsplit(['\\', '/'])
                .next()
                .is_some_and(|base_name| base_name.eq_ignore_ascii_case("tcpip.sys"))
                && base >= 0x8000_0000
                && image_size > 0x1000
                && image_size <= 0x20_0000
            {
                return Ok(base);
            }
        }
        previous = current;
        current = next;
    }
    if current != module_list {
        bail!("XP loaded-module list exceeded its traversal limit");
    }
    if previous != last {
        bail!("XP loaded-module list tail link is inconsistent");
    }
    bail!("tcpip.sys was not found in the XP loaded-module list")
}

fn read_xp_u32(
    image: &MemoryImage,
    dtb: u64,
    address: u64,
    mode: WindowsX86PagingMode,
) -> Result<u32> {
    let bytes = read_xp_range(image, dtb, mode, address, 4)?;
    Ok(u32::from_le_bytes(bytes.try_into().unwrap()))
}

fn is_xp_kernel_pointer(address: u64) -> bool {
    (0x8000_0000..=0xffff_fff8).contains(&address)
}

fn parse_xp_tcpt_object(
    image: &MemoryImage,
    object_address: u64,
    object_file_offset: u64,
    process_names: &std::collections::HashMap<u64, String>,
) -> Result<Option<WindowsNetworkEndpoint>> {
    let bytes = image.read_page_frame_range(object_address, 0x20)?;
    let next = u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as u64;
    if next != 0 && (!(0x8000_0000..=0xffff_fff8).contains(&next) || next & 3 != 0) {
        return Ok(None);
    }
    let remote_address = &bytes[0x0c..0x10];
    let local_address = &bytes[0x10..0x14];
    let remote_port = u16::from_be_bytes(bytes[0x14..0x16].try_into().unwrap());
    let local_port = u16::from_be_bytes(bytes[0x16..0x18].try_into().unwrap());
    let pid = u32::from_le_bytes(bytes[0x18..0x1c].try_into().unwrap()) as u64;
    if pid == 0
        || pid > MAX_PID
        || local_port == 0
        || remote_port == 0
        || local_address.iter().all(|byte| *byte == 0)
        || remote_address.iter().all(|byte| *byte == 0)
    {
        return Ok(None);
    }
    Ok(Some(WindowsNetworkEndpoint {
        object_file_offset,
        object_physical_address: object_address,
        pool_tag: String::from_utf8_lossy(XP_TCP_CONNECTION_TAG).to_string(),
        protocol: "TCPv4".to_string(),
        local_address: format_ip(local_address),
        local_port,
        foreign_address: format_ip(remote_address),
        foreign_port: remote_port,
        state: None,
        pid: Some(pid),
        process_name: process_names.get(&pid).cloned(),
        created_time_filetime: None,
        active_table_member: None,
    }))
}

#[derive(Clone, Copy)]
enum XpPoolObjectKind {
    TcpConnection,
    AddressObject,
}

fn parse_xp_address_object(
    image: &MemoryImage,
    object_address: u64,
    object_file_offset: u64,
    process_names: &std::collections::HashMap<u64, String>,
) -> Result<Option<WindowsNetworkEndpoint>> {
    let bytes = image.read_page_frame_range(object_address, 0x160)?;
    let next = u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as u64;
    if next != 0 && (!(0x8000_0000..=0xffff_fff8).contains(&next) || next & 3 != 0) {
        return Ok(None);
    }
    let local_address = &bytes[0x2c..0x30];
    let local_port = u16::from_be_bytes(bytes[0x30..0x32].try_into().unwrap());
    let protocol = u16::from_le_bytes(bytes[0x32..0x34].try_into().unwrap());
    let pid = u32::from_le_bytes(bytes[0x148..0x14c].try_into().unwrap()) as u64;
    let Some(protocol_name) = (match protocol {
        6 => Some("TCPv4"),
        17 => Some("UDPv4"),
        _ => None,
    }) else {
        return Ok(None);
    };
    if pid == 0 || pid > MAX_PID {
        return Ok(None);
    }
    let raw_created_time = u64::from_le_bytes(bytes[0x158..0x160].try_into().unwrap());
    let created_time_filetime = (0x0100_0000_0000_0000..0x0300_0000_0000_0000)
        .contains(&raw_created_time)
        .then_some(raw_created_time);
    Ok(Some(WindowsNetworkEndpoint {
        object_file_offset,
        object_physical_address: object_address,
        pool_tag: String::from_utf8_lossy(XP_ADDRESS_OBJECT_TAG).to_string(),
        protocol: protocol_name.to_string(),
        local_address: format_ip(local_address),
        local_port,
        foreign_address: "*".to_string(),
        foreign_port: 0,
        state: None,
        pid: Some(pid),
        process_name: process_names.get(&pid).cloned(),
        created_time_filetime,
        active_table_member: None,
    }))
}

#[derive(Clone, Copy)]
enum PoolObjectKind {
    TcpEndpoint,
    TcpListener,
    UdpEndpoint,
}

fn parse_pool_object(
    image: &MemoryImage,
    kernel_dtb: u64,
    object_address: u64,
    object_file_offset: u64,
    tag: &[u8],
    kind: PoolObjectKind,
) -> Result<Option<Vec<WindowsNetworkEndpoint>>> {
    match kind {
        PoolObjectKind::TcpEndpoint => {
            parse_tcp_endpoint(image, kernel_dtb, object_address, object_file_offset, tag)
        }
        PoolObjectKind::TcpListener => {
            parse_tcp_listener(image, kernel_dtb, object_address, object_file_offset, tag)
        }
        PoolObjectKind::UdpEndpoint => {
            parse_udp_endpoint(image, kernel_dtb, object_address, object_file_offset, tag)
        }
    }
}

fn parse_tcp_endpoint(
    image: &MemoryImage,
    kernel_dtb: u64,
    object_address: u64,
    object_file_offset: u64,
    tag: &[u8],
) -> Result<Option<Vec<WindowsNetworkEndpoint>>> {
    let inet_af = read_object_pointer(image, object_address, 0x18)
        .context("TCP endpoint InetAF pointer is invalid")?;
    let af = read_kernel_u16(image, kernel_dtb, checked_address(inet_af, 0x14)?)?;
    let Some((protocol, address_width)) = address_family(af) else {
        return Ok(None);
    };
    let addr_info = read_object_pointer(image, object_address, 0x20)
        .context("TCP endpoint AddrInfo pointer is invalid")?;
    let local_address_object = read_kernel_pointer(image, kernel_dtb, addr_info)
        .context("TCP AddrInfo Local pointer is unmapped")?;
    let remote_address_object =
        read_kernel_pointer(image, kernel_dtb, checked_address(addr_info, 0x10)?)
            .context("TCP AddrInfo Remote pointer is unmapped")?;
    let local_address = read_local_address(image, kernel_dtb, local_address_object, address_width)
        .context("TCP local address is unmapped")?;
    let remote_address = read_kernel_range(image, kernel_dtb, remote_address_object, address_width)
        .context("TCP remote address bytes are unmapped")?;
    let state_code = read_object_u32(image, object_address, 0x68)?;
    let Some(state) = tcp_state(state_code) else {
        return Ok(None);
    };
    let local_port = read_object_be_u16(image, object_address, 0x6c)?;
    let remote_port = read_object_be_u16(image, object_address, 0x6e)?;
    let owner_pointer = read_object_pointer(image, object_address, 0x238)?;
    if local_address.iter().all(|byte| *byte == 0) && owner_pointer == 0 {
        return Ok(None);
    }
    let owner = read_owner(image, kernel_dtb, owner_pointer).ok().flatten();
    let (pid, process_name) = owner
        .map(|(pid, name)| (Some(pid), Some(name)))
        .unwrap_or((None, None));
    Ok(Some(vec![WindowsNetworkEndpoint {
        object_file_offset,
        object_physical_address: object_address,
        pool_tag: String::from_utf8_lossy(tag).to_string(),
        protocol: format!("TCP{protocol}"),
        local_address: format_ip(&local_address),
        local_port,
        foreign_address: format_ip(&remote_address),
        foreign_port: remote_port,
        state: Some(state),
        pid,
        process_name,
        created_time_filetime: None,
        active_table_member: None,
    }]))
}

fn parse_tcp_listener(
    image: &MemoryImage,
    kernel_dtb: u64,
    object_address: u64,
    object_file_offset: u64,
    tag: &[u8],
) -> Result<Option<Vec<WindowsNetworkEndpoint>>> {
    let inet_af = read_object_pointer(image, object_address, 0x60)?;
    let af = read_kernel_u16(image, kernel_dtb, checked_address(inet_af, 0x14)?)?;
    let Some((protocol_suffix, address_width)) = address_family(af) else {
        return Ok(None);
    };
    let local_address_object = read_object_pointer(image, object_address, 0x58)?;
    let local = if local_address_object == 0 {
        None
    } else {
        Some(read_local_address(
            image,
            kernel_dtb,
            local_address_object,
            address_width,
        )?)
    };
    let port = read_object_be_u16(image, object_address, 0x6a)?;
    let owner_pointer = read_object_pointer(image, object_address, 0x28)?;
    let owner = read_owner(image, kernel_dtb, owner_pointer).ok().flatten();
    let (pid, process_name) = owner
        .map(|(pid, name)| (Some(pid), Some(name)))
        .unwrap_or((None, None));
    let created_time_filetime = read_object_u64(image, object_address, 0x20)
        .ok()
        .filter(|value| (0x0100_0000_0000_0000..0x0300_0000_0000_0000).contains(value));
    let mut endpoints = Vec::new();
    if let Some(local) = local {
        endpoints.push(endpoint_row(
            object_address,
            object_file_offset,
            tag,
            format!("TCP{protocol_suffix}"),
            format_ip(&local),
            port,
            if address_width == 4 { "0.0.0.0" } else { "::" }.to_string(),
            0,
            "LISTENING",
            pid,
            process_name,
            created_time_filetime,
        ));
    } else {
        endpoints.push(endpoint_row(
            object_address,
            object_file_offset,
            tag,
            "TCPv4".to_string(),
            "0.0.0.0".to_string(),
            port,
            "0.0.0.0".to_string(),
            0,
            "LISTENING",
            pid,
            process_name.clone(),
            created_time_filetime,
        ));
        if address_width == 16 {
            endpoints.push(endpoint_row(
                object_address,
                object_file_offset,
                tag,
                "TCPv6".to_string(),
                "::".to_string(),
                port,
                "::".to_string(),
                0,
                "LISTENING",
                pid,
                process_name,
                created_time_filetime,
            ));
        }
    }
    Ok(Some(endpoints))
}

fn parse_udp_endpoint(
    image: &MemoryImage,
    kernel_dtb: u64,
    object_address: u64,
    object_file_offset: u64,
    tag: &[u8],
) -> Result<Option<Vec<WindowsNetworkEndpoint>>> {
    let inet_af = read_object_pointer(image, object_address, 0x20)?;
    let af = read_kernel_u16(image, kernel_dtb, checked_address(inet_af, 0x14)?)?;
    let Some((protocol_suffix, address_width)) = address_family(af) else {
        return Ok(None);
    };
    let local_address_object = read_object_pointer(image, object_address, 0x60)?;
    let local = if local_address_object == 0 {
        None
    } else {
        Some(read_local_address(
            image,
            kernel_dtb,
            local_address_object,
            address_width,
        )?)
    };
    let port = read_object_be_u16(image, object_address, 0x80)?;
    let owner_pointer = read_object_pointer(image, object_address, 0x28)?;
    let owner = read_owner(image, kernel_dtb, owner_pointer).ok().flatten();
    let (pid, process_name) = owner
        .map(|(pid, name)| (Some(pid), Some(name)))
        .unwrap_or((None, None));
    let created_time_filetime = read_object_u64(image, object_address, 0x58)
        .ok()
        .filter(|value| (0x0100_0000_0000_0000..0x0300_0000_0000_0000).contains(value));
    let mut endpoints = Vec::new();
    if let Some(local) = local {
        endpoints.push(endpoint_row(
            object_address,
            object_file_offset,
            tag,
            format!("UDP{protocol_suffix}"),
            format_ip(&local),
            port,
            "*".to_string(),
            0,
            "",
            pid,
            process_name,
            created_time_filetime,
        ));
    } else {
        endpoints.push(endpoint_row(
            object_address,
            object_file_offset,
            tag,
            "UDPv4".to_string(),
            "0.0.0.0".to_string(),
            port,
            "*".to_string(),
            0,
            "",
            pid,
            process_name.clone(),
            created_time_filetime,
        ));
        if address_width == 16 {
            endpoints.push(endpoint_row(
                object_address,
                object_file_offset,
                tag,
                "UDPv6".to_string(),
                "::".to_string(),
                port,
                "*".to_string(),
                0,
                "",
                pid,
                process_name,
                created_time_filetime,
            ));
        }
    }
    Ok(Some(endpoints))
}

#[allow(clippy::too_many_arguments)]
fn endpoint_row(
    object_address: u64,
    object_file_offset: u64,
    tag: &[u8],
    protocol: String,
    local_address: String,
    local_port: u16,
    foreign_address: String,
    foreign_port: u16,
    state: &'static str,
    pid: Option<u64>,
    process_name: Option<String>,
    created_time_filetime: Option<u64>,
) -> WindowsNetworkEndpoint {
    WindowsNetworkEndpoint {
        object_file_offset,
        object_physical_address: object_address,
        pool_tag: String::from_utf8_lossy(tag).to_string(),
        protocol,
        local_address,
        local_port,
        foreign_address,
        foreign_port,
        state: (!state.is_empty()).then_some(state),
        pid,
        process_name,
        created_time_filetime,
        active_table_member: None,
    }
}

fn address_family(value: u16) -> Option<(&'static str, usize)> {
    match value {
        2 => Some(("v4", 4)),
        0x17 => Some(("v6", 16)),
        _ => None,
    }
}

fn tcp_state(value: u32) -> Option<&'static str> {
    Some(match value {
        0 => "CLOSED",
        1 => "LISTENING",
        2 => "SYN_SENT",
        3 => "SYN_RCVD",
        4 => "ESTABLISHED",
        5 => "FIN_WAIT1",
        6 => "FIN_WAIT2",
        7 => "CLOSE_WAIT",
        8 => "CLOSING",
        9 => "LAST_ACK",
        12 => "TIME_WAIT",
        13 => "DELETE_TCB",
        _ => return None,
    })
}

fn format_ip(bytes: &[u8]) -> String {
    match bytes.len() {
        4 => Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).to_string(),
        16 => Ipv6Addr::from(<[u8; 16]>::try_from(bytes).unwrap()).to_string(),
        _ => "unknown".to_string(),
    }
}

fn read_owner(
    image: &MemoryImage,
    kernel_dtb: u64,
    owner_pointer: u64,
) -> Result<Option<(u64, String)>> {
    if owner_pointer == 0 {
        return Ok(None);
    }
    let pid = read_kernel_u64(
        image,
        kernel_dtb,
        checked_address(owner_pointer, X64_PROCESS_ID_OFFSET)?,
    )?;
    if pid == 0 || pid > MAX_PID {
        bail!("network owner EPROCESS has an implausible PID");
    }
    let image_name = read_kernel_range(
        image,
        kernel_dtb,
        checked_address(owner_pointer, X64_IMAGE_NAME_OFFSET)?,
        15,
    )?;
    let name_len = image_name
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(image_name.len());
    let name = &image_name[..name_len];
    if name.is_empty()
        || !name
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(*byte, b'.' | b'_' | b'-' | b'$'))
    {
        bail!("network owner EPROCESS has an implausible image name");
    }
    let name = String::from_utf8_lossy(name).to_string();
    Ok(Some((pid, name)))
}

fn read_local_address(
    image: &MemoryImage,
    kernel_dtb: u64,
    local_address_object: u64,
    address_width: usize,
) -> Result<Vec<u8>> {
    if local_address_object == 0 {
        bail!("network endpoint local-address pointer is null");
    }
    let data_pointer = read_kernel_pointer(
        image,
        kernel_dtb,
        checked_address(local_address_object, 0x10)?,
    )?;
    let address_pointer = read_kernel_pointer(image, kernel_dtb, data_pointer)?;
    read_kernel_range(image, kernel_dtb, address_pointer, address_width)
}

fn read_object_pointer(image: &MemoryImage, object: u64, offset: u64) -> Result<u64> {
    read_physical_pointer(
        image,
        object
            .checked_add(offset)
            .context("object pointer address overflow")?,
    )
}

fn checked_address(base: u64, offset: u64) -> Result<u64> {
    base.checked_add(offset)
        .context("kernel virtual address overflows")
}

fn read_object_u32(image: &MemoryImage, object: u64, offset: u64) -> Result<u32> {
    read_physical_u32(
        image,
        object
            .checked_add(offset)
            .context("object field address overflow")?,
    )
}

fn read_object_u64(image: &MemoryImage, object: u64, offset: u64) -> Result<u64> {
    read_physical_u64(
        image,
        object
            .checked_add(offset)
            .context("object field address overflow")?,
    )
}

fn read_object_be_u16(image: &MemoryImage, object: u64, offset: u64) -> Result<u16> {
    let address = object
        .checked_add(offset)
        .context("object port address overflow")?;
    let bytes = image.read_page_frame_range(address, 2)?;
    Ok(u16::from_be_bytes(bytes.try_into().unwrap()))
}

fn read_physical_pointer(image: &MemoryImage, address: u64) -> Result<u64> {
    read_physical_u64(image, address)
}

fn read_physical_u64(image: &MemoryImage, address: u64) -> Result<u64> {
    let bytes = image.read_page_frame_range(address, 8)?;
    Ok(u64::from_le_bytes(bytes.try_into().unwrap()))
}

fn read_physical_u32(image: &MemoryImage, address: u64) -> Result<u32> {
    let bytes = image.read_page_frame_range(address, 4)?;
    Ok(u32::from_le_bytes(bytes.try_into().unwrap()))
}

fn read_kernel_pointer(image: &MemoryImage, dtb: u64, address: u64) -> Result<u64> {
    read_kernel_u64(image, dtb, address)
}

fn read_kernel_u16(image: &MemoryImage, dtb: u64, address: u64) -> Result<u16> {
    let bytes = read_kernel_range(image, dtb, address, 2)?;
    Ok(u16::from_le_bytes(bytes.try_into().unwrap()))
}

fn read_kernel_u64(image: &MemoryImage, dtb: u64, address: u64) -> Result<u64> {
    let bytes = read_kernel_range(image, dtb, address, 8)?;
    Ok(u64::from_le_bytes(bytes.try_into().unwrap()))
}

fn read_kernel_range(
    image: &MemoryImage,
    dtb: u64,
    address: u64,
    length: usize,
) -> Result<Vec<u8>> {
    read_virtual_range_x86_64(image, dtb, address, length)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows_processes::WindowsProcess;
    use std::fs::File;
    use std::io::Write;

    #[test]
    fn decodes_supported_address_families_and_tcp_states() {
        assert_eq!(address_family(2), Some(("v4", 4)));
        assert_eq!(address_family(0x17), Some(("v6", 16)));
        assert_eq!(address_family(10), None);
        assert_eq!(tcp_state(4), Some("ESTABLISHED"));
        assert_eq!(tcp_state(10), None);
        assert_eq!(format_ip(&[10, 1, 2, 3]), "10.1.2.3");
        assert_eq!(format_ip(&[0; 16]), "::");
        assert!(checked_address(u64::MAX, 1).is_err());
    }

    #[test]
    fn scans_a_synthetic_tcp_endpoint_pool_allocation() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("win7-network.raw");
        let mut bytes = vec![0u8; 0x10_000];
        let virtual_base = 0xffff_8000_0000_0000u64;

        write_u64(&mut bytes, 0x1000 + 256 * 8, 0x2003);
        write_u64(&mut bytes, 0x2000, 0x3003);
        write_u64(&mut bytes, 0x3000, 0x4003);
        for page in 5..=10u64 {
            write_u64(
                &mut bytes,
                (0x4000 + page * 8) as usize,
                (page * 0x1000) | 3,
            );
        }

        let object = 0xb000usize;
        let pool_header = object - POOL_HEADER_SIZE as usize;
        let pool_header_word = (0x30u32 << 16) | (2 << 24);
        write_u32(&mut bytes, pool_header, pool_header_word);
        bytes[pool_header + 4..pool_header + 8].copy_from_slice(TCP_ENDPOINT_TAG);

        write_u64(&mut bytes, object + 0x18, virtual_base + 0x5000);
        write_u64(&mut bytes, object + 0x20, virtual_base + 0x6000);
        write_u16(&mut bytes, 0x5000 + 0x14, 2);
        write_u64(&mut bytes, 0x6000, virtual_base + 0x7000);
        write_u64(&mut bytes, 0x6000 + 0x10, virtual_base + 0xa000);
        write_u64(&mut bytes, 0x7000 + 0x10, virtual_base + 0x8000);
        write_u64(&mut bytes, 0x8000, virtual_base + 0x9000);
        bytes[0x9000..0x9004].copy_from_slice(&[127, 0, 0, 1]);
        bytes[0xa000..0xa004].copy_from_slice(&[10, 1, 2, 3]);
        write_u32(&mut bytes, object + 0x68, 4);
        bytes[object + 0x6c..object + 0x6e].copy_from_slice(&49152u16.to_be_bytes());
        bytes[object + 0x6e..object + 0x70].copy_from_slice(&443u16.to_be_bytes());
        File::create(&path).unwrap().write_all(&bytes).unwrap();
        let image = MemoryImage::open(&path).unwrap();
        let process_result = WindowsProcessResult {
            extractor: "windows_processes",
            status: "found",
            strategy: "synthetic fixture",
            selected_layout: Some("Windows 6.1.7601 x64"),
            selected_paging_mode: None,
            symbol_source: None,
            peb_layout: None,
            vad_layout: None,
            kernel_module_layout: None,
            ps_loaded_module_list_rva: None,
            thread_layout: None,
            handle_layout: None,
            registry_layout: None,
            context_evidence: Vec::new(),
            completed_checks: Vec::new(),
            active_list_status: "unsupported",
            active_list_count: None,
            active_list_diagnostic: None,
            page_frame_source: image.page_frame_source(),
            processes: vec![WindowsProcess {
                file_offset: 0,
                physical_address: 0,
                pid: 4,
                parent_pid: 0,
                create_time_filetime: None,
                exit_time_filetime: None,
                active_threads: None,
                wow64: None,
                image_name: "System".to_string(),
                active_links: [0, 0],
                directory_table_base: 0x1000,
                peb_address: None,
                kernel_virtual_address: None,
                physical_candidate_scan_member: None,
                active_list_member: None,
            }],
            result_limit: 1,
            truncated: false,
            limitations: Vec::new(),
        };

        let result = extract_windows_network(&image, &process_result, None, 10).unwrap();
        assert_eq!(result.status, "found");
        assert_eq!(result.pool_candidates, 1);
        assert_eq!(result.rejected_candidates, 0);
        assert_eq!(result.endpoints.len(), 1);
        assert_eq!(result.endpoints[0].object_physical_address, object as u64);
        assert_eq!(result.endpoints[0].protocol, "TCPv4");
        assert_eq!(result.endpoints[0].local_address, "127.0.0.1");
        assert_eq!(result.endpoints[0].local_port, 49152);
        assert_eq!(result.endpoints[0].foreign_address, "10.1.2.3");
        assert_eq!(result.endpoints[0].foreign_port, 443);
        assert_eq!(result.endpoints[0].state, Some("ESTABLISHED"));
    }

    #[test]
    fn scans_a_synthetic_xp_tcpt_pool_allocation() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("xp-network.raw");
        let mut bytes = vec![0u8; 0x4000];
        let object = 0x2000usize;
        let header = object - 8;
        let block_size = 0x33u16;
        write_u16(&mut bytes, header, 0);
        write_u16(&mut bytes, header + 2, block_size | (1 << 9));
        bytes[header + 4..header + 8].copy_from_slice(XP_TCP_CONNECTION_TAG);
        write_u32(&mut bytes, object, 0x8123_4560);
        bytes[object + 0x0c..object + 0x10].copy_from_slice(&[41, 168, 5, 140]);
        bytes[object + 0x10..object + 0x14].copy_from_slice(&[172, 16, 112, 128]);
        bytes[object + 0x14..object + 0x16].copy_from_slice(&8080u16.to_be_bytes());
        bytes[object + 0x16..object + 0x18].copy_from_slice(&1038u16.to_be_bytes());
        write_u32(&mut bytes, object + 0x18, 1484);
        let socket_object = 0x3000usize;
        let socket_header = socket_object - 8;
        write_u16(&mut bytes, socket_header, 0);
        write_u16(&mut bytes, socket_header + 2, 0x2c | (1 << 9));
        bytes[socket_header + 4..socket_header + 8].copy_from_slice(XP_ADDRESS_OBJECT_TAG);
        write_u32(&mut bytes, socket_object, 0x8123_4564);
        bytes[socket_object + 0x2c..socket_object + 0x30].copy_from_slice(&[172, 16, 112, 128]);
        bytes[socket_object + 0x30..socket_object + 0x32].copy_from_slice(&1900u16.to_be_bytes());
        write_u16(&mut bytes, socket_object + 0x32, 17);
        write_u32(&mut bytes, socket_object + 0x148, 1220);
        File::create(&path).unwrap().write_all(&bytes).unwrap();
        let image = MemoryImage::open(&path).unwrap();
        let process_result = WindowsProcessResult {
            extractor: "windows_processes",
            status: "found",
            strategy: "synthetic fixture",
            selected_layout: Some("Windows XP SP3 x86"),
            selected_paging_mode: Some("PAE"),
            symbol_source: None,
            peb_layout: None,
            vad_layout: None,
            kernel_module_layout: None,
            ps_loaded_module_list_rva: None,
            thread_layout: None,
            handle_layout: None,
            registry_layout: None,
            context_evidence: Vec::new(),
            completed_checks: Vec::new(),
            active_list_status: "unsupported",
            active_list_count: None,
            active_list_diagnostic: None,
            page_frame_source: image.page_frame_source(),
            processes: vec![
                WindowsProcess {
                    file_offset: 0,
                    physical_address: 0,
                    pid: 1484,
                    parent_pid: 1000,
                    create_time_filetime: None,
                    exit_time_filetime: None,
                    active_threads: None,
                    wow64: None,
                    image_name: "explorer.exe".to_string(),
                    active_links: [0, 0],
                    directory_table_base: 0x1000,
                    peb_address: None,
                    kernel_virtual_address: None,
                    physical_candidate_scan_member: None,
                    active_list_member: None,
                },
                WindowsProcess {
                    file_offset: 0,
                    physical_address: 0,
                    pid: 1220,
                    parent_pid: 4,
                    create_time_filetime: None,
                    exit_time_filetime: None,
                    active_threads: None,
                    wow64: None,
                    image_name: "svchost.exe".to_string(),
                    active_links: [0, 0],
                    directory_table_base: 0x1000,
                    peb_address: None,
                    kernel_virtual_address: None,
                    physical_candidate_scan_member: None,
                    active_list_member: None,
                },
            ],
            result_limit: 1,
            truncated: false,
            limitations: Vec::new(),
        };

        let result = extract_windows_network(&image, &process_result, None, 10).unwrap();
        assert_eq!(result.status, "found");
        assert_eq!(result.strategy, "windows_xp_x86_pool_tag_scan");
        assert_eq!(result.active_tcp_table_status, "incomplete");
        assert!(result.active_tcp_table_detail.is_some());
        assert_eq!(result.active_socket_table_status, "incomplete");
        assert!(result.active_socket_table_detail.is_some());
        assert_eq!(result.scanned_pool_tags, 2);
        assert_eq!(result.pool_candidates, 2);
        assert_eq!(result.rejected_candidates, 0);
        assert_eq!(result.endpoints.len(), 2);
        let connection = &result.endpoints[0];
        assert_eq!(connection.active_table_member, None);
        assert_eq!(connection.object_physical_address, object as u64);
        assert_eq!(connection.local_address, "172.16.112.128");
        assert_eq!(connection.local_port, 1038);
        assert_eq!(connection.foreign_address, "41.168.5.140");
        assert_eq!(connection.foreign_port, 8080);
        assert_eq!(connection.pid, Some(1484));
        assert_eq!(connection.process_name.as_deref(), Some("explorer.exe"));
        assert_eq!(connection.state, None);
        let socket = &result.endpoints[1];
        assert_eq!(socket.active_table_member, None);
        assert_eq!(socket.object_physical_address, socket_object as u64);
        assert_eq!(socket.pool_tag, "TCPA");
        assert_eq!(socket.protocol, "UDPv4");
        assert_eq!(socket.local_address, "172.16.112.128");
        assert_eq!(socket.local_port, 1900);
        assert_eq!(socket.foreign_address, "*");
        assert_eq!(socket.foreign_port, 0);
        assert_eq!(socket.pid, Some(1220));
        assert_eq!(socket.process_name.as_deref(), Some("svchost.exe"));
    }

    fn write_u16(bytes: &mut [u8], offset: usize, value: u16) {
        bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn write_u32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn write_u64(bytes: &mut [u8], offset: usize, value: u64) {
        bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }
}
