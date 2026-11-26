use anyhow::Result;
use serde::Serialize;
use std::collections::{HashMap, HashSet};

use crate::image::MemoryImage;
use crate::linux_file_descriptors::{LinuxFileDescriptorResult, scan_linux_file_descriptors};
use crate::linux_list_raw::{LinuxRawSocket, scan_linux_list_raw_with_context};
use crate::linux_network::{LinuxNetworkResult, scan_linux_network_with_context};
use crate::linux_process_memory::infer_direct_map_base;
use crate::linux_processes::{LinuxProcessResult, scan_linux_processes};
use crate::linux_sockstat::scan_linux_sockstat_with_descriptors;
use crate::linux_unix_sockets::{LinuxUnixSocketResult, scan_linux_unix_sockets_with_descriptors};

const MAX_SOCKETS: usize = 100_000;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxSockScanOwner {
    pub pid: u32,
    pub tgid: u32,
    pub comm: String,
    pub fd: u32,
    pub file_object: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxSockScanEntry {
    /// Physical address of the socket object when the image has a physical map.
    pub offset: u64,
    pub family: String,
    pub family_number: Option<u16>,
    pub socket_type: String,
    pub protocol: String,
    pub source_address: Option<String>,
    pub source_port: Option<String>,
    pub destination_address: Option<String>,
    pub destination_port: Option<String>,
    pub state: Option<String>,
    pub filter: Option<String>,
    pub owners: Vec<LinuxSockScanOwner>,
    pub owner_status: String,
    pub active_list_member: Option<bool>,
    pub source_scan: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxSockScanResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub socket_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub tcp_udp_raw_status: &'static str,
    pub unix_status: &'static str,
    pub packet_status: &'static str,
    pub descriptor_status: &'static str,
    pub sockets: Vec<LinuxSockScanEntry>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

/// Combine full-memory inet socket scanning with profile-described Unix socket recovery.
///
/// The inet scan walks memory for validated socket candidates, so it can recover
/// sockets that are not reachable from a process file descriptor. Unix sockets
/// are recovered from their kernel table and cross-checked against descriptors.
pub fn scan_linux_sockscan(image: &MemoryImage, max_results: usize) -> Result<LinuxSockScanResult> {
    let max_results = max_results.clamp(1, MAX_SOCKETS);
    let tasks = scan_linux_processes(image, MAX_SOCKETS)?;
    let descriptors = scan_linux_file_descriptors(image, &tasks, None, MAX_SOCKETS)?;
    let (filter_details, descriptor_sockets) =
        descriptor_socket_details(image, &tasks, &descriptors, max_results);
    let inet =
        scan_linux_network_with_context(image, max_results, Some(&tasks), Some(&descriptors))?;
    let unix = scan_linux_unix_sockets_with_descriptors(image, &tasks, &descriptors, max_results)?;
    let packet = scan_linux_list_raw_with_context(image, max_results, &tasks, &descriptors)?;
    let mut result = merge_results(inet, unix, max_results);
    for socket in &mut result.sockets {
        if let Some(filter) = filter_details.get(&socket.offset) {
            socket.filter = Some(filter.clone());
        }
    }
    append_additional_sockets(
        &mut result,
        descriptor_sockets,
        &packet.sockets,
        descriptors.status,
        packet.status,
        descriptors.truncated,
        packet.truncated,
        infer_direct_map_base(&tasks.tasks),
        max_results,
    );
    result.completed_checks.extend(
        packet
            .completed_checks
            .into_iter()
            .map(|check| format!("Packet: {check}")),
    );
    result.limitations.extend(packet.limitations);
    result.limitations.extend(
        packet
            .diagnostics
            .into_iter()
            .map(|item| format!("Packet scan: {item}")),
    );
    Ok(result)
}

fn descriptor_socket_details(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    descriptors: &LinuxFileDescriptorResult,
    max_results: usize,
) -> (HashMap<u64, String>, Vec<LinuxSockScanEntry>) {
    let Some(direct_map) = infer_direct_map_base(&tasks.tasks) else {
        return (HashMap::new(), Vec::new());
    };
    let report = scan_linux_sockstat_with_descriptors(image, tasks, descriptors, None, max_results);
    let mut filters = HashMap::new();
    let mut rows: Vec<LinuxSockScanEntry> = Vec::new();
    let mut row_indices: HashMap<(u64, String), usize> = HashMap::new();
    for socket in report.sockets {
        let Some(offset) = socket.socket_address.checked_sub(direct_map) else {
            continue;
        };
        if let Some(filter_address) = socket.filter_address {
            let mut values = vec![format!("filter=0x{filter_address:x}")];
            if let Some(value) = &socket.filter_type {
                values.push(format!("filter_type={value}"));
            }
            if let Some(value) = &socket.bpf_filter_type {
                values.push(format!("bpf_type={value}"));
            }
            if let Some(value) = socket.bpf_program_id {
                values.push(format!("bpf_id={value}"));
            }
            if let Some(value) = &socket.bpf_program_name {
                values.push(format!("bpf_name={value}"));
            }
            filters.insert(offset, values.join(","));
        }
        let family = socket.family.unwrap_or_else(|| {
            socket
                .family_number
                .map_or_else(|| "AF_UNKNOWN".into(), |number| format!("AF_{number}"))
        });
        let identity = (offset, family.clone());
        let owner = LinuxSockScanOwner {
            pid: socket.pid,
            tgid: socket.tgid,
            comm: socket.comm,
            fd: socket.fd,
            file_object: Some(socket.file_object),
        };
        if let Some(index) = row_indices.get(&identity).copied() {
            if !rows[index]
                .owners
                .iter()
                .any(|existing| existing.pid == owner.pid && existing.fd == owner.fd)
            {
                rows[index].owners.push(owner);
            }
            continue;
        }
        let index = rows.len();
        row_indices.insert(identity, index);
        rows.push(LinuxSockScanEntry {
            offset,
            family,
            family_number: socket.family_number,
            socket_type: socket.socket_type.unwrap_or_else(|| "SOCK_UNKNOWN".into()),
            protocol: socket.protocol.unwrap_or_else(|| "IPPROTO_UNKNOWN".into()),
            source_address: None,
            source_port: None,
            destination_address: None,
            destination_port: None,
            state: socket.state,
            filter: None,
            owners: vec![owner],
            owner_status: "matched".into(),
            active_list_member: None,
            source_scan: "process_fd",
        });
    }
    (filters, rows)
}

fn append_additional_sockets(
    report: &mut LinuxSockScanResult,
    additional: Vec<LinuxSockScanEntry>,
    packet_sockets: &[LinuxRawSocket],
    descriptor_status: &'static str,
    packet_status: &'static str,
    descriptor_truncated: bool,
    packet_truncated: bool,
    direct_map: Option<u64>,
    max_results: usize,
) {
    let mut seen = report
        .sockets
        .iter()
        .enumerate()
        .map(|(index, row)| ((row.offset, row.family.clone()), index))
        .collect::<HashMap<_, _>>();
    for mut row in additional {
        let identity = (row.offset, row.family.clone());
        if let Some(index) = seen.get(&identity).copied() {
            if let Some(existing) = report.sockets.get_mut(index) {
                for owner in row.owners.drain(..) {
                    if !existing
                        .owners
                        .iter()
                        .any(|item| item.pid == owner.pid && item.fd == owner.fd)
                    {
                        existing.owners.push(owner);
                    }
                }
                if existing.filter.is_none() {
                    existing.filter = row.filter;
                }
            }
            continue;
        }
        if report.sockets.len() >= max_results {
            report.truncated = true;
            continue;
        }
        seen.insert(identity, report.sockets.len());
        report.sockets.push(row);
    }

    for packet in packet_sockets {
        let Some(offset) = direct_map.and_then(|base| packet.socket_address.checked_sub(base))
        else {
            continue;
        };
        let identity = (offset, "AF_PACKET".to_string());
        let owners = packet
            .owners
            .iter()
            .map(|owner| LinuxSockScanOwner {
                pid: owner.pid,
                tgid: owner.tgid,
                comm: owner.comm.clone(),
                fd: owner.fd,
                file_object: Some(owner.file_object),
            })
            .collect::<Vec<_>>();
        if let Some(index) = seen.get(&identity).copied() {
            if let Some(existing) = report.sockets.get_mut(index) {
                existing.active_list_member = Some(true);
                existing.source_scan = "process_fd+packet_socket_list";
                for owner in owners {
                    if !existing
                        .owners
                        .iter()
                        .any(|item| item.pid == owner.pid && item.fd == owner.fd)
                    {
                        existing.owners.push(owner);
                    }
                }
            }
            continue;
        }
        if report.sockets.len() >= max_results {
            report.truncated = true;
            continue;
        }
        seen.insert(identity, report.sockets.len());
        report.sockets.push(LinuxSockScanEntry {
            offset,
            family: "AF_PACKET".into(),
            family_number: Some(17),
            socket_type: "SOCK_UNKNOWN".into(),
            protocol: "PACKET_UNKNOWN".into(),
            source_address: None,
            source_port: None,
            destination_address: None,
            destination_port: None,
            state: None,
            filter: None,
            owner_status: if owners.is_empty() {
                "unmatched"
            } else {
                "matched"
            }
            .into(),
            owners,
            active_list_member: Some(true),
            source_scan: "packet_socket_list",
        });
    }
    report.socket_count = report.sockets.len();
    report.truncated |= descriptor_truncated || packet_truncated;
    report.packet_status = packet_status;
    report.descriptor_status = descriptor_status;
    if report.truncated
        || !matches!(packet_status, "found" | "not_found")
        || !matches!(descriptor_status, "found" | "not_found")
    {
        report.status = "incomplete";
    } else if report.status == "not_found" && report.socket_count > 0 {
        report.status = "found";
    }
    report.completed_checks.push(format!(
        "included process-visible socket families from descriptor scan status {descriptor_status} and global packet socket list status {packet_status}"
    ));
    report.limitations.push(
        "AF_PACKET rows are recovered from packet_sklist when the profile describes that global list; modern per-network-namespace packet lists remain unsupported. Their socket type and protocol remain unknown when no process descriptor exposes the socket. Other non-IP families are included only when process descriptors expose them.".into(),
    );
    if report.truncated {
        report.limitations.push(format!(
            "Combined socket rows or an underlying scan reached the {} row limit.",
            max_results
        ));
    }
}

fn merge_results(
    inet: LinuxNetworkResult,
    unix: LinuxUnixSocketResult,
    max_results: usize,
) -> LinuxSockScanResult {
    let mut sockets = Vec::new();
    let mut seen = HashSet::new();
    let mut truncated = inet.truncated || unix.truncated;
    let release = inet.kernel_release.clone().or(unix.kernel_release.clone());
    let profile = inet.profile_source.clone().or(unix.profile_source.clone());
    let mut limitations = inet
        .limitations
        .iter()
        .map(|item| (*item).to_string())
        .collect::<Vec<_>>();
    limitations.extend(unix.limitations.iter().map(|item| (*item).to_string()));

    for socket in &inet.tcp_sockets {
        let family = if socket.local_address.contains(':') {
            "AF_INET6"
        } else {
            "AF_INET"
        };
        push_inet(
            &mut sockets,
            &mut seen,
            max_results,
            &mut truncated,
            socket.file_offset,
            family,
            "SOCK_STREAM",
            "TCP",
            Some(socket.local_address.clone()),
            Some(socket.local_port.to_string()),
            Some(socket.remote_address.clone()),
            Some(socket.remote_port.to_string()),
            Some(socket.state.clone()),
            &socket.owners,
            socket.owner_status,
            socket.active_list_member,
        );
    }
    for socket in &inet.udp_sockets {
        let family = if socket.local_address.contains(':') {
            "AF_INET6"
        } else {
            "AF_INET"
        };
        push_inet(
            &mut sockets,
            &mut seen,
            max_results,
            &mut truncated,
            socket.file_offset,
            family,
            "SOCK_DGRAM",
            "UDP",
            Some(socket.local_address.clone()),
            Some(socket.local_port.to_string()),
            Some(socket.remote_address.clone()),
            Some(socket.remote_port.to_string()),
            Some(socket.state.clone()),
            &socket.owners,
            socket.owner_status,
            socket.active_list_member,
        );
    }
    for socket in &inet.ip_sockets {
        let family = if socket.local_address.contains(':') {
            "AF_INET6"
        } else {
            "AF_INET"
        };
        push_inet(
            &mut sockets,
            &mut seen,
            max_results,
            &mut truncated,
            socket.file_offset,
            family,
            "SOCK_RAW",
            &format!("IPPROTO_{}", socket.protocol_number),
            Some(socket.local_address.clone()),
            Some(socket.local_port.to_string()),
            Some(socket.remote_address.clone()),
            Some(socket.remote_port.to_string()),
            None,
            &socket.owners,
            socket.owner_status,
            None,
        );
    }
    for socket in &unix.sockets {
        let identity = (socket.file_offset, "AF_UNIX");
        if !seen.insert(identity) {
            continue;
        }
        if sockets.len() == max_results {
            truncated = true;
            break;
        }
        sockets.push(LinuxSockScanEntry {
            offset: socket.file_offset,
            family: "AF_UNIX".into(),
            family_number: Some(1),
            socket_type: socket.socket_type.into(),
            protocol: "UNIX".into(),
            source_address: socket.path.clone(),
            source_port: None,
            destination_address: socket.peer_path.clone(),
            destination_port: None,
            state: Some(socket.state.into()),
            filter: None,
            owners: socket
                .owners
                .iter()
                .map(|owner| LinuxSockScanOwner {
                    pid: owner.pid,
                    tgid: owner.tgid,
                    comm: owner.comm.clone(),
                    fd: owner.fd,
                    file_object: Some(owner.file_object),
                })
                .collect(),
            owner_status: socket.owner_status.into(),
            active_list_member: socket.active_list_member,
            source_scan: "unix_table",
        });
    }

    let status = if truncated
        || matches!(inet.status, "incomplete" | "unsupported" | "blocked")
        || matches!(unix.status, "incomplete" | "unsupported" | "blocked")
    {
        "incomplete"
    } else if sockets.is_empty() {
        "not_found"
    } else {
        "found"
    };
    if truncated {
        limitations.push(format!(
            "Combined output reached the {max_results} socket row limit."
        ));
    }
    if matches!(inet.status, "unsupported" | "blocked") {
        limitations.push(format!(
            "TCP/UDP/raw-IP scanning was {}: {}",
            inet.status,
            inet.completed_checks.join("; ")
        ));
    }
    if matches!(unix.status, "unsupported" | "blocked") {
        limitations.push(format!(
            "Unix-socket scanning was {}: {}",
            unix.status,
            unix.completed_checks.join("; ")
        ));
    }
    let mut completed_checks = inet.completed_checks;
    completed_checks.extend(unix.completed_checks);
    completed_checks.push(
        "merged profile-described TCP, UDP, raw-IP, and Unix-domain socket findings into one table"
            .into(),
    );
    LinuxSockScanResult {
        extractor: "linux_sockscan",
        status,
        kernel_release: release,
        profile_source: profile,
        socket_count: sockets.len(),
        result_limit: max_results,
        truncated,
        tcp_udp_raw_status: inet.status,
        unix_status: unix.status,
        packet_status: "not_attempted",
        descriptor_status: "not_attempted",
        sockets,
        completed_checks,
        limitations,
    }
}

#[allow(clippy::too_many_arguments)]
fn push_inet(
    sockets: &mut Vec<LinuxSockScanEntry>,
    seen: &mut HashSet<(u64, &'static str)>,
    max_results: usize,
    truncated: &mut bool,
    offset: u64,
    family: &'static str,
    socket_type: &'static str,
    protocol: &str,
    source_address: Option<String>,
    source_port: Option<String>,
    destination_address: Option<String>,
    destination_port: Option<String>,
    state: Option<String>,
    owners: &[crate::linux_network::LinuxSocketOwner],
    owner_status: &'static str,
    active_list_member: Option<bool>,
) {
    if !seen.insert((offset, family)) {
        return;
    }
    if sockets.len() == max_results {
        *truncated = true;
        return;
    }
    sockets.push(LinuxSockScanEntry {
        offset,
        family: family.into(),
        family_number: match family {
            "AF_INET" => Some(2),
            "AF_INET6" => Some(10),
            _ => None,
        },
        socket_type: socket_type.into(),
        protocol: protocol.into(),
        source_address,
        source_port,
        destination_address,
        destination_port,
        state,
        filter: None,
        owners: owners
            .iter()
            .map(|owner| LinuxSockScanOwner {
                pid: owner.pid,
                tgid: owner.tgid,
                comm: owner.comm.clone(),
                fd: owner.fd,
                file_object: Some(owner.file_object),
            })
            .collect(),
        owner_status: owner_status.into(),
        active_list_member,
        source_scan: "memory_scan",
    });
}
