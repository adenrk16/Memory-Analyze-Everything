use anyhow::Result;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::linux_file_descriptors::scan_linux_file_descriptors;
use crate::linux_list_raw::{LinuxRawSocket, scan_linux_list_raw_with_context};
use crate::linux_network::{LinuxTcpSocket, LinuxUdpSocket, scan_linux_network_with_context};
use crate::linux_processes::scan_linux_processes;
use crate::linux_unix_sockets::{LinuxUnixSocket, scan_linux_unix_sockets_with_descriptors};

const MAX_RESULTS: usize = 100_000;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxNetstatResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub process_count: usize,
    pub descriptor_count: usize,
    pub tcp_sockets: Vec<LinuxTcpSocket>,
    pub udp_sockets: Vec<LinuxUdpSocket>,
    pub unix_sockets: Vec<LinuxUnixSocket>,
    pub packet_sockets: Vec<LinuxRawSocket>,
    pub packet_socket_list_address: Option<u64>,
    pub packet_scan_status: &'static str,
    pub result_limit: usize,
    pub tcp_truncated: bool,
    pub udp_truncated: bool,
    pub unix_truncated: bool,
    pub packet_truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

/// Combine the profile-described TCP, UDP, Unix, and packet socket views used by Linux netstat.
pub fn scan_linux_netstat(image: &MemoryImage, max_results: usize) -> Result<LinuxNetstatResult> {
    let max_results = max_results.clamp(1, MAX_RESULTS);
    let tasks = scan_linux_processes(image, MAX_RESULTS)?;
    let descriptors = scan_linux_file_descriptors(image, &tasks, None, MAX_RESULTS)?;
    let network =
        scan_linux_network_with_context(image, max_results, Some(&tasks), Some(&descriptors))?;
    let unix = scan_linux_unix_sockets_with_descriptors(image, &tasks, &descriptors, max_results)?;
    let packet = scan_linux_list_raw_with_context(image, max_results, &tasks, &descriptors)?;

    let status = if network.status == "blocked" && unix.status == "blocked" {
        "blocked"
    } else if network.status == "found"
        && unix.status == "found"
        && matches!(packet.status, "found" | "not_found")
        && !network.truncated
        && !unix.truncated
        && !packet.truncated
    {
        "found"
    } else {
        "incomplete"
    };
    let mut completed_checks = tasks.completed_checks.clone();
    completed_checks.push(format!(
        "shared process and descriptor recovery: {} tasks and {} descriptors",
        tasks.tasks.len(),
        descriptors.total_descriptors
    ));
    completed_checks.extend(
        network
            .completed_checks
            .iter()
            .map(|check| format!("TCP/UDP: {check}")),
    );
    completed_checks.extend(
        unix.completed_checks
            .iter()
            .map(|check| format!("Unix: {check}")),
    );
    completed_checks.extend(
        packet
            .completed_checks
            .iter()
            .map(|check| format!("Packet: {check}")),
    );

    let mut limitations = vec![
        "TCP, UDP, Unix-domain, and packet sockets are recovered by separate profile-described scans; per-network-namespace packet lists and other kernel network objects remain outside this view.".to_string(),
        "The result limit applies independently to TCP, UDP, Unix, and packet socket rows.".to_string(),
        "An empty or incomplete result does not establish that the image contains no sockets.".to_string(),
    ];
    limitations.extend(
        network
            .limitations
            .iter()
            .map(|limitation| format!("TCP/UDP: {limitation}")),
    );
    limitations.extend(
        unix.limitations
            .iter()
            .map(|limitation| format!("Unix: {limitation}")),
    );
    limitations.extend(
        packet
            .limitations
            .iter()
            .map(|limitation| format!("Packet: {limitation}")),
    );

    Ok(LinuxNetstatResult {
        extractor: "linux_netstat",
        status,
        kernel_release: tasks.kernel_release.clone().or(network.kernel_release),
        profile_source: tasks.profile_source.clone().or(network.profile_source),
        process_count: tasks.tasks.len(),
        descriptor_count: descriptors.total_descriptors,
        tcp_sockets: network.tcp_sockets,
        udp_sockets: network.udp_sockets,
        unix_sockets: unix.sockets,
        packet_sockets: packet.sockets,
        packet_socket_list_address: packet.packet_socket_list_address,
        packet_scan_status: packet.status,
        result_limit: max_results,
        tcp_truncated: network.tcp_truncated,
        udp_truncated: network.udp_truncated,
        unix_truncated: unix.truncated,
        packet_truncated: packet.truncated,
        completed_checks,
        limitations,
    })
}
