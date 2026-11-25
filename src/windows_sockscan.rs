use anyhow::Result;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::windows_network::{WindowsNetworkEndpoint, extract_windows_xp_sockscan};
use crate::windows_processes::{is_windows_xp_x86_layout, scan_windows_processes};

const MAX_SOCKETS: usize = 100_000;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsSockScanEntry {
    pub object_file_offset: u64,
    pub object_physical_address: u64,
    pub pid: u64,
    pub local_port: u16,
    pub protocol_number: u16,
    pub protocol: String,
    pub local_address: String,
    pub created_time_filetime: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsSockScanResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub sockets: Vec<WindowsSockScanEntry>,
    pub scanned_pool_tags: usize,
    pub pool_candidates: usize,
    pub rejected_candidates: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Enumerate Windows XP TCPA `_ADDRESS_OBJECT` pool candidates.
pub fn scan_windows_sockscan(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsSockScanResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    let max_results = max_results.clamp(1, MAX_SOCKETS);
    let Some(layout) = processes.selected_layout else {
        return Ok(blocked(
            None,
            max_results,
            "Windows process layout was not identified",
        ));
    };
    if !is_windows_xp_x86_layout(layout) {
        return Ok(blocked(
            Some(layout),
            max_results,
            "Volatility 2 SockScan targets Windows XP/2003; MAE currently supports XP SP2/SP3 x86 only",
        ));
    }
    let network = extract_windows_xp_sockscan(image, &processes, MAX_SOCKETS)?;
    let mut sockets = network
        .endpoints
        .iter()
        .filter(|endpoint| endpoint.pool_tag == "TCPA")
        .map(to_sockscan_entry)
        .collect::<Vec<_>>();
    sockets.sort_unstable_by_key(|socket| socket.object_physical_address);
    let truncated = sockets.len() > max_results;
    sockets.truncate(max_results);
    let status = if truncated {
        "incomplete"
    } else if sockets.is_empty() {
        "not_found"
    } else {
        "found"
    };
    Ok(WindowsSockScanResult {
        extractor: "windows_sockscan",
        status,
        selected_layout: Some(layout),
        sockets,
        scanned_pool_tags: network.scanned_pool_tags,
        pool_candidates: network.pool_candidates,
        rejected_candidates: network.rejected_candidates,
        result_limit: max_results,
        truncated,
        diagnostics: Vec::new(),
        completed_checks: vec![
            "validated XP pool headers, TCPA pool index/type/size, and bounded _ADDRESS_OBJECT fields".into(),
            "reported local address, port, protocol, PID, and creation time when structurally valid".into(),
        ],
        limitations: vec![
            "Supports Windows XP SP2/SP3 x86; Windows 2003 and other XP profiles are not yet handled.",
            "Pool scans can recover freed or stale objects and do not prove a socket was live at capture time.",
            "The object parser validates a stricter subset of TCPA candidates than Volatility's generic pool checks; image comparison is pending.",
            "Creation time remains a raw FILETIME value, and protocol names are currently limited to TCP and UDP.",
        ],
    })
}

fn to_sockscan_entry(endpoint: &WindowsNetworkEndpoint) -> WindowsSockScanEntry {
    WindowsSockScanEntry {
        object_file_offset: endpoint.object_file_offset,
        object_physical_address: endpoint.object_physical_address,
        pid: endpoint.pid.unwrap_or_default(),
        local_port: endpoint.local_port,
        protocol_number: match endpoint.protocol.as_str() {
            "TCPv4" => 6,
            "UDPv4" => 17,
            _ => 0,
        },
        protocol: endpoint.protocol.clone(),
        local_address: endpoint.local_address.clone(),
        created_time_filetime: endpoint.created_time_filetime,
    }
}

fn blocked(
    layout: Option<&'static str>,
    max_results: usize,
    diagnostic: &str,
) -> WindowsSockScanResult {
    WindowsSockScanResult {
        extractor: "windows_sockscan",
        status: "blocked",
        selected_layout: layout,
        sockets: Vec::new(),
        scanned_pool_tags: 0,
        pool_candidates: 0,
        rejected_candidates: 0,
        result_limit: max_results,
        truncated: false,
        diagnostics: vec![diagnostic.to_string()],
        completed_checks: Vec::new(),
        limitations: vec![
            "Supports Windows XP SP2/SP3 x86; Windows 2003 and other XP profiles are not yet handled.",
            "Pool scans can recover freed or stale objects and do not prove a socket was live at capture time.",
            "The object parser validates a stricter subset of TCPA candidates than Volatility's generic pool checks; image comparison is pending.",
            "Creation time remains a raw FILETIME value, and protocol names are currently limited to TCP and UDP.",
        ],
    }
}
