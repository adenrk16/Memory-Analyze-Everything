use anyhow::Result;
use serde::Serialize;
use std::collections::{HashMap, HashSet};

use crate::image::MemoryImage;
use crate::linux_dmesg::{read_kernel_virtual_range, resolve_kernel_symbol_runtime};
use crate::linux_file_descriptors::{LinuxFileDescriptorResult, scan_linux_file_descriptors};
use crate::linux_process_memory::{
    dwarf_member_offset, dwarf_structure_size, infer_direct_map_base, isf_member_offset,
    isf_structure_size, read_pointer,
};
use crate::linux_processes::{
    LinuxProcessResult, LinuxProfile, parse_task_layout_from_profile, scan_linux_processes,
};

const MAX_PACKET_SOCKETS: usize = 100_000;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxRawSocketOwner {
    pub pid: u32,
    pub tgid: u32,
    pub comm: String,
    pub fd: u32,
    pub file_object: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxRawSocket {
    pub socket_address: u64,
    pub inode_number: u64,
    pub owners: Vec<LinuxRawSocketOwner>,
    pub owner_status: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxListRawResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub packet_socket_list_address: Option<u64>,
    pub packet_socket_count: usize,
    pub sockets: Vec<LinuxRawSocket>,
    pub owner_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Copy)]
struct RawSocketLayout {
    pointer_width: usize,
    sock_size: usize,
    socket_size: usize,
    inode_size: usize,
    head_first: usize,
    node_next: usize,
    sock_node: usize,
    sock_socket: usize,
    inode_number: usize,
}

impl RawSocketLayout {
    fn parse(profile: &LinuxProfile) -> Option<Self> {
        let task = parse_task_layout_from_profile(profile)?;
        let get = |structure: &str, member: &str| {
            profile
                .isf
                .as_ref()
                .and_then(|isf| isf_member_offset(isf, structure, member))
                .or_else(|| dwarf_member_offset(&profile.dwarf, structure, member))
        };
        let size = |structure: &str| {
            profile
                .isf
                .as_ref()
                .and_then(|isf| isf_structure_size(isf, structure))
                .or_else(|| dwarf_structure_size(&profile.dwarf, structure))
        };
        let common = get("sock", "__sk_common")?;
        let layout = Self {
            pointer_width: task.pointer_width,
            sock_size: size("sock")?,
            socket_size: size("socket")?,
            inode_size: size("inode")?,
            head_first: get("hlist_head", "first")?,
            node_next: get("hlist_node", "next")?,
            sock_node: common.checked_add(get("sock_common", "skc_node")?)?,
            sock_socket: get("sock", "sk_socket")?,
            inode_number: get("inode", "i_ino")?,
        };
        if layout.pointer_width != 8
            || layout.sock_size == 0
            || layout.socket_size == 0
            || layout.inode_size == 0
            || layout.head_first.checked_add(8)? > size("hlist_head")?
            || layout.node_next.checked_add(8)? > size("hlist_node")?
            || layout.sock_node.checked_add(size("hlist_node")?)? > layout.sock_size
            || layout.sock_socket.checked_add(8)? > layout.sock_size
            || layout.inode_number.checked_add(8)? > layout.inode_size
        {
            return None;
        }
        Some(layout)
    }
}

pub fn scan_linux_list_raw(image: &MemoryImage, max_results: usize) -> Result<LinuxListRawResult> {
    let max_results = max_results.clamp(1, MAX_PACKET_SOCKETS);
    let tasks = scan_linux_processes(image, 100_000)?;
    let descriptors = scan_linux_file_descriptors(image, &tasks, None, 1_000_000)?;
    scan_linux_list_raw_with_context(image, max_results, &tasks, &descriptors)
}

pub(crate) fn scan_linux_list_raw_with_context(
    image: &MemoryImage,
    max_results: usize,
    tasks: &LinuxProcessResult,
    descriptors: &LinuxFileDescriptorResult,
) -> Result<LinuxListRawResult> {
    let max_results = max_results.clamp(1, MAX_PACKET_SOCKETS);
    let Some(profile) = descriptors.profile.as_ref() else {
        return Ok(empty_result(
            tasks,
            descriptors,
            max_results,
            "blocked",
            "exact-release kernel profile is unavailable",
        ));
    };
    let Some(direct_map) = descriptors
        .direct_map_base
        .or_else(|| infer_direct_map_base(&tasks.tasks))
    else {
        return Ok(empty_result(
            tasks,
            descriptors,
            max_results,
            "incomplete",
            "kernel direct-map base could not be inferred",
        ));
    };
    let Some(layout) = RawSocketLayout::parse(profile) else {
        return Ok(empty_result(
            tasks,
            descriptors,
            max_results,
            "unsupported",
            "profile does not describe the supported x86_64 packet-socket list structures",
        ));
    };
    let Some((root, list_address)) = resolve_kernel_symbol_runtime(
        image,
        profile,
        &tasks.tasks,
        Some(direct_map),
        "packet_sklist",
    ) else {
        return Ok(empty_result(
            tasks,
            descriptors,
            max_results,
            "unsupported",
            "packet_sklist is unavailable or could not be resolved; per-network-namespace packet socket lists are not yet traversed",
        ));
    };
    let read_virtual =
        |address, length| read_kernel_virtual_range(image, root, Some(direct_map), address, length);
    let Some(head_bytes) = read_virtual(
        list_address,
        layout
            .head_first
            .checked_add(layout.pointer_width)
            .unwrap_or(usize::MAX),
    ) else {
        return Ok(empty_result(
            tasks,
            descriptors,
            max_results,
            "incomplete",
            "packet_sklist head is unreadable",
        ));
    };
    let Some(mut node) = read_pointer(&head_bytes, layout.head_first, layout.pointer_width) else {
        return Ok(empty_result(
            tasks,
            descriptors,
            max_results,
            "incomplete",
            "packet_sklist first pointer is malformed",
        ));
    };
    if node == 0 {
        let status = if descriptors.status == "incomplete" {
            "incomplete"
        } else {
            "not_found"
        };
        return Ok(result(
            tasks,
            descriptors,
            Some(list_address),
            Vec::new(),
            max_results,
            false,
            Vec::new(),
            status,
        ));
    }
    let owners_by_inode = descriptor_owners(descriptors);
    let mut sockets = Vec::new();
    let mut seen = HashSet::new();
    let mut diagnostics = Vec::new();
    let mut truncated = false;
    while node != 0 {
        if !seen.insert(node) {
            diagnostics.push(format!("packet_sklist repeated hlist node 0x{node:x}"));
            break;
        }
        if seen.len() > MAX_PACKET_SOCKETS || sockets.len() >= max_results {
            truncated = true;
            break;
        }
        let Some(sock_address) = u64::try_from(layout.sock_node)
            .ok()
            .and_then(|offset| node.checked_sub(offset))
        else {
            diagnostics.push(format!("hlist node 0x{node:x} precedes its sock member"));
            break;
        };
        let Some(sock_bytes) = read_virtual(sock_address, layout.sock_size) else {
            diagnostics.push(format!("packet socket at 0x{sock_address:x} is unreadable"));
            break;
        };
        let Some(socket_pointer) =
            read_pointer(&sock_bytes, layout.sock_socket, layout.pointer_width)
                .filter(|pointer| *pointer != 0)
        else {
            diagnostics.push(format!(
                "packet socket 0x{sock_address:x} has no struct socket"
            ));
            break;
        };
        let Some(inode_address) = socket_pointer.checked_add(layout.socket_size as u64) else {
            diagnostics.push("packet socket inode address overflows".into());
            break;
        };
        let Some(inode_bytes) = read_virtual(inode_address, layout.inode_size) else {
            diagnostics.push(format!("socket inode at 0x{inode_address:x} is unreadable"));
            break;
        };
        let Some(inode_number) = read_u64(&inode_bytes, layout.inode_number) else {
            diagnostics.push(format!(
                "socket inode number at 0x{inode_address:x} is unreadable"
            ));
            break;
        };
        let owners = owners_by_inode
            .get(&inode_number)
            .cloned()
            .unwrap_or_default();
        sockets.push(LinuxRawSocket {
            socket_address: sock_address,
            inode_number,
            owner_status: if owners.is_empty() {
                "not_found_in_open_descriptors"
            } else {
                "matched"
            },
            owners,
        });
        let Some(node_bytes) = read_virtual(node, layout.node_next + layout.pointer_width) else {
            diagnostics.push(format!("hlist node link at 0x{node:x} is unreadable"));
            break;
        };
        let Some(next) = read_pointer(&node_bytes, layout.node_next, layout.pointer_width) else {
            diagnostics.push(format!("hlist next pointer at 0x{node:x} is malformed"));
            break;
        };
        node = next;
    }
    let status = if !diagnostics.is_empty() || truncated || descriptors.status == "incomplete" {
        "incomplete"
    } else if sockets.is_empty() {
        "not_found"
    } else {
        "found"
    };
    Ok(result(
        tasks,
        descriptors,
        Some(list_address),
        sockets,
        max_results,
        truncated,
        diagnostics,
        status,
    ))
}

fn descriptor_owners(
    descriptors: &LinuxFileDescriptorResult,
) -> HashMap<u64, Vec<LinuxRawSocketOwner>> {
    let mut owners = HashMap::new();
    for process in &descriptors.processes {
        for descriptor in &process.descriptors {
            if let Some(inode) = descriptor.inode_number {
                owners
                    .entry(inode)
                    .or_insert_with(Vec::new)
                    .push(LinuxRawSocketOwner {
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

fn empty_result(
    tasks: &LinuxProcessResult,
    descriptors: &LinuxFileDescriptorResult,
    max_results: usize,
    status: &'static str,
    diagnostic: &str,
) -> LinuxListRawResult {
    result(
        tasks,
        descriptors,
        None,
        Vec::new(),
        max_results,
        false,
        vec![diagnostic.to_string()],
        status,
    )
}

fn result(
    tasks: &LinuxProcessResult,
    descriptors: &LinuxFileDescriptorResult,
    packet_socket_list_address: Option<u64>,
    sockets: Vec<LinuxRawSocket>,
    max_results: usize,
    truncated: bool,
    diagnostics: Vec<String>,
    status: &'static str,
) -> LinuxListRawResult {
    let owner_count = sockets.iter().map(|socket| socket.owners.len()).sum();
    LinuxListRawResult {
        extractor: "linux_list_raw",
        status,
        kernel_release: tasks.kernel_release.clone(),
        profile_source: descriptors.profile_source.clone(),
        packet_socket_list_address,
        packet_socket_count: sockets.len(),
        sockets,
        owner_count,
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks: if packet_socket_list_address.is_some() {
            vec![
                "walked the profile-resolved legacy packet_sklist hlist".into(),
                "matched packet socket inode numbers with process open-file descriptors".into(),
            ]
        } else {
            Vec::new()
        },
        limitations: vec![
            "Only kernels exposing the legacy global packet_sklist are covered; per-network-namespace packet lists remain unsupported.".into(),
            "Sockets without a matching open process descriptor are reported without an owner; kernel-only packet sockets have no process row.".into(),
            "The scan does not determine whether a packet socket enabled promiscuous mode on a network interface.".into(),
            "Volatility output and image comparison remain pending.".into(),
        ],
    }
}

fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?,
    ))
}
