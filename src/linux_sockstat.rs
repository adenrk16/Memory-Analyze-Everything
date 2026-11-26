use anyhow::Result;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::linux_file_descriptors::{LinuxFileDescriptorResult, scan_linux_file_descriptors};
use crate::linux_process_memory::{
    dwarf_member_offset, dwarf_structure_size, infer_direct_map_base, isf_member_offset,
    isf_structure_size, read_pointer,
};
use crate::linux_processes::{
    LinuxProcessResult, LinuxProfile, is_kernel_pointer, parse_task_layout_from_profile,
    scan_linux_processes,
};

const MAX_RESULTS: usize = 100_000;
const BPF_OBJECT_NAME_LEN: usize = 16;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxSockStatEntry {
    pub pid: u32,
    pub tgid: u32,
    pub comm: String,
    pub fd: u32,
    pub file_object: u64,
    pub socket_address: u64,
    pub family: Option<String>,
    pub family_number: Option<u16>,
    pub socket_type: Option<String>,
    pub socket_type_number: Option<u16>,
    pub protocol: Option<String>,
    pub protocol_number: Option<u8>,
    pub state: Option<String>,
    pub state_number: Option<u8>,
    pub filter_address: Option<u64>,
    pub filter_type: Option<String>,
    pub bpf_filter_type: Option<String>,
    pub bpf_program_address: Option<u64>,
    pub bpf_program_id: Option<u32>,
    pub bpf_program_name: Option<String>,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxSockStatResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub descriptor_scan_status: &'static str,
    pub pid_filter: Option<u32>,
    pub socket_descriptor_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub sockets: Vec<LinuxSockStatEntry>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Copy, Debug)]
struct SockStatLayout {
    pointer_width: usize,
    sock_size: usize,
    sk_family: usize,
    sk_type: Option<usize>,
    sk_protocol: Option<usize>,
    sk_state: Option<usize>,
    sk_filter: Option<usize>,
    sk_reuseport_cb: Option<usize>,
    filter_size: Option<usize>,
    filter_prog: Option<usize>,
    reuseport_size: Option<usize>,
    reuseport_prog: Option<usize>,
    bpf_prog_size: Option<usize>,
    bpf_prog_type: Option<usize>,
    bpf_prog_aux: Option<usize>,
    bpf_aux_size: Option<usize>,
    bpf_aux_id: Option<usize>,
    bpf_aux_name: Option<usize>,
}

#[derive(Default)]
struct FilterDetails {
    address: Option<u64>,
    filter_type: Option<String>,
    bpf_filter_type: Option<String>,
    program_address: Option<u64>,
    program_id: Option<u32>,
    program_name: Option<String>,
}

/// Recover process-visible Linux sockets and attached classic/eBPF filter metadata.
pub fn scan_linux_sockstat(
    image: &MemoryImage,
    pid_filter: Option<u32>,
    max_results: usize,
) -> Result<LinuxSockStatResult> {
    let process_scan = scan_linux_processes(image, MAX_RESULTS)?;
    let descriptors = scan_linux_file_descriptors(image, &process_scan, pid_filter, MAX_RESULTS)?;
    Ok(scan_linux_sockstat_with_descriptors(
        image,
        &process_scan,
        &descriptors,
        pid_filter,
        max_results,
    ))
}

pub(crate) fn scan_linux_sockstat_with_descriptors(
    image: &MemoryImage,
    process_scan: &LinuxProcessResult,
    descriptors: &LinuxFileDescriptorResult,
    pid_filter: Option<u32>,
    max_results: usize,
) -> LinuxSockStatResult {
    let max_results = max_results.clamp(1, MAX_RESULTS);
    let Some(profile) = descriptors.profile.as_ref() else {
        return empty_result(
            "unsupported",
            process_scan,
            descriptors.status,
            pid_filter,
            max_results,
            "file descriptor extraction did not resolve a compatible Linux profile",
        );
    };
    let Some(direct_map) = descriptors
        .direct_map_base
        .or_else(|| infer_direct_map_base(&process_scan.tasks))
    else {
        return empty_result(
            "unsupported",
            process_scan,
            descriptors.status,
            pid_filter,
            max_results,
            "kernel direct-map translation is unavailable for socket objects",
        );
    };
    let Some(release) = process_scan.kernel_release.as_deref() else {
        return empty_result(
            "unsupported",
            process_scan,
            descriptors.status,
            pid_filter,
            max_results,
            "Linux kernel release is unavailable",
        );
    };
    let Some(layout) = parse_layout(profile) else {
        return empty_result(
            "unsupported",
            process_scan,
            descriptors.status,
            pid_filter,
            max_results,
            "selected profile does not describe the Linux sock and filter layouts",
        );
    };

    let mut sockets = Vec::new();
    let mut diagnostics = 0usize;
    let mut truncated = false;
    for process in &descriptors.processes {
        if process.pid == 0 || pid_filter.is_some_and(|pid| pid != process.pid) {
            continue;
        }
        for descriptor in &process.descriptors {
            let Some(socket_address) = descriptor.socket_kernel_address else {
                continue;
            };
            if sockets.len() == max_results {
                truncated = true;
                break;
            }
            let (family_number, socket_type_number, protocol_number, state_number, mut diagnostic) =
                match read_socket_fields(image, socket_address, direct_map, &layout) {
                    Some(fields) => fields,
                    None => {
                        diagnostics += 1;
                        (
                            None,
                            None,
                            None,
                            None,
                            Some("sock structure is unreadable".into()),
                        )
                    }
                };
            let filter = read_filter_details(image, socket_address, direct_map, &layout);
            if filter.is_none() && (layout.sk_filter.is_some() || layout.sk_reuseport_cb.is_some())
            {
                diagnostics += 1;
                if diagnostic.is_none() {
                    diagnostic =
                        Some("socket filter pointer or filter object is unreadable".into());
                }
            }
            sockets.push(LinuxSockStatEntry {
                pid: process.pid,
                tgid: process.tgid,
                comm: process.comm.clone(),
                fd: descriptor.fd,
                file_object: descriptor.file_object,
                socket_address,
                family: family_number.map(socket_family_name).map(str::to_string),
                family_number,
                socket_type: socket_type_number.map(socket_type_name).map(str::to_string),
                socket_type_number,
                protocol: protocol_number.map(protocol_name).map(str::to_string),
                protocol_number,
                state: state_number.map(socket_state_name).map(str::to_string),
                state_number,
                filter_address: filter.as_ref().and_then(|filter| filter.address),
                filter_type: filter
                    .as_ref()
                    .and_then(|filter| filter.filter_type.clone()),
                bpf_filter_type: filter
                    .as_ref()
                    .and_then(|filter| filter.bpf_filter_type.clone()),
                bpf_program_address: filter.as_ref().and_then(|filter| filter.program_address),
                bpf_program_id: filter.as_ref().and_then(|filter| filter.program_id),
                bpf_program_name: filter.and_then(|filter| filter.program_name),
                diagnostic,
            });
        }
        if truncated {
            break;
        }
    }
    let descriptor_complete = matches!(descriptors.status, "found" | "not_found")
        && !descriptors.truncated
        && descriptors
            .processes
            .iter()
            .all(|process| process.status != "incomplete");
    let status = if truncated || diagnostics > 0 || !descriptor_complete {
        "incomplete"
    } else if sockets.is_empty() {
        "not_found"
    } else {
        "found"
    };
    let mut limitations = vec![
        "This view reports sockets reachable through process file descriptors; unreferenced kernel sockets are outside this scan.".into(),
        "Network namespace IDs, endpoint formatting for non-IP socket families, and image comparison with Volatility remain pending.".into(),
        "Classic BPF filters are identified from sk_filter; eBPF ID/name fields are available only when the exact profile describes bpf_prog and bpf_prog_aux.".into(),
    ];
    if diagnostics > 0 {
        limitations.push(format!(
            "{diagnostics} socket or filter structures were unreadable or incomplete."
        ));
    }
    if truncated {
        limitations.push(format!(
            "Socket descriptor output reached the {max_results} row limit."
        ));
    }
    if !descriptor_complete {
        limitations.push(format!(
            "Open file descriptor extraction was {} and limits socket coverage.",
            descriptors.status
        ));
    }
    LinuxSockStatResult {
        extractor: "linux_sockstat",
        status,
        kernel_release: Some(release.to_string()),
        profile_source: Some(profile.source.clone()),
        descriptor_scan_status: descriptors.status,
        pid_filter,
        socket_descriptor_count: sockets.len(),
        result_limit: max_results,
        truncated,
        sockets,
        completed_checks: vec![
            "reused the exact-profile process file-descriptor walk and followed socket.sk pointers"
                .into(),
            "read socket family, type, protocol, and state where available".into(),
            "checked sk_filter and sk_reuseport_cb for classic/eBPF program metadata".into(),
        ],
        limitations,
    }
}

fn empty_result(
    status: &'static str,
    source: &LinuxProcessResult,
    descriptor_status: &'static str,
    pid_filter: Option<u32>,
    result_limit: usize,
    diagnostic: &str,
) -> LinuxSockStatResult {
    LinuxSockStatResult {
        extractor: "linux_sockstat",
        status,
        kernel_release: source.kernel_release.clone(),
        profile_source: source.profile_source.clone(),
        descriptor_scan_status: descriptor_status,
        pid_filter,
        socket_descriptor_count: 0,
        result_limit,
        truncated: false,
        sockets: Vec::new(),
        completed_checks: Vec::new(),
        limitations: vec![diagnostic.to_string()],
    }
}

fn parse_layout(profile: &LinuxProfile) -> Option<SockStatLayout> {
    let task = parse_task_layout_from_profile(profile)?;
    let pointer_width = task.pointer_width;
    if !matches!(pointer_width, 4 | 8) {
        return None;
    }
    let sock_size = profile_size(profile, "sock")?;
    let sk_family = profile_member(profile, "sock", "sk_family")?;
    let layout = SockStatLayout {
        pointer_width,
        sock_size,
        sk_family,
        sk_type: profile_member(profile, "sock", "sk_type"),
        sk_protocol: profile_member(profile, "sock", "sk_protocol"),
        sk_state: profile_member(profile, "sock", "sk_state"),
        sk_filter: profile_member(profile, "sock", "sk_filter"),
        sk_reuseport_cb: profile_member(profile, "sock", "sk_reuseport_cb"),
        filter_size: profile_size(profile, "sk_filter"),
        filter_prog: profile_member(profile, "sk_filter", "prog"),
        reuseport_size: profile_size(profile, "sock_reuseport"),
        reuseport_prog: profile_member(profile, "sock_reuseport", "prog"),
        bpf_prog_size: profile_size(profile, "bpf_prog"),
        bpf_prog_type: profile_member(profile, "bpf_prog", "type"),
        bpf_prog_aux: profile_member(profile, "bpf_prog", "aux"),
        bpf_aux_size: profile_size(profile, "bpf_prog_aux"),
        bpf_aux_id: profile_member(profile, "bpf_prog_aux", "id"),
        bpf_aux_name: profile_member(profile, "bpf_prog_aux", "name"),
    };
    if sock_size == 0
        || sock_size > 1024 * 1024
        || sk_family.checked_add(2)? > sock_size
        || layout
            .sk_type
            .is_some_and(|offset| offset.checked_add(2).is_none_or(|end| end > sock_size))
        || layout
            .sk_protocol
            .is_some_and(|offset| offset.checked_add(1).is_none_or(|end| end > sock_size))
        || layout
            .sk_state
            .is_some_and(|offset| offset.checked_add(1).is_none_or(|end| end > sock_size))
        || layout.sk_filter.is_some_and(|offset| {
            offset
                .checked_add(pointer_width)
                .is_none_or(|end| end > sock_size)
        })
        || layout.sk_reuseport_cb.is_some_and(|offset| {
            offset
                .checked_add(pointer_width)
                .is_none_or(|end| end > sock_size)
        })
    {
        return None;
    }
    Some(layout)
}

fn profile_member(profile: &LinuxProfile, structure: &str, member: &str) -> Option<usize> {
    profile
        .isf
        .as_ref()
        .and_then(|isf| isf_member_offset(isf, structure, member))
        .or_else(|| dwarf_member_offset(&profile.dwarf, structure, member))
}

fn profile_size(profile: &LinuxProfile, structure: &str) -> Option<usize> {
    profile
        .isf
        .as_ref()
        .and_then(|isf| isf_structure_size(isf, structure))
        .or_else(|| dwarf_structure_size(&profile.dwarf, structure))
}

fn read_socket_fields(
    image: &MemoryImage,
    address: u64,
    direct_map: u64,
    layout: &SockStatLayout,
) -> Option<(
    Option<u16>,
    Option<u16>,
    Option<u8>,
    Option<u8>,
    Option<String>,
)> {
    let bytes = read_kernel_object(
        image,
        address,
        direct_map,
        layout.sock_size,
        layout.pointer_width,
    )?;
    let family = read_u16(&bytes, layout.sk_family);
    let socket_type = layout.sk_type.and_then(|offset| read_u16(&bytes, offset));
    let protocol = layout
        .sk_protocol
        .and_then(|offset| bytes.get(offset).copied());
    let state = layout
        .sk_state
        .and_then(|offset| bytes.get(offset).copied());
    let diagnostic = family
        .is_none()
        .then(|| "sock.sk_family is unreadable".into());
    Some((family, socket_type, protocol, state, diagnostic))
}

fn read_filter_details(
    image: &MemoryImage,
    socket_address: u64,
    direct_map: u64,
    layout: &SockStatLayout,
) -> Option<FilterDetails> {
    let socket = read_kernel_object(
        image,
        socket_address,
        direct_map,
        layout.sock_size,
        layout.pointer_width,
    )?;
    let (filter_address, filter_kind, filter_size, program_offset) =
        if let Some(offset) = layout.sk_filter {
            let pointer = read_pointer(&socket, offset, layout.pointer_width)
                .filter(|address| is_kernel_pointer(*address, layout.pointer_width));
            if pointer.is_some() {
                (
                    pointer,
                    "socket_filter",
                    layout.filter_size,
                    layout.filter_prog,
                )
            } else if let Some(offset) = layout.sk_reuseport_cb {
                let pointer = read_pointer(&socket, offset, layout.pointer_width)
                    .filter(|address| is_kernel_pointer(*address, layout.pointer_width));
                (
                    pointer,
                    "reuseport_filter",
                    layout.reuseport_size,
                    layout.reuseport_prog,
                )
            } else {
                (None, "socket_filter", None, None)
            }
        } else if let Some(offset) = layout.sk_reuseport_cb {
            let pointer = read_pointer(&socket, offset, layout.pointer_width)
                .filter(|address| is_kernel_pointer(*address, layout.pointer_width));
            (
                pointer,
                "reuseport_filter",
                layout.reuseport_size,
                layout.reuseport_prog,
            )
        } else {
            return Some(FilterDetails::default());
        };
    let mut details = FilterDetails {
        address: filter_address,
        filter_type: filter_address.map(|_| filter_kind.to_string()),
        ..FilterDetails::default()
    };
    let Some(filter_address) = filter_address else {
        return Some(details);
    };
    let Some((filter_size, program_offset)) = filter_size.zip(program_offset) else {
        details.bpf_filter_type = Some("cBPF_or_unresolved".into());
        return Some(details);
    };
    let Some(filter_bytes) = read_kernel_object(
        image,
        filter_address,
        direct_map,
        filter_size,
        layout.pointer_width,
    ) else {
        return None;
    };
    let program_address = read_pointer(&filter_bytes, program_offset, layout.pointer_width)
        .filter(|address| is_kernel_pointer(*address, layout.pointer_width));
    let Some(program_address) = program_address else {
        details.bpf_filter_type = Some("cBPF".into());
        return Some(details);
    };
    details.program_address = Some(program_address);
    let Some((prog_size, type_offset)) = layout.bpf_prog_size.zip(layout.bpf_prog_type) else {
        details.bpf_filter_type = Some("eBPF_or_unresolved".into());
        return Some(details);
    };
    let Some(program) = read_kernel_object(
        image,
        program_address,
        direct_map,
        prog_size,
        layout.pointer_width,
    ) else {
        return None;
    };
    let program_type = read_u32(&program, type_offset)?;
    details.bpf_filter_type = Some(match program_type {
        0 => "cBPF".into(),
        1 => "eBPF_SOCKET_FILTER".into(),
        other => format!("eBPF_TYPE_{other}"),
    });
    if program_type == 0 {
        return Some(details);
    }
    let Some(aux_offset) = layout.bpf_prog_aux else {
        return Some(details);
    };
    let Some(aux_address) = read_pointer(&program, aux_offset, layout.pointer_width)
        .filter(|address| is_kernel_pointer(*address, layout.pointer_width))
    else {
        return Some(details);
    };
    let Some(aux_size) = layout.bpf_aux_size else {
        return Some(details);
    };
    let Some(aux) = read_kernel_object(
        image,
        aux_address,
        direct_map,
        aux_size,
        layout.pointer_width,
    ) else {
        return None;
    };
    details.program_id = layout.bpf_aux_id.and_then(|offset| read_u32(&aux, offset));
    details.program_name = layout.bpf_aux_name.and_then(|offset| {
        let bytes = aux.get(offset..offset.checked_add(BPF_OBJECT_NAME_LEN)?)?;
        let end = bytes
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(bytes.len());
        let name = String::from_utf8_lossy(&bytes[..end]).into_owned();
        (!name.is_empty()
            && name
                .bytes()
                .all(|byte| byte.is_ascii_graphic() || byte == b'_'))
        .then_some(name)
    });
    Some(details)
}

fn read_kernel_object(
    image: &MemoryImage,
    address: u64,
    direct_map: u64,
    size: usize,
    pointer_width: usize,
) -> Option<Vec<u8>> {
    if size == 0 || size > 1024 * 1024 || !is_kernel_pointer(address, pointer_width) {
        return None;
    }
    let physical = address.checked_sub(direct_map)?;
    image.read_page_frame_range(physical, size).ok()
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn socket_family_name(family: u16) -> &'static str {
    match family {
        1 => "AF_UNIX",
        2 => "AF_INET",
        10 => "AF_INET6",
        16 => "AF_NETLINK",
        17 => "AF_PACKET",
        40 => "AF_VSOCK",
        other => {
            return match other {
                _ => "AF_OTHER",
            };
        }
    }
}

fn socket_type_name(socket_type: u16) -> &'static str {
    match socket_type & 0xf {
        1 => "SOCK_STREAM",
        2 => "SOCK_DGRAM",
        3 => "SOCK_RAW",
        4 => "SOCK_RDM",
        5 => "SOCK_SEQPACKET",
        6 => "SOCK_DCCP",
        10 => "SOCK_PACKET",
        _ => "SOCK_OTHER",
    }
}

fn protocol_name(protocol: u8) -> &'static str {
    match protocol {
        0 => "IPPROTO_IP",
        1 => "IPPROTO_ICMP",
        6 => "IPPROTO_TCP",
        17 => "IPPROTO_UDP",
        41 => "IPPROTO_IPV6",
        58 => "IPPROTO_ICMPV6",
        132 => "IPPROTO_SCTP",
        _ => "IPPROTO_OTHER",
    }
}

fn socket_state_name(state: u8) -> &'static str {
    match state {
        0 => "TCP_CLOSE",
        1 => "TCP_ESTABLISHED",
        2 => "TCP_SYN_SENT",
        3 => "TCP_SYN_RECV",
        4 => "TCP_FIN_WAIT1",
        5 => "TCP_FIN_WAIT2",
        6 => "TCP_TIME_WAIT",
        7 => "TCP_CLOSE_WAIT",
        8 => "TCP_LAST_ACK",
        9 => "TCP_LISTEN",
        10 => "TCP_CLOSING",
        11 => "TCP_NEW_SYN_RECV",
        _ => "SOCKET_STATE_OTHER",
    }
}
