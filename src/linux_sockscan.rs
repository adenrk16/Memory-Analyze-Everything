use anyhow::Result;
use serde::Serialize;
use std::collections::{HashMap, HashSet};

use crate::image::MemoryImage;
use crate::linux_dmesg::{resolve_kernel_symbol_runtime, resolve_kernel_symbol_runtime_x86};
use crate::linux_file_descriptors::{LinuxFileDescriptorResult, scan_linux_file_descriptors};
use crate::linux_list_raw::{LinuxRawSocket, scan_linux_list_raw_with_context};
use crate::linux_network::{LinuxNetworkResult, scan_linux_network_with_context};
use crate::linux_process_memory::{
    dwarf_member_offset, dwarf_structure_size, infer_direct_map_base, isf_member_offset,
    isf_structure_size,
};
use crate::linux_processes::{
    LinuxProcessResult, LinuxProfile, is_kernel_pointer, isf_pointer_width, linux_symbol_address,
    parse_task_layout_from_profile, scan_linux_processes,
};
use crate::linux_sockstat::scan_linux_sockstat_with_descriptors;
use crate::linux_unix_sockets::{LinuxUnixSocketResult, scan_linux_unix_sockets_with_descriptors};

const MAX_SOCKETS: usize = 100_000;
const MAX_SIGNATURE_CANDIDATES: usize = 1_000_000;
const SOCKET_DESTRUCTOR_SYMBOLS: &[&str] = &[
    "sock_def_destruct",
    "packet_sock_destruct",
    "unix_sock_destructor",
    "netlink_sock_destruct",
    "inet_sock_destruct",
];
const SOCKET_FILE_OPERATIONS_SYMBOLS: &[&str] = &["socket_file_ops", "sockfs_dentry_operations"];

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
    pub signature_scan_status: &'static str,
    pub signature_candidate_count: usize,
    pub sockets: Vec<LinuxSockScanEntry>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

struct SignatureScan {
    status: &'static str,
    candidate_count: usize,
    truncated: bool,
    sockets: Vec<LinuxSockScanEntry>,
    completed_checks: Vec<String>,
    limitations: Vec<String>,
}

#[derive(Clone, Copy)]
struct SignatureLayout {
    pointer_width: usize,
    sock_size: usize,
    sk_destruct: usize,
    family: usize,
    socket_type: usize,
    protocol: Option<usize>,
    state: Option<usize>,
}

#[derive(Clone, Copy)]
struct FileOperationsLayout {
    pointer_width: usize,
    file_size: usize,
    file_operations: usize,
    private_data: usize,
    socket_size: usize,
    socket_sk: usize,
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
    let direct_map = infer_direct_map_base(&tasks.tasks);
    let (inet, unix, packet, signature_scan, file_operations_scan) = std::thread::scope(|scope| {
        let inet = scope.spawn(|| {
            scan_linux_network_with_context(image, max_results, Some(&tasks), Some(&descriptors))
        });
        let unix = scope.spawn(|| {
            scan_linux_unix_sockets_with_descriptors(image, &tasks, &descriptors, max_results)
        });
        let packet = scope
            .spawn(|| scan_linux_list_raw_with_context(image, max_results, &tasks, &descriptors));
        let signature = scope.spawn(|| {
            scan_socket_destructor_signatures(
                image,
                &tasks,
                descriptors.profile.as_ref(),
                direct_map,
                max_results,
            )
        });
        let file_operations = scope.spawn(|| {
            scan_socket_file_operations(
                image,
                &tasks,
                descriptors.profile.as_ref(),
                direct_map,
                max_results,
            )
        });
        let inet = inet
            .join()
            .map_err(|_| anyhow::anyhow!("inet socket scan thread panicked"))??;
        let unix = unix
            .join()
            .map_err(|_| anyhow::anyhow!("Unix socket scan thread panicked"))??;
        let packet = packet
            .join()
            .map_err(|_| anyhow::anyhow!("packet socket scan thread panicked"))??;
        let signature = signature
            .join()
            .map_err(|_| anyhow::anyhow!("socket signature scan thread panicked"))?;
        let file_operations = file_operations
            .join()
            .map_err(|_| anyhow::anyhow!("socket file-operations scan thread panicked"))?;
        Ok::<_, anyhow::Error>((inet, unix, packet, signature, file_operations))
    })?;
    let (filter_details, descriptor_sockets) =
        descriptor_socket_details(image, &tasks, &descriptors, max_results);
    let mut result = merge_results(inet, unix, max_results);
    for socket in &mut result.sockets {
        if let Some(filter) = filter_details.get(&socket.offset) {
            socket.filter = Some(filter.clone());
        }
    }
    let signature_scan = combine_signature_scans(signature_scan, file_operations_scan);
    let mut additional_sockets = descriptor_sockets;
    additional_sockets.extend(signature_scan.sockets.iter().cloned());
    append_additional_sockets(
        &mut result,
        additional_sockets,
        &packet.sockets,
        descriptors.status,
        packet.status,
        signature_scan.status,
        signature_scan.truncated,
        descriptors.truncated,
        packet.truncated,
        infer_direct_map_base(&tasks.tasks),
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
    result.signature_scan_status = signature_scan.status;
    result.signature_candidate_count = signature_scan.candidate_count;
    result
        .completed_checks
        .extend(signature_scan.completed_checks);
    result.limitations.extend(signature_scan.limitations);
    Ok(result)
}

fn scan_socket_destructor_signatures(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    profile: Option<&LinuxProfile>,
    direct_map: Option<u64>,
    max_results: usize,
) -> SignatureScan {
    let Some(profile) = profile else {
        return unsupported_signature_scan("exact-release Linux profile is unavailable");
    };
    let Some(direct_map) = direct_map else {
        return unsupported_signature_scan("kernel direct-map base could not be inferred");
    };
    let Some(layout) = parse_signature_layout(profile) else {
        return unsupported_signature_scan(
            "profile does not describe sock.sk_destruct and the basic socket fields",
        );
    };
    let Some(anchor_symbol) = linux_symbol_address(profile, "init_task") else {
        return unsupported_signature_scan("profile does not provide the init_task anchor symbol");
    };
    let anchor_runtime = if layout.pointer_width == 4 {
        resolve_kernel_symbol_runtime_x86(
            image,
            profile,
            &tasks.tasks,
            Some(direct_map),
            "init_task",
        )
    } else {
        resolve_kernel_symbol_runtime(image, profile, &tasks.tasks, Some(direct_map), "init_task")
    };
    let Some((_, anchor_runtime)) = anchor_runtime else {
        return unsupported_signature_scan(
            "init_task could not be relocated through validated kernel page tables",
        );
    };

    let symbols = SOCKET_DESTRUCTOR_SYMBOLS
        .iter()
        .filter_map(|name| {
            let link_address = linux_symbol_address(profile, name)?;
            let runtime_address = relocate_symbol(link_address, anchor_symbol, anchor_runtime)?;
            is_kernel_pointer(runtime_address, layout.pointer_width).then_some(runtime_address)
        })
        .collect::<HashSet<_>>();
    if symbols.is_empty() {
        return unsupported_signature_scan(
            "profile symbols do not expose any supported socket destructor functions",
        );
    }

    let mut candidate_addresses = HashSet::new();
    let mut sockets = Vec::new();
    let mut truncated = false;
    let scan_result = image.scan_memory_chunks_while(
        layout.pointer_width - 1,
        |physical_start, _, owned_len, bytes| {
            let width = layout.pointer_width as u64;
            let member_remainder =
                (physical_start % width + width - layout.sk_destruct as u64 % width) % width;
            let first_relative = ((width - member_remainder) % width) as usize;
            for relative in (first_relative..owned_len).step_by(layout.pointer_width) {
                let Some(pointer_end) = relative.checked_add(layout.pointer_width) else {
                    continue;
                };
                let Some(pointer_bytes) = bytes.get(relative..pointer_end) else {
                    continue;
                };
                let Some(signature) = read_pointer_value(pointer_bytes, layout.pointer_width)
                else {
                    continue;
                };
                if !symbols.contains(&signature) {
                    continue;
                }
                let Some(needle_address) = physical_start.checked_add(relative as u64) else {
                    continue;
                };
                let Some(socket_physical) = needle_address.checked_sub(layout.sk_destruct as u64)
                else {
                    continue;
                };
                if !candidate_addresses.insert(socket_physical) {
                    continue;
                }
                if candidate_addresses.len() > MAX_SIGNATURE_CANDIDATES {
                    truncated = true;
                    return Ok(false);
                }
                let Some(socket_bytes) = image
                    .read_physical_range(socket_physical, layout.sock_size)
                    .ok()
                else {
                    continue;
                };
                let Some(family) = read_u16(&socket_bytes, layout.family) else {
                    continue;
                };
                let Some(socket_type) = read_u16(&socket_bytes, layout.socket_type) else {
                    continue;
                };
                let socket_type_base = socket_type & 0xf;
                if !(1..=46).contains(&family) || !matches!(socket_type_base, 1..=6 | 10) {
                    continue;
                }
                if sockets.len() >= max_results {
                    truncated = true;
                    return Ok(false);
                }
                let Some(socket_address) = socket_physical.checked_add(direct_map) else {
                    continue;
                };
                if !is_kernel_pointer(socket_address, layout.pointer_width) {
                    continue;
                }
                let protocol = layout
                    .protocol
                    .and_then(|offset| socket_bytes.get(offset).copied());
                let state = layout
                    .state
                    .and_then(|offset| socket_bytes.get(offset).copied());
                sockets.push(LinuxSockScanEntry {
                    offset: socket_physical,
                    family: socket_family_name(family).into(),
                    family_number: Some(family),
                    socket_type: socket_type_name(socket_type_base).into(),
                    protocol: socket_protocol_name(protocol),
                    source_address: None,
                    source_port: None,
                    destination_address: None,
                    destination_port: None,
                    state: state.map(|value| format!("SK_STATE_{value}")),
                    filter: None,
                    owners: Vec::new(),
                    owner_status: "not_in_process_descriptors".into(),
                    active_list_member: None,
                    source_scan: "destructor_signature",
                });
            }
            Ok(true)
        },
    );
    if let Err(error) = scan_result {
        return SignatureScan {
            status: "incomplete",
            candidate_count: sockets.len(),
            truncated,
            sockets,
            completed_checks: vec![
                "scanned physical memory for exact profile-relocated socket destructor pointers"
                    .into(),
            ],
            limitations: vec![format!("socket destructor scan failed: {error:#}")],
        };
    }
    if truncated {
        SignatureScan {
            status: "incomplete",
            candidate_count: sockets.len(),
            truncated,
            sockets,
            completed_checks: vec![
                "scanned physical memory for exact profile-relocated socket destructor pointers"
                    .into(),
            ],
            limitations: vec![format!(
                "socket destructor scan reached its {max_results} result or {MAX_SIGNATURE_CANDIDATES} candidate bound"
            )],
        }
    } else {
        let candidate_count = sockets.len();
        SignatureScan {
            status: if candidate_count == 0 {
                "not_found"
            } else {
                "found"
            },
            candidate_count,
            truncated: false,
            sockets,
            completed_checks: vec![format!(
                "scanned physical memory for {} profile-relocated socket destructor symbol(s) and validated {candidate_count} socket structures",
                symbols.len()
            )],
            limitations: vec![
                "Destructor-signature scanning only finds socket objects using the recognized profile symbols; file-operation and other kernel socket discovery paths remain separate.".into(),
            ],
        }
    }
}

fn scan_socket_file_operations(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    profile: Option<&LinuxProfile>,
    direct_map: Option<u64>,
    max_results: usize,
) -> SignatureScan {
    let Some(profile) = profile else {
        return unsupported_file_operations_scan("exact-release Linux profile is unavailable");
    };
    let Some(direct_map) = direct_map else {
        return unsupported_file_operations_scan("kernel direct-map base could not be inferred");
    };
    let Some(sock_layout) = parse_signature_layout(profile) else {
        return unsupported_file_operations_scan(
            "profile does not describe the basic socket fields",
        );
    };
    let Some(file_layout) = parse_file_operations_layout(profile) else {
        return unsupported_file_operations_scan(
            "profile does not describe file.f_op, file.private_data, and socket.sk",
        );
    };
    let Some(anchor_symbol) = linux_symbol_address(profile, "init_task") else {
        return unsupported_file_operations_scan(
            "profile does not provide the init_task anchor symbol",
        );
    };
    let anchor_runtime = if sock_layout.pointer_width == 4 {
        resolve_kernel_symbol_runtime_x86(
            image,
            profile,
            &tasks.tasks,
            Some(direct_map),
            "init_task",
        )
    } else {
        resolve_kernel_symbol_runtime(image, profile, &tasks.tasks, Some(direct_map), "init_task")
    };
    let Some((_, anchor_runtime)) = anchor_runtime else {
        return unsupported_file_operations_scan(
            "init_task could not be relocated through validated kernel page tables",
        );
    };
    let symbols = SOCKET_FILE_OPERATIONS_SYMBOLS
        .iter()
        .filter_map(|name| {
            let link_address = linux_symbol_address(profile, name)?;
            let runtime_address = relocate_symbol(link_address, anchor_symbol, anchor_runtime)?;
            is_kernel_pointer(runtime_address, file_layout.pointer_width).then_some(runtime_address)
        })
        .collect::<HashSet<_>>();
    if symbols.is_empty() {
        return unsupported_file_operations_scan(
            "profile symbols do not expose socket_file_ops or sockfs_dentry_operations",
        );
    }

    let mut seen_files = HashSet::new();
    let mut seen_sockets = HashSet::new();
    let mut sockets = Vec::new();
    let mut truncated = false;
    let scan_result = image.scan_memory_chunks_while(
        file_layout.pointer_width - 1,
        |physical_start, _, owned_len, bytes| {
            let width = file_layout.pointer_width as u64;
            let first_relative = ((file_layout.file_operations as u64 % width + width
                - physical_start % width)
                % width) as usize;
            for relative in (first_relative..owned_len).step_by(file_layout.pointer_width) {
                let Some(pointer_bytes) = bytes.get(relative..relative + file_layout.pointer_width)
                else {
                    continue;
                };
                let Some(signature) = read_pointer_value(pointer_bytes, file_layout.pointer_width)
                else {
                    continue;
                };
                if !symbols.contains(&signature) {
                    continue;
                }
                let Some(needle_address) = physical_start.checked_add(relative as u64) else {
                    continue;
                };
                let Some(file_physical) =
                    needle_address.checked_sub(file_layout.file_operations as u64)
                else {
                    continue;
                };
                if !seen_files.insert(file_physical) {
                    continue;
                }
                let Some(file_bytes) = image
                    .read_physical_range(file_physical, file_layout.file_size)
                    .ok()
                else {
                    continue;
                };
                let Some(private_data_bytes) = file_bytes.get(
                    file_layout.private_data..file_layout.private_data + file_layout.pointer_width,
                ) else {
                    continue;
                };
                let Some(socket_virtual) =
                    read_pointer_value(private_data_bytes, file_layout.pointer_width)
                else {
                    continue;
                };
                if !is_kernel_pointer(socket_virtual, file_layout.pointer_width) {
                    continue;
                }
                let Some(socket_physical) = socket_virtual.checked_sub(direct_map) else {
                    continue;
                };
                let Some(socket_bytes) = image
                    .read_physical_range(socket_physical, file_layout.socket_size)
                    .ok()
                else {
                    continue;
                };
                let Some(sock_pointer_bytes) = socket_bytes
                    .get(file_layout.socket_sk..file_layout.socket_sk + file_layout.pointer_width)
                else {
                    continue;
                };
                let Some(sock_virtual) =
                    read_pointer_value(sock_pointer_bytes, file_layout.pointer_width)
                else {
                    continue;
                };
                if !is_kernel_pointer(sock_virtual, file_layout.pointer_width) {
                    continue;
                }
                let Some(sock_physical) = sock_virtual.checked_sub(direct_map) else {
                    continue;
                };
                if !seen_sockets.insert(sock_physical) {
                    continue;
                }
                let Some(sock_bytes) = image
                    .read_physical_range(sock_physical, sock_layout.sock_size)
                    .ok()
                else {
                    continue;
                };
                let Some(family) = read_u16(&sock_bytes, sock_layout.family) else {
                    continue;
                };
                let Some(socket_type) = read_u16(&sock_bytes, sock_layout.socket_type) else {
                    continue;
                };
                let socket_type_base = socket_type & 0xf;
                if !(1..=46).contains(&family) || !matches!(socket_type_base, 1..=6 | 10) {
                    continue;
                }
                if sockets.len() >= max_results {
                    truncated = true;
                    return Ok(false);
                }
                let protocol = sock_layout
                    .protocol
                    .and_then(|offset| sock_bytes.get(offset).copied());
                let state = sock_layout
                    .state
                    .and_then(|offset| sock_bytes.get(offset).copied());
                sockets.push(LinuxSockScanEntry {
                    offset: sock_physical,
                    family: socket_family_name(family).into(),
                    family_number: Some(family),
                    socket_type: socket_type_name(socket_type_base).into(),
                    protocol: socket_protocol_name(protocol),
                    source_address: None,
                    source_port: None,
                    destination_address: None,
                    destination_port: None,
                    state: state.map(|value| format!("SK_STATE_{value}")),
                    filter: None,
                    owners: Vec::new(),
                    owner_status: "not_in_process_descriptors".into(),
                    active_list_member: None,
                    source_scan: "file_operations_signature",
                });
            }
            Ok(true)
        },
    );
    if let Err(error) = scan_result {
        return SignatureScan {
            status: "incomplete",
            candidate_count: sockets.len(),
            truncated,
            sockets,
            completed_checks: vec![
                "scanned physical memory for socket file-operation signatures and followed file.private_data to socket.sk".into(),
            ],
            limitations: vec![format!("socket file-operations scan failed: {error:#}")],
        };
    }
    let candidate_count = sockets.len();
    SignatureScan {
        status: if truncated {
            "incomplete"
        } else if candidate_count == 0 {
            "not_found"
        } else {
            "found"
        },
        candidate_count,
        truncated,
        sockets,
        completed_checks: vec![format!(
            "scanned physical memory for {} profile-relocated socket file-operation symbol(s) and validated {candidate_count} socket structures",
            symbols.len()
        )],
        limitations: if truncated {
            vec![format!(
                "socket file-operations scan reached its {max_results} result limit"
            )]
        } else {
            Vec::new()
        },
    }
}

fn combine_signature_scans(first: SignatureScan, second: SignatureScan) -> SignatureScan {
    let mut sockets = first.sockets;
    sockets.extend(second.sockets);
    let truncated = first.truncated || second.truncated;
    let status = if truncated || first.status == "incomplete" || second.status == "incomplete" {
        "incomplete"
    } else if first.status == "found" || second.status == "found" {
        "found"
    } else if first.status == "not_found" && second.status == "not_found" {
        "not_found"
    } else if first.status == "unsupported" && second.status == "unsupported" {
        "unsupported"
    } else {
        "incomplete"
    };
    let mut completed_checks = first.completed_checks;
    completed_checks.extend(second.completed_checks);
    let mut limitations = first.limitations;
    limitations.extend(second.limitations);
    SignatureScan {
        status,
        candidate_count: first.candidate_count + second.candidate_count,
        truncated,
        sockets,
        completed_checks,
        limitations,
    }
}

fn unsupported_file_operations_scan(reason: &str) -> SignatureScan {
    SignatureScan {
        status: "unsupported",
        candidate_count: 0,
        truncated: false,
        sockets: Vec::new(),
        completed_checks: Vec::new(),
        limitations: vec![format!("socket file-operations scan unsupported: {reason}")],
    }
}

fn parse_file_operations_layout(profile: &LinuxProfile) -> Option<FileOperationsLayout> {
    let member = |structure: &str, name: &str| {
        profile
            .isf
            .as_ref()
            .and_then(|isf| isf_member_offset(isf, structure, name))
            .or_else(|| dwarf_member_offset(&profile.dwarf, structure, name))
    };
    let size = |structure: &str| {
        profile
            .isf
            .as_ref()
            .and_then(|isf| isf_structure_size(isf, structure))
            .or_else(|| dwarf_structure_size(&profile.dwarf, structure))
    };
    let pointer_width = profile
        .isf
        .as_ref()
        .and_then(isf_pointer_width)
        .or_else(|| parse_task_layout_from_profile(profile).map(|layout| layout.pointer_width))?;
    let layout = FileOperationsLayout {
        pointer_width,
        file_size: size("file")?,
        file_operations: member("file", "f_op")?,
        private_data: member("file", "private_data")?,
        socket_size: size("socket")?,
        socket_sk: member("socket", "sk")?,
    };
    if !matches!(pointer_width, 4 | 8)
        || layout.file_size == 0
        || layout.file_size > 1024 * 1024
        || layout.socket_size == 0
        || layout.socket_size > 1024 * 1024
        || layout
            .file_operations
            .checked_add(pointer_width)
            .is_none_or(|end| end > layout.file_size)
        || layout
            .private_data
            .checked_add(pointer_width)
            .is_none_or(|end| end > layout.file_size)
        || layout
            .socket_sk
            .checked_add(pointer_width)
            .is_none_or(|end| end > layout.socket_size)
    {
        return None;
    }
    Some(layout)
}

fn unsupported_signature_scan(reason: &str) -> SignatureScan {
    SignatureScan {
        status: "unsupported",
        candidate_count: 0,
        truncated: false,
        sockets: Vec::new(),
        completed_checks: Vec::new(),
        limitations: vec![format!("socket destructor scan unsupported: {reason}")],
    }
}

fn parse_signature_layout(profile: &LinuxProfile) -> Option<SignatureLayout> {
    let pointer_width = profile
        .isf
        .as_ref()
        .and_then(isf_pointer_width)
        .or_else(|| parse_task_layout_from_profile(profile).map(|layout| layout.pointer_width))?;
    if !matches!(pointer_width, 4 | 8) {
        return None;
    }
    let member = |structure: &str, name: &str| {
        profile
            .isf
            .as_ref()
            .and_then(|isf| isf_member_offset(isf, structure, name))
            .or_else(|| dwarf_member_offset(&profile.dwarf, structure, name))
    };
    let sock_size = profile
        .isf
        .as_ref()
        .and_then(|isf| isf_structure_size(isf, "sock"))
        .or_else(|| dwarf_structure_size(&profile.dwarf, "sock"))?;
    let common_family =
        || member("sock", "__sk_common")?.checked_add(member("sock_common", "skc_family")?);
    let layout = SignatureLayout {
        pointer_width,
        sock_size,
        sk_destruct: member("sock", "sk_destruct")?,
        family: member("sock", "sk_family").or_else(common_family)?,
        socket_type: member("sock", "sk_type")?,
        protocol: member("sock", "sk_protocol"),
        state: member("sock", "sk_state"),
    };
    if sock_size == 0
        || sock_size > 1024 * 1024
        || layout
            .sk_destruct
            .checked_add(pointer_width)
            .is_none_or(|end| end > sock_size)
        || layout
            .family
            .checked_add(2)
            .is_none_or(|end| end > sock_size)
        || layout
            .socket_type
            .checked_add(2)
            .is_none_or(|end| end > sock_size)
        || layout
            .protocol
            .is_some_and(|offset| offset.checked_add(1).is_none_or(|end| end > sock_size))
        || layout
            .state
            .is_some_and(|offset| offset.checked_add(1).is_none_or(|end| end > sock_size))
    {
        return None;
    }
    Some(layout)
}

fn relocate_symbol(symbol: u64, anchor_symbol: u64, anchor_runtime: u64) -> Option<u64> {
    if symbol >= anchor_symbol {
        anchor_runtime.checked_add(symbol - anchor_symbol)
    } else {
        anchor_runtime.checked_sub(anchor_symbol - symbol)
    }
}

fn read_pointer_value(bytes: &[u8], pointer_width: usize) -> Option<u64> {
    match pointer_width {
        4 => Some(u64::from(u32::from_le_bytes(
            bytes.get(..4)?.try_into().ok()?,
        ))),
        8 => Some(u64::from_le_bytes(bytes.get(..8)?.try_into().ok()?)),
        _ => None,
    }
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?,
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
        _ => "AF_OTHER",
    }
}

fn socket_type_name(socket_type: u16) -> &'static str {
    match socket_type {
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

fn socket_protocol_name(protocol: Option<u8>) -> String {
    match protocol {
        Some(0) => "IPPROTO_IP".into(),
        Some(1) => "IPPROTO_ICMP".into(),
        Some(6) => "IPPROTO_TCP".into(),
        Some(17) => "IPPROTO_UDP".into(),
        Some(41) => "IPPROTO_IPV6".into(),
        Some(58) => "IPPROTO_ICMPV6".into(),
        Some(132) => "IPPROTO_SCTP".into(),
        Some(value) => format!("IPPROTO_{value}"),
        None => "IPPROTO_UNKNOWN".into(),
    }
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
    signature_status: &'static str,
    signature_truncated: bool,
    descriptor_truncated: bool,
    packet_truncated: bool,
    direct_map: Option<u64>,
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
                if matches!(
                    row.source_scan,
                    "destructor_signature" | "file_operations_signature"
                ) {
                    existing.source_scan = if existing.source_scan == row.source_scan {
                        existing.source_scan
                    } else {
                        "multi_source"
                    };
                }
            }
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
    report.truncated |= signature_truncated || descriptor_truncated || packet_truncated;
    report.packet_status = packet_status;
    report.descriptor_status = descriptor_status;
    report.signature_scan_status = signature_status;
    if report.truncated
        || !matches!(packet_status, "found" | "not_found")
        || !matches!(descriptor_status, "found" | "not_found")
        || !matches!(signature_status, "found" | "not_found")
    {
        report.status = "incomplete";
    } else if report.status == "not_found" && report.socket_count > 0 {
        report.status = "found";
    }
    report.completed_checks.push(format!(
        "included descriptor-visible families, global packet list status {packet_status}, and kernel signature-scan status {signature_status}"
    ));
    report.limitations.push(
        "AF_PACKET rows are recovered from packet_sklist when the profile describes that global list; modern per-network-namespace packet lists remain unsupported. Their socket type and protocol remain unknown when no process descriptor exposes the socket. Other non-IP families are included only when process descriptors expose them.".into(),
    );
    if report.truncated {
        report
            .limitations
            .push("An underlying socket scan reached its result limit.".into());
    }
}

fn merge_results(
    inet: LinuxNetworkResult,
    unix: LinuxUnixSocketResult,
    max_results: usize,
) -> LinuxSockScanResult {
    let mut sockets = Vec::new();
    let mut seen = HashSet::new();
    let truncated = inet.truncated || unix.truncated;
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
    limitations.push(
        "max_results applies independently to each socket scan source; the combined table can contain more rows than that value.".into(),
    );
    if truncated {
        limitations.push(format!(
            "The inet or Unix scan reached its {max_results} result limit."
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
        signature_scan_status: "not_attempted",
        signature_candidate_count: 0,
        sockets,
        completed_checks,
        limitations,
    }
}

#[allow(clippy::too_many_arguments)]
fn push_inet(
    sockets: &mut Vec<LinuxSockScanEntry>,
    seen: &mut HashSet<(u64, &'static str)>,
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
