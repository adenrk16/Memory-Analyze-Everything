use crate::image::MemoryImage;
use crate::linux_banner::extract_linux_banners;
use crate::linux_file_descriptors::{LinuxFileDescriptorResult, scan_linux_file_descriptors};
use crate::linux_network::{
    dwarf_member_offset, dwarf_member_type, dwarf_structure_alignment, dwarf_structure_size,
    isf_member_offset, isf_pointer_width, isf_structure_size,
};
use crate::linux_process_memory::infer_direct_map_base;
use crate::linux_processes::{
    LinuxProcessResult, LinuxProfile, dwarf_type_size, linux_symbol_address,
    visit_linux_profiles_with,
};
use anyhow::Result;
use serde::Serialize;
use std::collections::HashSet;

const MAX_UNIX_SOCKETS: usize = 100_000;
const MAX_UNIX_PATH: usize = 108;
const MAX_UNIX_TABLE_BUCKETS: usize = 4096;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxUnixSocket {
    pub file_offset: u64,
    pub physical_address: Option<u64>,
    pub socket_type: &'static str,
    pub state: &'static str,
    pub path: Option<String>,
    pub peer_path: Option<String>,
    pub reference_count: u32,
    pub owners: Vec<LinuxUnixSocketOwner>,
    pub owner_status: &'static str,
    pub active_list_member: Option<bool>,
    pub path_status: &'static str,
    pub validation: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxUnixSocketOwner {
    pub pid: u32,
    pub tgid: u32,
    pub comm: String,
    pub fd: u32,
    pub file_object: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxUnixSocketResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub active_list_status: &'static str,
    pub active_list_count: Option<usize>,
    pub active_list_diagnostic: Option<String>,
    pub sockets: Vec<LinuxUnixSocket>,
    pub partial_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct UnixLayout {
    size: usize,
    alignment: usize,
    pointer_width: usize,
    address: usize,
    sock: usize,
    peer: usize,
    family: usize,
    state: usize,
    reference_count: usize,
    socket_type: usize,
    protocol_pointer: usize,
    address_size: usize,
    address_length: usize,
    address_name: usize,
    socket_list_node: Option<usize>,
    hlist_head_size: Option<usize>,
    hlist_head_first: Option<usize>,
    hlist_node_size: Option<usize>,
    hlist_node_next: Option<usize>,
    hlist_node_pprev: Option<usize>,
    table_bucket_count: Option<usize>,
}

struct ActiveSocketTableCheck {
    status: &'static str,
    count: Option<usize>,
    candidate_bases: HashSet<u64>,
    diagnostic: String,
}

pub fn scan_linux_unix_sockets(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    max_results: usize,
) -> Result<LinuxUnixSocketResult> {
    let descriptors = scan_linux_file_descriptors(image, tasks, None, MAX_UNIX_SOCKETS)?;
    scan_linux_unix_sockets_with_descriptors(image, tasks, &descriptors, max_results)
}

pub fn scan_linux_unix_sockets_with_descriptors(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    descriptors: &LinuxFileDescriptorResult,
    max_results: usize,
) -> Result<LinuxUnixSocketResult> {
    let max_results = max_results.clamp(1, MAX_UNIX_SOCKETS);
    let Some(release) = tasks.kernel_release.as_deref() else {
        return Ok(blocked_result(
            max_results,
            None,
            None,
            "Linux kernel release is unavailable",
        ));
    };
    let banner_result = extract_linux_banners(image, 100)?;
    let Some(banner) = banner_result.banners.first() else {
        return Ok(blocked_result(
            max_results,
            Some(release.to_string()),
            None,
            "Linux kernel version banner is unavailable",
        ));
    };
    let direct_map_base = infer_direct_map_base(&tasks.tasks);
    let mut attempts = 0usize;
    let mut last_result = None;
    let mut attempt_history = Vec::new();
    visit_linux_profiles_with(
        release,
        &banner.banner,
        parse_unix_layout,
        |profile, layout| {
            attempts += 1;
            let result = scan_with_profile(
                image,
                max_results,
                release,
                profile,
                layout,
                direct_map_base,
                descriptors,
            )?;
            attempt_history.push(format!(
                "Unix-socket profile scan source={} candidates={} partial={} truncated={}",
                result.profile_source.as_deref().unwrap_or("unknown"),
                result.sockets.len(),
                result.partial_count,
                result.truncated
            ));
            let found = !result.sockets.is_empty() || result.truncated;
            last_result = Some(result);
            Ok(found)
        },
    )?;
    if let Some(mut result) = last_result {
        if attempts > 1 {
            result.completed_checks.push(format!(
                "retried {attempts} compatible profile layouts after earlier scans found no Unix socket candidates"
            ));
            result.completed_checks.extend(attempt_history);
        }
        if result.sockets.is_empty() && !result.truncated {
            result.completed_checks.push(format!(
                "no Unix socket candidates recovered after {attempts} compatible profile layout scans; absence is not established"
            ));
        }
        return Ok(result);
    }
    Ok(blocked_result(
        max_results,
        Some(release.to_string()),
        None,
        "no exact-release local profile or exact-banner ISF provided the required unix_sock and unix_address fields",
    ))
}

fn blocked_result(
    result_limit: usize,
    kernel_release: Option<String>,
    profile_source: Option<String>,
    reason: &'static str,
) -> LinuxUnixSocketResult {
    LinuxUnixSocketResult {
        extractor: "linux_unix_sockets",
        status: "blocked",
        kernel_release,
        profile_source,
        active_list_status: "not_attempted",
        active_list_count: None,
        active_list_diagnostic: None,
        sockets: Vec::new(),
        partial_count: 0,
        result_limit,
        truncated: false,
        completed_checks: vec![reason.into()],
        limitations: vec![
            "Unix socket ownership cannot be linked without a compatible socket layout and active Unix socket-table membership is not established.",
            "No-candidate results remain incomplete because freed, unmapped, or unsupported Unix socket layouts may not be recovered.",
        ],
    }
}

fn parse_unix_layout(profile: &LinuxProfile) -> Option<UnixLayout> {
    let isf = profile.isf.as_ref();
    let get_offset = |structure: &str, member: &str| {
        isf.and_then(|value| isf_member_offset(value, structure, member))
            .or_else(|| dwarf_member_offset(&profile.dwarf, structure, member))
    };
    let get_size = |structure: &str| {
        isf.and_then(|value| isf_structure_size(value, structure))
            .or_else(|| dwarf_structure_size(&profile.dwarf, structure))
    };
    let pointer_width = isf.and_then(isf_pointer_width).or_else(|| {
        let id = dwarf_member_type(&profile.dwarf, "sock_common", "skc_prot")?;
        dwarf_type_size(&profile.dwarf.lines().collect::<Vec<_>>(), id, 0)
    })?;
    let unix_sk = get_offset("unix_sock", "sk")?;
    let sock_common_offset = get_offset("sock", "__sk_common")?;
    let sock_common = unix_sk.checked_add(sock_common_offset)?;
    let reference_count = sock_common
        .checked_add(get_offset("sock_common", "skc_refcnt")?)?
        .checked_add(
            isf.and_then(|value| isf_member_offset(value, "atomic_t", "counter"))
                .or_else(|| dwarf_member_offset(&profile.dwarf, "atomic_t", "counter"))
                .unwrap_or(0),
        )?;
    let layout = UnixLayout {
        size: get_size("unix_sock")?,
        alignment: isf.map(|_| pointer_width).unwrap_or_else(|| {
            dwarf_structure_alignment(&profile.dwarf, "unix_sock").unwrap_or(pointer_width)
        }),
        pointer_width,
        address: get_offset("unix_sock", "addr")?,
        sock: unix_sk,
        peer: get_offset("unix_sock", "peer")?,
        family: sock_common.checked_add(get_offset("sock_common", "skc_family")?)?,
        state: sock_common.checked_add(get_offset("sock_common", "skc_state")?)?,
        reference_count,
        socket_type: unix_sk.checked_add(get_offset("sock", "sk_type")?)?,
        protocol_pointer: sock_common.checked_add(get_offset("sock_common", "skc_prot")?)?,
        address_size: get_size("unix_address")?,
        address_length: get_offset("unix_address", "len")?,
        address_name: get_offset("unix_address", "name")?,
        socket_list_node: sock_common_offset
            .checked_add(unix_sk)
            .and_then(|offset| offset.checked_add(get_offset("sock_common", "skc_node")?)),
        hlist_head_size: get_size("hlist_head"),
        hlist_head_first: get_offset("hlist_head", "first"),
        hlist_node_size: get_size("hlist_node"),
        hlist_node_next: get_offset("hlist_node", "next"),
        hlist_node_pprev: get_offset("hlist_node", "pprev"),
        table_bucket_count: get_size("hlist_head")
            .and_then(|size| infer_symbol_array_length(profile, "unix_socket_table", size)),
    };
    if !matches!(layout.pointer_width, 4 | 8)
        || layout.size < 64
        || layout.size > 1024 * 1024
        || layout.alignment == 0
        || !layout.alignment.is_power_of_two()
        || layout.address_name > layout.address_size
        || [
            layout.address,
            layout.peer,
            layout.family,
            layout.state,
            layout.reference_count,
            layout.socket_type,
            layout.protocol_pointer,
        ]
        .into_iter()
        .any(|offset| {
            offset
                .checked_add(layout.pointer_width)
                .is_none_or(|end| end > layout.size)
        })
        || layout
            .address_length
            .checked_add(4)
            .is_none_or(|end| end > layout.address_size)
    {
        return None;
    }
    Some(layout)
}

fn infer_symbol_array_length(
    profile: &LinuxProfile,
    symbol: &str,
    element_size: usize,
) -> Option<usize> {
    if element_size == 0 {
        return None;
    }
    let array_address = linux_symbol_address(profile, symbol)?;
    let next_address = profile
        .system_map
        .as_ref()?
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let address = u64::from_str_radix(fields.next()?, 16).ok()?;
            let kind = fields.next()?;
            if !matches!(kind, "b" | "B" | "d" | "D") {
                return None;
            }
            (address > array_address).then_some(address)
        })
        .min()?;
    let byte_length = usize::try_from(next_address.checked_sub(array_address)?).ok()?;
    if byte_length % element_size != 0 {
        return None;
    }
    let count = byte_length / element_size;
    (count > 0 && count <= MAX_UNIX_TABLE_BUCKETS).then_some(count)
}

fn scan_with_profile(
    image: &MemoryImage,
    max_results: usize,
    release: &str,
    profile: LinuxProfile,
    layout: UnixLayout,
    direct_map_base: Option<u64>,
    descriptors: &LinuxFileDescriptorResult,
) -> Result<LinuxUnixSocketResult> {
    let mut sockets = Vec::new();
    let mut partial_count = 0usize;
    let mut truncated = false;
    image.scan_image_chunks_while(
        layout.size,
        |physical_start, file_start, owned_len, bytes| {
            let address_base = physical_start.unwrap_or(file_start);
            let mut relative = (layout.alignment as u64 - address_base % layout.alignment as u64)
                % layout.alignment as u64;
            while relative < owned_len as u64 {
                let base = relative as usize;
                if let Some(socket) = parse_socket(
                    image,
                    bytes,
                    base,
                    file_start + relative,
                    physical_start.map(|start| start + relative),
                    &layout,
                    (direct_map_base, descriptors),
                ) {
                    if sockets.len() == max_results {
                        truncated = true;
                    } else {
                        if socket.path_status == "unavailable"
                            || socket.validation == "structure_validated_zero_refcount"
                        {
                            partial_count += 1;
                        }
                        sockets.push(socket);
                    }
                }
                relative += layout.alignment as u64;
            }
            Ok(true)
        },
    )?;
    sockets.sort_unstable_by_key(|socket| socket.file_offset);
    sockets.dedup_by(|left, right| left.file_offset == right.file_offset);
    let active_list =
        check_active_socket_table(image, &profile, &layout, direct_map_base, descriptors);
    if active_list.status == "complete" {
        for socket in &mut sockets {
            socket.active_list_member = Some(
                socket
                    .physical_address
                    .and_then(|address| direct_map_base?.checked_add(address))
                    .is_some_and(|base| active_list.candidate_bases.contains(&base)),
            );
        }
    }
    let status = if sockets.is_empty() || truncated || partial_count > 0 {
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
        "aligned profile-derived unix_sock scan with AF_UNIX, socket type, state, protocol pointer, and reference-count validation".into(),
    ];
    if direct_map_base.is_some() {
        completed_checks
            .push("kernel direct-map base inferred from recovered Linux task candidates".into());
    }
    if descriptors.status == "found" || descriptors.status == "not_found" {
        completed_checks.push(format!(
            "cross-checked {} process file descriptors for matching socket.sk pointers",
            descriptors.total_descriptors
        ));
    } else {
        completed_checks.push(format!(
            "cross-checked recovered process descriptors for socket ownership; descriptor scan status={}",
            descriptors.status
        ));
    }
    completed_checks.push(format!(
        "Unix socket table validation status={} count={}",
        active_list.status,
        active_list
            .count
            .map_or_else(|| "unknown".to_string(), |count| count.to_string())
    ));
    completed_checks.push(active_list.diagnostic.clone());
    Ok(LinuxUnixSocketResult {
        extractor: "linux_unix_sockets",
        status,
        kernel_release: Some(release.to_string()),
        profile_source: Some(profile.source),
        active_list_status: active_list.status,
        active_list_count: active_list.count,
        active_list_diagnostic: Some(active_list.diagnostic),
        sockets,
        partial_count,
        result_limit: max_results,
        truncated,
        completed_checks,
        limitations: vec![
            "Process attribution is established only for sockets whose struct sock pointer matches a socket exposed through a recovered open file descriptor; other candidates may be unowned, stale, or have unreadable descriptor tables.",
            "Active Unix socket-table membership is reported only when the exact table symbol, inferred bucket extent, and reciprocal hlist traversal validate; linked membership does not prove traffic was active at acquisition time.",
            "No-candidate results remain incomplete because freed, unmapped, or unsupported Unix socket layouts may not be recovered.",
            "Paths use the resident unix_address name and may be unavailable when backing pages are absent or outside the inferred direct map.",
        ],
    })
}

fn parse_socket(
    image: &MemoryImage,
    bytes: &[u8],
    base: usize,
    file_offset: u64,
    physical_address: Option<u64>,
    layout: &UnixLayout,
    attribution: (Option<u64>, &LinuxFileDescriptorResult),
) -> Option<LinuxUnixSocket> {
    let (direct_map_base, descriptors) = attribution;
    if read_u16(bytes, base.checked_add(layout.family)?)? != 1 {
        return None;
    }
    let socket_type = match read_u16(bytes, base.checked_add(layout.socket_type)?)? {
        1 => "STREAM",
        2 => "DGRAM",
        5 => "SEQPACKET",
        _ => return None,
    };
    let state_value = *bytes.get(base.checked_add(layout.state)?)?;
    let state = match state_value {
        1 => "CONNECTED",
        7 => "CLOSED",
        10 => "LISTENING",
        _ => return None,
    };
    let reference_count = read_u32(bytes, base.checked_add(layout.reference_count)?)?;
    if reference_count > 1_000_000 {
        return None;
    }
    let protocol = read_pointer(
        bytes,
        base.checked_add(layout.protocol_pointer)?,
        layout.pointer_width,
    )?;
    if !is_kernel_pointer(protocol, layout.pointer_width) {
        return None;
    }
    let address_pointer = read_pointer(
        bytes,
        base.checked_add(layout.address)?,
        layout.pointer_width,
    )?;
    let peer_pointer = read_pointer(bytes, base.checked_add(layout.peer)?, layout.pointer_width)?;
    let path = read_socket_address(image, address_pointer, layout, direct_map_base);
    let peer_path = read_peer_address(image, peer_pointer, layout, direct_map_base);
    let path_status = if address_pointer == 0 {
        "not_named"
    } else if path.is_some() {
        "available"
    } else {
        "unavailable"
    };
    let socket_kernel_address = physical_address
        .and_then(|address| direct_map_base?.checked_add(address))?
        .checked_add(layout.sock as u64)?;
    let owners = descriptors
        .processes
        .iter()
        .flat_map(|process| {
            process
                .descriptors
                .iter()
                .filter(move |descriptor| {
                    descriptor.socket_kernel_address == Some(socket_kernel_address)
                })
                .map(move |descriptor| LinuxUnixSocketOwner {
                    pid: process.pid,
                    tgid: process.tgid,
                    comm: process.comm.clone(),
                    fd: descriptor.fd,
                    file_object: descriptor.file_object,
                })
        })
        .collect::<Vec<_>>();
    let owner_status = if !owners.is_empty() {
        "matched_open_file_descriptor"
    } else if descriptors.status == "found" || descriptors.status == "not_found" {
        "no_open_descriptor_match"
    } else {
        "descriptor_scan_incomplete"
    };
    Some(LinuxUnixSocket {
        file_offset,
        physical_address,
        socket_type,
        state,
        path,
        peer_path,
        reference_count,
        owners,
        owner_status,
        active_list_member: None,
        path_status,
        validation: if reference_count == 0 {
            "structure_validated_zero_refcount"
        } else {
            "structure_validated"
        },
    })
}

fn check_active_socket_table(
    image: &MemoryImage,
    profile: &LinuxProfile,
    layout: &UnixLayout,
    direct_map_base: Option<u64>,
    descriptors: &LinuxFileDescriptorResult,
) -> ActiveSocketTableCheck {
    let incomplete = |diagnostic: String| ActiveSocketTableCheck {
        status: "incomplete",
        count: None,
        candidate_bases: HashSet::new(),
        diagnostic,
    };
    let not_attempted = |diagnostic: String| ActiveSocketTableCheck {
        status: "not_attempted",
        count: None,
        candidate_bases: HashSet::new(),
        diagnostic,
    };
    let Some(table_symbol) = linux_symbol_address(profile, "unix_socket_table") else {
        return not_attempted(
            "the exact profile does not expose a unix_socket_table symbol".into(),
        );
    };
    let Some(direct_map_base) = direct_map_base else {
        return incomplete(
            "the kernel direct-map base is unavailable for unix_socket_table translation".into(),
        );
    };
    let (
        Some(bucket_count),
        Some(head_size),
        Some(head_first),
        Some(node_size),
        Some(node_next),
        Some(node_pprev),
        Some(socket_list_node),
    ) = (
        layout.table_bucket_count,
        layout.hlist_head_size,
        layout.hlist_head_first,
        layout.hlist_node_size,
        layout.hlist_node_next,
        layout.hlist_node_pprev,
        layout.socket_list_node,
    )
    else {
        return not_attempted(
            "the matched profile does not describe the Unix socket hash table and hlist fields"
                .into(),
        );
    };
    if bucket_count > MAX_UNIX_TABLE_BUCKETS
        || head_size == 0
        || node_size == 0
        || head_first
            .checked_add(layout.pointer_width)
            .is_none_or(|end| end > head_size)
        || node_next
            .checked_add(layout.pointer_width)
            .is_none_or(|end| end > node_size)
        || node_pprev
            .checked_add(layout.pointer_width)
            .is_none_or(|end| end > node_size)
        || socket_list_node
            .checked_add(node_size)
            .is_none_or(|end| end > layout.size)
    {
        return not_attempted("Unix socket table layout fields failed bounds validation".into());
    }
    let Some(table_physical) = table_symbol.checked_sub(direct_map_base) else {
        return incomplete(format!(
            "unix_socket_table symbol 0x{table_symbol:x} is outside the inferred direct map"
        ));
    };
    let Some(table_bytes) = bucket_count.checked_mul(head_size) else {
        return incomplete("unix_socket_table byte length overflowed".into());
    };
    if image
        .read_physical_range(table_physical, table_bytes)
        .is_err()
    {
        return incomplete(format!(
            "unix_socket_table at physical 0x{table_physical:x} is not fully present"
        ));
    }

    let mut candidate_bases = HashSet::new();
    let mut traversed_nodes = HashSet::new();
    for bucket in 0..bucket_count {
        let Some(head_physical) = table_physical.checked_add((bucket * head_size) as u64) else {
            return incomplete("Unix socket bucket address overflowed".into());
        };
        let Ok(head_bytes) = image.read_physical_range(head_physical, head_size) else {
            return incomplete(format!("Unix socket table bucket {bucket} is unreadable"));
        };
        let Some(mut node) = read_pointer(&head_bytes, head_first, layout.pointer_width) else {
            return incomplete(format!(
                "Unix socket table bucket {bucket} head is truncated"
            ));
        };
        let Some(mut previous_pointer) = direct_map_base
            .checked_add(head_physical)
            .and_then(|head| head.checked_add(head_first as u64))
        else {
            return incomplete("Unix socket head pointer address overflowed".into());
        };
        let mut per_bucket = 0usize;
        while node != 0 {
            if !is_kernel_pointer(node, layout.pointer_width)
                || !traversed_nodes.insert(node)
                || traversed_nodes.len() > MAX_UNIX_SOCKETS
                || per_bucket > MAX_UNIX_SOCKETS
            {
                return incomplete(format!(
                    "Unix socket table bucket {bucket} contains an invalid, duplicate, or over-limit node"
                ));
            }
            let Some(node_physical) = node.checked_sub(direct_map_base) else {
                return incomplete(format!(
                    "Unix socket hlist node 0x{node:x} is outside the inferred direct map"
                ));
            };
            let Ok(node_bytes) = image.read_physical_range(node_physical, node_size) else {
                return incomplete(format!("Unix socket hlist node 0x{node:x} is unreadable"));
            };
            let (Some(next), Some(pprev)) = (
                read_pointer(&node_bytes, node_next, layout.pointer_width),
                read_pointer(&node_bytes, node_pprev, layout.pointer_width),
            ) else {
                return incomplete(format!("Unix socket hlist node 0x{node:x} is truncated"));
            };
            if pprev != previous_pointer
                || (next != 0 && !is_kernel_pointer(next, layout.pointer_width))
            {
                return incomplete(format!(
                    "Unix socket hlist links are inconsistent at node 0x{node:x}"
                ));
            }
            let Some(candidate_base) = node.checked_sub(socket_list_node as u64) else {
                return incomplete(format!(
                    "Unix socket hlist node 0x{node:x} underflows its containing structure"
                ));
            };
            let Some(candidate_physical) = candidate_base.checked_sub(direct_map_base) else {
                return incomplete(format!(
                    "Unix socket candidate 0x{candidate_base:x} is outside the inferred direct map"
                ));
            };
            let Some(file_offset) = image.physical_to_file_offset(candidate_physical) else {
                return incomplete(format!(
                    "Unix socket candidate at physical 0x{candidate_physical:x} is not mapped"
                ));
            };
            let Ok(candidate_bytes) = image.read_physical_range(candidate_physical, layout.size)
            else {
                return incomplete(format!(
                    "Unix socket candidate at physical 0x{candidate_physical:x} is unreadable"
                ));
            };
            if parse_socket(
                image,
                &candidate_bytes,
                0,
                file_offset,
                Some(candidate_physical),
                layout,
                (Some(direct_map_base), descriptors),
            )
            .is_none()
            {
                return incomplete(format!(
                    "Unix socket table node 0x{node:x} does not contain a validated AF_UNIX socket"
                ));
            }
            if !candidate_bases.insert(candidate_base) {
                return incomplete(format!(
                    "Unix socket candidate 0x{candidate_base:x} appears more than once in the table"
                ));
            }
            previous_pointer = match node.checked_add(node_next as u64) {
                Some(pointer) => pointer,
                None => {
                    return incomplete("Unix socket hlist backlink address overflowed".into());
                }
            };
            node = next;
            per_bucket += 1;
        }
    }
    let count = candidate_bases.len();
    ActiveSocketTableCheck {
        status: "complete",
        count: Some(count),
        candidate_bases,
        diagnostic: format!(
            "walked all {bucket_count} exact-profile Unix socket buckets; all {count} entries passed hlist backlink and AF_UNIX structure validation"
        ),
    }
}

fn read_peer_address(
    image: &MemoryImage,
    peer: u64,
    layout: &UnixLayout,
    direct_map_base: Option<u64>,
) -> Option<String> {
    if peer == 0 {
        return None;
    }
    let peer_physical = peer.checked_sub(direct_map_base?)?;
    let peer_address_end = layout.address.checked_add(layout.pointer_width)?;
    let bytes = image
        .read_page_frame_range(peer_physical, peer_address_end)
        .ok()?;
    let address = read_pointer(&bytes, layout.address, layout.pointer_width)?;
    read_socket_address(image, address, layout, direct_map_base)
}

fn read_socket_address(
    image: &MemoryImage,
    address: u64,
    layout: &UnixLayout,
    direct_map_base: Option<u64>,
) -> Option<String> {
    if address == 0 {
        return None;
    }
    let address_physical = address.checked_sub(direct_map_base?)?;
    let length_field_end = layout.address_length.checked_add(4)?;
    let length_header = image
        .read_page_frame_range(address_physical, length_field_end)
        .ok()?;
    let length = read_u32(&length_header, layout.address_length)? as usize;
    if !(2..=MAX_UNIX_PATH + 2).contains(&length) {
        return None;
    }
    let name_offset = layout.address_name;
    let path_start = name_offset.checked_add(2)?;
    let path_length = length.checked_sub(2)?.min(MAX_UNIX_PATH);
    let path_end = path_start.checked_add(path_length)?;
    let header = image
        .read_page_frame_range(address_physical, path_end)
        .ok()?;
    if read_u16(&header, name_offset)? != 1 {
        return None;
    }
    let path = header.get(path_start..path_end)?;
    if path.first() == Some(&0) {
        return Some(format!("@{}", String::from_utf8_lossy(path.get(1..)?)));
    }
    let path = path.split(|byte| *byte == 0).next()?;
    Some(String::from_utf8_lossy(path).into_owned())
}

fn is_kernel_pointer(pointer: u64, width: usize) -> bool {
    match width {
        4 => pointer >= 0xc000_0000,
        8 => pointer >= 0xff00_0000_0000_0000 && pointer & 7 == 0,
        _ => false,
    }
}

fn read_pointer(bytes: &[u8], offset: usize, width: usize) -> Option<u64> {
    match width {
        4 => Some(u64::from(read_u32(bytes, offset)?)),
        8 => Some(u64::from_le_bytes(
            bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?,
        )),
        _ => None,
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn accepts_la57_kernel_virtual_pointers() {
        assert!(is_kernel_pointer(0xff11_0000_0527_a9d0, 8));
        assert!(!is_kernel_pointer(0xff11_0000_0527_a9d1, 8));
        assert!(!is_kernel_pointer(0x0000_8000_0000_0000, 8));
    }

    fn address_layout() -> UnixLayout {
        UnixLayout {
            size: 128,
            alignment: 8,
            pointer_width: 8,
            address: 0,
            sock: 40,
            peer: 8,
            family: 16,
            state: 18,
            reference_count: 20,
            socket_type: 24,
            protocol_pointer: 32,
            address_size: 8,
            address_length: 4,
            address_name: 8,
            socket_list_node: None,
            hlist_head_size: None,
            hlist_head_first: None,
            hlist_node_size: None,
            hlist_node_next: None,
            hlist_node_pprev: None,
            table_bucket_count: None,
        }
    }

    fn image_with_address(length: u32, path: &[u8]) -> (tempfile::TempDir, MemoryImage, u64) {
        let directory = tempfile::tempdir().unwrap();
        let path_on_disk = directory.path().join("unix.raw");
        let address_offset = 0x100usize;
        let mut bytes = vec![0; 4096];
        bytes[address_offset + 4..address_offset + 8].copy_from_slice(&length.to_le_bytes());
        bytes[address_offset + 8..address_offset + 10].copy_from_slice(&1u16.to_le_bytes());
        bytes[address_offset + 10..address_offset + 10 + path.len()].copy_from_slice(path);
        std::fs::File::create(&path_on_disk)
            .unwrap()
            .write_all(&bytes)
            .unwrap();
        let image = MemoryImage::open(path_on_disk).unwrap();
        (directory, image, address_offset as u64)
    }

    fn synthetic_active_table(
        backlink: u32,
    ) -> (tempfile::TempDir, MemoryImage, LinuxProfile, UnixLayout) {
        const DIRECT_MAP: u32 = 0xc000_0000;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("unix-table.raw");
        let mut bytes = vec![0; 0x4000];
        let table_physical = 0x1000usize;
        let socket_physical = 0x2000usize;
        let node_physical = socket_physical + 8;
        bytes[table_physical..table_physical + 4]
            .copy_from_slice(&(DIRECT_MAP + node_physical as u32).to_le_bytes());
        bytes[node_physical..node_physical + 4].copy_from_slice(&0u32.to_le_bytes());
        bytes[node_physical + 4..node_physical + 8].copy_from_slice(&backlink.to_le_bytes());
        bytes[socket_physical..socket_physical + 2].copy_from_slice(&1u16.to_le_bytes());
        bytes[socket_physical + 2] = 1;
        bytes[socket_physical + 4..socket_physical + 8].copy_from_slice(&1u32.to_le_bytes());
        bytes[socket_physical + 6..socket_physical + 8].copy_from_slice(&1u16.to_le_bytes());
        bytes[socket_physical + 20..socket_physical + 24]
            .copy_from_slice(&(DIRECT_MAP + 0x3000).to_le_bytes());
        std::fs::File::create(&path)
            .unwrap()
            .write_all(&bytes)
            .unwrap();
        let image = MemoryImage::open(path).unwrap();
        let profile = LinuxProfile {
            source: "synthetic-system-map".into(),
            dwarf: String::new(),
            isf: None,
            system_map: Some("c0001000 b unix_socket_table\nc0001004 B next_data\n".into()),
        };
        let layout = UnixLayout {
            size: 64,
            alignment: 4,
            pointer_width: 4,
            address: 12,
            sock: 0,
            peer: 16,
            family: 0,
            state: 2,
            reference_count: 4,
            socket_type: 6,
            protocol_pointer: 20,
            address_size: 0,
            address_length: 0,
            address_name: 0,
            socket_list_node: Some(8),
            hlist_head_size: Some(4),
            hlist_head_first: Some(0),
            hlist_node_size: Some(8),
            hlist_node_next: Some(0),
            hlist_node_pprev: Some(4),
            table_bucket_count: Some(1),
        };
        (directory, image, profile, layout)
    }

    #[test]
    fn reads_pathname_and_abstract_unix_addresses() {
        let direct_map = 0xffff_8880_0000_0000;
        let (directory, image, address_offset) = image_with_address(2 + 10, b"/tmp/test\0");
        let _directory = directory;
        assert_eq!(
            read_socket_address(
                &image,
                direct_map + address_offset,
                &address_layout(),
                Some(direct_map)
            )
            .as_deref(),
            Some("/tmp/test")
        );

        let (directory, image, address_offset) = image_with_address(2 + 4, b"\0a\0b");
        let _directory = directory;
        assert_eq!(
            read_socket_address(
                &image,
                direct_map + address_offset,
                &address_layout(),
                Some(direct_map)
            )
            .as_deref(),
            Some("@a\0b")
        );
    }

    #[test]
    fn rejects_unix_address_lengths_outside_sockaddr_bounds() {
        let direct_map = 0xffff_8880_0000_0000;
        let (directory, image, address_offset) =
            image_with_address((2 + MAX_UNIX_PATH + 1) as u32, b"");
        let _directory = directory;
        assert!(
            read_socket_address(
                &image,
                direct_map + address_offset,
                &address_layout(),
                Some(direct_map)
            )
            .is_none()
        );
    }

    #[test]
    fn validates_all_profiled_unix_table_buckets_and_reciprocal_hlist_links() {
        let direct_map = 0xc000_0000;
        let (directory, image, profile, layout) = synthetic_active_table(direct_map + 0x1000);
        let _directory = directory;
        let descriptors = LinuxFileDescriptorResult {
            extractor: "linux_file_descriptors",
            status: "not_found",
            kernel_release: Some("synthetic".into()),
            profile_source: None,
            active_list_status: "complete",
            active_list_count: Some(0),
            pid_filter: None,
            processes: Vec::new(),
            total_descriptors: 0,
            result_limit: 100,
            truncated: false,
            completed_checks: Vec::new(),
            limitations: Vec::new(),
        };
        let result = check_active_socket_table(
            &image,
            &profile,
            &layout,
            Some(u64::from(direct_map)),
            &descriptors,
        );
        assert_eq!(result.status, "complete");
        assert_eq!(result.count, Some(1));
        assert!(
            result
                .candidate_bases
                .contains(&u64::from(direct_map + 0x2000))
        );

        let (_directory, image, profile, layout) = synthetic_active_table(0);
        let result = check_active_socket_table(
            &image,
            &profile,
            &layout,
            Some(u64::from(direct_map)),
            &descriptors,
        );
        assert_eq!(result.status, "incomplete");
        assert!(result.diagnostic.contains("links are inconsistent"));
    }
}
