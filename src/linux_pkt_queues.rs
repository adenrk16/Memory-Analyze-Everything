use anyhow::Result;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::image::MemoryImage;
use crate::linux_file_descriptors::{LinuxFileDescriptorResult, scan_linux_file_descriptors};
use crate::linux_process_memory::{
    dwarf_member_offset, dwarf_structure_size, isf_member_offset, isf_structure_size, read_pointer,
};
use crate::linux_processes::{LinuxProcessResult, LinuxProfile, scan_linux_processes};

const MAX_QUEUES: usize = 100_000;
const MAX_PACKETS_PER_QUEUE: usize = 100_000;
const MAX_PACKET_BYTES: usize = 0x6400000;
const MAX_TOTAL_BYTES: u64 = 512 * 1024 * 1024;
const MAX_PACKET_COUNT: usize = 1_000_000;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxPacketQueue {
    pub pid: u32,
    pub comm: String,
    pub fd: u32,
    pub socket_address: u64,
    pub direction: &'static str,
    pub packet_count: usize,
    pub packet_lengths: Vec<u64>,
    pub bytes_written: u64,
    pub output_path: Option<PathBuf>,
    pub sha256: Option<String>,
    pub status: &'static str,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxPacketQueuesResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub queues: Vec<LinuxPacketQueue>,
    pub queue_count: usize,
    pub packet_count: usize,
    pub bytes_written: u64,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone)]
struct Layout {
    pointer_width: usize,
    sock_size: usize,
    receive_queue: usize,
    write_queue: usize,
    queue_next: usize,
    skb_size: usize,
    skb_next: usize,
    skb_len: usize,
    skb_data: usize,
}

pub fn scan_linux_pkt_queues(
    image: &MemoryImage,
    output_directory: &Path,
    max_results: usize,
) -> Result<LinuxPacketQueuesResult> {
    let max_results = max_results.clamp(1, MAX_QUEUES);
    if !output_directory.is_dir() {
        anyhow::bail!(
            "output directory does not exist or is not a directory: {}",
            output_directory.display()
        );
    }
    let tasks = scan_linux_processes(image, 100_000)?;
    scan_linux_pkt_queues_with_tasks(image, &tasks, output_directory, max_results)
}

fn scan_linux_pkt_queues_with_tasks(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    output_directory: &Path,
    max_results: usize,
) -> Result<LinuxPacketQueuesResult> {
    let max_results = max_results.clamp(1, MAX_QUEUES);
    let descriptors = scan_linux_file_descriptors(image, tasks, None, 100_000)?;
    let Some(profile) = descriptors.profile.as_ref() else {
        return Ok(blocked(descriptors, max_results));
    };
    let Some(width) = descriptors.pointer_width else {
        return Ok(blocked(descriptors, max_results));
    };
    let Some(layout) = parse_layout(profile, width) else {
        return Ok(LinuxPacketQueuesResult {
            extractor: "linux_pkt_queues", status: "unsupported_layout",
            kernel_release: descriptors.kernel_release, profile_source: descriptors.profile_source,
            queues: Vec::new(), queue_count: 0, packet_count: 0, bytes_written: 0,
            result_limit: max_results, truncated: false, diagnostics: vec!["Matched profile lacks struct sock or sk_buff queue layouts.".into()],
            completed_checks: descriptors.completed_checks,
            limitations: vec!["Requires profile-described receive/write queues in struct sock and skb list fields.".into()],
        });
    };
    let Some(direct_map) = descriptors.direct_map_base else {
        return Ok(LinuxPacketQueuesResult {
            extractor: "linux_pkt_queues",
            status: "blocked",
            kernel_release: descriptors.kernel_release,
            profile_source: descriptors.profile_source,
            queues: Vec::new(),
            queue_count: 0,
            packet_count: 0,
            bytes_written: 0,
            result_limit: max_results,
            truncated: false,
            diagnostics: vec!["Kernel direct-map mapping is unavailable.".into()],
            completed_checks: descriptors.completed_checks,
            limitations: vec![
                "Queue objects and packet data must be reachable through the kernel direct map."
                    .into(),
            ],
        });
    };
    let mut queues = Vec::new();
    let mut diagnostics = Vec::new();
    let mut bytes_written = 0u64;
    let mut packet_count = 0usize;
    let mut truncated = descriptors.truncated;
    let mut seen = std::collections::HashSet::new();
    'processes: for process in &descriptors.processes {
        for descriptor in &process.descriptors {
            if !descriptor
                .path
                .as_deref()
                .is_some_and(|path| path.starts_with("socket:["))
            {
                continue;
            }
            let Some(socket) = descriptor.socket_kernel_address else {
                continue;
            };
            if !seen.insert((process.pid, descriptor.fd, socket)) {
                continue;
            }
            for (direction, offset) in [
                ("receive", layout.receive_queue),
                ("write", layout.write_queue),
            ] {
                if queues.len() >= max_results {
                    truncated = true;
                    break 'processes;
                }
                let queue = export_queue(
                    image,
                    output_directory,
                    process.pid,
                    &process.comm,
                    descriptor.fd,
                    socket,
                    direction,
                    offset,
                    &layout,
                    direct_map,
                    bytes_written,
                    MAX_PACKET_COUNT.saturating_sub(packet_count),
                )?;
                bytes_written = bytes_written.saturating_add(queue.bytes_written);
                packet_count = packet_count.saturating_add(queue.packet_count);
                if queue.status != "written" && queue.status != "empty" {
                    diagnostics.push(format!(
                        "PID {} fd {} {direction} queue: {}",
                        process.pid,
                        descriptor.fd,
                        queue
                            .diagnostic
                            .as_deref()
                            .unwrap_or("queue recovery incomplete")
                    ));
                }
                if queue.status == "size_limit"
                    || bytes_written >= MAX_TOTAL_BYTES
                    || packet_count >= MAX_PACKET_COUNT
                {
                    truncated = true;
                    queues.push(queue);
                    break 'processes;
                }
                queues.push(queue);
            }
        }
    }
    let status = if truncated || !diagnostics.is_empty() || descriptors.status == "incomplete" {
        "incomplete"
    } else if packet_count > 0 {
        "found"
    } else {
        "not_found_after_completed_checks"
    };
    let queue_count = queues.len();
    Ok(LinuxPacketQueuesResult {
        extractor: "linux_pkt_queues", status, kernel_release: descriptors.kernel_release,
        profile_source: descriptors.profile_source, queues, queue_count,
        packet_count, bytes_written, result_limit: max_results, truncated, diagnostics,
        completed_checks: vec!["recovered socket file descriptors and followed each socket receive/write skb list".into(), "wrote readable queued packet bytes to create-only files with SHA-256 hashes".into()],
        limitations: vec!["Only process-visible socket queues are scanned; kernel-only sockets are outside this view.".into(), "Nonlinear skb fragments, sk_buff.cache objects outside socket queues, SLUB-specific layouts, and full Volatility comparison remain pending.".into()],
    })
}

fn parse_layout(profile: &LinuxProfile, width: usize) -> Option<Layout> {
    let offset = |structure: &str, member: &str| {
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
    Some(Layout {
        pointer_width: width,
        sock_size: size("sock")?,
        receive_queue: offset("sock", "sk_receive_queue")?,
        write_queue: offset("sock", "sk_write_queue")?,
        queue_next: offset("sk_buff_head", "next")?,
        skb_size: size("sk_buff")?,
        skb_next: offset("sk_buff", "next")?,
        skb_len: offset("sk_buff", "len")?,
        skb_data: offset("sk_buff", "data")?,
    })
}

#[allow(clippy::too_many_arguments)]
fn export_queue(
    image: &MemoryImage,
    output_directory: &Path,
    pid: u32,
    comm: &str,
    fd: u32,
    socket: u64,
    direction: &'static str,
    queue_offset: usize,
    layout: &Layout,
    direct_map: u64,
    bytes_already_written: u64,
    packets_remaining: usize,
) -> Result<LinuxPacketQueue> {
    let Some(sock) = read_kernel(image, socket, layout.sock_size, direct_map) else {
        return Ok(queue_error(
            pid,
            comm,
            fd,
            socket,
            direction,
            "unreadable",
            "sock object is unreadable",
        ));
    };
    if queue_offset
        .checked_add(layout.queue_next)
        .and_then(|end| end.checked_add(layout.pointer_width))
        .is_none_or(|end| end > sock.len())
    {
        return Ok(queue_error(
            pid,
            comm,
            fd,
            socket,
            direction,
            "invalid",
            "queue head offset exceeds struct sock",
        ));
    }
    let head = socket
        .checked_add(queue_offset as u64)
        .ok_or_else(|| anyhow::anyhow!("queue head address overflow"))?;
    let sentinel = head;
    let queue_next_address = head
        .checked_add(layout.queue_next as u64)
        .ok_or_else(|| anyhow::anyhow!("queue next address overflow"))?;
    let mut node = read_kernel_pointer(image, queue_next_address, layout.pointer_width, direct_map)
        .unwrap_or(0);
    if node == 0 {
        return Ok(queue_error(
            pid,
            comm,
            fd,
            socket,
            direction,
            "unreadable",
            "queue head next pointer is unreadable",
        ));
    }
    let mut seen = std::collections::HashSet::new();
    let mut file: Option<std::fs::File> = None;
    let path = output_directory.join(format!("{direction}.{pid}.{fd}.bin"));
    let mut bytes_written = 0u64;
    let mut packet_count = 0usize;
    let mut packet_lengths = Vec::new();
    let mut iterations = 0usize;
    let mut hash = Sha256::new();
    let mut diagnostic = None;
    while node != sentinel {
        iterations += 1;
        if !seen.insert(node)
            || iterations >= MAX_PACKETS_PER_QUEUE
            || packet_count >= packets_remaining
        {
            diagnostic =
                Some("queue repeated an skb pointer or reached the packet-count limit".to_string());
            break;
        }
        let Some(skb_address) = node.checked_sub(layout.skb_next as u64) else {
            diagnostic = Some("skb list node underflowed its object address".into());
            break;
        };
        let Some(skb) = read_kernel(image, skb_address, layout.skb_size, direct_map) else {
            diagnostic = Some(format!("skb 0x{skb_address:x} is unreadable"));
            break;
        };
        let Some(length) = read_u32(&skb, layout.skb_len).map(u64::from) else {
            diagnostic = Some(format!("skb 0x{skb_address:x} has unreadable length"));
            break;
        };
        let Some(next) = read_pointer(&skb, layout.skb_next, layout.pointer_width) else {
            diagnostic = Some(format!("skb 0x{skb_address:x} has unreadable next pointer"));
            break;
        };
        if length == 0 {
            node = next;
            continue;
        }
        if length as usize > MAX_PACKET_BYTES {
            diagnostic = Some("packet exceeds the 100 MiB per-packet limit".into());
            break;
        }
        if bytes_already_written
            .saturating_add(bytes_written)
            .saturating_add(length)
            > MAX_TOTAL_BYTES
        {
            diagnostic = Some("aggregate output limit reached".into());
            break;
        }
        let Some(data_address) =
            read_pointer(&skb, layout.skb_data, layout.pointer_width).filter(|ptr| *ptr != 0)
        else {
            diagnostic = Some(format!("skb 0x{skb_address:x} has a null data pointer"));
            break;
        };
        let Some(data) = read_kernel(image, data_address, length as usize, direct_map) else {
            diagnostic = Some(format!("packet bytes at 0x{data_address:x} are unreadable"));
            break;
        };
        if file.is_none() {
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(created) => file = Some(created),
                Err(error) => {
                    diagnostic = Some(format!("cannot create {}: {error}", path.display()));
                    break;
                }
            }
        }
        if let Some(output) = file.as_mut() {
            if let Err(error) = output.write_all(&data) {
                let _ = fs::remove_file(&path);
                return Ok(queue_error(
                    pid,
                    comm,
                    fd,
                    socket,
                    direction,
                    "write_failed",
                    &format!("packet write failed: {error}"),
                ));
            }
        }
        hash.update(&data);
        bytes_written += length;
        packet_count += 1;
        packet_lengths.push(length);
        node = next;
    }
    if let Some(output) = file.as_mut() {
        if let Err(error) = output.flush() {
            let _ = fs::remove_file(&path);
            return Ok(queue_error(
                pid,
                comm,
                fd,
                socket,
                direction,
                "write_failed",
                &format!("packet output flush failed: {error}"),
            ));
        }
    }
    let status = if diagnostic.as_deref() == Some("aggregate output limit reached") {
        "size_limit"
    } else if diagnostic.is_some() {
        "incomplete"
    } else if packet_count > 0 {
        "written"
    } else {
        "empty"
    };
    let sha256 = (packet_count > 0).then(|| format!("{:x}", hash.finalize()));
    Ok(LinuxPacketQueue {
        pid,
        comm: comm.to_string(),
        fd,
        socket_address: socket,
        direction,
        packet_count,
        packet_lengths,
        bytes_written,
        output_path: (packet_count > 0).then_some(path),
        sha256,
        status,
        diagnostic,
    })
}

fn read_kernel(
    image: &MemoryImage,
    address: u64,
    length: usize,
    direct_map: u64,
) -> Option<Vec<u8>> {
    let physical = address.checked_sub(direct_map)?;
    image.read_page_frame_range(physical, length).ok()
}

fn read_kernel_pointer(
    image: &MemoryImage,
    address: u64,
    width: usize,
    direct_map: u64,
) -> Option<u64> {
    let physical = address.checked_sub(direct_map)?;
    let bytes = image.read_page_frame_range(physical, width).ok()?;
    read_pointer(&bytes, 0, width)
}

fn queue_error(
    pid: u32,
    comm: &str,
    fd: u32,
    socket: u64,
    direction: &'static str,
    status: &'static str,
    diagnostic: &str,
) -> LinuxPacketQueue {
    LinuxPacketQueue {
        pid,
        comm: comm.to_string(),
        fd,
        socket_address: socket,
        direction,
        packet_count: 0,
        packet_lengths: Vec::new(),
        bytes_written: 0,
        output_path: None,
        sha256: None,
        status,
        diagnostic: Some(diagnostic.into()),
    }
}

fn blocked(descriptors: LinuxFileDescriptorResult, max_results: usize) -> LinuxPacketQueuesResult {
    LinuxPacketQueuesResult {
        extractor: "linux_pkt_queues",
        status: descriptors.status,
        kernel_release: descriptors.kernel_release,
        profile_source: descriptors.profile_source,
        queues: Vec::new(),
        queue_count: 0,
        packet_count: 0,
        bytes_written: 0,
        result_limit: max_results,
        truncated: descriptors.truncated,
        diagnostics: descriptors.completed_checks,
        completed_checks: Vec::new(),
        limitations: descriptors
            .limitations
            .into_iter()
            .map(str::to_string)
            .collect(),
    }
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}
