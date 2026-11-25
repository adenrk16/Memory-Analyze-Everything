use anyhow::Result;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::image::MemoryImage;
use crate::linux_process_memory::{
    dwarf_member_offset, dwarf_structure_size, isf_member_offset, isf_structure_size, read_pointer,
};
use crate::linux_processes::{LinuxProcessResult, LinuxProfile, scan_linux_processes};
use crate::linux_slabinfo::{read_kernel_range, scan_linux_slab_cache_objects};

const MAX_RESULTS: usize = 100_000;
const MAX_PACKET_BYTES: usize = 0x6400000;
const MAX_TOTAL_BYTES: usize = 512 * 1024 * 1024;
const CACHE_NAMES: [&str; 2] = ["skbuff_head_cache", "skbuff_fclone_cache"];

#[derive(Clone, Debug, Serialize)]
pub struct LinuxSkBuffPacket {
    pub skb_address: u64,
    pub allocation: &'static str,
    pub packet_length: u64,
    pub data_address: Option<u64>,
    pub output_path: Option<PathBuf>,
    pub sha256: Option<String>,
    pub status: &'static str,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxSkBuffCacheResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub packets: Vec<LinuxSkBuffPacket>,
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
    skb_size: usize,
    length: usize,
    data: usize,
}

pub fn scan_linux_sk_buff_cache(
    image: &MemoryImage,
    output_directory: &Path,
    max_results: usize,
    include_unallocated: bool,
) -> Result<LinuxSkBuffCacheResult> {
    let max_results = max_results.clamp(1, MAX_RESULTS);
    let tasks = scan_linux_processes(image, 100_000)?;
    scan_linux_sk_buff_cache_with_tasks(
        image,
        &tasks,
        output_directory,
        max_results,
        include_unallocated,
    )
}

fn scan_linux_sk_buff_cache_with_tasks(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    output_directory: &Path,
    max_results: usize,
    include_unallocated: bool,
) -> Result<LinuxSkBuffCacheResult> {
    let max_results = max_results.clamp(1, MAX_RESULTS);
    if !output_directory.is_dir() {
        anyhow::bail!(
            "output directory does not exist or is not a directory: {}",
            output_directory.display()
        );
    }
    let mut packets = Vec::new();
    let mut diagnostics = Vec::new();
    let mut kernel_release = None;
    let mut profile_source = None;
    let mut bytes_written = 0u64;
    let mut truncated = false;
    let mut slab_incomplete = false;
    let mut seen = std::collections::HashSet::new();

    for cache_name in CACHE_NAMES {
        if packets.len() >= max_results {
            truncated = true;
            break;
        }
        let slab = scan_linux_slab_cache_objects(
            image,
            tasks,
            cache_name,
            max_results,
            include_unallocated,
        )?;
        truncated |= slab.truncated;
        slab_incomplete |= slab.status == "incomplete";
        kernel_release = kernel_release.or(slab.kernel_release.clone());
        profile_source = profile_source.or(slab.profile_source.clone());
        diagnostics.extend(slab.diagnostics.iter().cloned());
        let Some(layout) = slab.profile.as_ref().and_then(parse_layout) else {
            if slab.status != "not_found_after_completed_checks" {
                diagnostics.push(format!("{cache_name}: {}", slab.limitations.join("; ")));
            }
            continue;
        };
        let Some(root) = slab.kernel_root.or(slab.direct_map_base) else {
            diagnostics.push(format!("{cache_name}: kernel mapping unavailable"));
            continue;
        };
        if slab.pointer_width != Some(layout.pointer_width) {
            diagnostics.push(format!("{cache_name}: cache and skb pointer widths differ"));
            continue;
        }
        let Some(cache) = slab.caches.first() else {
            continue;
        };
        let mut objects = Vec::new();
        for index in 0..cache.object_addresses.len().max(if include_unallocated {
            cache.unallocated_object_addresses.len()
        } else {
            0
        }) {
            if let Some(address) = cache.object_addresses.get(index) {
                objects.push((*address, "allocated"));
            }
            if include_unallocated {
                if let Some(address) = cache.unallocated_object_addresses.get(index) {
                    objects.push((*address, "unallocated"));
                }
            }
        }
        for (address, allocation) in objects {
            if packets.len() >= max_results {
                truncated = true;
                break;
            }
            if !seen.insert(address) {
                continue;
            }
            let packet = recover_packet(
                image,
                output_directory,
                address,
                allocation,
                &layout,
                root,
                slab.direct_map_base,
                bytes_written,
            )?;
            let output_limit_reached = packet.status == "size_limit";
            if packet.status == "written" {
                bytes_written = bytes_written.saturating_add(packet.packet_length);
            }
            packets.push(packet);
            if output_limit_reached || bytes_written as usize >= MAX_TOTAL_BYTES {
                truncated = true;
                break;
            }
        }
        if truncated {
            break;
        }
    }
    let status = if truncated
        || slab_incomplete
        || !diagnostics.is_empty()
        || packets
            .iter()
            .any(|packet| packet.status != "written" && packet.status != "empty")
    {
        "incomplete"
    } else if packets.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    Ok(LinuxSkBuffCacheResult {
        extractor: "linux_sk_buff_cache", status, kernel_release, profile_source,
        packet_count: packets.iter().filter(|packet| packet.status == "written").count(),
        packets, bytes_written, result_limit: max_results, truncated, diagnostics,
        completed_checks: vec![if include_unallocated { "enumerated allocated and SLAB-marked unallocated sk_buff cache objects" } else { "enumerated allocated sk_buff objects from supported legacy SLAB caches" }.into(), "read bounded packet buffers and wrote them to new files with SHA-256 hashes".into()],
        limitations: vec!["Requires legacy SLAB caches named skbuff_head_cache or skbuff_fclone_cache; SLUB is unsupported.".into(), "Only contiguous packet data reachable through sk_buff.data is exported. Fragment lists, non-linear packet reconstruction, 32-bit image validation, and comparison against Volatility remain pending.".into()],
    })
}

fn parse_layout(profile: &LinuxProfile) -> Option<Layout> {
    let width = profile
        .isf
        .as_ref()
        .and_then(crate::linux_processes::isf_pointer_width)
        .or_else(|| dwarf_structure_size(&profile.dwarf, "list_head").map(|size| size / 2))?;
    let offset = |member: &str| {
        profile
            .isf
            .as_ref()
            .and_then(|isf| isf_member_offset(isf, "sk_buff", member))
            .or_else(|| dwarf_member_offset(&profile.dwarf, "sk_buff", member))
    };
    let size = profile
        .isf
        .as_ref()
        .and_then(|isf| isf_structure_size(isf, "sk_buff"))
        .or_else(|| dwarf_structure_size(&profile.dwarf, "sk_buff"))?;
    Some(Layout {
        pointer_width: width,
        skb_size: size,
        length: offset("len")?,
        data: offset("data")?,
    })
}

fn recover_packet(
    image: &MemoryImage,
    output_directory: &Path,
    skb_address: u64,
    allocation: &'static str,
    layout: &Layout,
    root: u64,
    direct_map: Option<u64>,
    bytes_written: u64,
) -> Result<LinuxSkBuffPacket> {
    let Some(skb) = read_kernel_range(
        image,
        root,
        direct_map,
        skb_address,
        layout.skb_size,
        layout.pointer_width,
    ) else {
        return Ok(packet_error(
            skb_address,
            allocation,
            0,
            None,
            "unreadable",
            "sk_buff object is unreadable",
        ));
    };
    let Some(length) = read_u32(&skb, layout.length).map(u64::from) else {
        return Ok(packet_error(
            skb_address,
            allocation,
            0,
            None,
            "invalid",
            "sk_buff.len is unreadable",
        ));
    };
    if length == 0 {
        return Ok(LinuxSkBuffPacket {
            skb_address,
            allocation,
            packet_length: 0,
            data_address: None,
            output_path: None,
            sha256: None,
            status: "empty",
            diagnostic: None,
        });
    }
    if length as usize > MAX_PACKET_BYTES {
        return Ok(packet_error(
            skb_address,
            allocation,
            length,
            None,
            "oversized",
            "packet exceeds the 100 MiB per-packet limit",
        ));
    }
    if bytes_written.saturating_add(length) > MAX_TOTAL_BYTES as u64 {
        return Ok(packet_error(
            skb_address,
            allocation,
            length,
            None,
            "size_limit",
            "aggregate packet output exceeds 512 MiB",
        ));
    }
    let Some(data_address) =
        read_pointer(&skb, layout.data, layout.pointer_width).filter(|address| *address != 0)
    else {
        return Ok(packet_error(
            skb_address,
            allocation,
            length,
            None,
            "invalid",
            "sk_buff.data is null or unreadable",
        ));
    };
    let Some(data) = read_kernel_range(
        image,
        root,
        direct_map,
        data_address,
        length as usize,
        layout.pointer_width,
    ) else {
        return Ok(packet_error(
            skb_address,
            allocation,
            length,
            Some(data_address),
            "unreadable",
            "packet data is not fully readable in the capture",
        ));
    };
    let output_path = output_directory.join(format!("skb_{skb_address:016x}.bin"));
    let mut file = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&output_path)
    {
        Ok(file) => file,
        Err(error) => {
            return Ok(packet_error(
                skb_address,
                allocation,
                length,
                Some(data_address),
                "write_failed",
                &format!("could not create {}: {error}", output_path.display()),
            ));
        }
    };
    if let Err(error) = file.write_all(&data) {
        let _ = fs::remove_file(&output_path);
        return Ok(packet_error(
            skb_address,
            allocation,
            length,
            Some(data_address),
            "write_failed",
            &format!("could not write packet: {error}"),
        ));
    }
    let sha256 = format!("{:x}", Sha256::digest(&data));
    Ok(LinuxSkBuffPacket {
        skb_address,
        allocation,
        packet_length: length,
        data_address: Some(data_address),
        output_path: Some(output_path),
        sha256: Some(sha256),
        status: "written",
        diagnostic: None,
    })
}

fn packet_error(
    skb_address: u64,
    allocation: &'static str,
    length: u64,
    data_address: Option<u64>,
    status: &'static str,
    diagnostic: &str,
) -> LinuxSkBuffPacket {
    LinuxSkBuffPacket {
        skb_address,
        allocation,
        packet_length: length,
        data_address,
        output_path: None,
        sha256: None,
        status,
        diagnostic: Some(diagnostic.into()),
    }
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}
