use anyhow::Result;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::linux_file_descriptors::{
    LinuxFileDescriptor, scan_linux_file_descriptors_with_threads,
};
use crate::linux_process_memory::{
    dwarf_member_offset, dwarf_structure_size, isf_member_offset, isf_structure_size, read_pointer,
};
use crate::linux_processes::{
    LinuxProcessResult, LinuxProfile, is_kernel_pointer, scan_linux_processes_with_threads,
};

const MAX_DESCRIPTORS: usize = 100_000;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxLsofEntry {
    pub pid: u32,
    pub tgid: u32,
    pub process: String,
    pub fd: u32,
    pub path: Option<String>,
    pub device: Option<String>,
    pub inode: Option<u64>,
    pub inode_type: Option<&'static str>,
    pub mode: Option<String>,
    pub mode_number: Option<u16>,
    pub size: Option<i64>,
    pub file_object: u64,
    pub inode_address: Option<u64>,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxLsofResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub descriptor_scan_status: &'static str,
    pub thread_list_status: &'static str,
    pub thread_list_diagnostic: Option<String>,
    pub pid_filter: Option<u32>,
    pub files_only: bool,
    pub descriptor_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub files: Vec<LinuxLsofEntry>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Copy)]
struct InodeLayout {
    pointer_width: usize,
    inode_size: usize,
    mode: Option<usize>,
    size: Option<usize>,
    superblock: Option<usize>,
    superblock_size: Option<usize>,
    device: Option<usize>,
}

/// Present process-open file descriptors in a Volatility-style Lsof view.
pub fn scan_linux_lsof(
    image: &MemoryImage,
    pid_filter: Option<u32>,
    files_only: bool,
    max_results: usize,
) -> Result<LinuxLsofResult> {
    let max_results = max_results.clamp(1, MAX_DESCRIPTORS);
    let process_scan = scan_linux_processes_with_threads(image, MAX_DESCRIPTORS)?;
    let descriptor_scan = scan_linux_file_descriptors_with_threads(
        image,
        &process_scan,
        pid_filter,
        MAX_DESCRIPTORS,
    )?;
    Ok(scan_linux_lsof_from_descriptors(
        image,
        &process_scan,
        &descriptor_scan,
        pid_filter,
        files_only,
        max_results,
    ))
}

fn scan_linux_lsof_from_descriptors(
    image: &MemoryImage,
    process_scan: &LinuxProcessResult,
    descriptor_scan: &crate::linux_file_descriptors::LinuxFileDescriptorResult,
    pid_filter: Option<u32>,
    files_only: bool,
    max_results: usize,
) -> LinuxLsofResult {
    let profile = descriptor_scan.profile.as_ref();
    let direct_map = descriptor_scan.direct_map_base;
    let pointer_width = descriptor_scan.pointer_width;
    let layout = profile
        .zip(pointer_width)
        .and_then(|(profile, width)| parse_inode_layout(profile, width));
    let mut files = Vec::new();
    let mut truncated = false;
    let mut unresolved_file_types = 0usize;
    let mut rows_seen = 0usize;

    for process in &descriptor_scan.processes {
        for descriptor in &process.descriptors {
            let metadata =
                profile
                    .zip(direct_map)
                    .zip(layout)
                    .and_then(|((_, direct_map), layout)| {
                        read_inode_metadata(image, descriptor, direct_map, layout)
                    });
            let (inode_type, mode_number, mode, size, device, diagnostic) = match metadata {
                Some(metadata) => metadata,
                None => (
                    None,
                    None,
                    None,
                    None,
                    None,
                    Some("inode metadata unavailable".to_string()),
                ),
            };
            if files_only {
                match inode_type {
                    Some("regular") => {}
                    Some(_) => continue,
                    None => unresolved_file_types += 1,
                }
            }
            if files.len() == max_results {
                truncated = true;
                break;
            }
            rows_seen += 1;
            files.push(LinuxLsofEntry {
                pid: process.pid,
                tgid: process.tgid,
                process: process.comm.clone(),
                fd: descriptor.fd,
                path: descriptor.path.clone(),
                device,
                inode: descriptor.inode_number,
                inode_type,
                mode,
                mode_number,
                size,
                file_object: descriptor.file_object,
                inode_address: descriptor.inode_kernel_address,
                diagnostic,
            });
        }
        if truncated {
            break;
        }
    }
    let incomplete = !matches!(descriptor_scan.status, "found" | "not_found")
        || process_scan.thread_list_status != "complete"
        || truncated
        || unresolved_file_types > 0
        || files.iter().any(|file| file.diagnostic.is_some());
    let status = if incomplete {
        "incomplete"
    } else if files.is_empty() {
        "not_found"
    } else {
        "found"
    };
    let mut limitations = descriptor_scan
        .limitations
        .iter()
        .map(|limitation| limitation.to_string())
        .collect::<Vec<_>>();
    limitations.extend([
        "Like the Volatility Lsof files_only option, MAE includes regular files only when that filter is enabled; unresolved inode types are retained and marked incomplete to avoid silently hiding possible files.".into(),
        "Per-thread rows follow the recovered thread-group lists and can repeat descriptors shared with the process leader; inode timestamps and image comparison with Volatility remain pending.".into(),
        "Device major/minor, inode type, mode, and size require the exact-release profile to describe the corresponding inode and super_block fields.".into(),
    ]);
    if process_scan.thread_list_status != "complete" {
        limitations.push(format!(
            "Thread enumeration was {}; per-thread Lsof rows may be missing. {}",
            process_scan.thread_list_status,
            process_scan
                .thread_list_diagnostic
                .as_deref()
                .unwrap_or("No thread-list diagnostic was provided.")
        ));
    }
    if unresolved_file_types > 0 {
        limitations.push(format!(
            "Could not determine whether {unresolved_file_types} descriptors are regular files; they were retained by --files-only."
        ));
    }
    if truncated {
        limitations.push(format!("Output reached the {max_results} row limit."));
    }
    LinuxLsofResult {
        extractor: "linux_lsof",
        status,
        kernel_release: process_scan.kernel_release.clone(),
        profile_source: descriptor_scan.profile_source.clone(),
        descriptor_scan_status: descriptor_scan.status,
        thread_list_status: process_scan.thread_list_status,
        thread_list_diagnostic: process_scan.thread_list_diagnostic.clone(),
        pid_filter,
        files_only,
        descriptor_count: rows_seen,
        result_limit: max_results,
        truncated,
        files,
        completed_checks: vec![
            "walked profile-described process file descriptor tables".into(),
            "resolved dentry paths and inode numbers from the shared file-descriptor extraction".into(),
            "read inode type, permissions, size, and device identity when profile fields were available".into(),
        ],
        limitations,
    }
}

fn parse_inode_layout(profile: &LinuxProfile, pointer_width: usize) -> Option<InodeLayout> {
    if !matches!(pointer_width, 4 | 8) {
        return None;
    }
    Some(InodeLayout {
        pointer_width,
        inode_size: profile_size(profile, "inode")?,
        mode: profile_member(profile, "inode", "i_mode"),
        size: profile_member(profile, "inode", "i_size"),
        superblock: profile_member(profile, "inode", "i_sb"),
        superblock_size: profile_size(profile, "super_block"),
        device: profile_member(profile, "super_block", "s_dev"),
    })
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

fn read_inode_metadata(
    image: &MemoryImage,
    descriptor: &LinuxFileDescriptor,
    direct_map: u64,
    layout: InodeLayout,
) -> Option<(
    Option<&'static str>,
    Option<u16>,
    Option<String>,
    Option<i64>,
    Option<String>,
    Option<String>,
)> {
    let inode_address = descriptor.inode_kernel_address?;
    let inode_bytes = read_object(
        image,
        inode_address,
        direct_map,
        layout.inode_size,
        layout.pointer_width,
    )?;
    let mode_number = layout
        .mode
        .and_then(|offset| read_u16(&inode_bytes, offset));
    let inode_type = mode_number.map(inode_type);
    let mode = mode_number.map(format_mode);
    let size = layout
        .size
        .and_then(|offset| read_i64(&inode_bytes, offset));
    let device = layout
        .superblock
        .zip(layout.superblock_size)
        .zip(layout.device)
        .and_then(|((sb_offset, sb_size), device_offset)| {
            let address = read_pointer(&inode_bytes, sb_offset, layout.pointer_width)?;
            if address == 0 {
                return None;
            }
            let sb_bytes = read_object(image, address, direct_map, sb_size, layout.pointer_width)?;
            let encoded = read_u32(&sb_bytes, device_offset)?;
            let major = (encoded >> 8) & 0x0fff;
            let minor = (encoded & 0x00ff) | ((encoded >> 12) & 0x0fff00);
            Some(format!("{major}:{minor}"))
        });
    Some((inode_type, mode_number, mode, size, device, None))
}

fn read_object(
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

fn read_i64(bytes: &[u8], offset: usize) -> Option<i64> {
    Some(i64::from_le_bytes(
        bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?,
    ))
}

fn inode_type(mode: u16) -> &'static str {
    match mode & 0xf000 {
        0x8000 => "regular",
        0x4000 => "directory",
        0x2000 => "character_device",
        0x6000 => "block_device",
        0x1000 => "fifo",
        0xc000 => "socket",
        0xa000 => "symlink",
        _ => "unknown",
    }
}

fn format_mode(mode: u16) -> String {
    let mut output = String::with_capacity(10);
    output.push(match mode & 0xf000 {
        0x8000 => '-',
        0x4000 => 'd',
        0x2000 => 'c',
        0x6000 => 'b',
        0x1000 => 'p',
        0xc000 => 's',
        0xa000 => 'l',
        _ => '?',
    });
    for (mask, character) in [
        (0o400, 'r'),
        (0o200, 'w'),
        (0o100, 'x'),
        (0o040, 'r'),
        (0o020, 'w'),
        (0o010, 'x'),
        (0o004, 'r'),
        (0o002, 'w'),
        (0o001, 'x'),
    ] {
        output.push(if mode & mask != 0 { character } else { '-' });
    }
    if mode & 0o4000 != 0 {
        output.replace_range(3..4, if mode & 0o100 != 0 { "s" } else { "S" });
    }
    if mode & 0o2000 != 0 {
        output.replace_range(6..7, if mode & 0o010 != 0 { "s" } else { "S" });
    }
    if mode & 0o1000 != 0 {
        output.replace_range(9..10, if mode & 0o001 != 0 { "t" } else { "T" });
    }
    output
}
