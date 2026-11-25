use anyhow::{Result, bail};
use serde::Serialize;
use std::path::Path;

use crate::image::MemoryImage;
use crate::linux_mount_cache::{LinuxMountCacheResult, scan_linux_mount_cache};
use crate::linux_recover_fs::{LinuxRecoverFsResult, scan_linux_recover_fs_for_mount};

const MAX_MOUNTS: usize = 100_000;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxTmpfsMount {
    pub index: usize,
    pub mount_address: u64,
    pub vfsmount_address: u64,
    pub superblock_address: Option<u64>,
    pub mount_path: Option<String>,
    pub device_name: Option<String>,
    pub filesystem_id: Option<String>,
    pub read_only: Option<bool>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxTmpfsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub mount_cache_status: &'static str,
    pub mounts: Vec<LinuxTmpfsMount>,
    pub selected_mount_index: Option<usize>,
    pub archive: Option<LinuxRecoverFsResult>,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<String>,
}

/// List recovered tmpfs mounts, or recover one selected mount into a gzip USTAR archive.
/// Mount indexes are one-based and follow the order returned by the mount cache scan.
pub fn scan_linux_tmpfs(
    image: &MemoryImage,
    destination: Option<&Path>,
    mount_index: Option<usize>,
    max_files: usize,
) -> Result<LinuxTmpfsResult> {
    if destination.is_some() != mount_index.is_some() {
        bail!(
            "tmpfs recovery requires both a destination path and --superblock index; omit both to list mounts"
        );
    }
    let mount_scan = scan_linux_mount_cache(image, MAX_MOUNTS, false)?;
    build_tmpfs_result(image, mount_scan, destination, mount_index, max_files)
}

fn build_tmpfs_result(
    image: &MemoryImage,
    mount_scan: LinuxMountCacheResult,
    destination: Option<&Path>,
    mount_index: Option<usize>,
    max_files: usize,
) -> Result<LinuxTmpfsResult> {
    let mounts = mount_scan
        .entries
        .iter()
        .filter(|entry| {
            entry.allocation == "allocated"
                && entry
                    .filesystem_type
                    .as_deref()
                    .is_some_and(|name| name.eq_ignore_ascii_case("tmpfs"))
        })
        .enumerate()
        .map(|(offset, entry)| LinuxTmpfsMount {
            index: offset + 1,
            mount_address: entry.mount_address,
            vfsmount_address: entry.vfsmount_address,
            superblock_address: entry.superblock,
            mount_path: entry.path.clone(),
            device_name: entry.device_name.clone(),
            filesystem_id: entry.filesystem_id.clone(),
            read_only: entry.read_only,
        })
        .collect::<Vec<_>>();
    let mut diagnostics = mount_scan.diagnostics.clone();
    let mut archive = None;
    let mut status = if mount_scan.status == "blocked" || mount_scan.status == "incomplete" {
        "incomplete"
    } else if mounts.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    if let Some(index) = mount_index {
        if index == 0 || index > mounts.len() {
            bail!(
                "tmpfs superblock index {index} is invalid; choose an index from 1 to {}",
                mounts.len()
            );
        }
        let selected = &mounts[index - 1];
        let Some(destination) = destination else {
            unreachable!("destination and mount index are checked together")
        };
        let recovered = scan_linux_recover_fs_for_mount(
            image,
            destination,
            max_files,
            Some(selected.mount_address),
        )?;
        status = if mount_scan.status != "found" {
            "incomplete"
        } else if recovered.discovered_path_count == 0 {
            "not_found_after_completed_checks"
        } else if recovered.status == "complete" {
            "complete"
        } else {
            "partial"
        };
        if recovered.discovered_path_count == 0 {
            diagnostics.push(format!(
                "no recoverable dentry paths were associated with selected tmpfs mount 0x{:x}",
                selected.mount_address
            ));
        }
        archive = Some(recovered);
    }
    let mut limitations = vec![
        "Mount enumeration relies on MAE's legacy-SLAB mount/vfsmount object scan; SLUB cache layouts and Volatility's broader mount walks remain unsupported.".into(),
        "Recovery filters the mounted dentry inventory by the selected mount object and writes regular files with resident page-cache data to a gzip USTAR archive. Symlinks, special inodes, pathless inodes, and original inode metadata are not preserved.".into(),
        "Image comparison with Volatility remains pending.".into(),
    ];
    if mount_scan.truncated {
        limitations.push("The mount inventory reached its configured bound.".into());
    }
    Ok(LinuxTmpfsResult {
        extractor: "linux_tmpfs",
        status,
        mount_cache_status: mount_scan.status,
        mounts,
        selected_mount_index: mount_index,
        archive,
        diagnostics,
        limitations,
    })
}
