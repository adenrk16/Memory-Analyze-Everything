use anyhow::{Context, Result, anyhow, bail};
use flate2::Compression;
use flate2::write::GzEncoder;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use crate::image::MemoryImage;
use crate::linux_find_file::{LinuxCachedFile, scan_linux_find_files};
use crate::linux_page_cache::{LinuxPageCacheResult, scan_linux_page_cache};
use crate::linux_processes::{LinuxProcessResult, scan_linux_processes};

const PAGE_SIZE: u64 = 4096;
const MAX_FILES: usize = 10_000;
const MAX_PAGES_PER_FILE: usize = 65_536;
const MAX_FILE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_ARCHIVE_BYTES: u64 = 1024 * 1024 * 1024;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxRecoverFsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub output_path: PathBuf,
    pub output_sha256: Option<String>,
    pub archive_bytes: u64,
    pub discovered_path_count: usize,
    pub recovered_file_count: usize,
    pub directory_count: usize,
    pub skipped_entry_count: usize,
    pub partial_file_count: usize,
    pub missing_page_count: usize,
    pub recovered_bytes: u64,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<String>,
}

/// Recover mounted regular files into a new gzip-compressed USTAR archive.
/// The archive intentionally omits links and unsupported inode types.
pub fn scan_linux_recover_fs(
    image: &MemoryImage,
    destination: impl AsRef<Path>,
    max_files: usize,
) -> Result<LinuxRecoverFsResult> {
    scan_linux_recover_fs_for_mount(image, destination, max_files, None)
}

pub(crate) fn scan_linux_recover_fs_for_mount(
    image: &MemoryImage,
    destination: impl AsRef<Path>,
    max_files: usize,
    mount_filter: Option<u64>,
) -> Result<LinuxRecoverFsResult> {
    let destination = destination.as_ref();
    let max_files = max_files.clamp(1, MAX_FILES);
    if destination.exists() {
        bail!("output path {} already exists", destination.display());
    }
    let tasks = scan_linux_processes(image, 100_000)?;
    let discovery = scan_linux_find_files(image, &tasks, max_files, None)?;
    let mut diagnostics = discovery.diagnostics.clone();
    let mut selected = Vec::new();
    let mut skipped_entry_count = 0usize;
    let mut truncated = discovery.truncated || tasks.truncated;
    let mut discovered_path_count = 0usize;
    for file in &discovery.files {
        if mount_filter.is_some_and(|mount| mount != file.mount_kernel_address) {
            continue;
        }
        discovered_path_count += 1;
        if selected.len() >= max_files {
            truncated = true;
            break;
        }
        let Some(path) = file.path.as_deref().and_then(safe_archive_path) else {
            skipped_entry_count += 1;
            continue;
        };
        match inode_kind(file.mode) {
            Some(InodeKind::Directory) => continue,
            Some(InodeKind::Regular) => {}
            _ => {
                skipped_entry_count += 1;
                continue;
            }
        }
        let Some(size) = file.size_bytes else {
            skipped_entry_count += 1;
            diagnostics.push(format!("{path}: file size is unavailable"));
            continue;
        };
        if size > MAX_FILE_BYTES {
            skipped_entry_count += 1;
            diagnostics.push(format!("{path}: size {size} exceeds the per-file limit"));
            continue;
        }
        selected.push((path, size, file));
    }

    let mut directories = BTreeSet::new();
    for (path, _, _) in &selected {
        let mut parent = Path::new(path).parent();
        while let Some(dir) = parent {
            let text = dir.to_string_lossy().trim_end_matches('/').to_string();
            if text.is_empty() || text == "." {
                break;
            }
            directories.insert(text);
            parent = dir.parent();
        }
    }

    let output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)
        .with_context(|| format!("creating archive {}", destination.display()))?;
    let result = write_archive(
        image,
        &tasks,
        destination,
        output,
        &selected,
        &directories,
        &mut diagnostics,
        max_files,
    );
    let (
        output_sha256,
        archive_bytes,
        recovered_file_count,
        partial_file_count,
        missing_page_count,
        recovered_bytes,
        file_truncated,
    ) = match result {
        Ok(value) => value,
        Err(error) => {
            let _ = std::fs::remove_file(destination);
            return Err(error);
        }
    };
    truncated |= file_truncated;
    let status = if truncated
        || partial_file_count > 0
        || skipped_entry_count > 0
        || discovery.status != "found"
        || tasks.status != "complete"
    {
        "partial"
    } else {
        "complete"
    };
    let mut limitations = discovery
        .limitations
        .iter()
        .map(|item| (*item).to_string())
        .collect::<Vec<_>>();
    limitations.extend([
        "Only mounted regular inodes with a recovered path are written. Symlinks, sockets, devices, FIFO entries, pathless inodes, and the original inode metadata are not preserved; hard-link identity is flattened into separate archive paths.",
        "Files are reconstructed from resident page-cache pages. Missing pages become zero-filled byte ranges and make the archive partial; file contents that are not resident in the captured page cache cannot be recovered by this path.",
        "The archive uses gzip-compressed USTAR, caps each file at 256 MiB, the archive data at 1 GiB, and the file count at the requested bound.",
    ].into_iter().map(str::to_string));
    Ok(LinuxRecoverFsResult {
        extractor: "linux_recover_fs",
        status,
        kernel_release: discovery.kernel_release,
        profile_source: discovery.profile_source,
        output_path: destination.to_path_buf(),
        output_sha256: Some(output_sha256),
        archive_bytes,
        discovered_path_count,
        recovered_file_count,
        directory_count: directories.len(),
        skipped_entry_count,
        partial_file_count,
        missing_page_count,
        recovered_bytes,
        result_limit: max_files,
        truncated,
        diagnostics,
        limitations,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InodeKind {
    Regular,
    Directory,
}

fn inode_kind(mode: Option<u16>) -> Option<InodeKind> {
    match mode? & 0o170000 {
        0o100000 => Some(InodeKind::Regular),
        0o040000 => Some(InodeKind::Directory),
        _ => None,
    }
}

fn safe_archive_path(path: &str) -> Option<String> {
    let components = Path::new(path)
        .components()
        .filter_map(|component| match component {
            Component::Normal(value) => value.to_str(),
            _ => None,
        })
        .collect::<Vec<_>>();
    if components.is_empty() {
        return None;
    }
    let normalized = components.join("/");
    if normalized.is_empty() || normalized.len() > 255 {
        return None;
    }
    Some(normalized)
}

type ArchiveWriteResult = (String, u64, usize, usize, usize, u64, bool);

fn write_archive(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    destination: &Path,
    output: File,
    selected: &[(String, u64, &LinuxCachedFile)],
    directories: &BTreeSet<String>,
    diagnostics: &mut Vec<String>,
    max_files: usize,
) -> Result<ArchiveWriteResult> {
    let mut encoder = GzEncoder::new(output, Compression::default());
    for directory in directories {
        let name = format!("{directory}/");
        write_tar_header(&mut encoder, &name, 0, 0o755, b'5', None)?;
    }
    let mut recovered_file_count = 0;
    let mut partial_file_count = 0;
    let mut missing_page_count = 0;
    let mut recovered_bytes = 0u64;
    let mut archive_data_bytes = 0u64;
    let mut truncated = false;
    for (path, size, file) in selected {
        if recovered_file_count >= max_files {
            truncated = true;
            break;
        }
        if *size == 0 {
            write_tar_header(
                &mut encoder,
                path,
                0,
                file.mode.unwrap_or(0o444) & 0o7777,
                b'0',
                None,
            )?;
            recovered_file_count += 1;
            continue;
        }
        let pages_needed = size.div_ceil(PAGE_SIZE) as usize;
        let page_limit = pages_needed.min(MAX_PAGES_PER_FILE);
        if pages_needed > page_limit {
            truncated = true;
            diagnostics.push(format!(
                "{path}: page count exceeds the reconstruction bound"
            ));
            continue;
        }
        let cache =
            scan_linux_page_cache(image, tasks, file.inode_kernel_address, page_limit.max(1))?;
        diagnostics.extend(
            cache
                .diagnostics
                .iter()
                .map(|diagnostic| format!("{path}: {diagnostic}")),
        );
        if cache.status == "blocked" {
            diagnostics.push(format!("{path}: page-cache scan is blocked"));
            partial_file_count += 1;
            continue;
        }
        let Some(reported_size) = cache.file_size else {
            diagnostics.push(format!("{path}: page-cache scan did not recover file size"));
            partial_file_count += 1;
            continue;
        };
        let output_size = (*size).min(reported_size).min(MAX_FILE_BYTES);
        if output_size > MAX_ARCHIVE_BYTES.saturating_sub(archive_data_bytes) {
            truncated = true;
            diagnostics.push(format!("{path}: archive size limit reached"));
            break;
        }
        let pages_by_index = cache
            .cached_pages
            .iter()
            .map(|page| (page.index, page.data.as_slice()))
            .collect::<HashMap<_, _>>();
        write_tar_header(
            &mut encoder,
            path,
            output_size,
            file.mode.unwrap_or(0o444) & 0o7777,
            b'0',
            None,
        )?;
        let mut cursor = 0u64;
        while cursor < output_size {
            let page_index = cursor / PAGE_SIZE;
            let page_offset = (cursor % PAGE_SIZE) as usize;
            let count = (output_size - cursor).min(PAGE_SIZE - page_offset as u64) as usize;
            if let Some(page) = pages_by_index.get(&page_index) {
                if page.len() >= page_offset + count {
                    encoder.write_all(&page[page_offset..page_offset + count])?;
                    recovered_bytes += count as u64;
                } else {
                    encoder.write_all(&vec![0; count])?;
                    missing_page_count += 1;
                }
            } else {
                encoder.write_all(&vec![0; count])?;
                missing_page_count += 1;
            }
            cursor += count as u64;
        }
        let padding = (512 - (output_size % 512)) % 512;
        if padding > 0 {
            encoder.write_all(&vec![0; padding as usize])?;
        }
        archive_data_bytes += output_size;
        recovered_file_count += 1;
        if output_size != *size
            || cache.status != "found"
            || cache.unreadable_page_count > 0
            || cache.truncated
            || missing_pages(&cache, *size)
        {
            partial_file_count += 1;
        }
        if cache.unreadable_page_count > 0 {
            diagnostics.push(format!(
                "{path}: {} page(s) could not be read",
                cache.unreadable_page_count
            ));
        }
    }
    encoder.write_all(&[0u8; 1024])?;
    let output = encoder.finish()?;
    output.sync_all()?;
    let archive_bytes = output.metadata()?.len();
    let mut file = File::open(destination)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = std::io::Read::read(&mut file, &mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok((
        format!("{:x}", hasher.finalize()),
        archive_bytes,
        recovered_file_count,
        partial_file_count,
        missing_page_count,
        recovered_bytes,
        truncated,
    ))
}

fn missing_pages(cache: &LinuxPageCacheResult, file_size: u64) -> bool {
    let expected = file_size.div_ceil(PAGE_SIZE) as usize;
    if cache.unreadable_page_count > 0 {
        return true;
    }
    let indexes = cache
        .cached_pages
        .iter()
        .filter(|page| page.index < expected as u64)
        .map(|page| page.index)
        .collect::<HashSet<_>>();
    indexes.len() < expected
}

fn write_tar_header(
    output: &mut impl Write,
    path: &str,
    size: u64,
    mode: u16,
    kind: u8,
    link: Option<&str>,
) -> Result<()> {
    let (name, prefix) = split_ustar_path(path)
        .ok_or_else(|| anyhow!("archive path cannot be represented in USTAR: {path}"))?;
    let mut header = [0u8; 512];
    header[..name.len()].copy_from_slice(name.as_bytes());
    put_octal(&mut header[100..108], mode as u64)?;
    put_octal(&mut header[108..116], 0)?;
    put_octal(&mut header[116..124], 0)?;
    put_octal(&mut header[124..136], size)?;
    put_octal(&mut header[136..148], 0)?;
    header[148..156].fill(b' ');
    header[156] = kind;
    if let Some(link) = link {
        if link.len() > 100 {
            bail!("archive symlink target exceeds the USTAR field");
        }
        header[157..157 + link.len()].copy_from_slice(link.as_bytes());
    }
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    if let Some(prefix) = prefix {
        header[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
    }
    let checksum: u64 = header.iter().map(|byte| *byte as u64).sum();
    let encoded = format!("{checksum:06o}\0 ");
    header[148..156].copy_from_slice(encoded.as_bytes());
    output.write_all(&header)?;
    Ok(())
}

fn split_ustar_path(path: &str) -> Option<(&str, Option<&str>)> {
    if path.len() <= 100 {
        return Some((path, None));
    }
    for (index, _) in path.match_indices('/') {
        let prefix = &path[..index];
        let name = &path[index + 1..];
        if prefix.len() <= 155 && name.len() <= 100 {
            return Some((name, Some(prefix)));
        }
    }
    None
}

fn put_octal(field: &mut [u8], value: u64) -> Result<()> {
    let digits = field.len().saturating_sub(1);
    let encoded = format!("{value:0digits$o}");
    if encoded.len() > digits {
        bail!("numeric field does not fit in the USTAR header");
    }
    field.fill(0);
    field[..encoded.len()].copy_from_slice(encoded.as_bytes());
    field[field.len() - 1] = 0;
    Ok(())
}
