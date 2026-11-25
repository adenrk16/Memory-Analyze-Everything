use anyhow::{Context, Result};
use serde::Serialize;
use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::image::MemoryImage;
use crate::macos_dump_file::{MacosDumpFileResult, dump_macos_file_with_isf, macos_vnode_kind};
use crate::macos_list_files::{MacosListFilesResult, scan_macos_list_files};
use crate::macos_processes::load_isf;

const MAX_FILES: usize = 16_384;
const MAX_FILE_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_TOTAL_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const VREG: u16 = 1;
const VDIR: u16 = 2;

#[derive(Clone, Debug, Serialize)]
pub struct MacosRecoveredFile {
    pub vnode_address: u64,
    pub source_path: String,
    pub output_path: PathBuf,
    pub file_size: u64,
    pub bytes_recovered: u64,
    pub missing_ranges: Vec<(u64, u64)>,
    pub sha256: String,
    pub status: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosRecoverFilesystemResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub symbol_source: Option<String>,
    pub vnodes_seen: usize,
    pub directories_created: usize,
    pub files_recovered: usize,
    pub bytes_recovered: u64,
    pub files: Vec<MacosRecoveredFile>,
    pub result_limit: usize,
    pub max_total_bytes: u64,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Recreate a bounded directory tree from mounted vnode paths and cached UBC pages.
pub fn recover_macos_filesystem(
    image: &MemoryImage,
    output_dir: &Path,
    max_files: usize,
    max_file_bytes: u64,
    max_total_bytes: u64,
    symbols_path: Option<&Path>,
) -> Result<MacosRecoverFilesystemResult> {
    anyhow::ensure!(
        output_dir.is_dir(),
        "output directory does not exist: {}",
        output_dir.display()
    );
    let output_root = fs::canonicalize(output_dir)?;
    let max_files = max_files.clamp(1, MAX_FILES);
    let max_file_bytes = max_file_bytes.clamp(4096, MAX_FILE_BYTES);
    let max_total_bytes = max_total_bytes.clamp(4096, MAX_TOTAL_BYTES);
    let vnode_scan = scan_macos_list_files(image, MAX_FILES, symbols_path)?;
    let (Some(source), Some(root)) = (
        vnode_scan.symbol_source.as_deref(),
        vnode_scan.kernel_page_table_root,
    ) else {
        return Ok(blocked(vnode_scan, max_files, max_total_bytes));
    };
    let isf = load_isf(Path::new(source))?;
    let mut files = Vec::new();
    let mut diagnostics = vnode_scan.diagnostics.clone();
    let mut directories_created = 0usize;
    let mut output_bytes = 0u64;
    let mut bytes_recovered = 0u64;
    let mut truncated = vnode_scan.truncated;

    for entry in &vnode_scan.files {
        let relative = match safe_relative_path(&entry.path) {
            Some(path) if !path.as_os_str().is_empty() => path,
            _ => {
                diagnostics.push(format!(
                    "skipped unsafe or empty vnode path {:?}",
                    entry.path
                ));
                continue;
            }
        };
        let kind = match macos_vnode_kind(image, root, &isf, entry.vnode_address) {
            Ok(kind) => kind,
            Err(error) => {
                diagnostics.push(format!(
                    "vnode 0x{:x} type unreadable: {error:#}",
                    entry.vnode_address
                ));
                continue;
            }
        };
        if kind == VDIR {
            match ensure_directory_tree(&output_root, &relative) {
                Ok(created) => directories_created += created,
                Err(error) => diagnostics.push(format!(
                    "cannot recreate directory {}: {error:#}",
                    entry.path
                )),
            }
            continue;
        }
        if kind != VREG {
            continue;
        }
        if entry.path.ends_with("..namedfork/rsrc") {
            continue;
        }
        if files.len() >= max_files {
            truncated = true;
            break;
        }
        if output_bytes >= max_total_bytes || max_total_bytes - output_bytes < 4096 {
            truncated = true;
            diagnostics.push("total output byte budget reached".into());
            break;
        }
        let parent_relative = relative.parent().unwrap_or_else(|| Path::new(""));
        if let Err(error) = ensure_directory_tree(&output_root, parent_relative) {
            diagnostics.push(format!(
                "cannot create parent directory for {}: {error:#}",
                entry.path
            ));
            continue;
        }
        let destination = output_root.join(&relative);
        let per_file_bound = max_file_bytes.min(max_total_bytes - output_bytes);
        let dump = match dump_macos_file_with_isf(
            image,
            &vnode_scan,
            &isf,
            root,
            entry.vnode_address,
            &entry.path,
            &destination,
            per_file_bound,
        ) {
            Ok(report) => report,
            Err(error) => {
                diagnostics.push(format!(
                    "{} (vnode 0x{:x}) not exported: {error:#}",
                    entry.path, entry.vnode_address
                ));
                continue;
            }
        };
        output_bytes = output_bytes.saturating_add(dump.file_size);
        bytes_recovered = bytes_recovered.saturating_add(dump.bytes_recovered);
        files.push(summarize(dump));
    }
    let partial = truncated
        || !diagnostics.is_empty()
        || vnode_scan.status != "complete"
        || files.iter().any(|file| file.status != "complete");
    Ok(MacosRecoverFilesystemResult {
        extractor: "macos_recover_filesystem",
        status: if partial {
            "partial"
        } else if files.is_empty() {
            "not_found"
        } else {
            "complete"
        },
        kernel_banner: vnode_scan.kernel_banner,
        symbol_source: vnode_scan.symbol_source,
        vnodes_seen: vnode_scan.vnode_count,
        directories_created,
        files_recovered: files.len(),
        bytes_recovered,
        files,
        result_limit: max_files,
        max_total_bytes,
        truncated,
        diagnostics,
        limitations: vec![
            "Recreates paths from vnodes reachable through active mounts and exports resident UBC pages; unmounted files, uncached bytes, resource forks, and original HFS metadata are not recovered.",
            "Files preserve their file offsets; unavailable pages become zero-filled sparse output and are listed per file. Output paths are validated beneath the existing destination directory, and files are not overwritten.",
            "Initial profile coverage is Mavericks 10.9.3 x64; broader macOS releases and image comparison remain pending.",
        ],
    })
}

fn summarize(dump: MacosDumpFileResult) -> MacosRecoveredFile {
    MacosRecoveredFile {
        vnode_address: dump.vnode_address,
        source_path: dump.file_path.unwrap_or_default(),
        output_path: dump.output_path,
        file_size: dump.file_size,
        bytes_recovered: dump.bytes_recovered,
        missing_ranges: dump.missing_ranges,
        sha256: dump.sha256,
        status: dump.status,
    }
}

fn safe_relative_path(path: &str) -> Option<PathBuf> {
    let mut relative = PathBuf::new();
    for component in Path::new(path).components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(value) => relative.push(value),
            Component::ParentDir | Component::Prefix(_) => return None,
        }
    }
    Some(relative)
}

fn ensure_directory_tree(root: &Path, relative: &Path) -> Result<usize> {
    let mut current = root.to_path_buf();
    let mut created = 0usize;
    for component in relative.components() {
        let Component::Normal(name) = component else {
            anyhow::bail!("invalid output path component");
        };
        current.push(name);
        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
                anyhow::bail!(
                    "path component is not a real directory: {}",
                    current.display()
                );
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&current)
                    .with_context(|| format!("cannot create {}", current.display()))?;
                created += 1;
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(created)
}

fn blocked(
    scan: MacosListFilesResult,
    max_files: usize,
    max_total_bytes: u64,
) -> MacosRecoverFilesystemResult {
    MacosRecoverFilesystemResult {
        extractor: "macos_recover_filesystem",
        status: "blocked",
        kernel_banner: scan.kernel_banner,
        symbol_source: scan.symbol_source,
        vnodes_seen: scan.vnode_count,
        directories_created: 0,
        files_recovered: 0,
        bytes_recovered: 0,
        files: Vec::new(),
        result_limit: max_files,
        max_total_bytes,
        truncated: false,
        diagnostics: scan.diagnostics,
        limitations: vec![
            "Exact-banner symbols and captured x86_64 kernel page tables are required; initial profile coverage is Mavericks 10.9.3 x64.",
        ],
    }
}
