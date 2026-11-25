use anyhow::{Context, Result};
use serde::Serialize;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::image::MemoryImage;
use crate::macos_dyld_maps::scan_macos_dyld_maps;
use crate::macos_procdump::{
    MacosProcDump, dump_one, dyld_process_root, process_user_root, user_root_offsets,
};
use crate::macos_processes::load_isf;

const MAX_DUMPS: usize = 100_000;
const MAX_PROCESSES: usize = 100_000;

#[derive(Clone, Debug, Serialize)]
pub struct MacosLibraryDumpResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub symbol_source: Option<String>,
    pub output_directory: PathBuf,
    pub requested_pid: Option<i32>,
    pub requested_base: Option<u64>,
    pub dumps: Vec<MacosProcDump>,
    pub process_count: usize,
    pub library_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub limitations: Vec<String>,
}

/// Dump every dyld-reported image, or one caller-selected base, from each process.
pub fn dump_macos_libraries(
    image: &MemoryImage,
    output_directory: &Path,
    pid_filter: Option<i32>,
    base_filter: Option<u64>,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosLibraryDumpResult> {
    fs::create_dir_all(output_directory).with_context(|| {
        format!(
            "cannot create output directory {}",
            output_directory.display()
        )
    })?;
    let max_results = max_results.clamp(1, MAX_DUMPS);
    let dyld = scan_macos_dyld_maps(image, pid_filter, MAX_PROCESSES, symbols_path)?;
    let Some(source) = dyld.symbol_source.as_deref() else {
        return Ok(empty_result(
            dyld,
            output_directory,
            pid_filter,
            base_filter,
            max_results,
        ));
    };
    let Some(kernel_root) = dyld_process_root(image, source)? else {
        return Ok(empty_result(
            dyld,
            output_directory,
            pid_filter,
            base_filter,
            max_results,
        ));
    };
    let isf = load_isf(Path::new(source))?;
    let offsets = user_root_offsets(&isf)?;
    let selected = dyld
        .processes
        .iter()
        .filter(|process| pid_filter.is_none_or(|pid| process.pid == pid))
        .collect::<Vec<_>>();
    let process_count = selected.len();
    let mut dumps = Vec::new();
    let mut truncated = dyld.truncated;
    'processes: for process in selected {
        let addresses = if let Some(base) = base_filter {
            vec![base]
        } else {
            let mut seen = HashSet::new();
            process
                .images
                .iter()
                .map(|image| image.image_load_address)
                .filter(|address| seen.insert(*address))
                .collect()
        };
        if addresses.is_empty() {
            if dumps.len() >= max_results {
                truncated = true;
                break;
            }
            dumps.push(unavailable(
                process.pid,
                &process.name,
                0,
                process
                    .diagnostic
                    .clone()
                    .unwrap_or_else(|| "dyld reported no image addresses".into()),
            ));
            continue;
        }
        for address in addresses {
            if dumps.len() >= max_results {
                truncated = true;
                break 'processes;
            }
            let result =
                process_user_root(image, kernel_root, process.kernel_virtual_address, offsets)
                    .and_then(|root| {
                        dump_one(
                            image,
                            root,
                            process.pid,
                            &process.name,
                            address,
                            output_directory,
                        )
                    });
            dumps.push(match result {
                Ok(dump) => dump,
                Err(error) => unavailable(
                    process.pid,
                    &process.name,
                    address,
                    format!("library dump unavailable: {error:#}"),
                ),
            });
        }
    }
    let partial = dumps.iter().any(|dump| dump.status != "complete");
    let status = if dumps.is_empty() {
        "not_found"
    } else if partial || truncated || dyld.status != "complete" {
        "incomplete"
    } else {
        "complete"
    };
    let mut limitations = dyld.limitations;
    limitations.push("By default, image load addresses come from each active process's dyld image-info array; hidden, unlinked, and manually mapped images are not discovered. The optional base is attempted in each selected process.".into());
    limitations.push("Output concatenates in-memory 64-bit Mach-O segment bytes, with unreadable pages zero-filled and reported; it is not reconstructed in disk layout. Each image is capped at 512 MiB. Exact-banner macOS symbols and x86_64 process page tables are required; image comparison remains pending.".into());
    Ok(MacosLibraryDumpResult {
        extractor: "macos_librarydump",
        status,
        kernel_banner: dyld.kernel_banner,
        symbol_source: dyld.symbol_source,
        output_directory: output_directory.to_path_buf(),
        requested_pid: pid_filter,
        requested_base: base_filter,
        process_count,
        library_count: dumps.len(),
        dumps,
        result_limit: max_results,
        truncated,
        limitations,
    })
}

fn unavailable(pid: i32, name: &str, base: u64, diagnostic: String) -> MacosProcDump {
    MacosProcDump {
        pid,
        process_name: name.to_string(),
        image_load_address: base,
        output_path: PathBuf::new(),
        bytes_written: 0,
        sha256: String::new(),
        missing_ranges: Vec::new(),
        status: "unavailable",
        diagnostic: Some(diagnostic),
    }
}

fn empty_result(
    dyld: crate::macos_dyld_maps::MacosDyldMapsResult,
    output_directory: &Path,
    pid_filter: Option<i32>,
    base_filter: Option<u64>,
    max_results: usize,
) -> MacosLibraryDumpResult {
    MacosLibraryDumpResult {
        extractor: "macos_librarydump",
        status: dyld.status,
        kernel_banner: dyld.kernel_banner,
        symbol_source: dyld.symbol_source,
        output_directory: output_directory.to_path_buf(),
        requested_pid: pid_filter,
        requested_base: base_filter,
        dumps: Vec::new(),
        process_count: 0,
        library_count: 0,
        result_limit: max_results,
        truncated: dyld.truncated,
        limitations: dyld.limitations,
    }
}
