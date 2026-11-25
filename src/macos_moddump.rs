use anyhow::{Context, Result};
use regex::{Regex, RegexBuilder};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::image::MemoryImage;
use crate::macos_lsmod::{MacosKernelModule, scan_macos_lsmod};
use crate::x86_paging::read_virtual_range_x86_64;

const MAX_DUMP_BYTES: u64 = 256 * 1024 * 1024;
const PAGE_SIZE: u64 = 4096;
const KERNEL_BASE: u64 = 0xffff_ff80_0000_0000;

#[derive(Clone, Debug, Serialize)]
pub struct MacosModuleDump {
    pub name: String,
    pub module_address: u64,
    pub kmod_info_address: u64,
    pub size: u64,
    pub output_path: PathBuf,
    pub bytes_written: u64,
    pub sha256: String,
    pub missing_ranges: Vec<(u64, u64)>,
    pub status: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosModdumpResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub symbol_source: Option<String>,
    pub modules_matched: usize,
    pub modules_dumped: Vec<MacosModuleDump>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<String>,
}

/// Export kext image ranges reported by kmod_info.address and size.
pub fn dump_macos_modules(
    image: &MemoryImage,
    name_regex: Option<&str>,
    ignore_case: bool,
    output_dir: &Path,
    max_results: usize,
    max_bytes: u64,
    symbols_path: Option<&Path>,
) -> Result<MacosModdumpResult> {
    anyhow::ensure!(
        output_dir.is_dir(),
        "output directory does not exist: {}",
        output_dir.display()
    );
    let max_results = max_results.clamp(1, 4096);
    let max_bytes = max_bytes.clamp(1, MAX_DUMP_BYTES);
    let regex = name_regex
        .map(|pattern| {
            RegexBuilder::new(pattern)
                .case_insensitive(ignore_case)
                .build()
        })
        .transpose()
        .context("invalid module name regular expression")?;
    let modules = scan_macos_lsmod(image, 16_384, symbols_path)?;
    let Some(kernel_root) = modules.kernel_page_table_root else {
        return Ok(blocked_result(modules, max_results));
    };
    let matching: Vec<&MacosKernelModule> = modules
        .modules
        .iter()
        .filter(|module| {
            regex
                .as_ref()
                .is_none_or(|re: &Regex| re.is_match(&module.name))
        })
        .collect();
    let truncated = matching.len() > max_results;
    let mut diagnostics = modules.diagnostics.clone();
    let mut modules_dumped = Vec::new();
    for module in matching.iter().take(max_results) {
        let Some(start) = module.module_address else {
            diagnostics.push(format!("{} has no loaded module address", module.name));
            continue;
        };
        if start < KERNEL_BASE || start >= u64::MAX - 0x1000 {
            diagnostics.push(format!(
                "{} has non-kernel or invalid module address 0x{start:x}",
                module.name
            ));
            continue;
        }
        if module.size == 0 || module.size > max_bytes || start.checked_add(module.size).is_none() {
            diagnostics.push(format!("{} size 0x{:x} is zero, exceeds the 0x{max_bytes:x} bound, or overflows its address", module.name, module.size));
            continue;
        }
        let filename = safe_filename(&module.name, module.kernel_virtual_address);
        let destination = output_dir.join(filename);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&destination)
            .with_context(|| {
                format!(
                    "cannot create output without overwriting: {}",
                    destination.display()
                )
            })?;
        let mut digest = Sha256::new();
        let mut missing_ranges = Vec::new();
        let mut offset = 0u64;
        let export_result = (|| -> Result<()> {
            while offset < module.size {
                let address = start
                    .checked_add(offset)
                    .context("module dump address overflow")?;
                let chunk = (PAGE_SIZE - address % PAGE_SIZE).min(module.size - offset) as usize;
                match read_virtual_range_x86_64(image, kernel_root, address, chunk) {
                    Ok(bytes) => {
                        file.write_all(&bytes)?;
                        digest.update(&bytes);
                    }
                    Err(_) => {
                        let zeros = vec![0; chunk];
                        file.write_all(&zeros)?;
                        digest.update(&zeros);
                        push_missing_range(&mut missing_ranges, address, address + chunk as u64);
                    }
                }
                offset += chunk as u64;
            }
            file.flush()?;
            Ok(())
        })();
        if let Err(error) = export_result {
            drop(file);
            let _ = fs::remove_file(&destination);
            return Err(error)
                .with_context(|| format!("failed while exporting kext {}", module.name));
        }
        drop(file);
        modules_dumped.push(MacosModuleDump {
            name: module.name.clone(),
            module_address: start,
            kmod_info_address: module.kernel_virtual_address,
            size: module.size,
            output_path: destination,
            bytes_written: module.size,
            sha256: format!("{:x}", digest.finalize()),
            status: if missing_ranges.is_empty() {
                "complete"
            } else {
                "partial_zero_filled"
            },
            missing_ranges,
        });
    }
    if truncated {
        diagnostics.push(format!(
            "result limit {max_results} truncated {} matching kmods",
            matching.len()
        ));
    }
    let status = if truncated || !diagnostics.is_empty() || modules.status != "found" {
        "incomplete"
    } else if modules_dumped.is_empty() {
        "not_found"
    } else if modules_dumped.iter().any(|dump| dump.status != "complete") {
        "partial"
    } else {
        "complete"
    };
    let mut limitations = modules
        .limitations
        .iter()
        .map(|item| (*item).to_string())
        .collect::<Vec<_>>();
    limitations.push("Exports contiguous kmod_info address/size ranges and zero-fills unreadable pages, matching the Volatility 2 moddump model. Dumps may contain uncaptured zeros and are not reconstructed Mach-O files; unlinked kexts remain unavailable.".into());
    Ok(MacosModdumpResult {
        extractor: "macos_moddump",
        status,
        kernel_banner: modules.kernel_banner,
        symbol_source: modules.symbol_source,
        modules_matched: matching.len(),
        modules_dumped,
        result_limit: max_results,
        truncated,
        diagnostics,
        limitations,
    })
}

fn safe_filename(name: &str, kmod_address: u64) -> String {
    let safe = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect::<String>();
    format!("{safe}.{kmod_address:#x}.kext")
}

fn push_missing_range(ranges: &mut Vec<(u64, u64)>, start: u64, end: u64) {
    if let Some(last) = ranges.last_mut() {
        if last.1 == start {
            last.1 = end;
            return;
        }
    }
    ranges.push((start, end));
}

fn blocked_result(
    modules: crate::macos_lsmod::MacosLsmodResult,
    max_results: usize,
) -> MacosModdumpResult {
    MacosModdumpResult {
        extractor: "macos_moddump",
        status: modules.status,
        kernel_banner: modules.kernel_banner,
        symbol_source: modules.symbol_source,
        modules_matched: 0,
        modules_dumped: Vec::new(),
        result_limit: max_results,
        truncated: false,
        diagnostics: modules.diagnostics,
        limitations: modules
            .limitations
            .iter()
            .map(|item| (*item).to_string())
            .collect(),
    }
}
