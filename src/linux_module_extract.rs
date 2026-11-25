use anyhow::{Context, Result, bail};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::image::MemoryImage;
use crate::linux_modules::{
    LinuxModule, LinuxModuleResult, read_module_virtual_range, scan_linux_modules,
};

const MAX_MODULE_BYTES: u64 = 512 * 1024 * 1024;
const READ_CHUNK_BYTES: usize = 1024 * 1024;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxModuleExtractResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub module_name: String,
    pub base_address: u64,
    pub allocation_size: u64,
    pub active_list_member: Option<bool>,
    pub section_names: Vec<String>,
    pub output_format: &'static str,
    pub output_path: PathBuf,
    pub output_sha256: String,
    pub bytes_written: u64,
    pub limitations: Vec<&'static str>,
}

/// Export the loaded module core allocation as raw bytes for follow-up analysis.
/// This is not the ELF reconstruction performed by Volatility ModuleExtract.
pub fn export_linux_module_core(
    image: &MemoryImage,
    core_base: u64,
    destination: impl AsRef<Path>,
) -> Result<LinuxModuleExtractResult> {
    let destination = destination.as_ref();
    if destination.exists() {
        bail!("output path {} already exists", destination.display());
    }
    let modules = scan_linux_modules(image, 100_000)?;
    let module = select_module(&modules, core_base)?;
    let core_size = module
        .core_size
        .context("module core allocation size is unavailable")?;
    if core_size == 0 || core_size > MAX_MODULE_BYTES {
        bail!("module core allocation size {core_size} is outside the supported bound");
    }
    if modules.kernel_page_table_root.is_none() && modules.direct_map_base.is_none() {
        bail!("no validated kernel mapping is available for module memory");
    }
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)
        .with_context(|| format!("creating module dump {}", destination.display()))?;
    let write_result = (|| -> Result<String> {
        let mut hasher = Sha256::new();
        let mut offset = 0u64;
        while offset < core_size {
            let length = (core_size - offset).min(READ_CHUNK_BYTES as u64) as usize;
            let address = core_base
                .checked_add(offset)
                .context("module core address overflows")?;
            let bytes = read_module_virtual_range(image, &modules, address, length)
                .with_context(|| format!("reading module bytes at {address:#x}"))?;
            if bytes.len() != length {
                bail!("module read at {address:#x} returned a short buffer");
            }
            output.write_all(&bytes)?;
            hasher.update(&bytes);
            offset += length as u64;
        }
        output.flush()?;
        output.sync_all()?;
        Ok(format!("{:x}", hasher.finalize()))
    })();
    let output_sha256 = match write_result {
        Ok(digest) => digest,
        Err(error) => {
            let _ = std::fs::remove_file(destination);
            return Err(error);
        }
    };
    Ok(LinuxModuleExtractResult {
        extractor: "linux_module_extract",
        status: "partial",
        module_name: module.name.clone(),
        base_address: core_base,
        allocation_size: core_size,
        active_list_member: module.active_list_member,
        section_names: module
            .sections
            .iter()
            .map(|section| section.name.clone())
            .collect(),
        output_format: "raw_module_core_allocation",
        output_path: destination.to_path_buf(),
        output_sha256,
        bytes_written: core_size,
        limitations: vec![
            "The file is the loaded module core-memory allocation, not an ELF reconstruction. ELF section tables, symbol/string tables, relocations, and normalized symbol values are not restored.",
            "Only modules found by the bounded MAE structure scan with a known core base and size are available. A candidate may be stale; active-list membership is reported but does not establish that all bytes belong to a currently loaded module.",
            "The current page-table reader is validated for supported x86_64 profiles and requires every byte in the core allocation to be readable.",
        ],
    })
}

fn select_module(result: &LinuxModuleResult, core_base: u64) -> Result<&LinuxModule> {
    let mut candidates = result.modules.iter().filter(|module| {
        module.core_base == Some(core_base) && module.validation == "structure_validated"
    });
    let Some(module) = candidates.next() else {
        bail!("no validated Linux module candidate has core base {core_base:#x}");
    };
    if candidates.next().is_some() {
        bail!("multiple module candidates share core base {core_base:#x}");
    }
    Ok(module)
}
