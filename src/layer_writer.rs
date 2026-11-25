use anyhow::{Context, Result, bail};
use serde::Serialize;
use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::image::MemoryImage;

pub const DEFAULT_BLOCK_SIZE: usize = 0x500000;
pub const MAX_BLOCK_SIZE: usize = 128 * 1024 * 1024;
pub const MAX_OUTPUT_SIZE: u64 = 1 << 40;

#[derive(Clone, Debug, Serialize)]
pub struct LayerInfo {
    pub name: &'static str,
    pub layer_type: &'static str,
    pub size: u64,
    pub mapped_ranges: usize,
}

#[derive(Debug, Serialize)]
pub struct LayerWriterReport {
    pub extractor: &'static str,
    pub status: &'static str,
    pub layer: LayerInfo,
    pub destination: PathBuf,
    pub bytes_written: u64,
    pub block_size: usize,
    pub limitations: Vec<&'static str>,
}

/// Describe the primary address-space layer that MAE can export.
pub fn list_layers(image: &MemoryImage) -> LayerInfo {
    if image.memory_regions().is_empty() {
        LayerInfo {
            name: "raw",
            layer_type: "raw file bytes (physical mapping unavailable)",
            size: image.len(),
            mapped_ranges: 1,
        }
    } else {
        let size = image
            .memory_regions()
            .iter()
            .filter_map(|region| region.physical_start.checked_add(region.length))
            .max()
            .unwrap_or(0);
        LayerInfo {
            name: "physical",
            layer_type: "mapped physical memory",
            size,
            mapped_ranges: image.memory_regions().len(),
        }
    }
}

/// Export the primary layer as a flat file, leaving unmapped physical ranges zero-filled.
/// The destination is created exclusively so existing evidence is never overwritten.
pub fn write_layer(
    image: &MemoryImage,
    destination: impl AsRef<Path>,
    block_size: usize,
) -> Result<LayerWriterReport> {
    if block_size == 0 || block_size > MAX_BLOCK_SIZE {
        bail!("block size must be between 1 byte and {MAX_BLOCK_SIZE} bytes");
    }
    let layer = list_layers(image);
    if layer.size == 0 {
        bail!("the primary memory layer is empty");
    }
    if layer.size > MAX_OUTPUT_SIZE {
        bail!(
            "primary layer is {} bytes, exceeding MAE's {} byte output limit",
            layer.size,
            MAX_OUTPUT_SIZE
        );
    }

    let destination = destination.as_ref();
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)
        .with_context(|| {
            format!(
                "cannot create output {} without overwriting",
                destination.display()
            )
        })?;

    let write_result = write_layer_contents(image, &mut output, &layer, block_size);
    if let Err(error) = write_result {
        drop(output);
        let _ = std::fs::remove_file(destination);
        return Err(error)
            .with_context(|| format!("failed while writing layer to {}", destination.display()));
    }

    Ok(LayerWriterReport {
        extractor: "layerwriter",
        status: "complete",
        layer,
        destination: destination.to_path_buf(),
        bytes_written: std::fs::metadata(destination)?.len(),
        block_size,
        limitations: vec![
            "MAE exports its primary raw or mapped physical layer; it does not export symbol-mapped virtual layers.",
            "Unmapped physical gaps are zero-filled. ELF PT_LOAD segments with unequal file and memory sizes are not included by the image mapper.",
            "The output is capped at 1 TiB to prevent malformed image maps from requesting unbounded files.",
        ],
    })
}

fn write_layer_contents(
    image: &MemoryImage,
    output: &mut std::fs::File,
    layer: &LayerInfo,
    block_size: usize,
) -> Result<()> {
    output.set_len(layer.size)?;
    if image.memory_regions().is_empty() {
        let mut offset = 0u64;
        while offset < image.len() {
            let size = (image.len() - offset).min(block_size as u64) as usize;
            output.seek(SeekFrom::Start(offset))?;
            output.write_all(image.read_file_range(offset, size)?)?;
            offset += size as u64;
        }
        return Ok(());
    }

    for region in image.memory_regions() {
        let region_end = region
            .physical_start
            .checked_add(region.length)
            .context("physical layer range overflows")?;
        if region_end > layer.size {
            bail!("physical layer range exceeds the reported layer size");
        }
        let mut relative = 0u64;
        while relative < region.length {
            let size = (region.length - relative).min(block_size as u64) as usize;
            let physical = region
                .physical_start
                .checked_add(relative)
                .context("physical layer offset overflows")?;
            let file_offset = region
                .file_offset
                .checked_add(relative)
                .context("source file offset overflows")?;
            let bytes = image.read_file_range(file_offset, size)?;
            if bytes.len() != size {
                bail!("source image ends before mapped physical range at 0x{physical:x}");
            }
            output.seek(SeekFrom::Start(physical))?;
            output.write_all(bytes)?;
            relative += size as u64;
        }
    }
    Ok(())
}
