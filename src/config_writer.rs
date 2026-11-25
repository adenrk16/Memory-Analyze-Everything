use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::framework_info::framework_info;
use crate::image::MemoryImage;
use crate::layer_writer::list_layers;

#[derive(Clone, Debug, Serialize)]
pub struct ConfigWriterReport {
    pub extractor: &'static str,
    pub status: &'static str,
    pub configuration: BTreeMap<String, Value>,
    pub output_path: PathBuf,
    pub extra: bool,
    pub limitations: Vec<&'static str>,
}

/// Write a stable JSON snapshot of the effective MAE image configuration.
/// `extra` includes the full image map and registered extractor inventory.
pub fn write_config(
    image: &MemoryImage,
    output_directory: impl AsRef<Path>,
    extra: bool,
) -> Result<ConfigWriterReport> {
    let layer = list_layers(image);
    let mut configuration = BTreeMap::new();
    configuration.insert(
        "image".into(),
        json!({
            "path": image.path(),
            "format": image.format(),
            "size_bytes": image.len(),
        }),
    );
    configuration.insert("primary_layer".into(), json!(layer));
    configuration.insert(
        "framework".into(),
        json!({
            "name": env!("CARGO_PKG_NAME"),
            "version": env!("CARGO_PKG_VERSION"),
            "target_os": std::env::consts::OS,
            "target_arch": std::env::consts::ARCH,
        }),
    );
    if extra {
        configuration.insert("memory_regions".into(), json!(image.memory_regions()));
        configuration.insert("format_evidence".into(), json!(image.format_evidence()));
        let framework = framework_info();
        configuration.insert("extractor_count".into(), json!(framework.extractor_count));
        configuration.insert("extractors".into(), json!(framework.extractors));
    }

    let output_directory = output_directory.as_ref();
    fs::create_dir_all(output_directory).with_context(|| {
        format!(
            "cannot create configuration directory {}",
            output_directory.display()
        )
    })?;
    let output_path = output_directory.join(if extra { "config.extra" } else { "config.json" });
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&output_path)
        .with_context(|| {
            format!(
                "cannot create configuration without overwriting: {}",
                output_path.display()
            )
        })?;
    let serialized = serde_json::to_vec_pretty(&configuration)?;
    output.write_all(&serialized)?;
    output.write_all(b"\n")?;
    output.sync_all()?;
    Ok(ConfigWriterReport {
        extractor: "configwriter",
        status: "written",
        configuration,
        output_path,
        extra,
        limitations: vec![
            "Writes MAE image and layer configuration rather than Volatility automagic context state; it does not reconstruct Volatility's plugin configuration tree.",
        ],
    })
}
