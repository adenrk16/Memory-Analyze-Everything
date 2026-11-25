use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::Value;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use xz2::read::XzDecoder;

const MAX_ISF_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Clone, Debug, Serialize)]
pub struct IsfInfoResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub source: String,
    pub compressed: bool,
    pub uncompressed_size: u64,
    pub format_version: Option<Value>,
    pub producer: Option<Value>,
    pub os_metadata: Vec<String>,
    pub type_count: usize,
    pub base_type_count: usize,
    pub symbol_count: usize,
    pub enum_count: usize,
    pub metadata: Value,
    pub limitations: Vec<&'static str>,
}

/// Read metadata and inventory counts from a Volatility 3 ISF JSON or `.json.xz` file.
pub fn inspect_isf(path: &Path) -> Result<IsfInfoResult> {
    let file = File::open(path).with_context(|| format!("opening ISF {}", path.display()))?;
    let compressed = path.extension().is_some_and(|ext| ext == "xz");
    let mut contents = Vec::new();
    if compressed {
        let mut decoder = XzDecoder::new(file).take(MAX_ISF_BYTES + 1);
        decoder
            .read_to_end(&mut contents)
            .context("decompressing ISF")?;
    } else {
        let mut bounded = file.take(MAX_ISF_BYTES + 1);
        bounded.read_to_end(&mut contents).context("reading ISF")?;
    }
    if contents.len() as u64 > MAX_ISF_BYTES {
        bail!("ISF exceeds the 512 MiB uncompressed safety bound");
    }
    let uncompressed_size = contents.len() as u64;
    let isf: Value = serde_json::from_slice(&contents).context("parsing ISF JSON")?;
    isf.as_object().context("ISF root must be a JSON object")?;
    let metadata = isf
        .get("metadata")
        .filter(|value| value.is_object())
        .cloned()
        .context("ISF is missing its metadata object")?;
    for section in ["symbols", "user_types"] {
        if !isf.get(section).is_some_and(Value::is_object) {
            bail!("ISF is missing its {section} object");
        }
    }
    let os_metadata = ["windows", "linux", "mac"]
        .into_iter()
        .filter(|name| metadata.get(name).is_some_and(Value::is_object))
        .map(str::to_owned)
        .collect();
    let count = |name: &str| {
        isf.get(name)
            .and_then(Value::as_object)
            .map_or(0, |v| v.len())
    };

    Ok(IsfInfoResult {
        extractor: "isf-info",
        status: "complete",
        source: path.display().to_string(),
        compressed,
        uncompressed_size,
        format_version: metadata.get("format").cloned(),
        producer: metadata.get("producer").cloned(),
        os_metadata,
        type_count: count("user_types"),
        base_type_count: count("base_types"),
        symbol_count: count("symbols"),
        enum_count: count("enums"),
        metadata,
        limitations: vec![
            "This inventories ISF metadata and top-level counts; it does not prove that the profile matches a particular memory image.",
            "Architecture is not inferred unless explicitly represented in the ISF metadata.",
            "ISF semantics, nested type definitions, and symbol addresses are not validated beyond the required top-level sections.",
        ],
    })
}
