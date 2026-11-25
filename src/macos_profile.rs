use anyhow::Result;
use serde::Serialize;
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_processes::scan_macos_processes;

#[derive(Clone, Debug, Serialize)]
pub struct MacosProfileResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub symbol_source: Option<String>,
    pub kaslr_slide: Option<u64>,
    pub profile_match: &'static str,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

/// Identify the exact macOS ISF matched to the in-image kernel banner and report its slide.
pub fn scan_macos_profile(
    image: &MemoryImage,
    symbols_path: Option<&Path>,
) -> Result<MacosProfileResult> {
    // The process scanner validates the embedded ISF banner, version numbers,
    // KASLR slide, and boot page-table symbol before accepting this profile.
    let scan = scan_macos_processes(image, 100_000, symbols_path)?;
    let identified = scan.symbol_source.is_some() && scan.kaslr_slide.is_some();
    let status = if identified {
        "complete"
    } else {
        "unavailable"
    };
    let profile_match = if identified {
        "exact_banner_and_slide_validated"
    } else {
        "no_exact_profile_match"
    };
    let mut limitations = scan.limitations;
    limitations.push("Profile identification uses the locally available exact-banner ISF set; it does not scan Volatility 2's historical profile catalog or infer an unmatched profile from Catfish strings.".into());
    limitations.push("Only profiles represented by MAE's supported macOS symbol files can be identified; broader Darwin releases and architectures remain unsupported.".into());
    Ok(MacosProfileResult {
        extractor: "macos_profile",
        status,
        kernel_banner: scan.kernel_banner,
        symbol_source: scan.symbol_source,
        kaslr_slide: scan.kaslr_slide,
        profile_match,
        completed_checks: if identified {
            vec![
                "matched the in-image Darwin banner byte-for-byte against the ISF version symbol"
                    .into(),
                "validated ISF major/minor version values and derived an aligned kernel slide"
                    .into(),
            ]
        } else {
            Vec::new()
        },
        limitations,
    })
}
