use serde::Serialize;

use crate::extractors::{ExtractorDescriptor, registry};

#[derive(Clone, Debug, Serialize)]
pub struct FrameworkInfo {
    pub framework: &'static str,
    pub version: &'static str,
    pub target_os: &'static str,
    pub target_arch: &'static str,
    pub extractor_count: usize,
    pub extractors: Vec<ExtractorDescriptor>,
}

/// Describe the MAE build and the extractors registered in this binary.
pub fn framework_info() -> FrameworkInfo {
    let extractors = registry();
    FrameworkInfo {
        framework: env!("CARGO_PKG_NAME"),
        version: env!("CARGO_PKG_VERSION"),
        target_os: std::env::consts::OS,
        target_arch: std::env::consts::ARCH,
        extractor_count: extractors.len(),
        extractors,
    }
}
