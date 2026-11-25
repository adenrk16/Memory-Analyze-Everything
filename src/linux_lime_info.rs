use serde::Serialize;

use crate::image::{ImageFormat, MemoryImage};

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct LinuxLimeSegment {
    pub memory_start: u64,
    pub memory_end: u64,
    pub size: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxLimeInfoResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub image_format: ImageFormat,
    pub segments: Vec<LinuxLimeSegment>,
    pub limitations: Vec<&'static str>,
}

/// Report physical-memory ranges from the validated LiME segment headers.
/// End addresses are inclusive, matching Volatility 2's LiMEInfo output.
pub fn scan_linux_lime_info(image: &MemoryImage) -> LinuxLimeInfoResult {
    let is_lime = image.format() == ImageFormat::Lime;
    let segments = if is_lime {
        image
            .memory_regions()
            .iter()
            .filter_map(|region| {
                let memory_end = region
                    .physical_start
                    .checked_add(region.length.checked_sub(1)?)?;
                Some(LinuxLimeSegment {
                    memory_start: region.physical_start,
                    memory_end,
                    size: region.length,
                })
            })
            .collect()
    } else {
        Vec::new()
    };
    LinuxLimeInfoResult {
        extractor: "linux_lime_info",
        status: if !is_lime {
            "unsupported"
        } else if segments.is_empty() {
            "incomplete"
        } else {
            "complete"
        },
        image_format: image.format(),
        segments,
        limitations: if is_lime {
            vec!["Segment details are limited to validated little-endian LiME headers."]
        } else {
            vec!["LiMEInfo applies only to little-endian LiME memory images."]
        },
    }
}
