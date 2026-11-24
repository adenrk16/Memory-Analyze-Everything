use anyhow::Result;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::search::{SearchEncoding, search_image};

#[derive(Clone, Debug, Serialize)]
pub struct LinuxBanner {
    pub file_offset: u64,
    pub physical_address: Option<u64>,
    pub banner: String,
    pub truncated: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxBannerResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub completed_checks: Vec<&'static str>,
    pub banners: Vec<LinuxBanner>,
    pub limitations: Vec<&'static str>,
}

pub fn extract_linux_banners(image: &MemoryImage, max_results: usize) -> Result<LinuxBannerResult> {
    let search = search_image(
        image,
        "Linux version ",
        &[SearchEncoding::Ascii],
        max_results.clamp(1, 1000),
    )?;
    let mut banners = Vec::new();
    for hit in &search.hits {
        let bytes = if let Some(physical_address) = hit.physical_address {
            let available = image
                .memory_regions()
                .iter()
                .find_map(|region| {
                    let end = region.physical_start.checked_add(region.length)?;
                    (physical_address >= region.physical_start && physical_address < end)
                        .then(|| (end - physical_address).min(512) as usize)
                })
                .unwrap_or(0);
            image.read_physical_range(physical_address, available)?
        } else {
            image.read_file_range(hit.offset, 512)?.to_vec()
        };
        let delimiter = bytes
            .iter()
            .position(|b| *b == 0 || *b == b'\n' || *b == b'\r');
        let text = delimiter.map_or(bytes.as_slice(), |end| &bytes[..end]);
        let banner = String::from_utf8_lossy(text).trim().to_string();
        if banner.starts_with("Linux version ") {
            banners.push(LinuxBanner {
                file_offset: hit.offset,
                physical_address: hit.physical_address,
                banner,
                truncated: delimiter.is_none() && bytes.len() == 512,
            });
        }
    }
    let status = if banners.is_empty() {
        "not_found_after_completed_checks"
    } else if search.truncated || banners.iter().any(|banner| banner.truncated) {
        "incomplete"
    } else {
        "found"
    };
    Ok(LinuxBannerResult {
        extractor: "linux_banner",
        status,
        completed_checks: vec!["exact ASCII search for `Linux version `"],
        banners,
        limitations: vec![
            "The extractor reports file offsets, not kernel virtual addresses.",
            "A banner may be absent if it was overwritten or stored in another encoding.",
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn recovers_banner_with_file_offset_without_symbols() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("linux.raw");
        let mut file = std::fs::File::create(&path).unwrap();
        file.write_all(b"head\0Linux version 6.5.0-test (builder) #1 SMP\0tail")
            .unwrap();
        let image = MemoryImage::open(path).unwrap();

        let result = extract_linux_banners(&image, 10).unwrap();
        assert_eq!(result.status, "found");
        assert_eq!(result.banners.len(), 1);
        assert_eq!(result.banners[0].file_offset, 5);
        assert_eq!(
            result.banners[0].banner,
            "Linux version 6.5.0-test (builder) #1 SMP"
        );
    }

    #[test]
    fn completed_no_match_is_distinct_from_incomplete_analysis() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("windows.raw");
        std::fs::write(&path, b"Windows memory image").unwrap();
        let image = MemoryImage::open(path).unwrap();

        let result = extract_linux_banners(&image, 10).unwrap();
        assert_eq!(result.status, "not_found_after_completed_checks");
        assert!(result.banners.is_empty());
    }

    #[test]
    fn marks_banners_cut_off_by_the_read_limit_as_incomplete() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("long-banner.raw");
        let mut image_bytes = b"Linux version 6.5.0 ".to_vec();
        image_bytes.extend(std::iter::repeat_n(b'x', 600));
        std::fs::write(&path, image_bytes).unwrap();
        let image = MemoryImage::open(path).unwrap();

        let result = extract_linux_banners(&image, 10).unwrap();
        assert_eq!(result.status, "incomplete");
        assert!(result.banners[0].truncated);
    }

    #[test]
    fn lime_banner_read_stops_at_the_physical_region_end() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("linux.lime");
        let banner = b"Linux version 6.5.0-test";
        let mut bytes = Vec::new();
        append_lime_region(&mut bytes, 0x1000, banner);
        append_lime_region(&mut bytes, 0x3000, b"next region");
        std::fs::write(&path, bytes).unwrap();
        let image = MemoryImage::open(path).unwrap();

        let result = extract_linux_banners(&image, 10).unwrap();
        assert_eq!(result.banners.len(), 1);
        assert_eq!(result.banners[0].banner, "Linux version 6.5.0-test");
        assert_eq!(result.banners[0].physical_address, Some(0x1000));
        assert!(!result.banners[0].truncated);
    }

    #[test]
    fn lime_banner_in_later_region_skips_earlier_physical_ranges() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("linux-later-region.lime");
        let mut bytes = Vec::new();
        append_lime_region(&mut bytes, 0x1000, b"first range");
        append_lime_region(&mut bytes, 0x3000, b"Linux version 6.5.0-later");
        std::fs::write(&path, bytes).unwrap();
        let image = MemoryImage::open(path).unwrap();

        let result = extract_linux_banners(&image, 10).unwrap();
        assert_eq!(result.banners.len(), 1);
        assert_eq!(result.banners[0].banner, "Linux version 6.5.0-later");
        assert_eq!(result.banners[0].physical_address, Some(0x3000));
    }

    fn append_lime_region(bytes: &mut Vec<u8>, start: u64, data: &[u8]) {
        bytes.extend_from_slice(&0x4c69_4d45u32.to_le_bytes());
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&start.to_le_bytes());
        bytes.extend_from_slice(&(start + data.len() as u64 - 1).to_le_bytes());
        bytes.extend_from_slice(&0u64.to_le_bytes());
        bytes.extend_from_slice(data);
    }
}
