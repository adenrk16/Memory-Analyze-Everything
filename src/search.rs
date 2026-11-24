use anyhow::{Result, bail};
use memchr::memmem;
use serde::Serialize;

use crate::image::MemoryImage;

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SearchEncoding {
    Ascii,
    Utf16Le,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct SearchHit {
    pub offset: u64,
    pub physical_address: Option<u64>,
    pub encoding: SearchEncoding,
    pub matched: String,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct SearchResults {
    pub hits: Vec<SearchHit>,
    pub truncated: bool,
}

pub fn search_memory(
    bytes: &[u8],
    query: &str,
    encodings: &[SearchEncoding],
    max_hits: usize,
) -> Result<SearchResults> {
    if query.is_empty() {
        bail!("search query cannot be empty");
    }
    if max_hits == 0 {
        return Ok(SearchResults {
            hits: Vec::new(),
            truncated: false,
        });
    }
    let mut hits = Vec::new();
    let mut truncated = false;
    for encoding in encodings {
        let needle = match encoding {
            SearchEncoding::Ascii => query.as_bytes().to_vec(),
            SearchEncoding::Utf16Le => query.encode_utf16().flat_map(u16::to_le_bytes).collect(),
        };
        if needle.len() > bytes.len() {
            continue;
        }
        for (encoding_count, offset) in memmem::find_iter(bytes, &needle).enumerate() {
            if encoding_count >= max_hits {
                truncated = true;
                break;
            }
            hits.push(SearchHit {
                offset: offset as u64,
                physical_address: None,
                encoding: *encoding,
                matched: query.to_string(),
            });
        }
    }
    hits.sort_unstable_by_key(|hit| hit.offset);
    if hits.len() > max_hits {
        truncated = true;
    }
    hits.truncate(max_hits);
    Ok(SearchResults { hits, truncated })
}

pub fn search_image(
    image: &MemoryImage,
    query: &str,
    encodings: &[SearchEncoding],
    max_hits: usize,
) -> Result<SearchResults> {
    if query.is_empty() {
        bail!("search query cannot be empty");
    }
    if max_hits == 0 || image.is_empty() {
        return Ok(SearchResults {
            hits: Vec::new(),
            truncated: false,
        });
    }
    let needles: Vec<(SearchEncoding, Vec<u8>)> = encodings
        .iter()
        .map(|encoding| {
            let needle = match encoding {
                SearchEncoding::Ascii => query.as_bytes().to_vec(),
                SearchEncoding::Utf16Le => {
                    query.encode_utf16().flat_map(u16::to_le_bytes).collect()
                }
            };
            (*encoding, needle)
        })
        .collect();
    let overlap = needles
        .iter()
        .map(|(_, needle)| needle.len())
        .max()
        .unwrap_or(1)
        .saturating_sub(1);
    let mut counts = vec![0usize; needles.len()];
    let mut encoding_truncated = vec![false; needles.len()];
    let mut hits = Vec::new();
    image.scan_image_chunks_while(overlap, |physical_start, file_start, owned_len, bytes| {
        for (index, (encoding, needle)) in needles.iter().enumerate() {
            if encoding_truncated[index] || needle.is_empty() {
                continue;
            }
            for local_offset in memmem::find_iter(bytes, needle) {
                if local_offset >= owned_len {
                    continue;
                }
                if counts[index] >= max_hits {
                    encoding_truncated[index] = true;
                    break;
                }
                hits.push(SearchHit {
                    offset: file_start + local_offset as u64,
                    physical_address: physical_start.map(|start| start + local_offset as u64),
                    encoding: *encoding,
                    matched: query.to_string(),
                });
                counts[index] += 1;
            }
        }
        Ok(!encoding_truncated.iter().all(|found_more| *found_more))
    })?;
    hits.sort_unstable_by_key(|hit| hit.offset);
    let truncated = encoding_truncated.iter().any(|v| *v) || hits.len() > max_hits;
    hits.truncate(max_hits);
    Ok(SearchResults { hits, truncated })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn searches_ascii_and_utf16_with_offsets() {
        let mut data = b"xx secret yy".to_vec();
        data.extend("secret".encode_utf16().flat_map(u16::to_le_bytes));
        let hits = search_memory(
            &data,
            "secret",
            &[SearchEncoding::Ascii, SearchEncoding::Utf16Le],
            10,
        )
        .unwrap();
        assert_eq!(hits.hits.len(), 2);
        assert_eq!(hits.hits[0].offset, 3);
        assert_eq!(hits.hits[1].offset, 12);
    }

    #[test]
    fn rejects_empty_queries() {
        assert!(search_memory(b"image", "", &[SearchEncoding::Ascii], 1).is_err());
    }

    #[test]
    fn lime_search_ignores_container_headers_and_reports_both_offsets() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("memory.lime");
        let mut range = Vec::new();
        range.extend_from_slice(&0x4c69_4d45u32.to_le_bytes());
        range.extend_from_slice(&1u32.to_le_bytes());
        range.extend_from_slice(&0x1000u64.to_le_bytes());
        range.extend_from_slice(&0x1006u64.to_le_bytes());
        range.extend_from_slice(&0u64.to_le_bytes());
        range[24..28].copy_from_slice(b"fake");
        range.extend_from_slice(b"payload");
        let payload_file_offset = 32;
        std::fs::write(&path, range).unwrap();

        let image = MemoryImage::open(path).unwrap();
        let result = search_image(&image, "fake", &[SearchEncoding::Ascii], 10).unwrap();
        assert!(result.hits.is_empty());
        let result = search_image(&image, "payload", &[SearchEncoding::Ascii], 10).unwrap();
        assert_eq!(result.hits.len(), 1);
        assert_eq!(result.hits[0].offset, payload_file_offset);
        assert_eq!(result.hits[0].physical_address, Some(0x1000));
    }

    #[test]
    fn reports_when_hit_limit_hides_more_matches() {
        let results = search_memory(b"x x x x", "x", &[SearchEncoding::Ascii], 2).unwrap();
        assert_eq!(results.hits.len(), 2);
        assert!(results.truncated);
    }

    #[test]
    fn image_search_finds_cross_chunk_matches_and_releases_chunks() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("large.raw");
        let mut data = vec![0; 70 * 1024 * 1024];
        let offset = 64 * 1024 * 1024 - 3;
        data[offset..offset + 8].copy_from_slice(b"crossing");
        std::fs::write(&path, data).unwrap();
        let image = MemoryImage::open(&path).unwrap();
        let found = search_image(&image, "crossing", &[SearchEncoding::Ascii], 10).unwrap();
        assert_eq!(found.hits.len(), 1);
        assert_eq!(found.hits[0].offset, offset as u64);
    }
}
