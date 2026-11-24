use anyhow::Result;
use serde::Serialize;

use crate::image::MemoryImage;

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StringEncoding {
    Ascii,
    Utf16Le,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct MemoryString {
    pub offset: u64,
    pub physical_address: Option<u64>,
    pub encoding: StringEncoding,
    pub text: String,
}

const MIN_PRINTABLE: u8 = 0x20;
const MAX_PRINTABLE: u8 = 0x7e;
const CHUNK_SIZE: usize = 16 * 1024 * 1024;

#[derive(Clone, Copy)]
struct StringScanOptions {
    min_chars: usize,
    max_results: usize,
    ascii: bool,
    utf16le: bool,
}

pub fn extract_strings(
    bytes: &[u8],
    min_chars: usize,
    max_results: usize,
    ascii: bool,
    utf16le: bool,
) -> Vec<MemoryString> {
    if min_chars == 0 || max_results == 0 || bytes.is_empty() {
        return Vec::new();
    }
    let mut strings = Vec::with_capacity(max_results.min(4096));
    let overlap = min_chars.saturating_mul(2).saturating_add(2);
    for start in (0..bytes.len()).step_by(CHUNK_SIZE) {
        let end = (start + CHUNK_SIZE).min(bytes.len());
        let scan_end = end.saturating_add(overlap).min(bytes.len());
        let part = &bytes[start..scan_end];
        let found = extract_chunk(
            part,
            start,
            end,
            None,
            StringScanOptions {
                min_chars,
                max_results,
                ascii,
                utf16le,
            },
        );
        strings.extend(found);
        if strings.len() >= max_results {
            strings.sort_unstable_by_key(|s| (s.offset, s.encoding as u8));
            strings.truncate(max_results);
            break;
        }
    }
    strings
}

pub fn extract_image_strings(
    image: &MemoryImage,
    min_chars: usize,
    max_results: usize,
    ascii: bool,
    utf16le: bool,
) -> Result<Vec<MemoryString>> {
    if min_chars == 0 || max_results == 0 || image.is_empty() {
        return Ok(Vec::new());
    }
    let overlap = min_chars.saturating_mul(2).saturating_add(2);
    let mut strings = Vec::with_capacity(max_results.min(4096));
    image.scan_image_chunks_while(overlap, |physical_start, file_start, owned_len, bytes| {
        strings.extend(extract_chunk(
            bytes,
            file_start as usize,
            file_start as usize + owned_len,
            physical_start,
            StringScanOptions {
                min_chars,
                max_results,
                ascii,
                utf16le,
            },
        ));
        if strings.len() >= max_results {
            strings.sort_unstable_by_key(|s| (s.offset, s.encoding as u8));
            strings.truncate(max_results);
            Ok(false)
        } else {
            Ok(true)
        }
    })?;
    Ok(strings)
}

fn extract_chunk(
    bytes: &[u8],
    base: usize,
    owned_end: usize,
    physical_base: Option<u64>,
    options: StringScanOptions,
) -> Vec<MemoryString> {
    let StringScanOptions {
        min_chars,
        max_results,
        ascii,
        utf16le,
    } = options;
    let mut found = Vec::new();
    if ascii {
        let mut encoded = Vec::new();
        scan_ascii(
            bytes,
            base,
            physical_base,
            min_chars,
            owned_end,
            max_results,
            &mut encoded,
        );
        found.extend(encoded);
    }
    if utf16le {
        let mut encoded = Vec::new();
        scan_utf16le(
            bytes,
            base,
            physical_base,
            min_chars,
            owned_end,
            max_results,
            &mut encoded,
        );
        found.extend(encoded);
    }
    found.sort_unstable_by_key(|s| (s.offset, s.encoding as u8));
    found.dedup_by(|a, b| a.offset == b.offset && a.encoding == b.encoding);
    found
}

fn scan_ascii(
    bytes: &[u8],
    base: usize,
    physical_base: Option<u64>,
    min_chars: usize,
    owned_end: usize,
    max_results: usize,
    out: &mut Vec<MemoryString>,
) {
    let mut i = 0;
    while i < bytes.len() && out.len() < max_results {
        if is_printable(bytes[i]) {
            let begin = i;
            while i < bytes.len() && is_printable(bytes[i]) {
                i += 1;
            }
            if i - begin >= min_chars && base + begin < owned_end {
                let text = String::from_utf8_lossy(&bytes[begin..i]).into_owned();
                out.push(MemoryString {
                    offset: (base + begin) as u64,
                    physical_address: physical_base.map(|start| start + begin as u64),
                    encoding: StringEncoding::Ascii,
                    text,
                });
            }
        } else {
            i += 1;
        }
    }
}

fn scan_utf16le(
    bytes: &[u8],
    base: usize,
    physical_base: Option<u64>,
    min_chars: usize,
    owned_end: usize,
    max_results: usize,
    out: &mut Vec<MemoryString>,
) {
    for alignment in 0..2 {
        if out.len() >= max_results {
            break;
        }
        let mut i = alignment;
        while i + 1 < bytes.len() && out.len() < max_results {
            if is_printable(bytes[i]) && bytes[i + 1] == 0 {
                let begin = i;
                let mut chars = Vec::new();
                while i + 1 < bytes.len() && is_printable(bytes[i]) && bytes[i + 1] == 0 {
                    chars.push(bytes[i] as char);
                    i += 2;
                }
                if chars.len() >= min_chars && base + begin < owned_end {
                    out.push(MemoryString {
                        offset: (base + begin) as u64,
                        physical_address: physical_base.map(|start| start + begin as u64),
                        encoding: StringEncoding::Utf16Le,
                        text: chars.into_iter().collect(),
                    });
                }
            } else {
                i += 2;
            }
        }
    }
}

fn is_printable(byte: u8) -> bool {
    (MIN_PRINTABLE..=MAX_PRINTABLE).contains(&byte)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_ascii_with_absolute_offsets() {
        let data = b"\0hello memory\0x";
        let found = extract_strings(data, 5, 20, true, false);
        assert!(
            found
                .iter()
                .any(|s| s.offset == 1 && s.text == "hello memory")
        );
    }

    #[test]
    fn extracts_utf16le_and_keeps_byte_offset() {
        let data = [0, b'H', 0, b'i', 0, 0, 0];
        let found = extract_strings(&data, 2, 20, false, true);
        assert!(
            found.iter().any(|s| {
                s.offset == 1 && s.encoding == StringEncoding::Utf16Le && s.text == "Hi"
            })
        );
    }

    #[test]
    fn finds_strings_crossing_chunk_boundaries() {
        let mut data = vec![0; CHUNK_SIZE - 3];
        data.extend_from_slice(b"boundary-string");
        data.push(0);
        let found = extract_strings(&data, 8, 20, true, false);
        assert!(found.iter().any(|s| s.text == "boundary-string"));
    }
}
