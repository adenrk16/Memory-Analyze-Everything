use anyhow::Result;
use base64::Engine;
use memchr::memmem;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashSet;

use crate::image::MemoryImage;

const MAX_RECORDS: usize = 100_000;
const MAX_RECORD_SIZE: usize = 64 * 1024;
const MAX_DATA_PREVIEW: usize = 256;
const MAX_RESIDENT_DATA_EXPORT: usize = 16 * 1024 * 1024;
const MFT_SIGNATURES: [&[u8; 4]; 2] = [b"FILE", b"BAAD"];

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct WindowsMftAttributeRow {
    pub record_file_offset: u64,
    /// Offset of the attribute value, matching Volatility MFTScan's row offset.
    pub attribute_file_offset: u64,
    /// Offset of the NTFS attribute header containing the value.
    pub attribute_header_file_offset: u64,
    pub physical_address: Option<u64>,
    pub signature: String,
    pub record_number: u32,
    pub sequence_number: u16,
    pub link_count: u16,
    pub record_flags: u16,
    pub record_type: &'static str,
    pub attribute_type: &'static str,
    pub stream_kind: Option<&'static str>,
    pub stream_name: Option<String>,
    pub data_size: Option<u64>,
    pub data_preview_hex: Option<String>,
    pub data_sha256: Option<String>,
    pub data_preview_truncated: bool,
    pub resident_data_base64: Option<String>,
    pub data_export_status: &'static str,
    pub filename: Option<String>,
    pub filename_namespace: Option<u8>,
    pub parent_record_number: Option<u64>,
    pub permissions: Option<u32>,
    pub created_filetime: Option<u64>,
    pub modified_filetime: Option<u64>,
    pub updated_filetime: Option<u64>,
    pub accessed_filetime: Option<u64>,
    pub fixup_status: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsMftScanResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub records_scanned: usize,
    pub valid_records: usize,
    pub rejected_records: usize,
    pub rows: Vec<WindowsMftAttributeRow>,
    pub result_limit: usize,
    pub truncated: bool,
    pub page_frame_source: &'static str,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Carve and parse resident NTFS MFT metadata from memory-image bytes.
pub fn scan_windows_mft(image: &MemoryImage, max_results: usize) -> Result<WindowsMftScanResult> {
    scan_windows_mft_with_options(image, max_results, false)
}

pub fn scan_windows_mft_with_options(
    image: &MemoryImage,
    max_results: usize,
    include_resident_data: bool,
) -> Result<WindowsMftScanResult> {
    let max_results = max_results.clamp(1, MAX_RECORDS);
    let mut rows = Vec::new();
    let mut seen = HashSet::new();
    let mut records_scanned = 0usize;
    let mut valid_records = 0usize;
    let mut rejected_records = 0usize;
    let mut truncated = false;
    let mut resident_data_exported = 0usize;
    image.scan_image_chunks_while(
        MAX_RECORD_SIZE,
        |physical_start, file_start, owned_len, bytes| {
            for signature in MFT_SIGNATURES {
                for start in memmem::find_iter(bytes, signature) {
                    if start >= owned_len {
                        continue;
                    }
                    let Some(file_offset) = file_start.checked_add(start as u64) else {
                        rejected_records = rejected_records.saturating_add(1);
                        continue;
                    };
                    if !seen.insert(file_offset) {
                        continue;
                    }
                    records_scanned = records_scanned.saturating_add(1);
                    let Some(record_size) = record_size_at(bytes, start) else {
                        rejected_records = rejected_records.saturating_add(1);
                        continue;
                    };
                    let Some(record_end) = start.checked_add(record_size) else {
                        rejected_records = rejected_records.saturating_add(1);
                        continue;
                    };
                    let Some(raw_record) = bytes.get(start..record_end) else {
                        rejected_records = rejected_records.saturating_add(1);
                        continue;
                    };
                    let Some(mut record) = raw_record.get(..record_size).map(<[u8]>::to_vec) else {
                        continue;
                    };
                    let Some(fixup_status) = apply_update_sequence_fixups(&mut record) else {
                        rejected_records = rejected_records.saturating_add(1);
                        continue;
                    };
                    let Some(record_info) = parse_record_header(&record) else {
                        rejected_records = rejected_records.saturating_add(1);
                        continue;
                    };
                    let mut parsed = parse_attributes(
                        &record,
                        &record_info,
                        file_offset,
                        physical_start.and_then(|base| base.checked_add(start as u64)),
                        fixup_status,
                        include_resident_data,
                    );
                    if parsed.is_empty() {
                        rejected_records = rejected_records.saturating_add(1);
                        continue;
                    }
                    valid_records = valid_records.saturating_add(1);
                    for row in &mut parsed {
                        if row.resident_data_base64.is_some() {
                            let size = row.data_size.unwrap_or(0) as usize;
                            if resident_data_exported.saturating_add(size)
                                <= MAX_RESIDENT_DATA_EXPORT
                            {
                                resident_data_exported += size;
                            } else {
                                row.resident_data_base64 = None;
                                row.data_export_status = "global_export_limit";
                            }
                        }
                    }
                    for row in parsed {
                        if rows.len() == max_results {
                            truncated = true;
                            return Ok(false);
                        }
                        rows.push(row);
                    }
                }
            }
            Ok(true)
        },
    )?;
    rows.sort_unstable_by_key(|row| (row.record_file_offset, row.attribute_file_offset));
    let status = if truncated {
        "incomplete"
    } else if valid_records == 0 {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    Ok(WindowsMftScanResult {
        extractor: "windows-mftscan", status, records_scanned, valid_records, rejected_records,
        rows, result_limit: max_results, truncated, page_frame_source: image.page_frame_source(),
        completed_checks: vec!["bounded memory-image scan for FILE and BAAD MFT signatures completed".into(), "record lengths, update-sequence arrays, attribute bounds, and resident metadata lengths were checked".into(), format!("resident data export {} ({} byte total cap)", if include_resident_data { "requested" } else { "not requested" }, MAX_RESIDENT_DATA_EXPORT)],
        limitations: vec!["Parses resident STANDARD_INFORMATION, FILE_NAME, and $DATA attributes; nonresident data runs and full NTFS timelines are not recovered.", "Full resident $DATA bytes are included only when explicitly requested and are capped at 16 MiB per scan; previews and SHA-256 are available without full export.", "MFT carving scans mapped image bytes and may find stale, duplicate, smeared, or embedded records; records are not proven to belong to a mounted volume.", "Update-sequence fixups are applied when valid; invalid fixups are reported and parsed in their raw form if the remaining record structure validates.", "Image-backed field-by-field comparison with Volatility 3 MFTScan is pending."],
    })
}

#[derive(Clone, Copy)]
struct RecordHeader {
    sequence: u16,
    links: u16,
    first_attribute: usize,
    flags: u16,
    used_size: usize,
    record_number: u32,
}

fn record_size_at(bytes: &[u8], start: usize) -> Option<usize> {
    let record = bytes.get(start..)?;
    let allocated = read_u32(record, 28)? as usize;
    let used = read_u32(record, 24)? as usize;
    let size = if (512..=MAX_RECORD_SIZE).contains(&allocated) {
        allocated
    } else {
        used
    };
    (512..=MAX_RECORD_SIZE).contains(&size).then_some(size)
}

fn apply_update_sequence_fixups(record: &mut [u8]) -> Option<&'static str> {
    let usa_offset = read_u16(record, 4)? as usize;
    let usa_count = read_u16(record, 6)? as usize;
    if usa_count < 2
        || usa_count > record.len() / 2
        || usa_offset.checked_add(usa_count * 2)? > record.len()
    {
        return None;
    }
    let usa = record.get(usa_offset..usa_offset + usa_count * 2)?.to_vec();
    let update_sequence = read_u16(&usa, 0)?;
    let sectors = usa_count - 1;
    let expected_sectors = record.len().div_ceil(512);
    if sectors != expected_sectors {
        return Some("invalid");
    }
    for sector in 0..sectors {
        let trailer = (sector + 1).checked_mul(512)?.checked_sub(2)?;
        if trailer + 2 > record.len() || read_u16(record, trailer) != Some(update_sequence) {
            return Some("invalid");
        }
    }
    for sector in 0..sectors {
        let trailer = (sector + 1) * 512 - 2;
        let replacement = read_u16(&usa, (sector + 1) * 2)?;
        record[trailer..trailer + 2].copy_from_slice(&replacement.to_le_bytes());
    }
    Some("valid")
}

fn parse_record_header(record: &[u8]) -> Option<RecordHeader> {
    let first_attribute = read_u16(record, 20)? as usize;
    let used_size = read_u32(record, 24)? as usize;
    let record_size = read_u32(record, 28)? as usize;
    if first_attribute < 0x30
        || first_attribute >= used_size
        || used_size > record.len()
        || record_size != record.len()
    {
        return None;
    }
    Some(RecordHeader {
        sequence: read_u16(record, 16)?,
        links: read_u16(record, 18)?,
        first_attribute,
        flags: read_u16(record, 22)?,
        used_size,
        record_number: read_u32(record, 44)?,
    })
}

fn parse_attributes(
    record: &[u8],
    header: &RecordHeader,
    file_offset: u64,
    physical: Option<u64>,
    fixup_status: &'static str,
    include_resident_data: bool,
) -> Vec<WindowsMftAttributeRow> {
    let mut rows = Vec::new();
    let mut cursor = header.first_attribute;
    for _ in 0..1024 {
        let Some(attr_type) = read_u32(record, cursor) else {
            break;
        };
        if attr_type == 0xffff_ffff {
            break;
        }
        let Some(length) = read_u32(record, cursor + 4).map(|value| value as usize) else {
            break;
        };
        if length < 0x10
            || cursor
                .checked_add(length)
                .is_none_or(|end| end > header.used_size)
        {
            break;
        }
        let Some(nonresident) = record.get(cursor + 8).copied() else {
            break;
        };
        let Some(name_length) = record.get(cursor + 9).copied() else {
            break;
        };
        let name_length = name_length as usize;
        if attr_type == 0x80 {
            let stream_name = decode_attribute_name(record, cursor, length, name_length);
            if name_length > 0 && stream_name.is_none() {
                cursor += length;
                continue;
            }
            let (
                data_size,
                data_preview_hex,
                data_sha256,
                data_preview_truncated,
                resident_data_base64,
                data_export_status,
            ) = if nonresident == 0 {
                let value_length = read_u32(record, cursor + 16).map(|n| n as usize);
                let value_offset = read_u16(record, cursor + 20).map(|n| n as usize);
                let Some((value_length, value_offset)) = value_length.zip(value_offset) else {
                    cursor += length;
                    continue;
                };
                if value_offset < 0x18
                    || value_offset
                        .checked_add(value_length)
                        .is_none_or(|end| end > length)
                {
                    cursor += length;
                    continue;
                }
                let Some(data) =
                    record.get(cursor + value_offset..cursor + value_offset + value_length)
                else {
                    cursor += length;
                    continue;
                };
                let preview_len = data.len().min(MAX_DATA_PREVIEW);
                let preview = data[..preview_len]
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>();
                (
                    Some(value_length as u64),
                    Some(preview),
                    Some(format!("{:x}", Sha256::digest(data))),
                    data.len() > preview_len,
                    include_resident_data
                        .then(|| base64::engine::general_purpose::STANDARD.encode(data)),
                    if include_resident_data {
                        "included"
                    } else {
                        "not_requested"
                    },
                )
            } else {
                let size = (length >= 0x38)
                    .then(|| read_u64(record, cursor + 0x30))
                    .flatten();
                (size, None, None, false, None, "nonresident_not_exported")
            };
            let value_relative_offset = if nonresident == 0 {
                read_u16(record, cursor + 20)
                    .map(|offset| offset as u64)
                    .unwrap_or(0)
            } else {
                0
            };
            let value_offset = cursor as u64 + value_relative_offset;
            rows.push(WindowsMftAttributeRow {
                record_file_offset: file_offset,
                attribute_file_offset: file_offset.saturating_add(value_offset),
                attribute_header_file_offset: file_offset.saturating_add(cursor as u64),
                physical_address: physical.and_then(|address| address.checked_add(value_offset)),
                signature: String::from_utf8_lossy(&record[..4]).into_owned(),
                record_number: header.record_number,
                sequence_number: header.sequence,
                link_count: header.links,
                record_flags: header.flags,
                record_type: if header.flags & 2 != 0 {
                    "directory"
                } else if header.flags & 1 != 0 {
                    "file"
                } else {
                    "deleted_or_unknown"
                },
                attribute_type: "DATA",
                stream_kind: Some(if stream_name.is_some() {
                    "alternate_data_stream"
                } else {
                    "unnamed_data_stream"
                }),
                stream_name,
                data_size,
                data_preview_hex,
                data_sha256,
                data_preview_truncated,
                resident_data_base64,
                data_export_status,
                filename: None,
                filename_namespace: None,
                parent_record_number: None,
                permissions: None,
                created_filetime: None,
                modified_filetime: None,
                updated_filetime: None,
                accessed_filetime: None,
                fixup_status,
            });
            cursor += length;
            continue;
        }
        if nonresident != 0 {
            cursor += length;
            continue;
        }
        let value_length = read_u32(record, cursor + 16).map(|value| value as usize);
        let value_offset = read_u16(record, cursor + 20).map(|value| value as usize);
        let Some((value_length, value_offset)) = value_length.zip(value_offset) else {
            break;
        };
        if value_offset
            .checked_add(value_length)
            .is_none_or(|end| end > length)
            || value_offset < 0x18
        {
            break;
        }
        if name_length > 0 {
            let name_offset = read_u16(record, cursor + 10).map(|value| value as usize);
            if name_offset.is_none_or(|offset| {
                offset
                    .checked_add(name_length * 2)
                    .is_none_or(|end| end > length)
            }) {
                break;
            }
        }
        let value_start = cursor + value_offset;
        let Some(value) = record.get(value_start..value_start + value_length) else {
            break;
        };
        let (attribute_type, filename, namespace, parent_record_number, permissions, times) =
            match attr_type {
                0x10 if value.len() >= 36 => (
                    "STANDARD_INFORMATION",
                    None,
                    None,
                    None,
                    read_u32(value, 32),
                    Some((
                        read_u64(value, 0),
                        read_u64(value, 8),
                        read_u64(value, 16),
                        read_u64(value, 24),
                    )),
                ),
                0x30 if value.len() >= 66 => {
                    let name_length = value[64] as usize;
                    let Some(name_end) = 66usize
                        .checked_add(name_length * 2)
                        .filter(|end| *end <= value.len())
                    else {
                        cursor += length;
                        continue;
                    };
                    let utf16 = value[66..name_end]
                        .chunks_exact(2)
                        .map(|bytes| u16::from_le_bytes([bytes[0], bytes[1]]))
                        .collect::<Vec<_>>();
                    let filename = Some(String::from_utf16_lossy(&utf16));
                    let parent =
                        read_u64(value, 0).map(|reference| reference & 0x0000_ffff_ffff_ffff);
                    (
                        "FILE_NAME",
                        filename,
                        Some(value[65]),
                        parent,
                        read_u32(value, 56),
                        Some((
                            read_u64(value, 8),
                            read_u64(value, 16),
                            read_u64(value, 24),
                            read_u64(value, 32),
                        )),
                    )
                }
                _ => {
                    cursor += length;
                    continue;
                }
            };
        let physical_attribute =
            physical.and_then(|address| address.checked_add(value_start as u64));
        rows.push(WindowsMftAttributeRow {
            record_file_offset: file_offset,
            attribute_file_offset: file_offset.saturating_add(value_start as u64),
            attribute_header_file_offset: file_offset.saturating_add(cursor as u64),
            physical_address: physical_attribute,
            signature: String::from_utf8_lossy(&record[..4]).into_owned(),
            record_number: header.record_number,
            sequence_number: header.sequence,
            link_count: header.links,
            record_flags: header.flags,
            record_type: if header.flags & 2 != 0 {
                "directory"
            } else if header.flags & 1 != 0 {
                "file"
            } else {
                "deleted_or_unknown"
            },
            attribute_type,
            stream_kind: None,
            stream_name: None,
            data_size: None,
            data_preview_hex: None,
            data_sha256: None,
            data_preview_truncated: false,
            resident_data_base64: None,
            data_export_status: "not_applicable",
            filename,
            filename_namespace: namespace,
            parent_record_number,
            permissions,
            created_filetime: times.and_then(|times| times.0),
            modified_filetime: times.and_then(|times| times.1),
            updated_filetime: times.and_then(|times| times.2),
            accessed_filetime: times.and_then(|times| times.3),
            fixup_status,
        });
        cursor += length;
    }
    rows
}

fn decode_attribute_name(
    record: &[u8],
    attribute_offset: usize,
    attribute_length: usize,
    name_length: usize,
) -> Option<String> {
    if name_length == 0 {
        return None;
    }
    let name_offset = read_u16(record, attribute_offset + 10)? as usize;
    if name_offset < 0x10
        || name_offset
            .checked_add(name_length.checked_mul(2)?)
            .is_none_or(|end| end > attribute_length)
    {
        return None;
    }
    let start = attribute_offset.checked_add(name_offset)?;
    let end = start.checked_add(name_length.checked_mul(2)?)?;
    let units = record
        .get(start..end)?
        .chunks_exact(2)
        .map(|bytes| u16::from_le_bytes([bytes[0], bytes[1]]))
        .collect::<Vec<_>>();
    Some(String::from_utf16_lossy(&units))
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?,
    ))
}
fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}
fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?,
    ))
}
