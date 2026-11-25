use anyhow::Result;
use memchr::memmem;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::image::MemoryImage;

const MBR_SIZE: usize = 512;
const BOOTCODE_SIZE: usize = 0x1b8;
const PARTITION_TABLE_OFFSET: usize = 0x1be;
const MAX_MBR_CANDIDATES: usize = 100_000;
const MBR_SIGNATURE: &[u8; 2] = b"\x55\xaa";

#[derive(Clone, Debug, Serialize)]
pub struct WindowsMbrPartition {
    pub index: usize,
    pub boot_indicator: u8,
    pub bootable: bool,
    pub partition_type: u8,
    pub partition_type_name: Option<&'static str>,
    pub starting_chs: [u8; 3],
    pub ending_chs: [u8; 3],
    pub starting_lba: u32,
    pub sector_count: u32,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsMbrCandidate {
    pub signature_file_offset: u64,
    pub mbr_file_offset: Option<u64>,
    pub mbr_physical_address: Option<u64>,
    pub disk_signature: u32,
    pub bootcode_sha256: String,
    pub mbr_sha256: String,
    pub partitions: Vec<WindowsMbrPartition>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsMbrScanResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub scanned_bytes: u64,
    pub candidates: Vec<WindowsMbrCandidate>,
    pub candidate_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

/// Scan captured physical memory or image bytes for Volatility-style MBR candidates.
pub fn scan_windows_mbrs(
    image: &MemoryImage,
    max_candidates: usize,
) -> Result<WindowsMbrScanResult> {
    let max_candidates = max_candidates.clamp(1, MAX_MBR_CANDIDATES);
    let mut candidates = Vec::new();
    let mut truncated = false;
    let mut scanned_bytes = 0u64;

    image.scan_image_chunks_while(MBR_SIZE, |physical_start, file_start, owned_len, bytes| {
        scanned_bytes = scanned_bytes.saturating_add(owned_len as u64);
        for signature in memmem::find_iter(bytes, MBR_SIGNATURE) {
            if signature >= owned_len {
                continue;
            }
            let Some(signature_file_offset) = file_start.checked_add(signature as u64) else {
                continue;
            };
            let signature_physical_address =
                physical_start.and_then(|start| start.checked_add(signature as u64));
            let (mbr_file_offset, mbr_physical_address, mbr) =
                if let Some(signature_physical_address) = signature_physical_address {
                    let Some(mbr_physical_address) =
                        signature_physical_address.checked_sub((MBR_SIZE - 2) as u64)
                    else {
                        continue;
                    };
                    let Ok(mbr) = image.read_physical_range(mbr_physical_address, MBR_SIZE) else {
                        continue;
                    };
                    let mbr_file_offset = image.physical_to_file_offset(mbr_physical_address);
                    (mbr_file_offset, Some(mbr_physical_address), mbr)
                } else {
                    let Some(mbr_file_offset) =
                        signature_file_offset.checked_sub((MBR_SIZE - 2) as u64)
                    else {
                        continue;
                    };
                    let Ok(mbr) = image.read_file_range(mbr_file_offset, MBR_SIZE) else {
                        continue;
                    };
                    (Some(mbr_file_offset), None, mbr.to_vec())
                };
            if mbr.get(MBR_SIZE - 2..) != Some(MBR_SIGNATURE.as_slice()) {
                continue;
            }
            let bootcode = &mbr[..BOOTCODE_SIZE];
            if bootcode.iter().all(|byte| *byte == 0) {
                continue;
            }
            if candidates.len() >= max_candidates {
                truncated = true;
                return Ok(false);
            }
            candidates.push(WindowsMbrCandidate {
                signature_file_offset,
                mbr_file_offset,
                mbr_physical_address,
                disk_signature: read_u32(&mbr, 0x1b8).unwrap_or(0),
                bootcode_sha256: sha256_hex(bootcode),
                mbr_sha256: sha256_hex(&mbr),
                partitions: parse_partitions(&mbr),
            });
        }
        Ok(true)
    })?;

    let status = if truncated {
        "incomplete"
    } else if candidates.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    Ok(WindowsMbrScanResult {
        extractor: "windows_mbrscan",
        status,
        scanned_bytes,
        candidates,
        candidate_limit: max_candidates,
        truncated,
        completed_checks: vec![
            "scanned mapped image bytes for 0x55aa MBR signatures".into(),
            "parsed nonzero 0x1b8-byte boot-code regions and four partition records".into(),
        ],
        limitations: vec![
            "Candidate validation follows Volatility MBRScan signature and nonzero boot-code checks; a candidate does not prove that the disk was booted.".into(),
            "This reports hashes and partition metadata but does not disassemble boot code or return a boot-code dump.".into(),
            "Physical offsets are available only when the image format provides a physical-memory map; image comparison with Volatility is pending.".into(),
        ],
    })
}

fn parse_partitions(mbr: &[u8]) -> Vec<WindowsMbrPartition> {
    (0usize..4)
        .filter_map(|index| {
            let offset = PARTITION_TABLE_OFFSET.checked_add(index.checked_mul(16)?)?;
            let entry = mbr.get(offset..offset.checked_add(16)?)?;
            let partition_type = entry[4];
            Some(WindowsMbrPartition {
                index: index + 1,
                boot_indicator: entry[0],
                bootable: entry[0] == 0x80,
                partition_type,
                partition_type_name: partition_type_name(partition_type),
                starting_chs: [entry[1], entry[2], entry[3]],
                ending_chs: [entry[5], entry[6], entry[7]],
                starting_lba: u32::from_le_bytes(entry[8..12].try_into().ok()?),
                sector_count: u32::from_le_bytes(entry[12..16].try_into().ok()?),
            })
        })
        .collect()
}

fn partition_type_name(value: u8) -> Option<&'static str> {
    match value {
        0x00 => Some("Empty"),
        0x01 => Some("FAT12"),
        0x04 | 0x06 | 0x0e => Some("FAT16"),
        0x05 | 0x0f => Some("Extended"),
        0x07 => Some("NTFS/HPFS/exFAT"),
        0x0b | 0x0c => Some("FAT32"),
        0x82 => Some("Linux swap"),
        0x83 => Some("Linux filesystem"),
        0xee => Some("GPT protective"),
        _ => None,
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut output = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut output, "{byte:02x}");
    }
    output
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}
