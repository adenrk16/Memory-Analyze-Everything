use anyhow::{Context, Result, bail};
use flate2::read::ZlibDecoder;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::OpenOptions;
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};

use crate::image::{ImageFormat, MemoryImage};

const HPAK_HEADER_SIZE: usize = 0x20;
const HPAK_SECTION_SIZE: usize = 0xe0;
const MAX_HPAK_SECTIONS: usize = 256;
const MAX_EXPORT_BYTES: u64 = 1 << 40;
const COPY_BUFFER_SIZE: usize = 1024 * 1024;
const PHYSDUMP_HEADER: &str = "HPAKSECTHPAK_SECTION_PHYSDUMP";

#[derive(Clone, Debug, Serialize)]
pub struct HpakSection {
    pub header: String,
    pub name: String,
    pub compressed: bool,
    pub declared_length: u64,
    pub payload_file_offset: u64,
    pub payload_length: u64,
    pub next_section_offset: u64,
    pub valid: bool,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct HpakInfoResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub magic: Option<String>,
    pub sections: Vec<HpakSection>,
    pub physdump_section_index: Option<usize>,
    pub section_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Debug, Serialize)]
pub struct HpakExtractResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub section_name: String,
    pub compressed: bool,
    pub source_file_offset: u64,
    pub source_bytes: u64,
    pub output_path: PathBuf,
    pub bytes_written: u64,
    pub sha256: String,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Copy)]
struct RawSection {
    compressed: bool,
    offset: usize,
    stored_length: usize,
    output_length: u64,
}

/// Parse HPAK's fixed header and linked section records.
pub fn scan_hpak_info(image: &MemoryImage) -> HpakInfoResult {
    if image.format() != ImageFormat::Hpak {
        return empty_info(
            "not_found",
            None,
            vec!["image does not begin with the HPAK magic".into()],
        );
    }
    let bytes = image.bytes();
    if bytes.len() < HPAK_HEADER_SIZE + HPAK_SECTION_SIZE {
        return empty_info(
            "incomplete",
            Some("HPAK".into()),
            vec!["HPAK file is too short to contain its first section record".into()],
        );
    }
    let mut sections = Vec::new();
    let mut diagnostics = Vec::new();
    let mut visited = HashSet::new();
    let mut current = HPAK_HEADER_SIZE;
    let mut truncated = false;
    for section_index in 0..MAX_HPAK_SECTIONS {
        if !visited.insert(current) {
            diagnostics.push(format!(
                "HPAK section chain cycles at file offset 0x{current:x}"
            ));
            break;
        }
        let Some(section_end) = current.checked_add(HPAK_SECTION_SIZE) else {
            diagnostics.push("HPAK section header offset overflows".into());
            break;
        };
        let Some(record) = bytes.get(current..section_end) else {
            diagnostics.push(format!("HPAK section record at 0x{current:x} is truncated"));
            break;
        };
        let header = fixed_string(&record[0..32]);
        let compressed_flag = read_u32(record, 0x8c).unwrap_or(u32::MAX);
        let declared_length = read_u64(record, 0x98).unwrap_or(0);
        let payload_offset = read_u64(record, 0xa8).unwrap_or(u64::MAX);
        let next_offset = read_u64(record, 0xb0).unwrap_or(0);
        let compressed_length = read_u64(record, 0xb8).unwrap_or(0);
        let name = fixed_string(&record[0xd4..0xe0]);
        let compressed = compressed_flag == 1;
        let payload_length = if compressed {
            compressed_length
        } else {
            declared_length
        };
        let mut section_diagnostic = None;
        if compressed_flag > 1 {
            section_diagnostic = Some(format!("unsupported Compressed flag {compressed_flag}"));
        }
        if declared_length == 0 {
            section_diagnostic = Some("section declares an empty output length".into());
        }
        let payload_end = payload_offset.checked_add(payload_length);
        if payload_end.is_none_or(|end| end > bytes.len() as u64) {
            section_diagnostic = Some("section payload extends beyond the HPAK file".into());
        }
        let valid = section_diagnostic.is_none();
        if let Some(detail) = &section_diagnostic {
            diagnostics.push(format!("section {section_index} ({header}): {detail}"));
        }
        sections.push(HpakSection {
            header,
            name,
            compressed,
            declared_length,
            payload_file_offset: payload_offset,
            payload_length,
            next_section_offset: next_offset,
            valid,
            diagnostic: section_diagnostic,
        });
        if next_offset == 0 {
            break;
        }
        if next_offset < HPAK_HEADER_SIZE as u64 || next_offset >= bytes.len() as u64 {
            diagnostics.push(format!(
                "next section offset 0x{next_offset:x} is outside the HPAK file"
            ));
            break;
        }
        current = match usize::try_from(next_offset) {
            Ok(offset) => offset,
            Err(_) => {
                diagnostics.push("next section offset is too large for this host".into());
                break;
            }
        };
        if section_index + 1 == MAX_HPAK_SECTIONS {
            truncated = true;
            diagnostics.push(format!(
                "HPAK section chain reached the {MAX_HPAK_SECTIONS}-section safety limit"
            ));
        }
    }
    let physdump_section_index = sections
        .iter()
        .position(|section| section.header == PHYSDUMP_HEADER && section.valid);
    let status = if truncated || sections.is_empty() || !diagnostics.is_empty() {
        "incomplete"
    } else {
        "found"
    };
    HpakInfoResult {
        extractor: "hpakinfo",
        status,
        magic: Some("HPAK".into()),
        sections,
        physdump_section_index,
        section_limit: MAX_HPAK_SECTIONS,
        truncated,
        diagnostics,
        completed_checks: vec![
            "validated HPAK magic and traversed the bounded linked section records".into(),
            "checked each section's payload bounds and identified the PHYSDUMP section when present".into(),
        ],
        limitations: vec![
            "The parser follows HPAK section metadata and does not analyze the extracted memory image itself.",
            "Only zlib-compressed sections using the HPAK Compressed flag value 1 are supported for extraction.",
            "The section chain is bounded to 256 records; malformed links and payloads remain incomplete.",
        ],
    }
}

/// Export the HPAK PHYSDUMP section as a new raw memory image.
pub fn export_hpak_physdump(
    image: &MemoryImage,
    destination: impl AsRef<Path>,
) -> Result<HpakExtractResult> {
    let report = scan_hpak_info(image);
    let index = report
        .physdump_section_index
        .context("HPAK container has no valid PHYSDUMP section")?;
    let section = &report.sections[index];
    let raw = raw_section(image, section)?;
    if raw.output_length > MAX_EXPORT_BYTES {
        bail!(
            "HPAK PHYSDUMP length exceeds the {} byte export limit",
            MAX_EXPORT_BYTES
        );
    }
    let destination = destination.as_ref();
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)
        .with_context(|| {
            format!(
                "cannot create HPAK output without overwriting: {}",
                destination.display()
            )
        })?;
    let (bytes_written, sha256) = match write_raw_section(image.bytes(), raw, &mut output) {
        Ok(result) => result,
        Err(error) => {
            drop(output);
            let _ = std::fs::remove_file(destination);
            return Err(error).with_context(|| {
                format!(
                    "failed extracting HPAK section to {}",
                    destination.display()
                )
            });
        }
    };
    if let Err(error) = output.sync_all() {
        drop(output);
        let _ = std::fs::remove_file(destination);
        return Err(error)
            .with_context(|| format!("syncing HPAK output {}", destination.display()));
    }
    Ok(HpakExtractResult {
        extractor: "hpakextract",
        status: "complete",
        section_name: section.header.clone(),
        compressed: section.compressed,
        source_file_offset: section.payload_file_offset,
        source_bytes: section.payload_length,
        output_path: destination.to_path_buf(),
        bytes_written,
        sha256,
        completed_checks: vec![
            "revalidated HPAK section bounds before export".into(),
            "streamed the PHYSDUMP section, checked exact declared output length, and computed SHA-256".into(),
            "created the output file exclusively; existing files are never overwritten".into(),
        ],
        limitations: vec![
            "Export is limited to 1 TiB and compressed sections must be zlib streams.",
            "The extracted raw image still requires normal image inspection and OS/layout identification.",
        ],
    })
}

fn raw_section(image: &MemoryImage, section: &HpakSection) -> Result<RawSection> {
    if image.format() != ImageFormat::Hpak {
        bail!("input is not an HPAK image");
    }
    if section.header != PHYSDUMP_HEADER || !section.valid {
        bail!("selected HPAK section is not a valid PHYSDUMP section");
    }
    let offset = usize::try_from(section.payload_file_offset)
        .context("HPAK payload offset is too large for this host")?;
    let stored_length = usize::try_from(section.payload_length)
        .context("HPAK payload length is too large for this host")?;
    let end = offset
        .checked_add(stored_length)
        .context("HPAK payload range overflows")?;
    if end > image.bytes().len() {
        bail!("HPAK payload range is outside the source file");
    }
    Ok(RawSection {
        compressed: section.compressed,
        offset,
        stored_length,
        output_length: section.declared_length,
    })
}

fn write_raw_section(
    bytes: &[u8],
    section: RawSection,
    output: &mut impl Write,
) -> Result<(u64, String)> {
    let end = section.offset + section.stored_length;
    let source = bytes
        .get(section.offset..end)
        .context("HPAK payload is truncated")?;
    let reader: Box<dyn Read + '_> = if section.compressed {
        Box::new(ZlibDecoder::new(Cursor::new(source)))
    } else {
        Box::new(Cursor::new(source))
    };
    let mut reader = reader;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; COPY_BUFFER_SIZE];
    let mut bytes_written = 0u64;
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        bytes_written = bytes_written
            .checked_add(count as u64)
            .context("HPAK output length overflows")?;
        if bytes_written > section.output_length || bytes_written > MAX_EXPORT_BYTES {
            bail!("decompressed HPAK section exceeds its declared or configured output length");
        }
        output.write_all(&buffer[..count])?;
        hasher.update(&buffer[..count]);
    }
    if bytes_written != section.output_length {
        bail!(
            "HPAK section produced {bytes_written} bytes; expected {}",
            section.output_length
        );
    }
    Ok((bytes_written, format!("{:x}", hasher.finalize())))
}

fn empty_info(
    status: &'static str,
    magic: Option<String>,
    diagnostics: Vec<String>,
) -> HpakInfoResult {
    HpakInfoResult {
        extractor: "hpakinfo",
        status,
        magic,
        sections: Vec::new(),
        physdump_section_index: None,
        section_limit: MAX_HPAK_SECTIONS,
        truncated: false,
        diagnostics,
        completed_checks: Vec::new(),
        limitations: vec![
            "The parser follows HPAK section metadata and does not analyze the extracted memory image itself.",
            "Only zlib-compressed sections using the HPAK Compressed flag value 1 are supported for extraction.",
            "The section chain is bounded to 256 records; malformed links and payloads remain incomplete.",
        ],
    }
}

fn fixed_string(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).trim().to_string()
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
