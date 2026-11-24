use aho_corasick::{AhoCorasick, MatchKind};
use anyhow::{Context, Result, bail};
use flate2::bufread::GzDecoder;
use flate2::read::DeflateDecoder;
use memchr::memmem;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::OpenOptions;
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};

use crate::image::MemoryImage;

const MAX_RESULTS: usize = 10_000;
const MAX_DECLARED_SIZE: u64 = 512 * 1024 * 1024;
const MAX_ZIP_SCAN: usize = 64 * 1024 * 1024;
const MAX_ZIP_MEMBER_READ: usize = 64 * 1024 * 1024;
const MAX_GZIP_SCAN: usize = 64 * 1024 * 1024;
const MAX_GZIP_MEMBER_READ: usize = 64 * 1024 * 1024;
const MAX_GZIP_HEADER: usize = 64 * 1024;
const MAX_PDF_SCAN: usize = 64 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct FileArtifact {
    pub format: &'static str,
    pub file_offset: u64,
    pub physical_address: u64,
    pub declared_size_bytes: Option<u64>,
    pub size_kind: &'static str,
    pub filename: Option<String>,
    pub validation: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct FileArtifactResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub artifacts: Vec<FileArtifact>,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ExportedFileArtifact {
    pub output_path: PathBuf,
    pub format: &'static str,
    pub extraction_kind: &'static str,
    pub source_file_offset: u64,
    pub bytes_written: u64,
    pub sha256: String,
}

const SIGNATURES: [&[u8]; 6] = [
    b"\x7fELF",
    b"MZ",
    b"%PDF-",
    b"PK\x03\x04",
    b"SQLite format 3\0",
    b"\x1f\x8b\x08",
];

/// Find bounded, structurally checked file and executable candidates in mapped memory.
/// This reports evidence and spans only; it never writes recovered data to disk.
pub fn scan_file_artifacts(image: &MemoryImage, max_results: usize) -> Result<FileArtifactResult> {
    let max_results = max_results.clamp(1, MAX_RESULTS);
    let scanner = AhoCorasick::builder()
        .match_kind(MatchKind::Standard)
        .build(SIGNATURES)?;
    let overlap = SIGNATURES
        .iter()
        .map(|signature| signature.len())
        .max()
        .unwrap_or(1)
        - 1;
    let mut artifacts = Vec::new();
    let mut truncated = false;
    image.scan_memory_chunks_while(overlap, |physical_start, file_start, owned_len, bytes| {
        for matched in scanner.find_iter(bytes) {
            if matched.start() >= owned_len {
                continue;
            }
            if matched.pattern().as_usize() == 1 && pe_signature_rejected(bytes, matched.start()) {
                continue;
            }
            let physical_address = physical_start + matched.start() as u64;
            let file_offset = file_start + matched.start() as u64;
            let candidate = match matched.pattern().as_usize() {
                0 => parse_elf(image, physical_address, file_offset),
                1 => parse_pe(image, physical_address, file_offset),
                2 => parse_pdf(
                    image,
                    physical_address,
                    file_offset,
                    &bytes[matched.start()..],
                ),
                3 => parse_zip(
                    image,
                    physical_address,
                    file_offset,
                    &bytes[matched.start()..],
                ),
                4 => parse_sqlite(image, physical_address, file_offset),
                5 => parse_gzip(
                    image,
                    physical_address,
                    file_offset,
                    &bytes[matched.start()..],
                ),
                _ => None,
            };
            let Some(candidate) = candidate else {
                continue;
            };
            if artifacts.iter().any(|existing: &FileArtifact| {
                existing.file_offset == candidate.file_offset && existing.format == candidate.format
            }) {
                continue;
            }
            if artifacts.len() == max_results {
                truncated = true;
                return Ok(false);
            }
            artifacts.push(candidate);
        }
        Ok(true)
    })?;
    artifacts.sort_unstable_by_key(|artifact| (artifact.file_offset, artifact.format));
    Ok(FileArtifactResult {
        extractor: "file_artifacts",
        status: if truncated {
            "incomplete"
        } else if artifacts.is_empty() {
            "not_found_after_completed_checks"
        } else {
            "found"
        },
        artifacts,
        result_limit: max_results,
        truncated,
        completed_checks: vec![
            "mapped-memory scan for ELF, PE, PDF, ZIP, and GZIP signatures".into(),
            "SQLite database headers with bounded page-size and page-count validation".into(),
            "format-specific bounds and structure validation for each candidate".into(),
        ],
        limitations: vec![
            "The scanner identifies structurally plausible ELF, PE, PDF, ZIP-member, GZIP-member, and SQLite candidates; it does not reconstruct fragmented files.",
            "PE SizeOfImage is a declared in-memory image size; on-disk reconstruction is possible only when the loaded headers and section data remain mapped.",
            "SQLite recovery validates the 100-byte database header and declared page extent, not every B-tree page; export succeeds only when the declared database span is mapped contiguously.",
            "ZIP local entries are bounded to 64 MiB compressed and 64 MiB uncompressed; archive directory membership and data-descriptor entries are not checked.",
            "GZIP members are bounded to 64 MiB compressed and 64 MiB uncompressed; concatenated members are reported and exported one member at a time.",
            "Candidate signatures can occur in unrelated data; use offsets and validation details as evidence, not proof of file ownership or execution.",
        ],
    })
}

/// Export a selected candidate without overwriting an existing file.
/// ZIP candidates export validated member contents and PE candidates are
/// reconstructed into a section-based file layout from their loaded image.
pub fn export_file_artifact(
    image: &MemoryImage,
    artifact: &FileArtifact,
    destination: impl AsRef<Path>,
) -> Result<ExportedFileArtifact> {
    let physical_address = physical_address_for_file_offset(image, artifact.file_offset)
        .context("artifact file offset is not in a mapped memory region")?;
    if physical_address != artifact.physical_address {
        bail!("artifact physical address does not match its source file offset");
    }
    let validated = validate_file_artifact_at(image, artifact.file_offset, physical_address)
        .context("candidate no longer passes format validation")?;
    if validated.format != artifact.format
        || validated.declared_size_bytes != artifact.declared_size_bytes
    {
        bail!("candidate metadata does not match the validated memory bytes");
    }

    let (contents, extraction_kind) = if artifact.format == "ZIP member" {
        let (_, contents) =
            parse_zip_with_contents(image, physical_address, artifact.file_offset, &[])
                .context("ZIP member could not be extracted")?;
        (contents, "decompressed_zip_member_contents")
    } else if artifact.format == "GZIP member" {
        let (_, contents) =
            parse_gzip_with_contents(image, physical_address, artifact.file_offset, &[])
                .context("GZIP member could not be extracted")?;
        (contents, "decompressed_gzip_member_contents")
    } else if artifact.format.starts_with("PE") {
        let image_size = artifact
            .declared_size_bytes
            .context("PE candidate has no bounded SizeOfImage")?;
        (
            reconstruct_loaded_pe(image, physical_address, image_size)?,
            "reconstructed_pe_file_from_loaded_image",
        )
    } else {
        let size = usize::try_from(
            artifact
                .declared_size_bytes
                .context("candidate has no bounded export size")?,
        )
        .context("candidate export size is too large")?;
        if size == 0 || size > MAX_DECLARED_SIZE as usize {
            bail!("candidate export size is outside the supported bounds");
        }
        (
            image.read_page_frame_range(physical_address, size)?,
            "contiguous_candidate_bytes",
        )
    };

    let destination = destination.as_ref();
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)
        .with_context(|| {
            format!(
                "cannot create output file without overwriting: {}",
                destination.display()
            )
        })?;
    if let Err(error) = output.write_all(&contents).and_then(|_| output.sync_all()) {
        drop(output);
        let _ = std::fs::remove_file(destination);
        return Err(error).with_context(|| format!("failed writing {}", destination.display()));
    }
    Ok(ExportedFileArtifact {
        output_path: destination.to_path_buf(),
        format: artifact.format,
        extraction_kind,
        source_file_offset: artifact.file_offset,
        bytes_written: contents.len() as u64,
        sha256: format!("{:x}", Sha256::digest(&contents)),
    })
}

fn reconstruct_loaded_pe(image: &MemoryImage, address: u64, image_size: u64) -> Result<Vec<u8>> {
    if image_size == 0 || image_size > MAX_DECLARED_SIZE {
        bail!("PE SizeOfImage is outside the supported reconstruction bounds");
    }
    let image_size = usize::try_from(image_size).context("PE SizeOfImage is too large")?;
    if contiguous_bytes(image, address).unwrap_or(0) < image_size {
        bail!("the complete PE SizeOfImage is not mapped contiguously");
    }
    let dos = read_physical(image, address, 64).context("PE DOS header is unavailable")?;
    let pe_offset = u32_at(&dos, 0x3c).context("PE offset is unavailable")? as usize;
    let signature_address = address
        .checked_add(pe_offset as u64)
        .context("PE signature address overflow")?;
    let coff =
        read_physical(image, signature_address, 24).context("PE COFF header is unavailable")?;
    if coff.get(..4) != Some(b"PE\0\0") {
        bail!("PE signature is invalid during reconstruction");
    }
    let section_count = u16_at(&coff, 6).context("PE section count is unavailable")? as usize;
    let optional_size =
        u16_at(&coff, 20).context("PE optional header size is unavailable")? as usize;
    let optional_address = signature_address
        .checked_add(24)
        .context("PE optional header address overflow")?;
    let optional = read_physical(image, optional_address, optional_size)
        .context("PE optional header is unavailable")?;
    let magic = u16_at(&optional, 0).context("PE optional header magic is unavailable")?;
    let (file_alignment_offset, data_directory_offset) = match magic {
        0x10b => (36, 96),
        0x20b => (36, 112),
        _ => bail!("PE optional header magic is unsupported"),
    };
    let file_alignment = u32_at(&optional, file_alignment_offset)
        .context("PE FileAlignment is unavailable")? as usize;
    let section_alignment =
        u32_at(&optional, 32).context("PE SectionAlignment is unavailable")? as usize;
    if !(512..=65536).contains(&file_alignment) || !file_alignment.is_power_of_two() {
        bail!("PE FileAlignment is outside supported reconstruction bounds");
    }
    if section_alignment == 0
        || !section_alignment.is_power_of_two()
        || section_alignment < 4096 && section_alignment != file_alignment
    {
        bail!("PE SectionAlignment is invalid for reconstruction");
    }
    let headers_size = u32_at(&optional, 60).context("PE SizeOfHeaders is unavailable")? as usize;
    let section_table_address = optional_address
        .checked_add(optional_size as u64)
        .context("PE section table address overflow")?;
    let table_size = section_count
        .checked_mul(40)
        .context("PE section table size overflow")?;
    let table = read_physical(image, section_table_address, table_size)
        .context("PE section table is unavailable")?;
    let minimum_headers = pe_offset
        .checked_add(24)
        .and_then(|size| size.checked_add(optional_size))
        .and_then(|size| size.checked_add(table_size))
        .context("PE header size overflow")?;
    if headers_size < minimum_headers
        || headers_size > image_size
        || headers_size > 1024 * 1024
        || !headers_size.is_multiple_of(file_alignment)
    {
        bail!("PE SizeOfHeaders is invalid for reconstruction");
    }

    let mut sections = Vec::with_capacity(section_count);
    let mut output_size = headers_size;
    for section in 0..section_count {
        let offset = section * 40;
        let entry = table
            .get(offset..offset + 40)
            .context("PE section entry is truncated")?;
        let virtual_address = u32_at(entry, 12).context("PE section RVA is unavailable")? as usize;
        let raw_size = u32_at(entry, 16).context("PE section raw size is unavailable")? as usize;
        let raw_offset =
            u32_at(entry, 20).context("PE section raw offset is unavailable")? as usize;
        if raw_size == 0 {
            continue;
        }
        let memory_end = virtual_address
            .checked_add(raw_size)
            .context("PE section memory range overflow")?;
        let file_end = raw_offset
            .checked_add(raw_size)
            .context("PE section file range overflow")?;
        if raw_offset < headers_size
            || !raw_offset.is_multiple_of(file_alignment)
            || !raw_size.is_multiple_of(file_alignment)
            || virtual_address < headers_size
            || !virtual_address.is_multiple_of(section_alignment)
            || memory_end > image_size
            || file_end as u64 > MAX_DECLARED_SIZE
        {
            bail!("PE section bounds are invalid for reconstruction");
        }
        output_size = output_size.max(file_end);
        sections.push((virtual_address, raw_offset, raw_size));
    }
    sections.sort_unstable_by_key(|section| section.1);
    if sections.windows(2).any(|pair| {
        pair[0]
            .1
            .checked_add(pair[0].2)
            .is_none_or(|end| end > pair[1].1)
    }) {
        bail!("PE sections overlap in the reconstructed file layout");
    }
    sections.sort_unstable_by_key(|section| section.0);
    if sections.windows(2).any(|pair| {
        pair[0]
            .0
            .checked_add(pair[0].2)
            .is_none_or(|end| end > pair[1].0)
    }) {
        bail!("PE sections overlap in the loaded image layout");
    }
    if output_size > MAX_DECLARED_SIZE as usize {
        bail!("reconstructed PE exceeds the output size limit");
    }
    let source_headers =
        read_physical(image, address, headers_size).context("PE headers are unavailable")?;
    let mut output = vec![0; output_size];
    output[..headers_size].copy_from_slice(&source_headers);
    for (virtual_address, raw_offset, raw_size) in sections {
        let source_address = address
            .checked_add(virtual_address as u64)
            .context("PE section source address overflow")?;
        let section = read_physical(image, source_address, raw_size)
            .context("PE section bytes are unavailable")?;
        output[raw_offset..raw_offset + raw_size].copy_from_slice(&section);
    }

    // The certificate table is addressed by file offset and is not mapped into
    // the loaded image, so clear its directory entry in the reconstructed file.
    let certificate_directory = pe_offset
        .checked_add(24)
        .and_then(|offset| offset.checked_add(data_directory_offset))
        .and_then(|offset| offset.checked_add(4 * 8));
    if optional_size >= data_directory_offset + 5 * 8
        && let Some(offset) = certificate_directory
        && offset.checked_add(8).is_some_and(|end| end <= output.len())
    {
        output[offset..offset + 8].fill(0);
    }
    Ok(output)
}

fn physical_address_for_file_offset(image: &MemoryImage, file_offset: u64) -> Option<u64> {
    image.memory_regions().iter().find_map(|region| {
        let end = region.file_offset.checked_add(region.length)?;
        (file_offset >= region.file_offset && file_offset < end).then(|| {
            region
                .physical_start
                .checked_add(file_offset - region.file_offset)
        })?
    })
}

fn validate_file_artifact_at(
    image: &MemoryImage,
    file_offset: u64,
    physical_address: u64,
) -> Option<FileArtifact> {
    let signature = read_physical(image, physical_address, 16)?;
    if signature.get(..16)? == b"SQLite format 3\0" {
        parse_sqlite(image, physical_address, file_offset)
    } else if signature.get(..4)? == b"\x7fELF" {
        parse_elf(image, physical_address, file_offset)
    } else if signature.get(..2)? == b"MZ" {
        parse_pe(image, physical_address, file_offset)
    } else if signature.get(..3)? == b"%PD" {
        let available = contiguous_bytes(image, physical_address)?.min(MAX_PDF_SCAN);
        let bytes = read_physical(image, physical_address, available)?;
        parse_pdf(image, physical_address, file_offset, &bytes)
    } else if signature.get(..4)? == b"PK\x03\x04" {
        parse_zip(image, physical_address, file_offset, &[])
    } else if signature.get(..3)? == b"\x1f\x8b\x08" {
        parse_gzip(image, physical_address, file_offset, &[])
    } else {
        None
    }
}

fn parse_sqlite(image: &MemoryImage, address: u64, file_offset: u64) -> Option<FileArtifact> {
    let header = read_physical(image, address, 100)?;
    if header.get(..16)? != b"SQLite format 3\0" {
        return None;
    }
    let raw_page_size = u16::from_be_bytes(header.get(16..18)?.try_into().ok()?);
    let page_size = if raw_page_size == 1 {
        65_536u64
    } else {
        u64::from(raw_page_size)
    };
    let reserved_bytes = u64::from(*header.get(20)?);
    let page_count = u64::from(u32::from_be_bytes(header.get(28..32)?.try_into().ok()?));
    if !(512..=65_536).contains(&page_size)
        || !page_size.is_power_of_two()
        || reserved_bytes > page_size.saturating_sub(480)
        || header.get(21..24)? != [64, 32, 32]
        || !matches!(header[18], 1 | 2)
        || !matches!(header[19], 1 | 2)
        || page_count == 0
    {
        return None;
    }
    let database_size = page_size.checked_mul(page_count)?;
    if database_size > MAX_DECLARED_SIZE {
        return None;
    }
    Some(FileArtifact {
        format: "SQLite3 database",
        file_offset,
        physical_address: address,
        declared_size_bytes: Some(database_size),
        size_kind: "SQLite page size multiplied by the header-declared page count",
        filename: None,
        validation: "SQLite format, page size, encoding fractions, and declared page count validated",
    })
}

fn gzip_header(bytes: &[u8]) -> Option<(usize, Option<String>)> {
    if bytes.get(..3)? != b"\x1f\x8b\x08" {
        return None;
    }
    let flags = *bytes.get(3)?;
    if flags & 0xe0 != 0 {
        return None;
    }
    let mut cursor = 10usize;
    let mut filename = None;
    if flags & 0x04 != 0 {
        let extra_length = usize::from(u16::from_le_bytes(
            bytes.get(cursor..cursor.checked_add(2)?)?.try_into().ok()?,
        ));
        cursor = cursor.checked_add(2)?.checked_add(extra_length)?;
        bytes.get(..cursor)?;
    }
    if flags & 0x08 != 0 {
        let remainder = bytes.get(cursor..)?;
        let end = remainder.iter().position(|byte| *byte == 0)?;
        filename = Some(String::from_utf8_lossy(&remainder[..end]).into_owned());
        cursor = cursor.checked_add(end + 1)?;
    }
    if flags & 0x10 != 0 {
        let remainder = bytes.get(cursor..)?;
        let end = remainder.iter().position(|byte| *byte == 0)?;
        cursor = cursor.checked_add(end + 1)?;
    }
    if flags & 0x02 != 0 {
        let expected =
            u16::from_le_bytes(bytes.get(cursor..cursor.checked_add(2)?)?.try_into().ok()?);
        if crc32fast::hash(bytes.get(..cursor)?) as u16 != expected {
            return None;
        }
        cursor = cursor.checked_add(2)?;
    }
    Some((cursor, filename))
}

fn parse_gzip(
    image: &MemoryImage,
    address: u64,
    file_offset: u64,
    chunk_bytes: &[u8],
) -> Option<FileArtifact> {
    parse_gzip_with_contents(image, address, file_offset, chunk_bytes).map(|(artifact, _)| artifact)
}

fn parse_gzip_with_contents(
    image: &MemoryImage,
    address: u64,
    file_offset: u64,
    chunk_bytes: &[u8],
) -> Option<(FileArtifact, Vec<u8>)> {
    let available = contiguous_bytes(image, address)?.min(MAX_GZIP_SCAN);
    if available < 18 {
        return None;
    }
    let header_probe_len = available.min(MAX_GZIP_HEADER);
    let header_storage;
    let header_probe = if chunk_bytes.len() >= header_probe_len {
        &chunk_bytes[..header_probe_len]
    } else {
        header_storage = read_physical(image, address, header_probe_len)?;
        &header_storage
    };
    let (header_size, filename) = gzip_header(header_probe)?;
    if header_size.checked_add(8)? > available {
        return None;
    }

    let compressed_storage;
    let compressed = if chunk_bytes.len() >= available {
        &chunk_bytes[..available]
    } else {
        compressed_storage = read_physical(image, address, available)?;
        &compressed_storage
    };
    let mut decoder = GzDecoder::new(Cursor::new(compressed));
    let mut contents = Vec::new();
    (&mut decoder)
        .take(MAX_GZIP_MEMBER_READ as u64 + 1)
        .read_to_end(&mut contents)
        .ok()?;
    if contents.len() > MAX_GZIP_MEMBER_READ {
        return None;
    }
    let consumed = usize::try_from(decoder.into_inner().position()).ok()?;
    if consumed < header_size.checked_add(8)? || consumed > compressed.len() {
        return None;
    }
    let trailer = compressed.get(consumed.checked_sub(8)?..consumed)?;
    let expected_crc = u32::from_le_bytes(trailer.get(..4)?.try_into().ok()?);
    let expected_size = u32::from_le_bytes(trailer.get(4..8)?.try_into().ok()?);
    if crc32fast::hash(&contents) != expected_crc || contents.len() as u32 != expected_size {
        return None;
    }
    Some((
        FileArtifact {
            format: "GZIP member",
            file_offset,
            physical_address: address,
            declared_size_bytes: Some(contents.len() as u64),
            size_kind: "decompressed bytes in one GZIP member",
            filename,
            validation: "GZIP DEFLATE payload, CRC32, and uncompressed size validated",
        },
        contents,
    ))
}

fn pe_signature_rejected(bytes: &[u8], offset: usize) -> bool {
    let Some(dos_end) = offset.checked_add(64) else {
        return true;
    };
    let Some(dos) = bytes.get(offset..dos_end) else {
        // The candidate is close to a chunk boundary; let the full parser read
        // it through the image's physical range mapper.
        return false;
    };
    let Some(pe_offset) = u32_at(dos, 0x3c).map(|value| value as usize) else {
        return true;
    };
    if !(64..=1024 * 1024).contains(&pe_offset) {
        return true;
    }
    let Some(signature_start) = offset.checked_add(pe_offset) else {
        return true;
    };
    let Some(signature_end) = signature_start.checked_add(4) else {
        return true;
    };
    bytes
        .get(signature_start..signature_end)
        .is_some_and(|signature| signature != b"PE\0\0")
}

fn parse_elf(image: &MemoryImage, address: u64, file_offset: u64) -> Option<FileArtifact> {
    let header = read_physical(image, address, 64)?;
    if header.get(0..4)? != b"\x7fELF" || header[5] != 1 || header[6] != 1 {
        return None;
    }
    let class = header[4];
    let (elf_type, machine, version, header_size, program_offset, entry_size, count) = match class {
        1 => (
            u16_at(&header, 16)?,
            u16_at(&header, 18)?,
            u32_at(&header, 20)?,
            u16_at(&header, 40)? as u64,
            u32_at(&header, 28)? as u64,
            u16_at(&header, 42)? as u64,
            u16_at(&header, 44)? as u64,
        ),
        2 => (
            u16_at(&header, 16)?,
            u16_at(&header, 18)?,
            u32_at(&header, 20)?,
            u16_at(&header, 52)? as u64,
            u64_at(&header, 32)?,
            u16_at(&header, 54)? as u64,
            u16_at(&header, 56)? as u64,
        ),
        _ => return None,
    };
    let minimum_entry_size = if class == 1 { 32 } else { 56 };
    let expected_header_size = if class == 1 { 52 } else { 64 };
    if !matches!(elf_type, 2..=4)
        || version != 1
        || header_size < expected_header_size
        || program_offset < header_size
        || !matches!(machine, 3 | 40 | 62 | 183)
        || !(1..=128).contains(&count)
        || entry_size < minimum_entry_size
        || program_offset > MAX_DECLARED_SIZE
    {
        return None;
    }
    let table_bytes = entry_size.checked_mul(count)?;
    let table_address = address.checked_add(program_offset)?;
    let table_size = usize::try_from(table_bytes).ok()?;
    let table = read_physical(image, table_address, table_size)?;
    let mut extent = 0u64;
    let mut load_segments = 0;
    for index in 0..count as usize {
        let offset = index.checked_mul(entry_size as usize)?;
        let entry = table.get(offset..offset.checked_add(entry_size as usize)?)?;
        if u32_at(entry, 0)? != 1 {
            continue;
        }
        let (segment_offset, file_size) = if class == 1 {
            (u32_at(entry, 4)? as u64, u32_at(entry, 16)? as u64)
        } else {
            (u64_at(entry, 8)?, u64_at(entry, 32)?)
        };
        if file_size == 0 {
            continue;
        }
        let end = segment_offset.checked_add(file_size)?;
        if end > MAX_DECLARED_SIZE {
            return None;
        }
        extent = extent.max(end);
        load_segments += 1;
    }
    if load_segments == 0 || extent < 64 {
        return None;
    }
    Some(FileArtifact {
        format: if class == 1 { "ELF32" } else { "ELF64" },
        file_offset,
        physical_address: address,
        declared_size_bytes: Some(extent),
        size_kind: "maximum PT_LOAD file extent",
        filename: None,
        validation: "ELF header and program headers validated",
    })
}

fn parse_pe(image: &MemoryImage, address: u64, file_offset: u64) -> Option<FileArtifact> {
    let dos = read_physical(image, address, 64)?;
    let pe_offset = u32_at(&dos, 0x3c)? as u64;
    if !(64..=1024 * 1024).contains(&pe_offset) {
        return None;
    }
    let signature_address = address.checked_add(pe_offset)?;
    let coff = read_physical(image, signature_address, 24)?;
    if coff.get(0..4)? != b"PE\0\0" {
        return None;
    }
    let machine = u16_at(&coff, 4)?;
    let section_count = u16_at(&coff, 6)?;
    let optional_size = u16_at(&coff, 20)? as usize;
    if !matches!(machine, 0x014c | 0x8664 | 0xaa64)
        || !(1..=96).contains(&section_count)
        || !(64..=4096).contains(&optional_size)
    {
        return None;
    }
    let optional_address = signature_address.checked_add(24)?;
    let optional = read_physical(image, optional_address, optional_size)?;
    let magic = u16_at(&optional, 0)?;
    if !matches!(magic, 0x10b | 0x20b)
        || (machine == 0x014c && magic != 0x10b)
        || (matches!(machine, 0x8664 | 0xaa64) && magic != 0x20b)
    {
        return None;
    }
    let image_size = u32_at(&optional, 56)? as u64;
    let headers_size = u32_at(&optional, 60)? as u64;
    let minimum_headers = pe_offset
        .checked_add(24)?
        .checked_add(optional_size as u64)?
        .checked_add(section_count as u64 * 40)?;
    if image_size < headers_size
        || image_size > MAX_DECLARED_SIZE
        || headers_size < minimum_headers
        || headers_size > 1024 * 1024
    {
        return None;
    }
    // Require the full declared header area to map contiguously; the fixed
    // headers above were read and validated individually.
    if contiguous_bytes(image, address)? < headers_size as usize {
        return None;
    }
    Some(FileArtifact {
        format: match machine {
            0x014c => "PE32",
            0x8664 => "PE32+",
            _ => "PE32+ ARM64",
        },
        file_offset,
        physical_address: address,
        declared_size_bytes: Some(image_size),
        size_kind: "PE SizeOfImage (virtual image size)",
        filename: None,
        validation: "DOS, PE, COFF, and optional headers validated",
    })
}

fn parse_pdf(
    image: &MemoryImage,
    address: u64,
    file_offset: u64,
    chunk_bytes: &[u8],
) -> Option<FileArtifact> {
    let available = contiguous_bytes(image, address)?.min(MAX_PDF_SCAN);
    if available < 32 {
        return None;
    }
    let header_fallback;
    let header = if let Some(header) = chunk_bytes.get(0..8) {
        header
    } else {
        header_fallback = read_physical(image, address, 8)?;
        &header_fallback
    };
    if &header[..5] != b"%PDF-" {
        return None;
    }
    let first_len = chunk_bytes.len().min(available);
    let first = &chunk_bytes[..first_len];
    if !header[5].is_ascii_digit() || header[6] != b'.' || !header[7].is_ascii_digit() {
        return None;
    }
    let eof = first
        .get(8..)
        .and_then(|bytes| memmem::find(bytes, b"%%EOF"))
        .map(|position| position + 13);
    let (eof, validation_bytes) = if let Some(eof) = eof {
        (eof, first)
    } else if first_len < available {
        let extended = read_physical(image, address, available)?;
        let eof = memmem::find(&extended[8..], b"%%EOF")?.checked_add(13)?;
        // The vector must remain alive until the EOF and xref checks complete.
        memmem::rfind(&extended[..eof], b"startxref")?;
        return Some(FileArtifact {
            format: "PDF",
            file_offset,
            physical_address: address,
            declared_size_bytes: Some(eof as u64),
            size_kind: "bytes through first %%EOF marker after the PDF header",
            filename: None,
            validation: "PDF version, startxref, and EOF markers validated",
        });
    } else {
        return None;
    };
    memmem::rfind(&validation_bytes[..eof], b"startxref")?;
    Some(FileArtifact {
        format: "PDF",
        file_offset,
        physical_address: address,
        declared_size_bytes: Some(eof as u64),
        size_kind: "bytes through first %%EOF marker after the PDF header",
        filename: None,
        validation: "PDF version, startxref, and EOF markers validated",
    })
}

fn parse_zip(
    image: &MemoryImage,
    address: u64,
    file_offset: u64,
    chunk_bytes: &[u8],
) -> Option<FileArtifact> {
    parse_zip_with_contents(image, address, file_offset, chunk_bytes).map(|(artifact, _)| artifact)
}

fn parse_zip_with_contents(
    image: &MemoryImage,
    address: u64,
    file_offset: u64,
    chunk_bytes: &[u8],
) -> Option<(FileArtifact, Vec<u8>)> {
    let local = read_physical(image, address, 30)?;
    let flags = u16_at(&local, 6)?;
    let method = u16_at(&local, 8)?;
    let compressed_size = u32_at(&local, 18)? as u64;
    let uncompressed_size = u32_at(&local, 22)? as u64;
    let name_length = u16_at(&local, 26)? as usize;
    let extra_length = u16_at(&local, 28)? as usize;
    if flags & 0x0049 != 0
        || !matches!(method, 0 | 8)
        || compressed_size > MAX_ZIP_SCAN as u64
        || uncompressed_size > MAX_ZIP_MEMBER_READ as u64
        || name_length == 0
        || name_length > 4096
    {
        return None;
    }
    let name_address = address.checked_add(30)?;
    let local_name = read_physical(image, name_address, name_length)?;
    if !local_name
        .iter()
        .all(|byte| byte.is_ascii_graphic() || *byte == b' ')
        || method == 0 && compressed_size != uncompressed_size
    {
        return None;
    }
    let payload_offset = 30usize
        .checked_add(name_length)?
        .checked_add(extra_length)?;
    let span_size = payload_offset.checked_add(usize::try_from(compressed_size).ok()?)?;
    if span_size > MAX_ZIP_SCAN {
        return None;
    }
    if contiguous_bytes(image, address)? < span_size {
        return None;
    }
    let span_storage;
    let span = if let Some(span) = chunk_bytes.get(..span_size) {
        span
    } else {
        span_storage = read_physical(image, address, span_size)?;
        &span_storage
    };
    let expected_crc = u32_at(&local, 14)?;
    let compressed = span.get(payload_offset..span_size)?;
    let contents = match method {
        0 => compressed.to_vec(),
        8 => {
            let decoder = DeflateDecoder::new(Cursor::new(compressed));
            let mut contents = Vec::with_capacity(uncompressed_size as usize);
            decoder
                .take(MAX_ZIP_MEMBER_READ as u64 + 1)
                .read_to_end(&mut contents)
                .ok()?;
            contents
        }
        _ => return None,
    };
    if contents.len() as u64 != uncompressed_size || crc32fast::hash(&contents) != expected_crc {
        return None;
    }
    let filename = String::from_utf8_lossy(&local_name).into_owned();
    let artifact = FileArtifact {
        format: "ZIP member",
        file_offset,
        physical_address: address,
        declared_size_bytes: Some(span_size as u64),
        size_kind: "local header, name, extra data, and compressed payload span",
        filename: Some(filename),
        validation: "ZIP local member decompression, uncompressed size, and CRC validated",
    };
    Some((artifact, contents))
}

fn read_physical(image: &MemoryImage, address: u64, length: usize) -> Option<Vec<u8>> {
    image.read_page_frame_range(address, length).ok()
}

fn contiguous_bytes(image: &MemoryImage, address: u64) -> Option<usize> {
    image.memory_regions().iter().find_map(|region| {
        let end = region.physical_start.checked_add(region.length)?;
        (address >= region.physical_start && address < end)
            .then(|| usize::try_from(end - address).ok())?
    })
}

fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn u64_at(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    fn image_with_bytes(name: &str, bytes: &[u8]) -> (tempfile::TempDir, MemoryImage) {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(name);
        std::fs::write(&path, bytes).unwrap();
        (directory, MemoryImage::open(path).unwrap())
    }

    #[test]
    fn detects_valid_elf64_program_headers_and_rejects_bad_machine() {
        let mut bytes = vec![0; 6 + 128];
        let elf = &mut bytes[6..];
        elf[..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2;
        elf[5] = 1;
        elf[6] = 1;
        elf[16..18].copy_from_slice(&2u16.to_le_bytes());
        elf[18..20].copy_from_slice(&62u16.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        elf[52..54].copy_from_slice(&64u16.to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[56..58].copy_from_slice(&1u16.to_le_bytes());
        elf[64..68].copy_from_slice(&1u32.to_le_bytes());
        elf[72..80].copy_from_slice(&0u64.to_le_bytes());
        elf[96..104].copy_from_slice(&128u64.to_le_bytes());
        let (_directory, image) = image_with_bytes("elf.bin", &bytes);
        let result = scan_file_artifacts(&image, 10).unwrap();
        assert_eq!(result.artifacts.len(), 1);
        assert_eq!(result.artifacts[0].format, "ELF64");
        assert_eq!(result.artifacts[0].declared_size_bytes, Some(128));
        assert_eq!(result.artifacts[0].file_offset, 6);
    }

    #[test]
    fn detects_pe32_plus_and_checks_headers_are_mapped() {
        let mut bytes = vec![0; 6 + 0x3000];
        let pe = &mut bytes[6..];
        pe[..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        pe[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
        let optional = 0x80 + 24;
        pe[optional..optional + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        pe[optional + 32..optional + 36].copy_from_slice(&0x1000u32.to_le_bytes());
        pe[optional + 36..optional + 40].copy_from_slice(&0x200u32.to_le_bytes());
        pe[optional + 56..optional + 60].copy_from_slice(&0x3000u32.to_le_bytes());
        pe[optional + 60..optional + 64].copy_from_slice(&0x200u32.to_le_bytes());
        let section = optional + 0xf0;
        pe[section..section + 8].copy_from_slice(b".text\0\0\0");
        pe[section + 8..section + 12].copy_from_slice(&0x1000u32.to_le_bytes());
        pe[section + 12..section + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        pe[section + 16..section + 20].copy_from_slice(&0x200u32.to_le_bytes());
        pe[section + 20..section + 24].copy_from_slice(&0x200u32.to_le_bytes());
        pe[0x1000..0x1200].fill(0x5a);
        let (_directory, image) = image_with_bytes("pe.bin", &bytes);
        let result = scan_file_artifacts(&image, 10).unwrap();
        assert_eq!(result.artifacts.len(), 1);
        assert_eq!(result.artifacts[0].format, "PE32+");
        assert_eq!(result.artifacts[0].file_offset, 6);
        assert_eq!(result.artifacts[0].declared_size_bytes, Some(0x3000));
        let output = _directory.path().join("recovered.exe");
        let exported = export_file_artifact(&image, &result.artifacts[0], &output).unwrap();
        let recovered = std::fs::read(output).unwrap();
        assert_eq!(
            exported.extraction_kind,
            "reconstructed_pe_file_from_loaded_image"
        );
        assert_eq!(recovered.len(), 0x400);
        assert!(recovered[0x200..0x400].iter().all(|byte| *byte == 0x5a));

        let mut overlapping = bytes;
        let pe = &mut overlapping[6..];
        pe[0x86..0x88].copy_from_slice(&2u16.to_le_bytes());
        let first_section = pe[section..section + 40].to_vec();
        pe[section + 40..section + 80].copy_from_slice(&first_section);
        pe[section + 40 + 12..section + 40 + 16].copy_from_slice(&0x2000u32.to_le_bytes());
        let (_directory, overlapping_image) = image_with_bytes("overlapping-pe.bin", &overlapping);
        let candidate = scan_file_artifacts(&overlapping_image, 10).unwrap();
        assert!(
            export_file_artifact(
                &overlapping_image,
                &candidate.artifacts[0],
                _directory.path().join("overlapping.exe")
            )
            .is_err()
        );
    }

    #[test]
    fn validates_pdf_markers_and_reports_eof_span() {
        let bytes = b"prefix%PDF-1.7\n1 0 obj\n<<>>\nendobj\nstartxref\n0\n%%EOF\ntrailing";
        let (_directory, image) = image_with_bytes("pdf.bin", bytes);
        let result = scan_file_artifacts(&image, 10).unwrap();
        assert_eq!(result.artifacts.len(), 1);
        assert_eq!(result.artifacts[0].format, "PDF");
        assert_eq!(result.artifacts[0].file_offset, 6);
        let output = _directory.path().join("exported.pdf");
        let extracted = export_file_artifact(&image, &result.artifacts[0], &output).unwrap();
        let expected_size = result.artifacts[0].declared_size_bytes.unwrap() as usize;
        assert_eq!(extracted.bytes_written as usize, expected_size);
        assert_eq!(std::fs::read(&output).unwrap(), bytes[6..6 + expected_size]);
        assert!(export_file_artifact(&image, &result.artifacts[0], &output).is_err());
    }

    #[test]
    fn recovers_and_exports_a_bounded_sqlite_database_from_mapped_memory() {
        let mut bytes = vec![0x5a; 1024];
        bytes[..16].copy_from_slice(b"SQLite format 3\0");
        bytes[16..18].copy_from_slice(&512u16.to_be_bytes());
        bytes[18] = 1;
        bytes[19] = 1;
        bytes[20] = 0;
        bytes[21..24].copy_from_slice(&[64, 32, 32]);
        bytes[24..28].copy_from_slice(&7u32.to_be_bytes());
        bytes[28..32].copy_from_slice(&2u32.to_be_bytes());
        let (_directory, image) = image_with_bytes("sqlite.db", &bytes);

        let result = scan_file_artifacts(&image, 10).unwrap();
        assert_eq!(result.artifacts.len(), 1);
        let artifact = &result.artifacts[0];
        assert_eq!(artifact.format, "SQLite3 database");
        assert_eq!(artifact.declared_size_bytes, Some(1024));
        assert!(artifact.validation.contains("page count validated"));

        let output = _directory.path().join("recovered.db");
        let exported = export_file_artifact(&image, artifact, &output).unwrap();
        assert_eq!(exported.extraction_kind, "contiguous_candidate_bytes");
        assert_eq!(exported.bytes_written, 1024);
        assert_eq!(std::fs::read(output).unwrap(), bytes);
    }

    #[test]
    fn rejects_malformed_or_oversized_sqlite_headers() {
        let mut bytes = vec![0; 512];
        bytes[..16].copy_from_slice(b"SQLite format 3\0");
        bytes[16..18].copy_from_slice(&513u16.to_be_bytes());
        bytes[18] = 1;
        bytes[19] = 1;
        bytes[21..24].copy_from_slice(&[64, 32, 32]);
        bytes[28..32].copy_from_slice(&1u32.to_be_bytes());
        let (_directory, invalid_page_size) = image_with_bytes("bad-page-size.db", &bytes);
        assert!(
            scan_file_artifacts(&invalid_page_size, 10)
                .unwrap()
                .artifacts
                .is_empty()
        );

        bytes[16..18].copy_from_slice(&512u16.to_be_bytes());
        bytes[21..24].copy_from_slice(&[64, 31, 32]);
        let (_directory, invalid_fraction) = image_with_bytes("bad-fraction.db", &bytes);
        assert!(
            scan_file_artifacts(&invalid_fraction, 10)
                .unwrap()
                .artifacts
                .is_empty()
        );

        bytes[21..24].copy_from_slice(&[64, 32, 32]);
        bytes[28..32].copy_from_slice(&u32::MAX.to_be_bytes());
        let (_directory, oversized) = image_with_bytes("oversized.db", &bytes);
        assert!(
            scan_file_artifacts(&oversized, 10)
                .unwrap()
                .artifacts
                .is_empty()
        );
    }

    #[test]
    fn validates_and_exports_a_bounded_gzip_member() {
        let contents = b"recovered script contents from a standalone gzip stream";
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(contents).unwrap();
        let compressed = encoder.finish().unwrap();
        let mut bytes = b"prefix".to_vec();
        bytes.extend_from_slice(&compressed);
        bytes.extend_from_slice(b" unrelated memory after the gzip member");
        let (_directory, image) = image_with_bytes("gzip.bin", &bytes);

        let result = scan_file_artifacts(&image, 10).unwrap();
        assert_eq!(result.artifacts.len(), 1);
        let artifact = &result.artifacts[0];
        assert_eq!(artifact.format, "GZIP member");
        assert_eq!(artifact.file_offset, 6);
        assert_eq!(artifact.declared_size_bytes, Some(contents.len() as u64));
        assert!(artifact.validation.contains("CRC32"));

        let output = _directory.path().join("recovered.txt");
        let exported = export_file_artifact(&image, artifact, &output).unwrap();
        assert_eq!(
            exported.extraction_kind,
            "decompressed_gzip_member_contents"
        );
        assert_eq!(std::fs::read(output).unwrap(), contents);

        let mut corrupt = bytes;
        let trailer_crc = 6 + compressed.len() - 8;
        corrupt[trailer_crc] ^= 1;
        let (_directory, corrupt_image) = image_with_bytes("bad-gzip.bin", &corrupt);
        assert!(
            scan_file_artifacts(&corrupt_image, 10)
                .unwrap()
                .artifacts
                .is_empty()
        );
    }

    #[test]
    fn validates_zip_directory_and_first_member_crc() {
        let mut archive = Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut archive);
            writer
                .start_file(
                    "note.txt",
                    SimpleFileOptions::default()
                        .compression_method(zip::CompressionMethod::Deflated),
                )
                .unwrap();
            writer.write_all(b"memory artifact").unwrap();
            writer.finish().unwrap();
        }
        let mut bytes = b"prefix".to_vec();
        bytes.extend_from_slice(archive.get_ref());
        bytes.extend_from_slice(b" unrelated memory after the archive");
        let (_directory, image) = image_with_bytes("zip.bin", &bytes);
        let result = scan_file_artifacts(&image, 10).unwrap();
        assert_eq!(result.artifacts.len(), 1);
        assert_eq!(result.artifacts[0].format, "ZIP member");
        assert_eq!(result.artifacts[0].filename.as_deref(), Some("note.txt"));
        assert_eq!(
            result.artifacts[0].validation,
            "ZIP local member decompression, uncompressed size, and CRC validated"
        );
        let output = _directory.path().join("note.txt");
        let extracted = export_file_artifact(&image, &result.artifacts[0], &output).unwrap();
        assert_eq!(
            extracted.extraction_kind,
            "decompressed_zip_member_contents"
        );
        assert_eq!(std::fs::read(output).unwrap(), b"memory artifact");

        bytes[6 + 14] ^= 1;
        let (_directory, corrupted_image) = image_with_bytes("bad-zip.bin", &bytes);
        assert!(
            scan_file_artifacts(&corrupted_image, 10)
                .unwrap()
                .artifacts
                .is_empty()
        );
    }

    #[test]
    fn scans_candidates_across_memory_chunk_boundaries() {
        let mut bytes = vec![b'x'; 64 * 1024 * 1024 - 4];
        bytes.extend_from_slice(
            b"%PDF-1.4\nstartxref\n0\n%%EOF\ntrailing bytes keep the span readable",
        );
        let (_directory, image) = image_with_bytes("boundary.pdf", &bytes);
        let result = scan_file_artifacts(&image, 10).unwrap();
        assert_eq!(result.artifacts.len(), 1);
        assert_eq!(
            result.artifacts[0].file_offset,
            (64 * 1024 * 1024 - 4) as u64
        );
    }
}
