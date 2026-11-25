use anyhow::{Context, Result, bail};
use serde::Serialize;

use crate::image::{ImageFormat, MemoryImage, MemoryRegion};

const PT_LOAD: u32 = 1;
const PT_NOTE: u32 = 4;
const NT_QEMUCORE: u32 = 1;
const NT_VBOXCORE: u32 = 0xb00;
const VBOX_MAGIC: u32 = 0xc01a_c0de;
const VBOX_FORMAT_VERSION: u32 = 0x0001_0000;
const MAX_PROGRAM_HEADERS: usize = 1_000_000;
const MAX_NOTES: usize = 100_000;

#[derive(Clone, Debug, Serialize)]
pub struct VmCoreRun {
    pub physical_start: u64,
    pub file_offset: u64,
    pub size: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct VmCoreInfoResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub core_type: &'static str,
    pub elf_class: Option<&'static str>,
    pub machine: Option<u16>,
    pub note_name: Option<String>,
    pub note_type: Option<u32>,
    pub format_magic: Option<u32>,
    pub format_version: Option<u32>,
    pub virtualbox_version: Option<String>,
    pub virtualbox_revision: Option<u32>,
    pub cpu_count: Option<u32>,
    pub runs: Vec<VmCoreRun>,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Inspect VirtualBox's VBCORE ELF note and memory runs.
pub fn scan_vbox_info(image: &MemoryImage) -> Result<VmCoreInfoResult> {
    scan_vmcore(image, false)
}

/// Inspect QEMU's CORE note and memory runs.
pub fn scan_qemu_info(image: &MemoryImage) -> Result<VmCoreInfoResult> {
    scan_vmcore(image, true)
}

fn scan_vmcore(image: &MemoryImage, qemu: bool) -> Result<VmCoreInfoResult> {
    let core_type = if qemu { "qemu" } else { "virtualbox" };
    let limitations = if qemu {
        vec![
            "QEMU note validation and PT_LOAD inventory are implemented for little-endian ELF32/ELF64 ET_CORE files; architecture-specific QEMU CPU-note details and image comparison remain pending.",
            "Only fully file-backed PT_LOAD segments are listed; Volatility-compatible guest profile discovery and virtual-memory analysis are separate steps.",
        ]
    } else {
        vec![
            "VirtualBox VBCORE descriptor validation and PT_LOAD inventory are implemented for little-endian ELF64 ET_CORE files; CPU-state notes and image comparison remain pending.",
            "Only fully file-backed PT_LOAD segments are listed; Volatility-compatible guest profile discovery and virtual-memory analysis are separate steps.",
        ]
    };
    if image.format() != ImageFormat::ElfCore {
        return Ok(empty_result(core_type, "not_found", None, limitations));
    }
    let bytes = image.bytes();
    let parsed = match parse_elf(bytes, !qemu) {
        Ok(parsed) => parsed,
        Err(error) => {
            let mut result = empty_result(core_type, "incomplete", None, limitations);
            result
                .diagnostics
                .push(format!("ELF inspection failed: {error:#}"));
            return Ok(result);
        }
    };
    let (note, note_errors) = parse_notes(bytes, &parsed, qemu);
    let mut diagnostics = note_errors;
    let mut status = if note.is_some() { "found" } else { "not_found" };
    let (format_magic, format_version, virtualbox_version, virtualbox_revision, cpu_count) =
        if !qemu {
            match note
                .as_ref()
                .and_then(|note| parse_vbox_descriptor(note).ok())
            {
                Some(descriptor) => (
                    Some(descriptor.magic),
                    Some(descriptor.format_version),
                    Some(format!(
                        "{}.{}.{}",
                        descriptor.version >> 24,
                        (descriptor.version >> 16) & 0xff,
                        descriptor.version & 0xffff
                    )),
                    Some(descriptor.revision),
                    Some(descriptor.cpus),
                ),
                None if note.is_some() => {
                    status = "incomplete";
                    diagnostics.push("VBCORE note has an invalid or unsupported descriptor".into());
                    (None, None, None, None, None)
                }
                None => (None, None, None, None, None),
            }
        } else {
            (None, None, None, None, None)
        };
    if parsed.runs.is_empty() {
        status = "incomplete";
        diagnostics.push("ELF core contains no fully file-backed PT_LOAD segments".into());
    }
    if note.is_none() && diagnostics.is_empty() {
        diagnostics.push(format!(
            "no {} core note was found",
            if qemu { "CORE" } else { "VBCORE" }
        ));
    }
    let run_rows = parsed
        .runs
        .iter()
        .map(|region| VmCoreRun {
            physical_start: region.physical_start,
            file_offset: region.file_offset,
            size: region.length,
        })
        .collect::<Vec<_>>();
    Ok(VmCoreInfoResult {
        extractor: if qemu { "qemuinfo" } else { "vboxinfo" },
        status,
        core_type,
        elf_class: Some(if parsed.is_64_bit { "ELF64" } else { "ELF32" }),
        machine: Some(parsed.machine),
        note_name: note.as_ref().map(|value| value.name.clone()),
        note_type: note.as_ref().map(|value| value.note_type),
        format_magic,
        format_version,
        virtualbox_version,
        virtualbox_revision,
        cpu_count,
        runs: run_rows,
        diagnostics,
        completed_checks: vec![
            "validated the ELF identification, ET_CORE type, and bounded program-header table"
                .into(),
            "validated the expected VirtualBox VBCORE or QEMU CORE note".into(),
            "listed fully file-backed PT_LOAD physical ranges after checking file bounds".into(),
        ],
        limitations,
    })
}

struct ElfCore {
    is_64_bit: bool,
    machine: u16,
    program_headers: Vec<ProgramHeader>,
    runs: Vec<MemoryRegion>,
}

#[derive(Clone, Copy)]
struct ProgramHeader {
    segment_type: u32,
    offset: u64,
    file_size: u64,
}

struct Note {
    name: String,
    note_type: u32,
    descriptor: Vec<u8>,
}

struct VBoxDescriptor {
    magic: u32,
    format_version: u32,
    version: u32,
    revision: u32,
    cpus: u32,
}

fn parse_elf(bytes: &[u8], require_64: bool) -> Result<ElfCore> {
    if bytes.len() < 16 || !bytes.starts_with(b"\x7fELF") {
        bail!("truncated or invalid ELF identification header");
    }
    if bytes[5] != 1 || bytes[6] != 1 {
        bail!("only little-endian ELF version 1 is supported");
    }
    let is_64_bit = match bytes[4] {
        1 => false,
        2 => true,
        class => bail!("unsupported ELF class {class}"),
    };
    if require_64 && !is_64_bit {
        bail!("VirtualBox core dumps require ELF64");
    }
    let header_size = if is_64_bit { 64 } else { 52 };
    if bytes.len() < header_size || read_u16(bytes, 16)? != 4 {
        bail!("ELF image is not a complete ET_CORE file");
    }
    let machine = read_u16(bytes, 18)?;
    let (program_offset, entry_size, entry_count, minimum_entry_size) = if is_64_bit {
        (
            read_u64(bytes, 32)?,
            read_u16(bytes, 54)? as usize,
            read_u16(bytes, 56)? as usize,
            56usize,
        )
    } else {
        (
            read_u32(bytes, 28)? as u64,
            read_u16(bytes, 42)? as usize,
            read_u16(bytes, 44)? as usize,
            32usize,
        )
    };
    if entry_size < minimum_entry_size || entry_count == 0 || entry_count > MAX_PROGRAM_HEADERS {
        bail!("invalid ELF program-header table dimensions");
    }
    let table_start =
        usize::try_from(program_offset).context("program-header offset is too large")?;
    let table_len = entry_size
        .checked_mul(entry_count)
        .context("program-header table overflows")?;
    let table_end = table_start
        .checked_add(table_len)
        .context("program-header range overflows")?;
    if table_end > bytes.len() {
        bail!("ELF program-header table extends beyond the file");
    }
    let mut program_headers = Vec::with_capacity(entry_count);
    let mut runs = Vec::new();
    for index in 0..entry_count {
        let offset = table_start + index * entry_size;
        let (segment_type, file_offset, physical_address, file_size, memory_size) = if is_64_bit {
            (
                read_u32(bytes, offset)?,
                read_u64(bytes, offset + 8)?,
                read_u64(bytes, offset + 24)?,
                read_u64(bytes, offset + 32)?,
                read_u64(bytes, offset + 40)?,
            )
        } else {
            (
                read_u32(bytes, offset)?,
                read_u32(bytes, offset + 4)? as u64,
                read_u32(bytes, offset + 12)? as u64,
                read_u32(bytes, offset + 16)? as u64,
                read_u32(bytes, offset + 20)? as u64,
            )
        };
        program_headers.push(ProgramHeader {
            segment_type,
            offset: file_offset,
            file_size,
        });
        if segment_type != PT_LOAD || file_size == 0 || file_size != memory_size {
            continue;
        }
        let end = file_offset
            .checked_add(file_size)
            .context("PT_LOAD file range overflows")?;
        if end > bytes.len() as u64 {
            bail!("PT_LOAD segment {index} extends beyond the file");
        }
        physical_address
            .checked_add(file_size)
            .context("PT_LOAD physical range overflows")?;
        runs.push(MemoryRegion {
            physical_start: physical_address,
            length: file_size,
            file_offset,
        });
    }
    runs.sort_unstable_by_key(|region| region.physical_start);
    for pair in runs.windows(2) {
        if pair[1].physical_start < pair[0].physical_start.saturating_add(pair[0].length) {
            bail!("ELF PT_LOAD physical ranges overlap");
        }
    }
    Ok(ElfCore {
        is_64_bit,
        machine,
        program_headers,
        runs,
    })
}

fn parse_notes(bytes: &[u8], elf: &ElfCore, qemu: bool) -> (Option<Note>, Vec<String>) {
    let expected_name = if qemu { "CORE" } else { "VBCORE" };
    let expected_type = if qemu { NT_QEMUCORE } else { NT_VBOXCORE };
    let mut note_count = 0usize;
    let mut diagnostics = Vec::new();
    for header in &elf.program_headers {
        if header.segment_type != PT_NOTE {
            continue;
        }
        let Some(start) = usize::try_from(header.offset).ok() else {
            diagnostics.push("PT_NOTE offset does not fit this host".into());
            continue;
        };
        let Some(length) = usize::try_from(header.file_size).ok() else {
            diagnostics.push("PT_NOTE size does not fit this host".into());
            continue;
        };
        let Some(end) = start.checked_add(length).filter(|end| *end <= bytes.len()) else {
            diagnostics.push("PT_NOTE segment exceeds the ELF file".into());
            continue;
        };
        let mut cursor = start;
        while cursor < end {
            note_count += 1;
            if note_count > MAX_NOTES {
                diagnostics.push(format!("stopped at the {MAX_NOTES}-note safety limit"));
                return (None, diagnostics);
            }
            let Some(header_end) = cursor.checked_add(12).filter(|value| *value <= end) else {
                diagnostics.push("truncated ELF note header".into());
                break;
            };
            let name_size = read_u32(bytes, cursor).unwrap_or(0) as usize;
            let desc_size = read_u32(bytes, cursor + 4).unwrap_or(0) as usize;
            let note_type = read_u32(bytes, cursor + 8).unwrap_or(0);
            let name_start = header_end;
            let Some(name_end) = name_start
                .checked_add(name_size)
                .filter(|value| *value <= end)
            else {
                diagnostics.push("ELF note name exceeds PT_NOTE segment".into());
                break;
            };
            let desc_start = match aligned4(name_end) {
                Some(value) if value <= end => value,
                _ => {
                    diagnostics.push("ELF note descriptor offset overflows PT_NOTE segment".into());
                    break;
                }
            };
            let Some(desc_end) = desc_start
                .checked_add(desc_size)
                .filter(|value| *value <= end)
            else {
                diagnostics.push("ELF note descriptor exceeds PT_NOTE segment".into());
                break;
            };
            let next = match aligned4(desc_end) {
                Some(value) if value > cursor && value <= end => value,
                _ if desc_end == end => end,
                _ => {
                    diagnostics.push("ELF note alignment exceeds PT_NOTE segment".into());
                    break;
                }
            };
            let name_bytes = &bytes[name_start..name_end];
            let name = String::from_utf8_lossy(name_bytes.strip_suffix(&[0]).unwrap_or(name_bytes))
                .to_string();
            if name == expected_name && note_type == expected_type {
                return (
                    Some(Note {
                        name,
                        note_type,
                        descriptor: bytes[desc_start..desc_end].to_vec(),
                    }),
                    diagnostics,
                );
            }
            cursor = next;
        }
    }
    (None, diagnostics)
}

fn parse_vbox_descriptor(note: &Note) -> Result<VBoxDescriptor> {
    let descriptor = &note.descriptor;
    if descriptor.len() < 24 {
        bail!("VBCORE descriptor is shorter than 24 bytes");
    }
    let result = VBoxDescriptor {
        magic: read_u32(descriptor, 0)?,
        format_version: read_u32(descriptor, 4)?,
        version: read_u32(descriptor, 12)?,
        revision: read_u32(descriptor, 16)?,
        cpus: read_u32(descriptor, 20)?,
    };
    if result.magic != VBOX_MAGIC {
        bail!("invalid VirtualBox core magic");
    }
    if result.format_version & 0xffff_fff0 != VBOX_FORMAT_VERSION {
        bail!("unsupported VirtualBox core descriptor version");
    }
    if read_u32(descriptor, 8)? < 24 || result.cpus == 0 || result.cpus > 4096 {
        bail!("invalid VirtualBox core descriptor size or CPU count");
    }
    Ok(result)
}

fn empty_result(
    core_type: &'static str,
    status: &'static str,
    class: Option<&'static str>,
    limitations: Vec<&'static str>,
) -> VmCoreInfoResult {
    VmCoreInfoResult {
        extractor: if core_type == "qemu" {
            "qemuinfo"
        } else {
            "vboxinfo"
        },
        status,
        core_type,
        elf_class: class,
        machine: None,
        note_name: None,
        note_type: None,
        format_magic: None,
        format_version: None,
        virtualbox_version: None,
        virtualbox_revision: None,
        cpu_count: None,
        runs: Vec::new(),
        diagnostics: Vec::new(),
        completed_checks: Vec::new(),
        limitations,
    }
}

fn aligned4(value: usize) -> Option<usize> {
    value.checked_add(3).map(|value| value & !3)
}

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(
        bytes
            .get(offset..offset.checked_add(2).context("u16 offset overflow")?)
            .context("truncated u16")?
            .try_into()?,
    ))
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        bytes
            .get(offset..offset.checked_add(4).context("u32 offset overflow")?)
            .context("truncated u32")?
            .try_into()?,
    ))
}

fn read_u64(bytes: &[u8], offset: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(
        bytes
            .get(offset..offset.checked_add(8).context("u64 offset overflow")?)
            .context("truncated u64")?
            .try_into()?,
    ))
}
