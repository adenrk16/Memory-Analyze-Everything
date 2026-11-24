use anyhow::Result;
use memchr::memmem;
use serde::Serialize;

use crate::image::{ImageFormat, MemoryImage};
use crate::x86_paging::{
    read_virtual_range_x86_64, read_virtual_range_x86_64_la57, translate_x86_64,
    translate_x86_64_la57,
};

const ELF64_PROGRAM_HEADER_SIZE: usize = 56;
const MAX_NOTE_SEGMENT_SIZE: usize = 16 * 1024 * 1024;
const VMCOREINFO_NAME: &[u8] = b"VMCOREINFO\0";
const VMCOREINFO_NAME_ALIGNED: &[u8] = b"VMCOREINFO\0\0";
const MAX_VMCOREINFO_NOTES: usize = 128;
const MAX_VMCOREINFO_CANDIDATES: usize = 10_000;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxVmcoreinfoEntry {
    pub note_offset: u64,
    pub key: String,
    pub value: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxVmcoreinfoResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub note_count: usize,
    pub entry_count: usize,
    pub entries: Vec<LinuxVmcoreinfoEntry>,
    pub candidate_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Find VMCOREINFO ELF notes in the image bytes and return their parsed keys.
/// Note offsets refer to the image file; Volatility reports offsets in its
/// translated layer, so the values and note boundaries should be compared
/// separately for container formats.
pub fn scan_linux_vmcoreinfo(image: &MemoryImage, max_entries: usize) -> LinuxVmcoreinfoResult {
    let max_entries = max_entries.clamp(1, 1_000_000);
    let bytes = image.bytes();
    let mut entries = Vec::new();
    let mut note_offsets = std::collections::HashSet::new();
    let mut candidate_count = 0usize;
    let mut truncated = false;
    let mut diagnostics = Vec::new();
    for name_offset in memmem::find_iter(bytes, VMCOREINFO_NAME_ALIGNED) {
        if candidate_count == MAX_VMCOREINFO_CANDIDATES {
            truncated = true;
            break;
        }
        candidate_count = candidate_count.saturating_add(1);
        if note_offsets.len() == MAX_VMCOREINFO_NOTES {
            truncated = true;
            break;
        }
        let Some(header_offset) = name_offset.checked_sub(12) else {
            diagnostics.push(format!("candidate VMCOREINFO name at file offset 0x{name_offset:x} has no preceding note header"));
            continue;
        };
        let Some(namesz) = read_u32_at(bytes, header_offset) else {
            diagnostics.push(format!(
                "candidate note header at file offset 0x{header_offset:x} is truncated"
            ));
            continue;
        };
        let Some(descsz) = read_u32_at(bytes, header_offset + 4) else {
            diagnostics.push(format!(
                "candidate note header at file offset 0x{header_offset:x} is truncated"
            ));
            continue;
        };
        let Some(note_type) = read_u32_at(bytes, header_offset + 8) else {
            diagnostics.push(format!(
                "candidate note header at file offset 0x{header_offset:x} is truncated"
            ));
            continue;
        };
        if namesz as usize != VMCOREINFO_NAME.len() || note_type != 0 || descsz == 0 {
            continue;
        }
        let descriptor_offset = name_offset.checked_add(12).unwrap_or(usize::MAX);
        let descriptor_size = (descsz as usize).min(MAX_NOTE_SEGMENT_SIZE);
        let Some(descriptor_end) = descriptor_offset.checked_add(descriptor_size) else {
            diagnostics.push(format!(
                "VMCOREINFO descriptor offset overflows at 0x{name_offset:x}"
            ));
            continue;
        };
        let Some(descriptor) = bytes.get(descriptor_offset..descriptor_end) else {
            diagnostics.push(format!(
                "VMCOREINFO descriptor at file offset 0x{descriptor_offset:x} is truncated"
            ));
            continue;
        };
        if descsz as usize > MAX_NOTE_SEGMENT_SIZE {
            diagnostics.push(format!("VMCOREINFO descriptor at file offset 0x{descriptor_offset:x} exceeds the 16 MiB bound"));
            continue;
        }
        if !descriptor.starts_with(b"OSRELEASE=") || !is_vmcoreinfo_printable(descriptor) {
            continue;
        }
        if !note_offsets.insert(name_offset as u64) {
            continue;
        }
        let parsed = parse_vmcoreinfo_entries(name_offset as u64, descriptor);
        if parsed.is_empty() {
            diagnostics.push(format!("VMCOREINFO descriptor at file offset 0x{descriptor_offset:x} had no parseable key/value entries"));
            continue;
        }
        for entry in parsed {
            if entries.len() == max_entries {
                truncated = true;
                break;
            }
            entries.push(entry);
        }
        if truncated {
            break;
        }
    }
    let note_count = note_offsets.len();
    let status = if truncated {
        "partial"
    } else if note_count > 0 {
        "complete"
    } else {
        "not_found"
    };
    let mut limitations = vec![
        "Offsets are image-file offsets; Volatility reports offsets in the active translation layer.",
        "The scan currently covers bytes present in the image file and does not reconstruct omitted or nonresident physical pages.",
    ];
    if status == "not_found" {
        limitations.push("No validated VMCOREINFO ELF note was recovered; this does not prove the kernel had no VMCOREINFO data.");
    }
    LinuxVmcoreinfoResult {
        extractor: "linux_vmcoreinfo",
        status,
        note_count,
        entry_count: entries.len(),
        entries,
        candidate_count,
        result_limit: max_entries,
        truncated,
        diagnostics,
        completed_checks: if note_count > 0 {
            vec![
                "ELF note name, note type, descriptor bounds, and OSRELEASE first tag were validated".into(),
                "VMCOREINFO key/value fields were parsed from printable descriptor bytes".into(),
            ]
        } else {
            Vec::new()
        },
        limitations,
    }
}

fn parse_vmcoreinfo_entries(note_offset: u64, descriptor: &[u8]) -> Vec<LinuxVmcoreinfoEntry> {
    let descriptor = descriptor.strip_suffix(&[0]).unwrap_or(descriptor);
    let mut entries = Vec::new();
    for line in descriptor.split(|byte| *byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            break;
        }
        let Some(equals) = line.iter().position(|byte| *byte == b'=') else {
            continue;
        };
        let key = String::from_utf8_lossy(&line[..equals]).into_owned();
        let raw_value = String::from_utf8_lossy(&line[equals + 1..]).into_owned();
        let value = if key.starts_with("SYMBOL(") || key == "KERNELOFFSET" {
            parse_vmcoreinfo_integer(&raw_value, 16)
                .map(|number| format!("0x{number:x}"))
                .unwrap_or(raw_value)
        } else if key.starts_with("NUMBER(")
            || key.starts_with("LENGTH(")
            || key.starts_with("SIZE(")
            || key.starts_with("OFFSET(")
            || key == "PAGESIZE"
        {
            parse_vmcoreinfo_auto_integer(&raw_value)
                .map(|number| number.to_string())
                .unwrap_or(raw_value)
        } else {
            raw_value
        };
        entries.push(LinuxVmcoreinfoEntry {
            note_offset,
            key,
            value,
        });
    }
    entries
}

fn parse_vmcoreinfo_integer(value: &str, radix: u32) -> Option<u64> {
    u64::from_str_radix(value.strip_prefix("0x").unwrap_or(value), radix).ok()
}

fn parse_vmcoreinfo_auto_integer(value: &str) -> Option<i64> {
    if let Some(hex) = value.strip_prefix("0x") {
        i64::from_str_radix(hex, 16).ok()
    } else if let Some(octal) = value.strip_prefix("0o") {
        i64::from_str_radix(octal, 8).ok()
    } else if let Some(binary) = value.strip_prefix("0b") {
        i64::from_str_radix(binary, 2).ok()
    } else {
        value.parse().ok()
    }
}

fn is_vmcoreinfo_printable(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|byte| (0x20..=0x7e).contains(byte) || matches!(*byte, b'\t' | b'\n' | b'\r' | 0))
}

fn read_u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

/// Return the runtime x86-64 five-level paging state when it is recorded in
/// an ELF core's VMCOREINFO note. Build configuration alone is not sufficient:
/// a kernel built with 5-level support can run with four levels on other CPUs.
pub fn vmcoreinfo_la57_enabled(image: &MemoryImage) -> Option<bool> {
    if image.format() != ImageFormat::ElfCore {
        return None;
    }
    parse_elf_vmcoreinfo_la57(image.bytes())
}

/// Read a Linux x86-64 virtual range using runtime paging evidence when
/// available. An address outside four-level user space is sufficient evidence
/// to try LA57 when the core has no VMCOREINFO flag; low addresses are never
/// guessed because both modes can plausibly translate them.
pub fn read_linux_virtual_range_x86_64(
    image: &MemoryImage,
    directory_table_base: u64,
    virtual_address: u64,
    length: usize,
) -> Result<Vec<u8>> {
    read_linux_virtual_range_x86_64_with_kernel_mapping(
        image,
        directory_table_base,
        virtual_address,
        length,
        None,
    )
}

pub fn read_linux_virtual_range_x86_64_with_kernel_mapping(
    image: &MemoryImage,
    directory_table_base: u64,
    virtual_address: u64,
    length: usize,
    known_kernel_mapping: Option<(u64, u64)>,
) -> Result<Vec<u8>> {
    let la57 = match vmcoreinfo_la57_enabled(image) {
        Some(true) => true,
        Some(false) => false,
        None => match known_kernel_mapping {
            Some((kernel_virtual, physical)) => {
                let four_level = translate_x86_64(image, directory_table_base, kernel_virtual)
                    .ok()
                    .flatten()
                    == Some(physical);
                let five_level = translate_x86_64_la57(image, directory_table_base, kernel_virtual)
                    .ok()
                    .flatten()
                    == Some(physical);
                match (four_level, five_level) {
                    (true, false) => false,
                    (false, true) => true,
                    (true, true) => {
                        anyhow::bail!(
                            "four- and five-level walks both match the known kernel mapping; paging mode is ambiguous"
                        )
                    }
                    (false, false) => {
                        anyhow::bail!(
                            "neither paging mode maps the known kernel address to its recovered physical location"
                        )
                    }
                }
            }
            None if ((1u64 << 47)..(1u64 << 56)).contains(&virtual_address) => true,
            None => anyhow::bail!(
                "runtime paging mode is unavailable and no validated kernel mapping can distinguish four- from five-level paging"
            ),
        },
    };
    if la57 {
        read_virtual_range_x86_64_la57(image, directory_table_base, virtual_address, length)
    } else {
        read_virtual_range_x86_64(image, directory_table_base, virtual_address, length)
    }
}

fn parse_elf_vmcoreinfo_la57(bytes: &[u8]) -> Option<bool> {
    if bytes.get(..4)? != b"\x7fELF"
        || bytes.get(4)? != &2
        || bytes.get(5)? != &1
        || u16_le(bytes, 16)? != 4
        || u16_le(bytes, 18)? != 62
    {
        return None;
    }
    let program_header_offset = usize::try_from(u64_le(bytes, 32)?).ok()?;
    let program_header_size = usize::from(u16_le(bytes, 54)?);
    let program_header_count = usize::from(u16_le(bytes, 56)?);
    if program_header_size < ELF64_PROGRAM_HEADER_SIZE
        || program_header_count == 0
        || program_header_count > 4096
    {
        return None;
    }
    let table_size = program_header_size.checked_mul(program_header_count)?;
    bytes.get(program_header_offset..program_header_offset.checked_add(table_size)?)?;

    let mut values = Vec::new();
    for index in 0..program_header_count {
        let offset = program_header_offset.checked_add(index.checked_mul(program_header_size)?)?;
        if u32_le(bytes, offset)? != 4 {
            continue;
        }
        let note_offset = usize::try_from(u64_le(bytes, offset.checked_add(8)?)?).ok()?;
        let note_size = usize::try_from(u64_le(bytes, offset.checked_add(32)?)?).ok()?;
        if note_size > MAX_NOTE_SEGMENT_SIZE {
            continue;
        }
        let segment = bytes.get(note_offset..note_offset.checked_add(note_size)?)?;
        parse_note_segment(segment, &mut values);
    }
    let first = *values.first()?;
    values.iter().all(|value| *value == first).then_some(first)
}

fn parse_note_segment(segment: &[u8], values: &mut Vec<bool>) {
    let mut cursor = 0usize;
    while let Some(header) = segment.get(cursor..cursor.saturating_add(12)) {
        let namesz = u32::from_le_bytes(header[0..4].try_into().unwrap()) as usize;
        let descsz = u32::from_le_bytes(header[4..8].try_into().unwrap()) as usize;
        let name_start = cursor + 12;
        let Some(name_end) = name_start.checked_add(namesz) else {
            return;
        };
        let Some(desc_start) = name_start.checked_add(align4(namesz)) else {
            return;
        };
        let Some(desc_end) = desc_start.checked_add(descsz) else {
            return;
        };
        let Some(name) = segment.get(name_start..name_end) else {
            return;
        };
        let Some(description) = segment.get(desc_start..desc_end) else {
            return;
        };
        if name.strip_suffix(&[0]).unwrap_or(name) == b"VMCOREINFO"
            && let Some(enabled) = parse_vmcoreinfo_descriptor(description)
        {
            values.push(enabled);
        }
        let Some(next) = desc_start.checked_add(align4(descsz)) else {
            return;
        };
        if next <= cursor || next > segment.len() {
            return;
        }
        cursor = next;
    }
}

fn parse_vmcoreinfo_descriptor(description: &[u8]) -> Option<bool> {
    let key = b"NUMBER(pgtable_l5_enabled)=";
    let mut values = Vec::new();
    for line in description.split(|byte| *byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if let Some(value) = line.strip_prefix(key) {
            match value {
                b"0" => values.push(false),
                b"1" => values.push(true),
                _ => return None,
            }
        }
    }
    let first = *values.first()?;
    values.iter().all(|value| *value == first).then_some(first)
}

fn align4(value: usize) -> usize {
    value.saturating_add(3) & !3
}

fn u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn u64_le(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn note(name: &[u8], description: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&(name.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&(description.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(name);
        bytes.resize(bytes.len().div_ceil(4) * 4, 0);
        bytes.extend_from_slice(description);
        bytes.resize(bytes.len().div_ceil(4) * 4, 0);
        bytes
    }

    fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
        bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    #[test]
    fn reads_runtime_la57_value_from_vmcoreinfo_elf_note() {
        let descriptor = b"OSRELEASE=6.8.0\nNUMBER(pgtable_l5_enabled)=1\n";
        let note_bytes = note(b"VMCOREINFO\0", descriptor);
        let mut bytes = vec![0; 4096 + 0x9000];
        bytes[..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 2;
        bytes[5] = 1;
        bytes[16..18].copy_from_slice(&4u16.to_le_bytes());
        bytes[18..20].copy_from_slice(&62u16.to_le_bytes());
        bytes[32..40].copy_from_slice(&64u64.to_le_bytes());
        bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
        bytes[56..58].copy_from_slice(&2u16.to_le_bytes());
        let note_offset = 64 + 2 * 56;
        bytes[64..68].copy_from_slice(&4u32.to_le_bytes());
        bytes[72..80].copy_from_slice(&(note_offset as u64).to_le_bytes());
        bytes[96..104].copy_from_slice(&(note_bytes.len() as u64).to_le_bytes());
        bytes[120..124].copy_from_slice(&1u32.to_le_bytes());
        bytes[128..136].copy_from_slice(&4096u64.to_le_bytes());
        bytes[144..152].copy_from_slice(&0u64.to_le_bytes());
        bytes[152..160].copy_from_slice(&0x9000u64.to_le_bytes());
        bytes[160..168].copy_from_slice(&0x9000u64.to_le_bytes());
        bytes[note_offset..note_offset + note_bytes.len()].copy_from_slice(&note_bytes);
        let physical_to_file = |physical: usize| 4096 + physical;
        put_u64(&mut bytes, physical_to_file(0x1000), 0x2001);
        put_u64(&mut bytes, physical_to_file(0x2000), 0x3001);
        put_u64(&mut bytes, physical_to_file(0x3000), 0x4001);
        put_u64(&mut bytes, physical_to_file(0x4000), 0x5001);
        put_u64(&mut bytes, physical_to_file(0x5008), 0x6001);
        put_u64(&mut bytes, physical_to_file(0x5010), 0x7001);
        bytes[physical_to_file(0x6ffe)..physical_to_file(0x7000)].copy_from_slice(b"AB");
        bytes[physical_to_file(0x7000)..physical_to_file(0x7002)].copy_from_slice(b"CD");
        assert_eq!(parse_elf_vmcoreinfo_la57(&bytes), Some(true));
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("la57.core");
        std::fs::write(&path, &bytes).unwrap();
        let image = MemoryImage::open(path).unwrap();
        assert_eq!(vmcoreinfo_la57_enabled(&image), Some(true));
        assert_eq!(
            read_linux_virtual_range_x86_64(&image, 0x1000, 0x1ffe, 4).unwrap(),
            b"ABCD"
        );

        let disabled = b"NUMBER(pgtable_l5_enabled)=0\n";
        let mut replacement = bytes.clone();
        let disabled_note = note(b"VMCOREINFO\0", disabled);
        replacement[96..104].copy_from_slice(&(disabled_note.len() as u64).to_le_bytes());
        replacement[note_offset..note_offset + disabled_note.len()].copy_from_slice(&disabled_note);
        assert_eq!(parse_elf_vmcoreinfo_la57(&replacement), Some(false));
        let path = directory.path().join("four-level.core");
        std::fs::write(&path, &replacement).unwrap();
        let image = MemoryImage::open(path).unwrap();
        assert_eq!(vmcoreinfo_la57_enabled(&image), Some(false));
        assert!(read_linux_virtual_range_x86_64(&image, 0x1000, 0x1ffe, 4).is_err());
    }

    #[test]
    fn rejects_conflicting_and_malformed_vmcoreinfo_values() {
        assert_eq!(
            parse_vmcoreinfo_descriptor(
                b"NUMBER(pgtable_l5_enabled)=1\nNUMBER(pgtable_l5_enabled)=0\n"
            ),
            None
        );
        assert_eq!(
            parse_vmcoreinfo_descriptor(b"NUMBER(pgtable_l5_enabled)=yes\n"),
            None
        );
        assert_eq!(parse_vmcoreinfo_descriptor(b"CONFIG_X86_5LEVEL=y\n"), None);
    }
}
