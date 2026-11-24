use anyhow::Result;

use crate::image::{ImageFormat, MemoryImage};
use crate::x86_paging::{
    read_virtual_range_x86_64, read_virtual_range_x86_64_la57, translate_x86_64,
    translate_x86_64_la57,
};

const ELF64_PROGRAM_HEADER_SIZE: usize = 56;
const MAX_NOTE_SEGMENT_SIZE: usize = 16 * 1024 * 1024;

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
