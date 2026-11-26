use anyhow::Result;

use crate::image::MemoryImage;
use crate::x86_paging::read_virtual_range_windows_x86_64;

const MAX_SECTION_COUNT: usize = 96;

#[derive(Clone, Copy, Debug)]
pub struct MappedPeSection {
    pub address: u64,
    pub size: usize,
}

/// Resolve a bounded AMD64 PE section from a module mapped in a process layer.
pub fn read_mapped_windows_pe_section(
    image: &MemoryImage,
    dtb: u64,
    module_base: u64,
    module_size: u64,
    section_name: &str,
    max_section_size: usize,
) -> Result<Option<MappedPeSection>> {
    if section_name.is_empty() || section_name.len() > 8 || module_size == 0 {
        return Ok(None);
    }
    let Ok(headers) = read_virtual_range_windows_x86_64(image, dtb, module_base, 0x1000) else {
        return Ok(None);
    };
    if headers.get(..2) != Some(b"MZ") {
        return Ok(None);
    }
    let Some(pe_offset) = read_u32(&headers, 0x3c).and_then(|value| usize::try_from(value).ok())
    else {
        return Ok(None);
    };
    let Some(coff_offset) = pe_offset.checked_add(4) else {
        return Ok(None);
    };
    if pe_offset > 0x800 || headers.get(pe_offset..coff_offset) != Some(b"PE\0\0") {
        return Ok(None);
    }
    if read_u16(&headers, coff_offset) != Some(0x8664) {
        return Ok(None);
    }
    let Some(section_count) = read_u16(&headers, coff_offset + 2)
        .map(usize::from)
        .filter(|count| (1..=MAX_SECTION_COUNT).contains(count))
    else {
        return Ok(None);
    };
    let Some(optional_size) = read_u16(&headers, coff_offset + 16)
        .map(usize::from)
        .filter(|size| *size >= 64 && *size <= 0x1000)
    else {
        return Ok(None);
    };
    let Some(optional_offset) = pe_offset.checked_add(24) else {
        return Ok(None);
    };
    if read_u16(&headers, optional_offset) != Some(0x20b) {
        return Ok(None);
    }
    let Some(image_size) = read_u32(&headers, (optional_offset + 56) as u64).map(u64::from) else {
        return Ok(None);
    };
    if image_size == 0 || image_size > module_size {
        return Ok(None);
    }
    let Some(section_table_offset) = optional_offset.checked_add(optional_size) else {
        return Ok(None);
    };
    let Some(section_table_length) = section_count.checked_mul(40) else {
        return Ok(None);
    };
    let Some(section_table_end) =
        (section_table_offset as u64).checked_add(section_table_length as u64)
    else {
        return Ok(None);
    };
    if section_table_end > image_size {
        return Ok(None);
    }
    let Some(section_table_address) = module_base.checked_add(section_table_offset as u64) else {
        return Ok(None);
    };
    let section_table = match read_virtual_range_windows_x86_64(
        image,
        dtb,
        section_table_address,
        section_table_length,
    ) {
        Ok(bytes) => bytes,
        Err(_) => return Ok(None),
    };
    let mut expected_name = [0u8; 8];
    expected_name[..section_name.len()].copy_from_slice(section_name.as_bytes());
    for index in 0..section_count {
        let section = &section_table[index * 40..(index + 1) * 40];
        if section.get(..8) != Some(&expected_name) {
            continue;
        }
        let virtual_size = read_u32(section, 8).map(u64::from).unwrap_or(0);
        let virtual_address = read_u32(section, 12).map(u64::from).unwrap_or(0);
        let raw_size = read_u32(section, 16).map(u64::from).unwrap_or(0);
        let size = if virtual_size > 0 {
            virtual_size
        } else {
            raw_size
        };
        let Some(end) = virtual_address.checked_add(size) else {
            return Ok(None);
        };
        let Ok(size) = usize::try_from(size) else {
            return Ok(None);
        };
        if size == 0 || size > max_section_size || end > image_size {
            return Ok(None);
        }
        let Some(address) = module_base.checked_add(virtual_address) else {
            return Ok(None);
        };
        return Ok(Some(MappedPeSection { address, size }));
    }
    Ok(None)
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn read_u32(bytes: &[u8], offset: u64) -> Option<u32> {
    let offset = usize::try_from(offset).ok()?;
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}
