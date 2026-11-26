use anyhow::Result;

use crate::image::MemoryImage;
use crate::x86_paging::{
    read_virtual_range_windows_x86_non_pae, read_virtual_range_windows_x86_pae,
    translate_windows_x86_non_pae, translate_windows_x86_pae,
};

pub(crate) const XP_KPCR_ADDRESS: u64 = 0xffdf_f000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WindowsX86PagingMode {
    Pae,
    NonPae,
}

/// Identify the 32-bit Windows page-table mode from the XP KPCR self-pointer.
/// Ambiguous or absent evidence is an error; callers must not guess.
pub(crate) fn detect_xp_paging_mode(image: &MemoryImage, dtb: u64) -> Result<WindowsX86PagingMode> {
    let mut matches = Vec::new();
    for mode in [WindowsX86PagingMode::Pae, WindowsX86PagingMode::NonPae] {
        if read_xp_u32(image, dtb, mode, XP_KPCR_ADDRESS + 0x1c)
            .is_ok_and(|self_pointer| u64::from(self_pointer) == XP_KPCR_ADDRESS)
        {
            matches.push(mode);
        }
    }
    match matches.as_slice() {
        [mode] => Ok(*mode),
        [] => anyhow::bail!("KPCR self-pointer validation failed with both PAE and non-PAE walks"),
        _ => anyhow::bail!("KPCR self-pointer validation matched both PAE and non-PAE walks"),
    }
}

pub(crate) fn read_xp_range(
    image: &MemoryImage,
    dtb: u64,
    mode: WindowsX86PagingMode,
    address: u64,
    length: usize,
) -> Result<Vec<u8>> {
    match mode {
        WindowsX86PagingMode::Pae => {
            read_virtual_range_windows_x86_pae(image, dtb, address, length)
        }
        WindowsX86PagingMode::NonPae => {
            read_virtual_range_windows_x86_non_pae(image, dtb, address, length)
        }
    }
}

pub(crate) fn translate_xp_address(
    image: &MemoryImage,
    dtb: u64,
    mode: WindowsX86PagingMode,
    address: u64,
) -> Result<Option<u64>> {
    match mode {
        WindowsX86PagingMode::Pae => translate_windows_x86_pae(image, dtb, address),
        WindowsX86PagingMode::NonPae => translate_windows_x86_non_pae(image, dtb, address),
    }
}

/// Read the present leaf entry's dirty bit using the already validated XP
/// paging mode. Unmapped and transition pages do not provide a dirty bit.
pub(crate) fn xp_page_dirty(
    image: &MemoryImage,
    dtb: u64,
    mode: WindowsX86PagingMode,
    address: u64,
) -> Result<Option<bool>> {
    if address > u32::MAX as u64 {
        return Ok(None);
    }
    let address = address as u32;
    let entry_dirty = match mode {
        WindowsX86PagingMode::Pae => {
            let pdpt = dtb & 0xffff_ffe0;
            let pdpte = read_u64(image, pdpt + u64::from((address >> 30) & 3) * 8)?;
            if pdpte & 1 == 0 {
                return Ok(None);
            }
            let directory = pdpte & 0x0000_00ff_ffff_f000;
            let pde = read_u64(image, directory + u64::from((address >> 21) & 0x1ff) * 8)?;
            if pde & 1 == 0 {
                return Ok(None);
            }
            if pde & (1 << 7) != 0 {
                pde
            } else {
                let table = pde & 0x0000_00ff_ffff_f000;
                let pte = read_u64(image, table + u64::from((address >> 12) & 0x1ff) * 8)?;
                if pte & 1 == 0 {
                    return Ok(None);
                }
                pte
            }
        }
        WindowsX86PagingMode::NonPae => {
            let directory = dtb & 0xffff_f000;
            let pde = read_u32(image, directory + u64::from((address >> 22) & 0x3ff) * 4)?;
            if pde & 1 == 0 {
                return Ok(None);
            }
            if pde & (1 << 7) != 0 {
                return Ok(Some(pde & (1 << 6) != 0));
            }
            let table = u64::from(pde & 0xffff_f000);
            let pte = read_u32(image, table + u64::from((address >> 12) & 0x3ff) * 4)?;
            if pte & 1 == 0 {
                return Ok(None);
            }
            return Ok(Some(pte & (1 << 6) != 0));
        }
    };
    Ok(Some(entry_dirty & (1 << 6) != 0))
}

fn read_u32(image: &MemoryImage, address: u64) -> Result<u32> {
    let bytes = image.read_page_frame_range(address, 4)?;
    Ok(u32::from_le_bytes(bytes.try_into().unwrap()))
}

fn read_u64(image: &MemoryImage, address: u64) -> Result<u64> {
    let bytes = image.read_page_frame_range(address, 8)?;
    Ok(u64::from_le_bytes(bytes.try_into().unwrap()))
}

pub(crate) fn read_xp_u32(
    image: &MemoryImage,
    dtb: u64,
    mode: WindowsX86PagingMode,
    address: u64,
) -> Result<u32> {
    let bytes = read_xp_range(image, dtb, mode, address, 4)?;
    Ok(u32::from_le_bytes(bytes[..4].try_into()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn image_from(bytes: &[u8]) -> (tempfile::TempDir, MemoryImage) {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("xp-page-tables.raw");
        std::fs::write(&path, bytes).unwrap();
        (directory, MemoryImage::open(path).unwrap())
    }

    fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
        bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn kpcr_image(pae: bool) -> Vec<u8> {
        let mut bytes = vec![0; 0x9000];
        if pae {
            let pdpt_index = ((XP_KPCR_ADDRESS >> 30) & 3) as usize;
            let directory_index = ((XP_KPCR_ADDRESS >> 21) & 0x1ff) as usize;
            let table_index = ((XP_KPCR_ADDRESS >> 12) & 0x1ff) as usize;
            put_u64(&mut bytes, 0x1000 + pdpt_index * 8, 0x2001);
            put_u64(&mut bytes, 0x2000 + directory_index * 8, 0x3003);
            put_u64(&mut bytes, 0x3000 + table_index * 8, 0x7003);
        } else {
            let directory_index = ((XP_KPCR_ADDRESS >> 22) & 0x3ff) as usize;
            let table_index = ((XP_KPCR_ADDRESS >> 12) & 0x3ff) as usize;
            put_u32(&mut bytes, 0x1000 + directory_index * 4, 0x2003);
            put_u32(&mut bytes, 0x2000 + table_index * 4, 0x7003);
        }
        put_u32(&mut bytes, 0x7000 + 0x1c, XP_KPCR_ADDRESS as u32);
        bytes
    }

    #[test]
    fn detects_unique_pae_and_non_pae_kpcr_mappings() {
        let (_dir, pae) = image_from(&kpcr_image(true));
        assert_eq!(
            detect_xp_paging_mode(&pae, 0x1000).unwrap(),
            WindowsX86PagingMode::Pae
        );
        let (_dir, non_pae) = image_from(&kpcr_image(false));
        assert_eq!(
            detect_xp_paging_mode(&non_pae, 0x1000).unwrap(),
            WindowsX86PagingMode::NonPae
        );
    }

    #[test]
    fn rejects_conflicting_kpcr_mappings() {
        let mut bytes = kpcr_image(true);
        let directory_index = ((XP_KPCR_ADDRESS >> 22) & 0x3ff) as usize;
        let table_index = ((XP_KPCR_ADDRESS >> 12) & 0x3ff) as usize;
        put_u32(&mut bytes, 0x1000 + directory_index * 4, 0x4003);
        put_u32(&mut bytes, 0x4000 + table_index * 4, 0x8003);
        put_u32(&mut bytes, 0x8000 + 0x1c, XP_KPCR_ADDRESS as u32);
        let (_dir, image) = image_from(&bytes);
        let error = detect_xp_paging_mode(&image, 0x1000).unwrap_err();
        assert!(error.to_string().contains("matched both PAE and non-PAE"));
    }
}
