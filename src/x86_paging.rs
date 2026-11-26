use anyhow::{Context, Result};
use std::collections::{BTreeSet, HashMap, HashSet};

use crate::image::MemoryImage;

const PAGE_SIZE: u64 = 4096;
const X64_FRAME_MASK: u64 = 0x000f_ffff_ffff_f000;
const WINDOWS_X64_FRAME_MASK: u64 = 0x0000_1fff_ffff_f000;
const WINDOWS_X64_LARGE_2M_MASK: u64 = 0x0000_1fff_ffe0_0000;
const WINDOWS_X64_LARGE_1G_MASK: u64 = 0x0000_1fc0_0000_0000;
const WINDOWS_PAE_FRAME_MASK: u64 = 0x0000_00ff_ffff_f000;
const WINDOWS_PAE_LARGE_2M_MASK: u64 = 0x0000_00ff_ffe0_0000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct X86PageMapping {
    pub physical_address: u64,
    pub page_size: u64,
    pub dirty: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct X86VirtualPageMapping {
    pub virtual_address: u64,
    pub physical_address: u64,
    pub page_size: u64,
    pub transition: bool,
}

/// Enumerate mapped user virtual ranges in a Windows four-level AMD64 process.
/// Present pages, large pages, and Windows transition PTEs are included.
pub fn enumerate_windows_user_mappings_x86_64(
    image: &MemoryImage,
    directory_table_base: u64,
    max_mappings: usize,
) -> Result<(Vec<X86VirtualPageMapping>, bool)> {
    let root = directory_table_base & WINDOWS_X64_FRAME_MASK;
    if root == 0 {
        return Ok((Vec::new(), false));
    }
    let mut mappings = Vec::new();
    let mut visited = HashSet::new();
    let mut truncated = false;
    for pml4_index in 0u64..256 {
        if mappings.len() >= max_mappings {
            truncated = true;
            break;
        }
        let entry = read_u64(image, root + pml4_index * 8)?;
        if entry & 1 == 0 || entry & (1 << 7) != 0 {
            continue;
        }
        walk_all_windows_user_tables(
            image,
            entry & WINDOWS_X64_FRAME_MASK,
            3,
            pml4_index << 39,
            max_mappings,
            &mut mappings,
            &mut visited,
            &mut truncated,
        )?;
        if truncated {
            break;
        }
    }
    Ok((mappings, truncated))
}

/// Enumerate Windows 32-bit non-PAE mappings across the four-gigabyte address space.
pub fn enumerate_windows_mappings_x86_non_pae(
    image: &MemoryImage,
    directory_table_base: u64,
    max_mappings: usize,
) -> Result<(Vec<X86VirtualPageMapping>, bool)> {
    let directory = directory_table_base & 0xffff_f000;
    if directory == 0 {
        return Ok((Vec::new(), false));
    }
    let mut mappings = Vec::new();
    let mut truncated = false;
    for directory_index in 0..1024u64 {
        if mappings.len() >= max_mappings {
            truncated = true;
            break;
        }
        let entry = read_u32(image, directory + directory_index * 4)?;
        if entry & 1 == 0 {
            continue;
        }
        let virtual_prefix = directory_index << 22;
        if entry & (1 << 7) != 0 {
            mappings.push(X86VirtualPageMapping {
                virtual_address: virtual_prefix,
                physical_address: u64::from(entry & 0xffc0_0000),
                page_size: 0x40_0000,
                transition: false,
            });
            continue;
        }
        let table = u64::from(entry & 0xffff_f000);
        for table_index in 0..1024u64 {
            if mappings.len() >= max_mappings {
                truncated = true;
                break;
            }
            let pte = read_u32(image, table + table_index * 4)?;
            let transition = pte & (1 << 11) != 0 && pte & (1 << 10) == 0;
            if pte & 1 == 0 && !transition {
                continue;
            }
            mappings.push(X86VirtualPageMapping {
                virtual_address: virtual_prefix | (table_index << 12),
                physical_address: u64::from(pte & 0xffff_f000),
                page_size: PAGE_SIZE,
                transition,
            });
        }
        if truncated {
            break;
        }
    }
    Ok((mappings, truncated))
}

/// Enumerate Windows 32-bit PAE mappings across the four-gigabyte address space.
pub fn enumerate_windows_mappings_x86_pae(
    image: &MemoryImage,
    directory_table_base: u64,
    max_mappings: usize,
) -> Result<(Vec<X86VirtualPageMapping>, bool)> {
    let pdpt = directory_table_base & 0xffff_ffe0;
    if pdpt == 0 {
        return Ok((Vec::new(), false));
    }
    let mut mappings = Vec::new();
    let mut truncated = false;
    for pdpt_index in 0..4u64 {
        let pdpte = read_u64(image, pdpt + pdpt_index * 8)?;
        if pdpte & 1 == 0 {
            continue;
        }
        let directory = pdpte & WINDOWS_PAE_FRAME_MASK;
        for directory_index in 0..512u64 {
            if mappings.len() >= max_mappings {
                truncated = true;
                break;
            }
            let pde = read_u64(image, directory + directory_index * 8)?;
            if pde & 1 == 0 {
                continue;
            }
            let virtual_prefix = (pdpt_index << 30) | (directory_index << 21);
            if pde & (1 << 7) != 0 {
                mappings.push(X86VirtualPageMapping {
                    virtual_address: virtual_prefix,
                    physical_address: pde & WINDOWS_PAE_LARGE_2M_MASK,
                    page_size: 0x20_0000,
                    transition: false,
                });
                continue;
            }
            let table = pde & WINDOWS_PAE_FRAME_MASK;
            for table_index in 0..512u64 {
                if mappings.len() >= max_mappings {
                    truncated = true;
                    break;
                }
                let pte = read_u64(image, table + table_index * 8)?;
                let transition = pte & (1 << 11) != 0 && pte & (1 << 10) == 0;
                if pte & 1 == 0 && !transition {
                    continue;
                }
                mappings.push(X86VirtualPageMapping {
                    virtual_address: virtual_prefix | (table_index << 12),
                    physical_address: pte & WINDOWS_PAE_FRAME_MASK,
                    page_size: PAGE_SIZE,
                    transition,
                });
            }
            if truncated {
                break;
            }
        }
        if truncated {
            break;
        }
    }
    Ok((mappings, truncated))
}

#[allow(clippy::too_many_arguments)]
fn walk_all_windows_user_tables(
    image: &MemoryImage,
    table: u64,
    level: u8,
    prefix: u64,
    max_mappings: usize,
    mappings: &mut Vec<X86VirtualPageMapping>,
    visited: &mut HashSet<(u64, u8, u64)>,
    truncated: &mut bool,
) -> Result<()> {
    if table == 0 || !visited.insert((table, level, prefix)) {
        return Ok(());
    }
    let shift = 12 + 9 * (level as u32 - 1);
    for index in 0..512u64 {
        if mappings.len() >= max_mappings {
            *truncated = true;
            return Ok(());
        }
        let entry = read_u64(image, table + index * 8)?;
        let transition = level == 1 && entry & (1 << 11) != 0 && entry & (1 << 10) == 0;
        if entry & 1 == 0 && !transition {
            continue;
        }
        let virtual_prefix = prefix | (index << shift);
        let large_page = entry & (1 << 7) != 0;
        let leaf = match level {
            1 => Some((entry & WINDOWS_X64_FRAME_MASK, PAGE_SIZE)),
            2 if large_page => Some((entry & WINDOWS_X64_LARGE_2M_MASK, 0x20_0000)),
            3 if large_page => Some((entry & WINDOWS_X64_LARGE_1G_MASK, 0x4000_0000)),
            _ => None,
        };
        if let Some((physical_address, page_size)) = leaf {
            mappings.push(X86VirtualPageMapping {
                virtual_address: virtual_prefix,
                physical_address,
                page_size,
                transition,
            });
        } else if level > 1 {
            walk_all_windows_user_tables(
                image,
                entry & WINDOWS_X64_FRAME_MASK,
                level - 1,
                virtual_prefix,
                max_mappings,
                mappings,
                visited,
                truncated,
            )?;
            if *truncated {
                return Ok(());
            }
        }
    }
    Ok(())
}

/// Inspect a Linux x86 user mapping and report its leaf dirty bit and page size.
/// `la57` selects five-level paging for 64-bit images.
pub fn inspect_linux_page_mapping(
    image: &MemoryImage,
    directory_table_base: u64,
    virtual_address: u64,
    pointer_width: usize,
    la57: bool,
) -> Result<Option<X86PageMapping>> {
    match pointer_width {
        8 => inspect_linux_x64_mapping(image, directory_table_base, virtual_address, la57),
        4 => inspect_linux_x86_mapping(image, directory_table_base, virtual_address),
        _ => Ok(None),
    }
}

fn inspect_linux_x64_mapping(
    image: &MemoryImage,
    root: u64,
    address: u64,
    la57: bool,
) -> Result<Option<X86PageMapping>> {
    let indices: Vec<u64> = if la57 {
        vec![
            (address >> 48) & 0x1ff,
            (address >> 39) & 0x1ff,
            (address >> 30) & 0x1ff,
            (address >> 21) & 0x1ff,
            (address >> 12) & 0x1ff,
        ]
    } else {
        let upper = address >> 48;
        let sign = (address >> 47) & 1;
        if (sign == 0 && upper != 0) || (sign == 1 && upper != 0xffff) {
            return Ok(None);
        }
        vec![
            (address >> 39) & 0x1ff,
            (address >> 30) & 0x1ff,
            (address >> 21) & 0x1ff,
            (address >> 12) & 0x1ff,
        ]
    };
    let mut table = root & X64_FRAME_MASK;
    if table == 0 {
        return Ok(None);
    }
    for (level, index) in indices.iter().copied().enumerate() {
        let entry = read_u64(image, table + index * 8)?;
        if entry & 1 == 0 {
            return Ok(None);
        }
        let leaf_level = if la57 { 4 } else { 3 };
        let is_huge_page = if la57 {
            level == 2 || level == 3
        } else {
            level == 1 || level == 2
        };
        if level == leaf_level || (is_huge_page && entry & (1 << 7) != 0) {
            let shift = if level == leaf_level {
                12
            } else if level == leaf_level - 1 {
                21
            } else {
                30
            };
            let page_size = 1u64 << shift;
            let frame_mask = X64_FRAME_MASK & !(page_size - 1);
            return Ok(Some(X86PageMapping {
                physical_address: (entry & frame_mask) | (address & (page_size - 1)),
                page_size,
                dirty: entry & (1 << 6) != 0,
            }));
        }
        table = entry & X64_FRAME_MASK;
        if table == 0 {
            return Ok(None);
        }
    }
    Ok(None)
}

fn inspect_linux_x86_mapping(
    image: &MemoryImage,
    root: u64,
    address: u64,
) -> Result<Option<X86PageMapping>> {
    if address > u32::MAX as u64 {
        return Ok(None);
    }
    let address = address as u32;
    let pae_mapping = (|| -> Result<Option<X86PageMapping>> {
        let pdpt = root & 0xffff_ffe0;
        let pdpte = read_u64(image, pdpt + u64::from((address >> 30) & 3) * 8)?;
        if pdpte & 1 == 0 {
            return Ok(None);
        }
        let directory = pdpte & X64_FRAME_MASK;
        let pde = read_u64(image, directory + u64::from((address >> 21) & 0x1ff) * 8)?;
        if pde & 1 == 0 {
            return Ok(None);
        }
        if pde & (1 << 7) != 0 {
            let size = 1u64 << 21;
            return Ok(Some(X86PageMapping {
                physical_address: (pde & 0x000f_ffff_ffe0_0000) | (u64::from(address) & (size - 1)),
                page_size: size,
                dirty: pde & (1 << 6) != 0,
            }));
        }
        let pte = read_u64(
            image,
            (pde & X64_FRAME_MASK) + u64::from((address >> 12) & 0x1ff) * 8,
        )?;
        Ok((pte & 1 != 0).then_some(X86PageMapping {
            physical_address: (pte & X64_FRAME_MASK) | (u64::from(address) & 0xfff),
            page_size: 0x1000,
            dirty: pte & (1 << 6) != 0,
        }))
    })();
    if let Ok(Some(mapping)) = pae_mapping {
        return Ok(Some(mapping));
    }
    let directory = root & 0xffff_f000;
    let pde = read_u32(image, directory + u64::from((address >> 22) & 0x3ff) * 4)?;
    if pde & 1 == 0 {
        return Ok(None);
    }
    if pde & (1 << 7) != 0 {
        let size = 1u64 << 22;
        return Ok(Some(X86PageMapping {
            physical_address: u64::from((pde & 0xffc0_0000) | (address & 0x3f_ffff)),
            page_size: size,
            dirty: pde & (1 << 6) != 0,
        }));
    }
    let pte = read_u32(
        image,
        u64::from(pde & 0xffff_f000) + u64::from((address >> 12) & 0x3ff) * 4,
    )?;
    if pte & 1 == 0 {
        return Ok(None);
    }
    Ok(Some(X86PageMapping {
        physical_address: u64::from((pte & 0xffff_f000) | (address & 0xfff)),
        page_size: 0x1000,
        dirty: pte & (1 << 6) != 0,
    }))
}

/// Find kernel virtual aliases for selected physical addresses by walking the
/// upper half of an x86_64 address space. This is useful when a structure scan
/// has a physical object address but the structure itself contains kernel
/// virtual pointers. Every returned mapping is derived from the supplied CR3;
/// callers should still validate the bytes read through that mapping.
pub fn map_kernel_physical_addresses_x86_64(
    image: &MemoryImage,
    directory_table_base: u64,
    physical_addresses: &[u64],
) -> Result<HashMap<u64, Vec<u64>>> {
    let targets = physical_addresses.iter().copied().collect::<HashSet<_>>();
    let mut mappings = HashMap::<u64, Vec<u64>>::new();
    if targets.is_empty() {
        return Ok(mappings);
    }

    let root = directory_table_base & X64_FRAME_MASK;
    if root == 0 {
        return Ok(mappings);
    }
    let mut visited = HashSet::<(u64, u8, u64)>::new();
    for pml4_index in 256u64..512 {
        let entry = read_u64(image, root + pml4_index * 8)?;
        if entry & 1 == 0 || entry & (1 << 7) != 0 {
            continue;
        }
        walk_kernel_page_tables(
            image,
            entry & X64_FRAME_MASK,
            3,
            pml4_index << 39,
            &targets,
            &mut mappings,
            &mut visited,
            47,
        )?;
    }
    for aliases in mappings.values_mut() {
        aliases.sort_unstable();
        aliases.dedup();
    }
    Ok(mappings)
}

/// Find kernel virtual aliases in a five-level x86_64 address space.
pub fn map_kernel_physical_addresses_x86_64_la57(
    image: &MemoryImage,
    directory_table_base: u64,
    physical_addresses: &[u64],
) -> Result<HashMap<u64, Vec<u64>>> {
    let targets = physical_addresses.iter().copied().collect::<HashSet<_>>();
    let mut mappings = HashMap::<u64, Vec<u64>>::new();
    if targets.is_empty() {
        return Ok(mappings);
    }
    let root = directory_table_base & X64_FRAME_MASK;
    if root == 0 {
        return Ok(mappings);
    }
    let mut visited = HashSet::<(u64, u8, u64)>::new();
    for pml5_index in 256u64..512 {
        let entry = read_u64(image, root + pml5_index * 8)?;
        if entry & 1 == 0 || entry & (1 << 7) != 0 {
            continue;
        }
        walk_kernel_page_tables(
            image,
            entry & X64_FRAME_MASK,
            4,
            pml5_index << 48,
            &targets,
            &mut mappings,
            &mut visited,
            56,
        )?;
    }
    normalize_mappings(&mut mappings);
    Ok(mappings)
}

/// Map selected physical pages to their kernel virtual aliases using an
/// indexed walk over the mapped page tables.
pub fn map_kernel_physical_pages_x86_64(
    image: &MemoryImage,
    directory_table_base: u64,
    physical_pages: &[u64],
) -> Result<HashMap<u64, Vec<u64>>> {
    let targets = physical_pages
        .iter()
        .map(|address| address & !0xfff)
        .collect::<BTreeSet<_>>();
    let mut mappings = HashMap::new();
    if targets.is_empty() {
        return Ok(mappings);
    }
    let root = directory_table_base & X64_FRAME_MASK;
    if root == 0 {
        return Ok(mappings);
    }
    let mut visited = HashSet::new();
    for pml4_index in 256u64..512 {
        let entry = read_u64(image, root + pml4_index * 8)?;
        if entry & 1 == 0 || entry & (1 << 7) != 0 {
            continue;
        }
        walk_kernel_page_aliases(
            image,
            entry & X64_FRAME_MASK,
            3,
            pml4_index << 39,
            &targets,
            &mut mappings,
            &mut visited,
        )?;
    }
    for aliases in mappings.values_mut() {
        aliases.sort_unstable();
        aliases.dedup();
    }
    Ok(mappings)
}

fn walk_kernel_page_aliases(
    image: &MemoryImage,
    table: u64,
    level: u8,
    prefix: u64,
    targets: &BTreeSet<u64>,
    mappings: &mut HashMap<u64, Vec<u64>>,
    visited: &mut HashSet<(u64, u8, u64)>,
) -> Result<()> {
    if table == 0 || !visited.insert((table, level, prefix)) {
        return Ok(());
    }
    let shift = 12 + 9 * (level as u32 - 1);
    for index in 0..512u64 {
        let entry = read_u64(image, table + index * 8)?;
        if entry & 1 == 0 {
            continue;
        }
        let virtual_prefix = prefix | (index << shift);
        let large_page = entry & (1 << 7) != 0;
        let (frame, page_size) = match level {
            1 => (entry & X64_FRAME_MASK, 0x1000),
            2 if large_page => (entry & 0x000f_ffff_ffe0_0000, 0x20_0000),
            3 if large_page => (entry & 0x000f_ffff_c000_0000, 0x4000_0000),
            _ => {
                walk_kernel_page_aliases(
                    image,
                    entry & X64_FRAME_MASK,
                    level - 1,
                    virtual_prefix,
                    targets,
                    mappings,
                    visited,
                )?;
                continue;
            }
        };
        if page_size == 0x1000 {
            if targets.contains(&frame) {
                let mut virtual_address = virtual_prefix;
                if virtual_address & (1 << 47) != 0 {
                    virtual_address |= 0xffff_0000_0000_0000;
                }
                mappings.entry(frame).or_default().push(virtual_address);
            }
        } else {
            for physical in targets.range(frame..frame + page_size) {
                let mut virtual_address = virtual_prefix | (*physical - frame);
                if virtual_address & (1 << 47) != 0 {
                    virtual_address |= 0xffff_0000_0000_0000;
                }
                mappings
                    .entry(*physical)
                    .or_default()
                    .push(virtual_address & !0xfff);
            }
        }
    }
    Ok(())
}

/// Reverse-map selected physical pages into the lower, user-mode half of an
/// x86_64 process address space. Results must still be validated as process
/// virtual addresses by the caller.
pub fn map_user_physical_addresses_x86_64(
    image: &MemoryImage,
    directory_table_base: u64,
    physical_addresses: &[u64],
) -> Result<HashMap<u64, Vec<u64>>> {
    let targets = physical_addresses.iter().copied().collect::<HashSet<_>>();
    let mut mappings = HashMap::<u64, Vec<u64>>::new();
    if targets.is_empty() {
        return Ok(mappings);
    }
    let root = directory_table_base & X64_FRAME_MASK;
    if root == 0 {
        return Ok(mappings);
    }
    let mut visited = HashSet::<(u64, u8, u64)>::new();
    for pml4_index in 0u64..256 {
        let entry = read_u64(image, root + pml4_index * 8)?;
        if entry & 1 == 0 || entry & (1 << 7) != 0 {
            continue;
        }
        walk_kernel_page_tables(
            image,
            entry & X64_FRAME_MASK,
            3,
            pml4_index << 39,
            &targets,
            &mut mappings,
            &mut visited,
            47,
        )?;
    }
    normalize_mappings(&mut mappings);
    Ok(mappings)
}

/// Reverse-map user physical addresses through present or Windows transition
/// PTEs in an x86_64 process. Transition entries retain a recoverable page
/// frame even when the hardware present bit is clear.
pub fn map_user_physical_addresses_windows_x86_64(
    image: &MemoryImage,
    directory_table_base: u64,
    physical_addresses: &[u64],
) -> Result<HashMap<u64, Vec<u64>>> {
    let targets = physical_addresses.iter().copied().collect::<HashSet<_>>();
    let mut mappings = HashMap::<u64, Vec<u64>>::new();
    if targets.is_empty() {
        return Ok(mappings);
    }
    let root = directory_table_base & X64_FRAME_MASK;
    if root == 0 {
        return Ok(mappings);
    }
    let mut visited = HashSet::<(u64, u8, u64)>::new();
    for pml4_index in 0u64..256 {
        let entry = read_u64(image, root + pml4_index * 8)?;
        if entry & 1 == 0 || entry & (1 << 7) != 0 {
            continue;
        }
        walk_user_transition_page_tables(
            image,
            entry & X64_FRAME_MASK,
            3,
            pml4_index << 39,
            &targets,
            &mut mappings,
            &mut visited,
        )?;
    }
    normalize_mappings(&mut mappings);
    Ok(mappings)
}

#[allow(clippy::too_many_arguments)]
fn walk_kernel_page_tables(
    image: &MemoryImage,
    table: u64,
    level: u8,
    prefix: u64,
    targets: &HashSet<u64>,
    mappings: &mut HashMap<u64, Vec<u64>>,
    visited: &mut HashSet<(u64, u8, u64)>,
    canonical_bit: u32,
) -> Result<()> {
    if table == 0 || !visited.insert((table, level, prefix)) {
        return Ok(());
    }
    let shift = 12 + 9 * (level as u32 - 1);
    for index in 0..512u64 {
        let entry = read_u64(image, table + index * 8)?;
        if entry & 1 == 0 {
            continue;
        }
        let virtual_prefix = prefix | (index << shift);
        let large_page = entry & (1 << 7) != 0;
        let (frame, page_size) = match level {
            1 => (entry & X64_FRAME_MASK, 0x1000),
            2 if large_page => (entry & 0x000f_ffff_ffe0_0000, 0x20_0000),
            3 if large_page => (entry & 0x000f_ffff_c000_0000, 0x4000_0000),
            _ => {
                walk_kernel_page_tables(
                    image,
                    entry & X64_FRAME_MASK,
                    level - 1,
                    virtual_prefix,
                    targets,
                    mappings,
                    visited,
                    canonical_bit,
                )?;
                continue;
            }
        };
        for physical in targets {
            if *physical >= frame && *physical < frame + page_size {
                let mut virtual_address = virtual_prefix | (*physical - frame);
                if virtual_address & (1 << canonical_bit) != 0 {
                    virtual_address |= u64::MAX << (canonical_bit + 1);
                }
                mappings.entry(*physical).or_default().push(virtual_address);
            }
        }
    }
    Ok(())
}

fn walk_user_transition_page_tables(
    image: &MemoryImage,
    table: u64,
    level: u8,
    prefix: u64,
    targets: &HashSet<u64>,
    mappings: &mut HashMap<u64, Vec<u64>>,
    visited: &mut HashSet<(u64, u8, u64)>,
) -> Result<()> {
    if table == 0 || !visited.insert((table, level, prefix)) {
        return Ok(());
    }
    let shift = 12 + 9 * (level as u32 - 1);
    for index in 0..512u64 {
        let entry = read_u64(image, table + index * 8)?;
        let transition = level == 1 && entry & (1 << 11) != 0 && entry & (1 << 10) == 0;
        if entry & 1 == 0 && !transition {
            continue;
        }
        let virtual_prefix = prefix | (index << shift);
        let large_page = entry & (1 << 7) != 0;
        let (frame, page_size) = match level {
            1 => (entry & X64_FRAME_MASK, 0x1000),
            2 if large_page => (entry & 0x000f_ffff_ffe0_0000, 0x20_0000),
            3 if large_page => (entry & 0x000f_ffff_c000_0000, 0x4000_0000),
            _ => {
                walk_user_transition_page_tables(
                    image,
                    entry & X64_FRAME_MASK,
                    level - 1,
                    virtual_prefix,
                    targets,
                    mappings,
                    visited,
                )?;
                continue;
            }
        };
        for physical in targets {
            if *physical >= frame && *physical < frame + page_size {
                let mut virtual_address = virtual_prefix | (*physical - frame);
                if virtual_address & (1 << 47) != 0 {
                    virtual_address |= 0xffff_0000_0000_0000;
                }
                mappings.entry(*physical).or_default().push(virtual_address);
            }
        }
    }
    Ok(())
}

/// Reverse-map selected page-frame addresses through a 32-bit kernel address
/// space. The CR3 alignment distinguishes legacy non-PAE paging from the XP
/// PAE convention already supported by `translate_x86`.
pub fn map_kernel_physical_addresses_x86(
    image: &MemoryImage,
    directory_table_base: u64,
    physical_addresses: &[u64],
) -> Result<HashMap<u64, Vec<u64>>> {
    let targets = physical_addresses.iter().copied().collect::<HashSet<_>>();
    let mut mappings = HashMap::<u64, Vec<u64>>::new();
    if targets.is_empty() {
        return Ok(mappings);
    }
    if directory_table_base & 0xfff != 0 {
        map_kernel_physical_addresses_x86_pae_into(
            image,
            directory_table_base,
            &targets,
            &mut mappings,
        )?;
    } else {
        map_kernel_physical_addresses_x86_non_pae_into(
            image,
            directory_table_base,
            &targets,
            &mut mappings,
        )?;
    }
    for aliases in mappings.values_mut() {
        aliases.sort_unstable();
        aliases.dedup();
    }
    Ok(mappings)
}

/// Reverse-map selected kernel pages using the explicitly selected legacy
/// non-PAE x86 page-table format.
pub fn map_kernel_physical_addresses_x86_non_pae(
    image: &MemoryImage,
    directory_table_base: u64,
    physical_addresses: &[u64],
) -> Result<HashMap<u64, Vec<u64>>> {
    let targets = physical_addresses.iter().copied().collect::<HashSet<_>>();
    let mut mappings = HashMap::<u64, Vec<u64>>::new();
    if !targets.is_empty() {
        map_kernel_physical_addresses_x86_non_pae_into(
            image,
            directory_table_base,
            &targets,
            &mut mappings,
        )?;
    }
    normalize_mappings(&mut mappings);
    Ok(mappings)
}

/// Reverse-map selected physical pages in user space when the image is known
/// to use PAE, including page-aligned CR3 roots.
pub fn map_user_physical_addresses_x86_pae(
    image: &MemoryImage,
    directory_table_base: u64,
    physical_addresses: &[u64],
) -> Result<HashMap<u64, Vec<u64>>> {
    let targets = physical_addresses.iter().copied().collect::<HashSet<_>>();
    let mut mappings = HashMap::<u64, Vec<u64>>::new();
    let pdpt = directory_table_base & 0xffff_ffe0;
    if pdpt == 0 {
        return Ok(mappings);
    }
    for pdpt_index in 0u64..2 {
        let pdpte = read_u64(image, pdpt + pdpt_index * 8)?;
        if pdpte & 1 == 0 {
            continue;
        }
        let directory = pdpte & X64_FRAME_MASK;
        for directory_index in 0..512u64 {
            let pde = read_u64(image, directory + directory_index * 8)?;
            if pde & 1 == 0 {
                continue;
            }
            let virtual_prefix = (pdpt_index << 30) | (directory_index << 21);
            if pde & (1 << 7) != 0 {
                add_reverse_mappings(
                    &targets,
                    &mut mappings,
                    pde & 0x000f_ffff_ffe0_0000,
                    0x20_0000,
                    virtual_prefix,
                );
                continue;
            }
            let table = pde & X64_FRAME_MASK;
            for table_index in 0..512u64 {
                let pte = read_u64(image, table + table_index * 8)?;
                if pte & 1 == 0 {
                    continue;
                }
                add_reverse_mappings(
                    &targets,
                    &mut mappings,
                    pte & X64_FRAME_MASK,
                    0x1000,
                    virtual_prefix | (table_index << 12),
                );
            }
        }
    }
    normalize_mappings(&mut mappings);
    Ok(mappings)
}

/// Reverse-map selected physical pages through an explicitly selected
/// non-PAE x86 user address space.
pub fn map_user_physical_addresses_x86_non_pae(
    image: &MemoryImage,
    directory_table_base: u64,
    physical_addresses: &[u64],
) -> Result<HashMap<u64, Vec<u64>>> {
    let targets = physical_addresses.iter().copied().collect::<HashSet<_>>();
    let mut mappings = HashMap::<u64, Vec<u64>>::new();
    if targets.is_empty() {
        return Ok(mappings);
    }
    let directory = directory_table_base & 0xffff_f000;
    if directory == 0 {
        return Ok(mappings);
    }
    for directory_index in 0..512u64 {
        let entry = read_u32(image, directory + directory_index * 4)?;
        if entry & 1 == 0 {
            continue;
        }
        let virtual_prefix = directory_index << 22;
        if entry & (1 << 7) != 0 {
            add_reverse_mappings(
                &targets,
                &mut mappings,
                u64::from(entry & 0xffc0_0000),
                0x40_0000,
                virtual_prefix,
            );
            continue;
        }
        let table = u64::from(entry & 0xffff_f000);
        for table_index in 0..1024u64 {
            let pte = read_u32(image, table + table_index * 4)?;
            if pte & 1 == 0 {
                continue;
            }
            add_reverse_mappings(
                &targets,
                &mut mappings,
                u64::from(pte & 0xffff_f000),
                0x1000,
                virtual_prefix | (table_index << 12),
            );
        }
    }
    normalize_mappings(&mut mappings);
    Ok(mappings)
}

fn map_kernel_physical_addresses_x86_non_pae_into(
    image: &MemoryImage,
    directory_table_base: u64,
    targets: &HashSet<u64>,
    mappings: &mut HashMap<u64, Vec<u64>>,
) -> Result<()> {
    let directory = directory_table_base & 0xffff_f000;
    if directory == 0 {
        return Ok(());
    }
    for directory_index in 512u64..1024 {
        let entry = read_u32(image, directory + directory_index * 4)?;
        if entry & 1 == 0 {
            continue;
        }
        let virtual_prefix = directory_index << 22;
        if entry & (1 << 7) != 0 {
            add_reverse_mappings(
                targets,
                mappings,
                (entry & 0xffc0_0000) as u64,
                0x400000,
                virtual_prefix,
            );
            continue;
        }
        let table = (entry & 0xffff_f000) as u64;
        for table_index in 0..1024u64 {
            let pte = read_u32(image, table + table_index * 4)?;
            if pte & 1 == 0 {
                continue;
            }
            add_reverse_mappings(
                targets,
                mappings,
                (pte & 0xffff_f000) as u64,
                0x1000,
                virtual_prefix | (table_index << 12),
            );
        }
    }
    Ok(())
}

/// Find kernel virtual aliases with 32-bit PAE paging even when CR3 is
/// page-aligned and its low bits do not distinguish a PDPT from a page table.
pub fn map_kernel_physical_addresses_x86_pae(
    image: &MemoryImage,
    directory_table_base: u64,
    physical_addresses: &[u64],
) -> Result<HashMap<u64, Vec<u64>>> {
    let targets = physical_addresses.iter().copied().collect::<HashSet<_>>();
    let mut mappings = HashMap::<u64, Vec<u64>>::new();
    map_kernel_physical_addresses_x86_pae_into(
        image,
        directory_table_base,
        &targets,
        &mut mappings,
    )?;
    for aliases in mappings.values_mut() {
        aliases.sort_unstable();
        aliases.dedup();
    }
    Ok(mappings)
}

fn normalize_mappings(mappings: &mut HashMap<u64, Vec<u64>>) {
    for aliases in mappings.values_mut() {
        aliases.sort_unstable();
        aliases.dedup();
    }
}

fn map_kernel_physical_addresses_x86_pae_into(
    image: &MemoryImage,
    directory_table_base: u64,
    targets: &HashSet<u64>,
    mappings: &mut HashMap<u64, Vec<u64>>,
) -> Result<()> {
    let pdpt = directory_table_base & 0xffff_ffe0;
    if pdpt == 0 {
        return Ok(());
    }
    for pdpt_index in 2u64..4 {
        let pdpte = read_u64(image, pdpt + pdpt_index * 8)?;
        if pdpte & 1 == 0 {
            continue;
        }
        let directory = pdpte & X64_FRAME_MASK;
        for directory_index in 0..512u64 {
            let pde = read_u64(image, directory + directory_index * 8)?;
            if pde & 1 == 0 {
                continue;
            }
            let virtual_prefix = (pdpt_index << 30) | (directory_index << 21);
            if pde & (1 << 7) != 0 {
                add_reverse_mappings(
                    targets,
                    mappings,
                    pde & 0x000f_ffff_ffe0_0000,
                    0x20_0000,
                    virtual_prefix,
                );
                continue;
            }
            let table = pde & X64_FRAME_MASK;
            for table_index in 0..512u64 {
                let pte = read_u64(image, table + table_index * 8)?;
                if pte & 1 == 0 {
                    continue;
                }
                add_reverse_mappings(
                    targets,
                    mappings,
                    pte & X64_FRAME_MASK,
                    0x1000,
                    virtual_prefix | (table_index << 12),
                );
            }
        }
    }
    Ok(())
}

fn add_reverse_mappings(
    targets: &HashSet<u64>,
    mappings: &mut HashMap<u64, Vec<u64>>,
    frame: u64,
    page_size: u64,
    virtual_prefix: u64,
) {
    for physical in targets {
        if *physical >= frame && *physical < frame + page_size {
            mappings
                .entry(*physical)
                .or_default()
                .push(virtual_prefix | (*physical - frame));
        }
    }
}

/// Translate a canonical x86_64 virtual address through a four-level page table.
/// `directory_table_base` is the process CR3 value and may contain low control bits.
pub fn translate_x86_64(
    image: &MemoryImage,
    directory_table_base: u64,
    virtual_address: u64,
) -> Result<Option<u64>> {
    translate_x86_64_impl(
        image,
        directory_table_base,
        virtual_address,
        false,
        X64_FRAME_MASK,
    )
}

/// Translate a canonical 57-bit x86_64 virtual address through a five-level
/// page table (PML5 -> PML4 -> PDPT -> PD -> PT).
pub fn translate_x86_64_la57(
    image: &MemoryImage,
    directory_table_base: u64,
    virtual_address: u64,
) -> Result<Option<u64>> {
    let upper = virtual_address >> 57;
    let sign = (virtual_address >> 56) & 1;
    if (sign == 0 && upper != 0) || (sign == 1 && upper != 0x7f) {
        return Ok(None);
    }
    let indices = [
        (virtual_address >> 48) & 0x1ff,
        (virtual_address >> 39) & 0x1ff,
        (virtual_address >> 30) & 0x1ff,
        (virtual_address >> 21) & 0x1ff,
        (virtual_address >> 12) & 0x1ff,
    ];
    let mut table = directory_table_base & X64_FRAME_MASK;
    if table == 0 {
        return Ok(None);
    }
    for (level, index) in indices.into_iter().enumerate() {
        let entry_address = table
            .checked_add(index * 8)
            .context("x86_64 LA57 page table address overflow")?;
        let entry = read_u64(image, entry_address)?;
        if entry & 1 == 0 {
            return Ok(None);
        }
        if level == 2 && entry & (1 << 7) != 0 {
            let frame = entry & 0x000f_ffff_c000_0000;
            return Ok(Some(frame | (virtual_address & 0x3fff_ffff)));
        }
        if level == 3 && entry & (1 << 7) != 0 {
            let frame = entry & 0x000f_ffff_ffe0_0000;
            return Ok(Some(frame | (virtual_address & 0x1f_ffff)));
        }
        table = entry & X64_FRAME_MASK;
        if table == 0 {
            return Ok(None);
        }
        if level == 4 {
            return Ok(Some(table | (virtual_address & (PAGE_SIZE - 1))));
        }
    }
    Ok(None)
}

/// Translate Windows x86_64 virtual addresses, including transition PTEs.
/// Windows may retain a valid page frame in a non-present transition entry;
/// forensic readers can still recover the bytes from that frame.
pub fn translate_windows_x86_64(
    image: &MemoryImage,
    directory_table_base: u64,
    virtual_address: u64,
) -> Result<Option<u64>> {
    translate_x86_64_impl(
        image,
        directory_table_base,
        virtual_address,
        true,
        windows_x64_frame_mask(image),
    )
}

/// Return whether the present leaf entry for a Windows AMD64 virtual address
/// has its hardware dirty bit set. Unmapped and transition entries return None.
pub(crate) fn windows_x86_64_page_dirty(
    image: &MemoryImage,
    directory_table_base: u64,
    virtual_address: u64,
) -> Result<Option<bool>> {
    let upper = virtual_address >> 48;
    let sign = (virtual_address >> 47) & 1;
    if (sign == 0 && upper != 0) || (sign == 1 && upper != 0xffff) {
        return Ok(None);
    }
    let indices = [
        (virtual_address >> 39) & 0x1ff,
        (virtual_address >> 30) & 0x1ff,
        (virtual_address >> 21) & 0x1ff,
        (virtual_address >> 12) & 0x1ff,
    ];
    let mask = windows_x64_frame_mask(image);
    let mut table = directory_table_base & mask;
    if table == 0 {
        return Ok(None);
    }
    for (level, index) in indices.into_iter().enumerate() {
        let entry = read_u64(image, table + index * 8)?;
        if entry & 1 == 0 {
            return Ok(None);
        }
        if level == 3 || ((level == 1 || level == 2) && entry & (1 << 7) != 0) {
            return Ok(Some(entry & (1 << 6) != 0));
        }
        table = entry & mask;
        if table == 0 {
            return Ok(None);
        }
    }
    Ok(None)
}

fn translate_x86_64_impl(
    image: &MemoryImage,
    directory_table_base: u64,
    virtual_address: u64,
    allow_transition: bool,
    frame_mask: u64,
) -> Result<Option<u64>> {
    let upper = virtual_address >> 48;
    let sign = (virtual_address >> 47) & 1;
    if (sign == 0 && upper != 0) || (sign == 1 && upper != 0xffff) {
        return Ok(None);
    }
    let indices = [
        (virtual_address >> 39) & 0x1ff,
        (virtual_address >> 30) & 0x1ff,
        (virtual_address >> 21) & 0x1ff,
        (virtual_address >> 12) & 0x1ff,
    ];
    let mut table = directory_table_base & frame_mask;
    if table == 0 {
        return Ok(None);
    }
    for (level, index) in indices.into_iter().enumerate() {
        let entry_address = table
            .checked_add(index * 8)
            .context("x86_64 page table address overflow")?;
        let entry = read_u64(image, entry_address)?;
        let present = entry & 1 != 0;
        let transition = allow_transition && entry & (1 << 11) != 0 && entry & (1 << 10) == 0;
        if !present && !transition {
            return Ok(None);
        }
        if level == 1 && entry & (1 << 7) != 0 {
            let frame = entry & frame_mask & !0x3fff_ffff;
            return Ok(Some(frame | (virtual_address & 0x3fff_ffff)));
        }
        if level == 2 && entry & (1 << 7) != 0 {
            let frame = entry & frame_mask & !0x1f_ffff;
            return Ok(Some(frame | (virtual_address & 0x1f_ffff)));
        }
        table = entry & frame_mask;
        if table == 0 {
            return Ok(None);
        }
        if level == 3 {
            return Ok(Some(table | (virtual_address & (PAGE_SIZE - 1))));
        }
    }
    Ok(None)
}

/// Windows PTE software bits can occupy positions that a generic x86_64
/// physical-address mask would treat as PFN bits. Use the highest physical
/// address actually represented by the image to bound page-frame addresses.
/// Images without a physical map retain the architectural-width fallback.
fn windows_x64_frame_mask(image: &MemoryImage) -> u64 {
    let highest_address = image
        .memory_regions()
        .iter()
        .filter_map(|region| region.physical_start.checked_add(region.length))
        .max();
    let Some(highest_address) = highest_address.filter(|address| *address > 0) else {
        return X64_FRAME_MASK;
    };
    let address_bits = (u64::BITS - (highest_address - 1).leading_zeros()).clamp(12, 52);
    ((1u64 << address_bits) - 1) & !(PAGE_SIZE - 1)
}

/// Translate a 32-bit x86 virtual address using legacy two-level paging.
/// PAE images require a separate address-space format and are not guessed here.
pub fn translate_x86(
    image: &MemoryImage,
    directory_table_base: u64,
    virtual_address: u64,
) -> Result<Option<u64>> {
    if directory_table_base & 0xfff != 0 {
        return translate_x86_pae(image, directory_table_base, virtual_address);
    }
    translate_x86_non_pae(image, directory_table_base, virtual_address)
}

/// Translate using legacy 32-bit PAE paging. CR3 points to a 32-byte PDPT.
pub fn translate_x86_pae(
    image: &MemoryImage,
    directory_table_base: u64,
    virtual_address: u64,
) -> Result<Option<u64>> {
    translate_x86_pae_impl(image, directory_table_base, virtual_address, false)
}

/// Translate a Windows x86 PAE address, including a leaf transition PTE.
pub fn translate_windows_x86_pae(
    image: &MemoryImage,
    directory_table_base: u64,
    virtual_address: u64,
) -> Result<Option<u64>> {
    translate_x86_pae_impl(image, directory_table_base, virtual_address, true)
}

fn translate_x86_pae_impl(
    image: &MemoryImage,
    directory_table_base: u64,
    virtual_address: u64,
    allow_transition: bool,
) -> Result<Option<u64>> {
    if virtual_address > u32::MAX as u64 {
        return Ok(None);
    }
    let directory_pointer_table = directory_table_base & 0xffff_ffe0;
    if directory_pointer_table == 0 {
        return Ok(None);
    }
    let address = virtual_address as u32;
    let pdpt_index = (address >> 30) & 0x3;
    let directory_index = (address >> 21) & 0x1ff;
    let table_index = (address >> 12) & 0x1ff;
    let pdpte = read_u64(
        image,
        directory_pointer_table
            .checked_add((pdpt_index * 8) as u64)
            .context("PAE directory pointer address overflow")?,
    )?;
    if pdpte & 1 == 0 {
        return Ok(None);
    }
    let directory = pdpte & X64_FRAME_MASK;
    let pde = read_u64(
        image,
        directory
            .checked_add((directory_index * 8) as u64)
            .context("PAE page directory address overflow")?,
    )?;
    if pde & 1 == 0 {
        return Ok(None);
    }
    if pde & (1 << 7) != 0 {
        let frame = pde & 0x000f_ffff_ffe0_0000;
        return Ok(Some(frame | (address as u64 & 0x1f_ffff)));
    }
    let table = pde & X64_FRAME_MASK;
    let pte = read_u64(
        image,
        table
            .checked_add((table_index * 8) as u64)
            .context("PAE page table address overflow")?,
    )?;
    let transition = allow_transition && pte & (1 << 11) != 0 && pte & (1 << 10) == 0;
    if pte & 1 == 0 && !transition {
        return Ok(None);
    }
    Ok(Some(
        (pte & X64_FRAME_MASK) | (address as u64 & (PAGE_SIZE - 1)),
    ))
}

pub fn translate_x86_non_pae(
    image: &MemoryImage,
    directory_table_base: u64,
    virtual_address: u64,
) -> Result<Option<u64>> {
    translate_x86_non_pae_impl(image, directory_table_base, virtual_address, false)
}

/// Translate a Windows x86 non-PAE address, including a leaf transition PTE.
pub fn translate_windows_x86_non_pae(
    image: &MemoryImage,
    directory_table_base: u64,
    virtual_address: u64,
) -> Result<Option<u64>> {
    translate_x86_non_pae_impl(image, directory_table_base, virtual_address, true)
}

fn translate_x86_non_pae_impl(
    image: &MemoryImage,
    directory_table_base: u64,
    virtual_address: u64,
    allow_transition: bool,
) -> Result<Option<u64>> {
    if virtual_address > u32::MAX as u64 {
        return Ok(None);
    }
    let directory = directory_table_base & 0xffff_f000;
    if directory == 0 {
        return Ok(None);
    }
    let address = virtual_address as u32;
    let directory_index = (address >> 22) & 0x3ff;
    let table_index = (address >> 12) & 0x3ff;
    let directory_entry = read_u32(
        image,
        directory
            .checked_add((directory_index * 4) as u64)
            .context("x86 page directory address overflow")?,
    )?;
    if directory_entry & 1 == 0 {
        return Ok(None);
    }
    if directory_entry & (1 << 7) != 0 {
        let frame = (directory_entry & 0xffc0_0000) as u64;
        return Ok(Some(frame | (address as u64 & 0x3f_ffff)));
    }
    let table = (directory_entry & 0xffff_f000) as u64;
    let table_entry = read_u32(
        image,
        table
            .checked_add((table_index * 4) as u64)
            .context("x86 page table address overflow")?,
    )?;
    let transition =
        allow_transition && table_entry & (1 << 11) != 0 && table_entry & (1 << 10) == 0;
    if table_entry & 1 == 0 && !transition {
        return Ok(None);
    }
    Ok(Some(
        (table_entry & 0xffff_f000) as u64 | (address as u64 & (PAGE_SIZE - 1)),
    ))
}

/// Read process virtual memory across page boundaries. Unmapped or truncated
/// pages are errors, so callers cannot mistake a partial read for full evidence.
pub fn read_virtual_range_x86_64(
    image: &MemoryImage,
    directory_table_base: u64,
    virtual_address: u64,
    length: usize,
) -> Result<Vec<u8>> {
    read_virtual_range(image, virtual_address, length, |address| {
        translate_x86_64(image, directory_table_base, address)
    })
}

pub fn read_virtual_range_x86_64_la57(
    image: &MemoryImage,
    directory_table_base: u64,
    virtual_address: u64,
    length: usize,
) -> Result<Vec<u8>> {
    read_virtual_range(image, virtual_address, length, |address| {
        translate_x86_64_la57(image, directory_table_base, address)
    })
}

pub fn read_virtual_range_windows_x86_64(
    image: &MemoryImage,
    directory_table_base: u64,
    virtual_address: u64,
    length: usize,
) -> Result<Vec<u8>> {
    read_virtual_range(image, virtual_address, length, |address| {
        translate_windows_x86_64(image, directory_table_base, address)
    })
}

pub fn read_virtual_range_x86(
    image: &MemoryImage,
    directory_table_base: u64,
    virtual_address: u64,
    length: usize,
) -> Result<Vec<u8>> {
    read_virtual_range(image, virtual_address, length, |address| {
        translate_x86(image, directory_table_base, address)
    })
}

/// Read a 32-bit process range using PAE paging when the image's CR3 value is
/// page aligned and therefore cannot identify PAE through its low bits.
pub fn read_virtual_range_x86_pae(
    image: &MemoryImage,
    directory_table_base: u64,
    virtual_address: u64,
    length: usize,
) -> Result<Vec<u8>> {
    read_virtual_range(image, virtual_address, length, |address| {
        translate_x86_pae(image, directory_table_base, address)
    })
}

pub fn read_virtual_range_windows_x86_pae(
    image: &MemoryImage,
    directory_table_base: u64,
    virtual_address: u64,
    length: usize,
) -> Result<Vec<u8>> {
    read_virtual_range(image, virtual_address, length, |address| {
        translate_windows_x86_pae(image, directory_table_base, address)
    })
}

/// Read a 32-bit process range without assuming the paging mode from an
/// aligned CR3 value. A nonzero PDPT offset in bits 5–11 identifies a PAE
/// root. Otherwise, try both formats and accept a result only when exactly
/// one walk maps the whole range, or both walks return identical bytes. This
/// also handles PWT/PCD control bits without mistaking them for a PDPT offset.
pub fn read_virtual_range_x86_auto(
    image: &MemoryImage,
    directory_table_base: u64,
    virtual_address: u64,
    length: usize,
) -> Result<Vec<u8>> {
    if directory_table_base & 0x0fe0 != 0 {
        return read_virtual_range_x86_pae(image, directory_table_base, virtual_address, length);
    }
    let non_pae =
        read_virtual_range_x86_non_pae(image, directory_table_base, virtual_address, length);
    let pae = read_virtual_range_x86_pae(image, directory_table_base, virtual_address, length);
    match (non_pae, pae) {
        (Ok(bytes), Err(_)) | (Err(_), Ok(bytes)) => Ok(bytes),
        (Ok(non_pae), Ok(pae)) if non_pae == pae => Ok(non_pae),
        (Ok(_), Ok(_)) => anyhow::bail!(
            "page-aligned x86 root has conflicting non-PAE and PAE translations for the requested range"
        ),
        (Err(non_pae), Err(pae)) => anyhow::bail!(
            "requested range is unmapped using both non-PAE ({non_pae}) and PAE ({pae}) page tables"
        ),
    }
}

pub fn read_virtual_range_x86_non_pae(
    image: &MemoryImage,
    directory_table_base: u64,
    virtual_address: u64,
    length: usize,
) -> Result<Vec<u8>> {
    read_virtual_range(image, virtual_address, length, |address| {
        translate_x86_non_pae(image, directory_table_base, address)
    })
}

pub fn read_virtual_range_windows_x86_non_pae(
    image: &MemoryImage,
    directory_table_base: u64,
    virtual_address: u64,
    length: usize,
) -> Result<Vec<u8>> {
    read_virtual_range(image, virtual_address, length, |address| {
        translate_windows_x86_non_pae(image, directory_table_base, address)
    })
}

fn read_virtual_range<F>(
    image: &MemoryImage,
    virtual_address: u64,
    length: usize,
    mut translate: F,
) -> Result<Vec<u8>>
where
    F: FnMut(u64) -> Result<Option<u64>>,
{
    let mut output = Vec::with_capacity(length);
    let mut current = virtual_address;
    while output.len() < length {
        let physical = translate(current)?.ok_or_else(|| {
            anyhow::anyhow!("virtual address 0x{current:x} is not mapped in the process")
        })?;
        let page_remaining = (PAGE_SIZE - (current & (PAGE_SIZE - 1))) as usize;
        let amount = page_remaining.min(length - output.len());
        output.extend_from_slice(&image.read_page_frame_range(physical, amount)?);
        current = current
            .checked_add(amount as u64)
            .context("virtual read address overflow")?;
    }
    Ok(output)
}

fn read_u32(image: &MemoryImage, address: u64) -> Result<u32> {
    let bytes = image.read_page_frame_range(address, 4)?;
    Ok(u32::from_le_bytes(
        bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("short x86 page entry"))?,
    ))
}

fn read_u64(image: &MemoryImage, address: u64) -> Result<u64> {
    let bytes = image.read_page_frame_range(address, 8)?;
    Ok(u64::from_le_bytes(
        bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("short x86_64 page entry"))?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::MemoryImage;

    fn image_from(bytes: &[u8]) -> (tempfile::TempDir, MemoryImage) {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("pages.raw");
        std::fs::write(&path, bytes).unwrap();
        (directory, MemoryImage::open(path).unwrap())
    }

    fn windows_dump_from_pages() -> (tempfile::TempDir, MemoryImage) {
        let header_size = 0x2000usize;
        let run_base_page = 1u64;
        let page_count = 9u64;
        let mut bytes = vec![0; header_size + page_count as usize * PAGE_SIZE as usize];
        bytes[..8].copy_from_slice(b"PAGEDU64");
        bytes[0x10..0x18].copy_from_slice(&0x1000u64.to_le_bytes());
        bytes[0xf98..0xf9c].copy_from_slice(&1u32.to_le_bytes());
        bytes[0x88..0x8c].copy_from_slice(&1u32.to_le_bytes());
        bytes[0x90..0x98].copy_from_slice(&page_count.to_le_bytes());
        bytes[0x98..0xa0].copy_from_slice(&run_base_page.to_le_bytes());
        bytes[0xa0..0xa8].copy_from_slice(&page_count.to_le_bytes());

        let mut put_physical_u64 = |physical: usize, value: u64| {
            let offset = header_size + physical - run_base_page as usize * PAGE_SIZE as usize;
            bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        };
        put_physical_u64(0x1800, 0x2003);
        put_physical_u64(0x2000, 0x3003);
        put_physical_u64(0x3000, 0x4003);
        // Bit 49 is outside the image's represented physical-address range.
        // Windows uses high PTE bits for software metadata on this layout.
        put_physical_u64(0x4000, (1 << 49) | 0x8003);
        let target_offset = header_size + 0x8000 - run_base_page as usize * PAGE_SIZE as usize;
        bytes[target_offset..target_offset + 4].copy_from_slice(b"MAE!");

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("windows.dmp");
        std::fs::write(path, bytes).unwrap();
        let image = MemoryImage::open(directory.path().join("windows.dmp")).unwrap();
        (directory, image)
    }

    fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
        bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    #[test]
    fn translates_x86_64_pages_and_reads_across_a_virtual_page_boundary() {
        let mut bytes = vec![0; 0x9000];
        // CR3 -> PML4 -> PDPT -> PD -> PT. Map two adjacent virtual pages to
        // separate physical pages.
        put_u64(&mut bytes, 0x1000, 0x2000 | 3);
        put_u64(&mut bytes, 0x2000, 0x3000 | 3);
        put_u64(&mut bytes, 0x3000 + 2 * 8, 0x4000 | 3);
        put_u64(&mut bytes, 0x4000, 0x5000 | 3);
        put_u64(&mut bytes, 0x4000 + 8, 0x6000 | 3);
        bytes[0x5ffe..0x6000].copy_from_slice(b"ab");
        bytes[0x6000..0x6002].copy_from_slice(b"cd");
        let (_directory, image) = image_from(&bytes);

        assert_eq!(
            translate_x86_64(&image, 0x1000, 0x0040_0ffe).unwrap(),
            Some(0x5ffe)
        );
        assert_eq!(
            read_virtual_range_x86_64(&image, 0x1000, 0x0040_0ffe, 4).unwrap(),
            b"abcd"
        );
        assert!(
            translate_x86_64(&image, 0x1000, 0xffff_0000_0040_0000)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn translates_five_level_x86_64_addresses_and_reads_across_a_page_boundary() {
        let virtual_address = 0x0001_2345_6789_0ffeu64;
        let indices = [
            (virtual_address >> 48) & 0x1ff,
            (virtual_address >> 39) & 0x1ff,
            (virtual_address >> 30) & 0x1ff,
            (virtual_address >> 21) & 0x1ff,
            (virtual_address >> 12) & 0x1ff,
        ];
        let tables = [0x1000usize, 0x2000, 0x3000, 0x4000, 0x5000];
        let mut bytes = vec![0; 0x9000];
        for (index, table) in tables.iter().enumerate() {
            let next = if index + 1 == tables.len() {
                0x6000
            } else {
                tables[index + 1] as u64
            };
            put_u64(&mut bytes, table + indices[index] as usize * 8, next | 1);
        }
        put_u64(
            &mut bytes,
            tables[4] + ((indices[4] + 1) & 0x1ff) as usize * 8,
            0x7001,
        );
        bytes[0x6ffe..0x7000].copy_from_slice(b"AB");
        bytes[0x7000..0x7002].copy_from_slice(b"CD");
        let (_directory, image) = image_from(&bytes);

        assert_eq!(
            translate_x86_64_la57(&image, 0x1000, virtual_address).unwrap(),
            Some(0x6ffe)
        );
        assert_eq!(
            read_virtual_range_x86_64_la57(&image, 0x1000, virtual_address, 4).unwrap(),
            b"ABCD"
        );
        assert_eq!(
            crate::linux_vmcoreinfo::read_linux_virtual_range_x86_64(
                &image,
                0x1000,
                virtual_address,
                4
            )
            .unwrap(),
            b"ABCD"
        );
        assert_eq!(
            translate_x86_64_la57(&image, 0x1000, 0x0200_0000_0000_0000).unwrap(),
            None
        );
    }

    #[test]
    fn windows_translation_can_read_transition_pages_without_changing_generic_x64() {
        let mut bytes = vec![0; 0x7000];
        put_u64(&mut bytes, 0x1000, 0x2003);
        put_u64(&mut bytes, 0x2000, 0x3003);
        put_u64(&mut bytes, 0x3000 + 2 * 8, 0x4003);
        let va = 0x0040_0000;
        let pte_address = 0x4000;
        put_u64(&mut bytes, pte_address, 0x6000 | (1 << 11));
        bytes[0x6000..0x6004].copy_from_slice(b"page");
        let (_directory, image) = image_from(&bytes);

        assert_eq!(translate_x86_64(&image, 0x1000, va).unwrap(), None);
        assert_eq!(
            translate_windows_x86_64(&image, 0x1000, va).unwrap(),
            Some(0x6000)
        );
        assert_eq!(
            read_virtual_range_windows_x86_64(&image, 0x1000, va, 4).unwrap(),
            b"page"
        );
        put_u64(&mut bytes, pte_address, 0x6000 | (1 << 11) | (1 << 10));
        let (_directory, image) = image_from(&bytes);
        assert_eq!(translate_windows_x86_64(&image, 0x1000, va).unwrap(), None);
    }

    #[test]
    fn windows_x64_masks_pte_software_bits_using_captured_physical_ranges() {
        let (_directory, image) = windows_dump_from_pages();
        let va = 0xffff_8000_0000_0000;
        assert_eq!(
            translate_windows_x86_64(&image, 0x1000, va).unwrap(),
            Some(0x8000)
        );
        assert_eq!(
            read_virtual_range_windows_x86_64(&image, 0x1000, va, 4).unwrap(),
            b"MAE!"
        );
    }

    #[test]
    fn windows_x86_pae_and_non_pae_reads_accept_leaf_transition_entries() {
        let va = 0x0040_0000u64;
        let mut non_pae = vec![0; 0x7000];
        put_u32(&mut non_pae, 0x1000 + 4, 0x2003);
        put_u32(&mut non_pae, 0x2000, 0x6000 | (1 << 11));
        non_pae[0x6000..0x6004].copy_from_slice(b"NP32");
        let (_directory, image) = image_from(&non_pae);
        assert_eq!(translate_x86_non_pae(&image, 0x1000, va).unwrap(), None);
        assert_eq!(
            read_virtual_range_windows_x86_non_pae(&image, 0x1000, va, 4).unwrap(),
            b"NP32"
        );

        let mut pae = vec![0; 0x7000];
        put_u64(&mut pae, 0x1000, 0x2001);
        put_u64(&mut pae, 0x2000 + 2 * 8, 0x3001);
        put_u64(&mut pae, 0x3000, 0x6000 | (1 << 11));
        pae[0x6000..0x6004].copy_from_slice(b"PAE3");
        let (_directory, image) = image_from(&pae);
        assert_eq!(translate_x86_pae(&image, 0x1000, va).unwrap(), None);
        assert_eq!(
            read_virtual_range_windows_x86_pae(&image, 0x1000, va, 4).unwrap(),
            b"PAE3"
        );
    }

    #[test]
    fn reverse_maps_windows_user_transition_pages() {
        let mut bytes = vec![0; 0x9000];
        let virtual_address = 0x0040_0000u64;
        put_u64(&mut bytes, 0x1000, 0x2003);
        put_u64(&mut bytes, 0x2000, 0x3003);
        put_u64(&mut bytes, 0x3000 + 2 * 8, 0x4003);
        put_u64(&mut bytes, 0x4000, 0x7000 | (1 << 11));
        let (_directory, image) = image_from(&bytes);

        let mappings =
            map_user_physical_addresses_windows_x86_64(&image, 0x1000, &[0x7000]).unwrap();
        assert_eq!(mappings.get(&0x7000), Some(&vec![virtual_address]));
    }

    #[test]
    fn reverse_maps_selected_physical_addresses_in_the_kernel_half() {
        let mut bytes = vec![0; 0x9000];
        let virtual_address = 0xffff_fa80_0000_1000u64;
        let indices = [
            (virtual_address >> 39) & 0x1ff,
            (virtual_address >> 30) & 0x1ff,
            (virtual_address >> 21) & 0x1ff,
            (virtual_address >> 12) & 0x1ff,
        ];
        put_u64(&mut bytes, 0x1000 + indices[0] as usize * 8, 0x2003);
        put_u64(&mut bytes, 0x2000 + indices[1] as usize * 8, 0x3003);
        put_u64(&mut bytes, 0x3000 + indices[2] as usize * 8, 0x4003);
        put_u64(&mut bytes, 0x4000 + indices[3] as usize * 8, 0x7003);
        let (_directory, image) = image_from(&bytes);

        let mappings =
            map_kernel_physical_addresses_x86_64(&image, 0x1000, &[0x7000, 0x7008]).unwrap();
        assert_eq!(mappings.get(&0x7000), Some(&vec![virtual_address]));
        assert_eq!(mappings.get(&0x7008), Some(&vec![virtual_address + 8]));
    }

    #[test]
    fn reverse_maps_selected_kernel_physical_addresses_through_la57() {
        let mut bytes = vec![0; 0xa000];
        let virtual_address = 0xff12_3456_7890_1000u64;
        let indices = [
            (virtual_address >> 48) & 0x1ff,
            (virtual_address >> 39) & 0x1ff,
            (virtual_address >> 30) & 0x1ff,
            (virtual_address >> 21) & 0x1ff,
            (virtual_address >> 12) & 0x1ff,
        ];
        put_u64(&mut bytes, 0x1000 + indices[0] as usize * 8, 0x2003);
        put_u64(&mut bytes, 0x2000 + indices[1] as usize * 8, 0x3003);
        put_u64(&mut bytes, 0x3000 + indices[2] as usize * 8, 0x4003);
        put_u64(&mut bytes, 0x4000 + indices[3] as usize * 8, 0x5003);
        put_u64(&mut bytes, 0x5000 + indices[4] as usize * 8, 0x7003);
        let (_directory, image) = image_from(&bytes);

        let mappings =
            map_kernel_physical_addresses_x86_64_la57(&image, 0x1000, &[0x7000]).unwrap();
        assert_eq!(mappings.get(&0x7000), Some(&vec![virtual_address]));
        assert_eq!(
            translate_x86_64_la57(&image, 0x1000, virtual_address).unwrap(),
            Some(0x7000)
        );
    }

    #[test]
    fn reverse_maps_non_pae_and_pae_kernel_pages() {
        let mut non_pae = vec![0; 0x9000];
        let non_pae_va = 0x8123_4000u64;
        let directory_index = ((non_pae_va >> 22) & 0x3ff) as usize;
        let table_index = ((non_pae_va >> 12) & 0x3ff) as usize;
        put_u32(&mut non_pae, 0x1000 + directory_index * 4, 0x2003);
        put_u32(&mut non_pae, 0x2000 + table_index * 4, 0x7003);
        let (_directory, image) = image_from(&non_pae);
        let mappings = map_kernel_physical_addresses_x86(&image, 0x1000, &[0x7000]).unwrap();
        assert_eq!(mappings.get(&0x7000), Some(&vec![non_pae_va]));
        let explicit =
            map_kernel_physical_addresses_x86_non_pae(&image, 0x1000, &[0x7000]).unwrap();
        assert_eq!(explicit.get(&0x7000), Some(&vec![non_pae_va]));

        let mut pae = vec![0; 0x9000];
        let pae_va = 0x8123_4000u64;
        let pdpt = 0x1020usize;
        let pdpt_index = ((pae_va >> 30) & 3) as usize;
        let directory_index = ((pae_va >> 21) & 0x1ff) as usize;
        let table_index = ((pae_va >> 12) & 0x1ff) as usize;
        put_u64(&mut pae, pdpt + pdpt_index * 8, 0x2001);
        put_u64(&mut pae, 0x2000 + directory_index * 8, 0x3003);
        put_u64(&mut pae, 0x3000 + table_index * 8, 0x7003);
        let (_directory, image) = image_from(&pae);
        let mappings = map_kernel_physical_addresses_x86(&image, pdpt as u64, &[0x7000]).unwrap();
        assert_eq!(mappings.get(&0x7000), Some(&vec![pae_va]));
    }

    #[test]
    fn reverse_maps_non_pae_user_pages() {
        let mut bytes = vec![0; 0x5000];
        let virtual_address = 0x0040_3000u64;
        let directory_index = ((virtual_address >> 22) & 0x3ff) as usize;
        let table_index = ((virtual_address >> 12) & 0x3ff) as usize;
        put_u32(&mut bytes, 0x1000 + directory_index * 4, 0x2007);
        put_u32(&mut bytes, 0x2000 + table_index * 4, 0x4007);
        let (_directory, image) = image_from(&bytes);

        let mappings = map_user_physical_addresses_x86_non_pae(&image, 0x1000, &[0x4000]).unwrap();
        assert_eq!(mappings.get(&0x4000), Some(&vec![virtual_address]));
    }

    #[test]
    fn reverse_maps_page_aligned_xp_pae_pdpt_when_mode_is_known() {
        let mut pae = vec![0; 0x9000];
        let virtual_address = 0xe123_4000u64;
        let pdpt = 0x1000usize;
        let pdpt_index = ((virtual_address >> 30) & 3) as usize;
        let directory_index = ((virtual_address >> 21) & 0x1ff) as usize;
        let table_index = ((virtual_address >> 12) & 0x1ff) as usize;
        put_u64(&mut pae, pdpt + pdpt_index * 8, 0x2001);
        put_u64(&mut pae, 0x2000 + directory_index * 8, 0x3003);
        put_u64(&mut pae, 0x3000 + table_index * 8, 0x7003);
        let (_directory, image) = image_from(&pae);

        let automatic = map_kernel_physical_addresses_x86(&image, pdpt as u64, &[0x7000]).unwrap();
        assert!(!automatic.contains_key(&0x7000));
        let explicit =
            map_kernel_physical_addresses_x86_pae(&image, pdpt as u64, &[0x7000]).unwrap();
        assert_eq!(explicit.get(&0x7000), Some(&vec![virtual_address]));
    }

    #[test]
    fn reads_page_aligned_pae_root_when_non_pae_walk_cannot_map_the_range() {
        let mut bytes = vec![0; 0x9000];
        let virtual_address = 0x0040_2000u64;
        let pdpt_index = ((virtual_address >> 30) & 3) as usize;
        let directory_index = ((virtual_address >> 21) & 0x1ff) as usize;
        let table_index = ((virtual_address >> 12) & 0x1ff) as usize;
        put_u64(&mut bytes, 0x1000 + pdpt_index * 8, 0x2001);
        put_u64(&mut bytes, 0x2000 + directory_index * 8, 0x3003);
        put_u64(&mut bytes, 0x3000 + table_index * 8, 0x7003);
        bytes[0x7000..0x7008].copy_from_slice(b"PAE data");
        let (_directory, image) = image_from(&bytes);

        assert_eq!(
            read_virtual_range_x86_auto(&image, 0x1000, virtual_address, 8).unwrap(),
            b"PAE data"
        );
    }

    #[test]
    fn treats_x86_cr3_pwt_pcd_bits_as_ambiguous_not_as_a_pae_pdpt_offset() {
        let mut bytes = vec![0; 0x9000];
        let virtual_address = 0x0040_2000u64;
        let directory_index = ((virtual_address >> 22) & 0x3ff) as usize;
        let table_index = ((virtual_address >> 12) & 0x3ff) as usize;
        put_u32(&mut bytes, 0x1000 + directory_index * 4, 0x2003);
        put_u32(&mut bytes, 0x2000 + table_index * 4, 0x7003);
        bytes[0x7000..0x7006].copy_from_slice(b"nonPAE");
        let (_directory, image) = image_from(&bytes);

        assert_eq!(
            read_virtual_range_x86_auto(&image, 0x1018, virtual_address, 6).unwrap(),
            b"nonPAE"
        );
    }

    #[test]
    fn rejects_conflicting_pae_and_non_pae_walks_for_aligned_roots() {
        let mut bytes = vec![0; 0xa000];
        let virtual_address = 0x0020_2000u64;
        let pdpt_index = ((virtual_address >> 30) & 3) as usize;
        let pae_directory_index = ((virtual_address >> 21) & 0x1ff) as usize;
        let pae_table_index = ((virtual_address >> 12) & 0x1ff) as usize;
        put_u64(&mut bytes, 0x1000 + pdpt_index * 8, 0x2003);
        put_u64(&mut bytes, 0x2000 + pae_directory_index * 8, 0x8003);
        put_u64(&mut bytes, 0x8000 + pae_table_index * 8, 0x9003);
        bytes[0x9000..0x9004].copy_from_slice(b"PAE!");

        let non_pae_table_index = ((virtual_address >> 12) & 0x3ff) as usize;
        put_u32(&mut bytes, 0x2000 + non_pae_table_index * 4, 0x8003);
        bytes[0x8000..0x8004].copy_from_slice(b"x86!");
        let (_directory, image) = image_from(&bytes);

        let error = read_virtual_range_x86_auto(&image, 0x1000, virtual_address, 4).unwrap_err();
        assert!(format!("{error:#}").contains("conflicting non-PAE and PAE"));
    }

    #[test]
    fn handles_x86_large_pages_and_unmapped_addresses() {
        let mut bytes = vec![0; 0x8000];
        let virtual_address = 0x1200_0234u64;
        let directory = 0x1000usize;
        let entry_offset = directory + (((virtual_address as u32 >> 22) & 0x3ff) * 4) as usize;
        bytes[entry_offset..entry_offset + 4].copy_from_slice(&0x81u32.to_le_bytes());
        let (_directory, image) = image_from(&bytes);
        assert_eq!(
            translate_x86(&image, 0x1000, virtual_address).unwrap(),
            Some(0x234)
        );
        assert!(
            translate_x86(&image, 0x1000, 0x8000_0000)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn translates_x86_pae_addresses_from_a_32_byte_pdpt() {
        let mut bytes = vec![0; 0x9000];
        let address = 0x7ffd_b010u64;
        let pdpt = 0x1020usize;
        let directory = 0x2000usize;
        let table = 0x3000usize;
        let data = 0x4000usize;
        let pdpt_index = ((address >> 30) & 0x3) as usize;
        bytes[pdpt + pdpt_index * 8..pdpt + pdpt_index * 8 + 8]
            .copy_from_slice(&(directory as u64 | 1).to_le_bytes());
        let directory_index = ((address >> 21) & 0x1ff) as usize;
        bytes[directory + directory_index * 8..directory + directory_index * 8 + 8]
            .copy_from_slice(&(table as u64 | 1).to_le_bytes());
        let table_index = ((address >> 12) & 0x1ff) as usize;
        bytes[table + table_index * 8..table + table_index * 8 + 8]
            .copy_from_slice(&(data as u64 | 1).to_le_bytes());
        bytes[data + 0x10..data + 0x14].copy_from_slice(b"PAE!");
        let (_directory, image) = image_from(&bytes);
        assert_eq!(
            translate_x86(&image, pdpt as u64, address).unwrap(),
            Some(0x4010)
        );
        assert_eq!(
            read_virtual_range_x86(&image, pdpt as u64, address, 4).unwrap(),
            b"PAE!"
        );
    }
}
