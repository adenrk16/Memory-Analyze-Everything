use anyhow::Result;
use serde::Serialize;
use std::path::Path;

use crate::image::MemoryImage;
use crate::windows_kernel_modules::discover_pdb_kernel_base_for_symbol;
use crate::windows_processes::scan_windows_processes;
use crate::windows_symbols::{
    read_windows_pdb_array_member_count, read_windows_pdb_array_member_element_size,
    read_windows_pdb_enum_values, read_windows_pdb_symbol_rvas, read_windows_pdb_type_layouts,
};
use crate::x86_paging::read_virtual_range_windows_x86_64;

const MAX_REGIONS: usize = 256;
const MAX_TYPE_ARRAY_BYTES: usize = 16 * 1024 * 1024;
const LARGE_PAGE_SIZE: u64 = 2 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct WindowsVirtualRegion {
    pub region_type: String,
    pub type_index: u64,
    pub start_address: u64,
    pub end_address_inclusive: u64,
    pub size_bytes: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsVirtmapResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub symbol_source: Option<String>,
    pub kernel_base: Option<u64>,
    pub regions: Vec<WindowsVirtualRegion>,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Read Windows virtual-address region labels from an image-matched AMD64 PDB.
pub fn scan_windows_virtmap(image: &MemoryImage) -> Result<WindowsVirtmapResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    let Some(symbol_source) = processes.symbol_source.as_deref() else {
        return Ok(WindowsVirtmapResult {
            extractor: "windows_virtmap",
            status: "blocked",
            selected_layout: processes.selected_layout,
            symbol_source: None,
            kernel_base: None,
            regions: Vec::new(),
            truncated: false,
            diagnostics: vec![
                "A matching kernel PDB is required to locate and decode the system VA region table."
                    .into(),
            ],
            limitations: vec![
                "Currently supports AMD64 PDBs containing _MI_VISIBLE_STATE.SystemVaRegions, embedded SystemVaType, or standalone MiSystemVaType.",
            ],
        });
    };
    let Some(system) = processes.processes.iter().find(|process| process.pid == 4) else {
        return Ok(WindowsVirtmapResult {
            extractor: "windows_virtmap",
            status: "blocked",
            selected_layout: processes.selected_layout,
            symbol_source: Some(symbol_source.to_string()),
            kernel_base: None,
            regions: Vec::new(),
            truncated: false,
            diagnostics: vec!["The System process was not recovered.".into()],
            limitations: vec![
                "Currently supports only AMD64 PDBs containing _MI_VISIBLE_STATE.SystemVaRegions.",
            ],
        });
    };
    if system.directory_table_base == 0 {
        return Ok(WindowsVirtmapResult {
            extractor: "windows_virtmap",
            status: "blocked",
            selected_layout: processes.selected_layout,
            symbol_source: Some(symbol_source.to_string()),
            kernel_base: None,
            regions: Vec::new(),
            truncated: false,
            diagnostics: vec!["The System process has no directory-table base.".into()],
            limitations: vec![
                "Currently supports only AMD64 PDBs containing _MI_VISIBLE_STATE.SystemVaRegions.",
            ],
        });
    }

    let pdb_path = Path::new(symbol_source);
    let kernel_base =
        discover_pdb_kernel_base_for_symbol(image, symbol_source, system.directory_table_base)?;
    let Some(kernel_base) = kernel_base else {
        return Ok(WindowsVirtmapResult {
            extractor: "windows_virtmap",
            status: "blocked",
            selected_layout: processes.selected_layout,
            symbol_source: Some(symbol_source.to_string()),
            kernel_base: None,
            regions: Vec::new(),
            truncated: false,
            diagnostics: vec![
                "The kernel base could not be uniquely validated against the image CodeView identity."
                    .into(),
            ],
            limitations: vec![
                "Currently supports only AMD64 PDBs containing _MI_VISIBLE_STATE.SystemVaRegions.",
            ],
        });
    };

    let layouts =
        read_windows_pdb_type_layouts(pdb_path, &["_MI_VISIBLE_STATE", "_MI_SYSTEM_VA_REGION"])?;
    let Some(visible_layout) = layouts.get("_MI_VISIBLE_STATE") else {
        return scan_standalone_system_va_type(
            image,
            pdb_path,
            processes.selected_layout,
            symbol_source,
            kernel_base,
            system.directory_table_base,
        );
    };
    if !visible_layout.members.contains_key("SystemVaRegions")
        || !layouts.contains_key("_MI_SYSTEM_VA_REGION")
    {
        if !visible_layout.members.contains_key("SystemVaType") {
            return scan_standalone_system_va_type(
                image,
                pdb_path,
                processes.selected_layout,
                symbol_source,
                kernel_base,
                system.directory_table_base,
            );
        }
        return scan_visible_state_system_va_type(
            image,
            pdb_path,
            processes.selected_layout,
            symbol_source,
            kernel_base,
            system.directory_table_base,
            visible_layout,
        );
    }
    let Some(region_layout) = layouts.get("_MI_SYSTEM_VA_REGION") else {
        return Ok(blocked_result(
            processes.selected_layout,
            symbol_source,
            kernel_base,
            "The matching PDB does not define _MI_SYSTEM_VA_REGION.",
        ));
    };
    let Some(regions_offset) = visible_layout.members.get("SystemVaRegions").copied() else {
        return Ok(blocked_result(
            processes.selected_layout,
            symbol_source,
            kernel_base,
            "_MI_VISIBLE_STATE.SystemVaRegions is unavailable in this PDB.",
        ));
    };
    let Some(base_offset) = region_layout.members.get("BaseAddress").copied() else {
        return Ok(blocked_result(
            processes.selected_layout,
            symbol_source,
            kernel_base,
            "_MI_SYSTEM_VA_REGION.BaseAddress is unavailable in this PDB.",
        ));
    };
    let Some(size_offset) = region_layout.members.get("NumberOfBytes").copied() else {
        return Ok(blocked_result(
            processes.selected_layout,
            symbol_source,
            kernel_base,
            "_MI_SYSTEM_VA_REGION.NumberOfBytes is unavailable in this PDB.",
        ));
    };
    let Some(region_count) = read_windows_pdb_array_member_count(
        pdb_path,
        "_MI_VISIBLE_STATE",
        "SystemVaRegions",
        region_layout.size,
    )?
    else {
        return Ok(blocked_result(
            processes.selected_layout,
            symbol_source,
            kernel_base,
            "The PDB does not provide a fixed _MI_VISIBLE_STATE.SystemVaRegions array count.",
        ));
    };
    let enum_values = read_windows_pdb_enum_values(pdb_path, &["_MI_SYSTEM_VA_TYPE"])?
        .remove("_MI_SYSTEM_VA_TYPE")
        .unwrap_or_default();
    if enum_values.is_empty() {
        return Ok(blocked_result(
            processes.selected_layout,
            symbol_source,
            kernel_base,
            "The matching PDB does not define _MI_SYSTEM_VA_TYPE enum values.",
        ));
    }
    let symbols = read_windows_pdb_symbol_rvas(pdb_path, &["MiVisibleState"])?;
    let Some(Some(visible_state_rva)) = symbols.get("MiVisibleState") else {
        return Ok(blocked_result(
            processes.selected_layout,
            symbol_source,
            kernel_base,
            "The matching PDB does not provide the MiVisibleState symbol.",
        ));
    };
    let symbol_address = kernel_base.saturating_add(u64::from(*visible_state_rva));
    let pointer_bytes =
        read_virtual_range_windows_x86_64(image, system.directory_table_base, symbol_address, 8)?;
    let visible_state = u64::from_le_bytes(pointer_bytes[..8].try_into()?);
    if visible_state == 0 {
        return Ok(blocked_result(
            processes.selected_layout,
            symbol_source,
            kernel_base,
            "MiVisibleState points to a null _MI_VISIBLE_STATE object.",
        ));
    }
    let array_address = visible_state.saturating_add(regions_offset);
    let count = usize::try_from(region_count).unwrap_or(usize::MAX);
    let returned_count = count.min(MAX_REGIONS);
    let truncated = count > returned_count;
    let mut regions = Vec::new();
    let mut diagnostics = Vec::new();
    for index in 0..returned_count {
        let type_index = index as u64;
        let Some(region_type) = enum_values.get(&type_index) else {
            diagnostics.push(format!(
                "PDB enum has no _MI_SYSTEM_VA_TYPE label for SystemVaRegions[{index}]."
            ));
            continue;
        };
        let Some(address) =
            array_address.checked_add((index as u64).saturating_mul(region_layout.size))
        else {
            diagnostics.push(format!("SystemVaRegions[{index}] address overflowed."));
            continue;
        };
        let size = usize::try_from(region_layout.size).unwrap_or(usize::MAX);
        if size == 0
            || size > 4096
            || base_offset.saturating_add(8) > region_layout.size
            || size_offset.saturating_add(8) > region_layout.size
        {
            diagnostics.push(format!(
                "SystemVaRegions[{index}] has an invalid PDB layout."
            ));
            continue;
        }
        let Ok(bytes) =
            read_virtual_range_windows_x86_64(image, system.directory_table_base, address, size)
        else {
            diagnostics.push(format!("SystemVaRegions[{index}] could not be read."));
            continue;
        };
        let start =
            u64::from_le_bytes(bytes[base_offset as usize..base_offset as usize + 8].try_into()?);
        let size_bytes =
            u64::from_le_bytes(bytes[size_offset as usize..size_offset as usize + 8].try_into()?);
        let Some(end) = start.checked_add(size_bytes.saturating_sub(1)) else {
            diagnostics.push(format!("SystemVaRegions[{index}] end address overflowed."));
            continue;
        };
        if size_bytes == 0 {
            continue;
        }
        regions.push(WindowsVirtualRegion {
            region_type: region_type.clone(),
            type_index,
            start_address: start,
            end_address_inclusive: end,
            size_bytes,
        });
    }
    regions.sort_by(|left, right| {
        left.region_type
            .cmp(&right.region_type)
            .then(left.start_address.cmp(&right.start_address))
    });
    if truncated {
        diagnostics.push(format!(
            "PDB array contains {count} regions; output was limited to {MAX_REGIONS}."
        ));
    }
    Ok(WindowsVirtmapResult {
        extractor: "windows_virtmap",
        status: if diagnostics.is_empty() && !truncated {
            "partial"
        } else {
            "incomplete"
        },
        selected_layout: processes.selected_layout,
        symbol_source: Some(symbol_source.to_string()),
        kernel_base: Some(kernel_base),
        regions,
        truncated,
        diagnostics,
        limitations: vec![
            "Requires AMD64 and a matching PDB with one of the supported MiVisibleState/SystemVaType symbol layouts; x86-specific layouts and image comparison remain pending.",
        ],
    })
}

fn scan_visible_state_system_va_type(
    image: &MemoryImage,
    pdb_path: &Path,
    selected_layout: Option<&'static str>,
    symbol_source: &str,
    kernel_base: u64,
    system_dtb: u64,
    visible_layout: &crate::windows_symbols::WindowsPdbNamedTypeLayout,
) -> Result<WindowsVirtmapResult> {
    let Some(array_offset) = visible_layout.members.get("SystemVaType").copied() else {
        return Ok(blocked_result(
            selected_layout,
            symbol_source,
            kernel_base,
            "_MI_VISIBLE_STATE provides neither SystemVaRegions nor SystemVaType.",
        ));
    };
    let Some(element_size) =
        read_windows_pdb_array_member_element_size(pdb_path, "_MI_VISIBLE_STATE", "SystemVaType")?
    else {
        return Ok(blocked_result(
            selected_layout,
            symbol_source,
            kernel_base,
            "The PDB does not describe the SystemVaType element width.",
        ));
    };
    if !(1..=8).contains(&element_size) {
        return Ok(blocked_result(
            selected_layout,
            symbol_source,
            kernel_base,
            "The PDB describes an unsupported SystemVaType element width.",
        ));
    }
    let Some(entry_count) = read_windows_pdb_array_member_count(
        pdb_path,
        "_MI_VISIBLE_STATE",
        "SystemVaType",
        element_size,
    )?
    else {
        return Ok(blocked_result(
            selected_layout,
            symbol_source,
            kernel_base,
            "The PDB does not provide a fixed SystemVaType array count.",
        ));
    };
    let enums = read_windows_pdb_enum_values(pdb_path, &["_MI_SYSTEM_VA_TYPE"])?
        .remove("_MI_SYSTEM_VA_TYPE")
        .unwrap_or_default();
    if enums.is_empty() {
        return Ok(blocked_result(
            selected_layout,
            symbol_source,
            kernel_base,
            "The matching PDB does not define _MI_SYSTEM_VA_TYPE enum values.",
        ));
    }
    let symbols =
        read_windows_pdb_symbol_rvas(pdb_path, &["MiVisibleState", "MmSystemRangeStart"])?;
    let Some(Some(visible_rva)) = symbols.get("MiVisibleState") else {
        return Ok(blocked_result(
            selected_layout,
            symbol_source,
            kernel_base,
            "The matching PDB does not provide the MiVisibleState symbol.",
        ));
    };
    let Some(Some(system_range_rva)) = symbols.get("MmSystemRangeStart") else {
        return Ok(blocked_result(
            selected_layout,
            symbol_source,
            kernel_base,
            "The matching PDB does not provide the MmSystemRangeStart symbol.",
        ));
    };
    let read_u64_at = |address: u64| -> Result<u64> {
        let bytes = read_virtual_range_windows_x86_64(image, system_dtb, address, 8)?;
        Ok(u64::from_le_bytes(bytes[..8].try_into()?))
    };
    let visible_state = read_u64_at(kernel_base.saturating_add(u64::from(*visible_rva)))?;
    let system_range_start = read_u64_at(kernel_base.saturating_add(u64::from(*system_range_rva)))?;
    if visible_state == 0 || system_range_start == 0 {
        return Ok(blocked_result(
            selected_layout,
            symbol_source,
            kernel_base,
            "MiVisibleState or MmSystemRangeStart resolved to a null pointer.",
        ));
    }
    let total_bytes = entry_count.saturating_mul(element_size);
    let capped_bytes = usize::try_from(total_bytes)
        .unwrap_or(usize::MAX)
        .min(MAX_TYPE_ARRAY_BYTES);
    let capped_bytes = capped_bytes - capped_bytes % element_size as usize;
    if capped_bytes == 0 {
        return Ok(blocked_result(
            selected_layout,
            symbol_source,
            kernel_base,
            "SystemVaType has no readable elements within the configured bound.",
        ));
    }
    let array_address = visible_state.saturating_add(array_offset);
    let bytes =
        match read_virtual_range_windows_x86_64(image, system_dtb, array_address, capped_bytes) {
            Ok(bytes) => bytes,
            Err(error) => {
                let mut result = blocked_result(
                    selected_layout,
                    symbol_source,
                    kernel_base,
                    "The SystemVaType array could not be read from captured memory.",
                );
                result.diagnostics.push(format!("Read error: {error:#}"));
                return Ok(result);
            }
        };
    let element_size = element_size as usize;
    let mut regions = Vec::new();
    let mut diagnostics = Vec::new();
    let mut active_type = None::<u64>;
    let mut active_start = system_range_start;
    let mut active_size = 0u64;
    let mut truncated = total_bytes > capped_bytes as u64;
    for (index, raw) in bytes.chunks_exact(element_size).enumerate() {
        let mut encoded = [0u8; 8];
        encoded[..element_size].copy_from_slice(raw);
        let type_index = u64::from_le_bytes(encoded);
        let Some(start) =
            system_range_start.checked_add((index as u64).saturating_mul(LARGE_PAGE_SIZE))
        else {
            diagnostics.push("SystemVaType address arithmetic overflowed.".into());
            break;
        };
        if active_type == Some(type_index) {
            active_size = active_size.saturating_add(LARGE_PAGE_SIZE);
            continue;
        }
        if let Some(previous_type) = active_type {
            if regions.len() >= MAX_REGIONS {
                truncated = true;
                break;
            }
            let label = enums
                .get(&previous_type)
                .cloned()
                .unwrap_or_else(|| format!("Unknown({previous_type})"));
            if !enums.contains_key(&previous_type) {
                diagnostics.push(format!(
                    "PDB enum has no _MI_SYSTEM_VA_TYPE label for value {previous_type}."
                ));
            }
            regions.push(WindowsVirtualRegion {
                region_type: label,
                type_index: previous_type,
                start_address: active_start,
                end_address_inclusive: active_start.saturating_add(active_size.saturating_sub(1)),
                size_bytes: active_size,
            });
        }
        active_type = Some(type_index);
        active_start = start;
        active_size = LARGE_PAGE_SIZE;
    }
    if let Some(previous_type) = active_type
        && regions.len() < MAX_REGIONS
        && active_size != 0
    {
        let label = enums
            .get(&previous_type)
            .cloned()
            .unwrap_or_else(|| format!("Unknown({previous_type})"));
        if !enums.contains_key(&previous_type) {
            diagnostics.push(format!(
                "PDB enum has no _MI_SYSTEM_VA_TYPE label for value {previous_type}."
            ));
        }
        regions.push(WindowsVirtualRegion {
            region_type: label,
            type_index: previous_type,
            start_address: active_start,
            end_address_inclusive: active_start.saturating_add(active_size.saturating_sub(1)),
            size_bytes: active_size,
        });
    }
    if truncated {
        diagnostics.push(format!(
            "SystemVaType contains {entry_count} entries; the scan was bounded to {capped_bytes} bytes and {MAX_REGIONS} output regions."
        ));
    }
    regions.sort_by(|left, right| {
        left.region_type
            .cmp(&right.region_type)
            .then(left.start_address.cmp(&right.start_address))
    });
    Ok(WindowsVirtmapResult {
        extractor: "windows_virtmap",
        status: if truncated || !diagnostics.is_empty() {
            "incomplete"
        } else {
            "partial"
        },
        selected_layout,
        symbol_source: Some(symbol_source.to_string()),
        kernel_base: Some(kernel_base),
        regions,
        truncated,
        diagnostics,
        limitations: vec![
            "Supports the PDB-described _MI_VISIBLE_STATE.SystemVaRegions, embedded SystemVaType, and standalone MiSystemVaType layouts on AMD64. x86-specific layouts and image comparison remain pending.",
        ],
    })
}

fn scan_standalone_system_va_type(
    image: &MemoryImage,
    pdb_path: &Path,
    selected_layout: Option<&'static str>,
    symbol_source: &str,
    kernel_base: u64,
    system_dtb: u64,
) -> Result<WindowsVirtmapResult> {
    let enums = read_windows_pdb_enum_values(pdb_path, &["_MI_SYSTEM_VA_TYPE"])?
        .remove("_MI_SYSTEM_VA_TYPE")
        .unwrap_or_default();
    if enums.is_empty() {
        return Ok(blocked_result(
            selected_layout,
            symbol_source,
            kernel_base,
            "The matching PDB does not define _MI_SYSTEM_VA_TYPE enum values.",
        ));
    }
    let symbols =
        read_windows_pdb_symbol_rvas(pdb_path, &["MiSystemVaType", "MmSystemRangeStart"])?;
    let Some(Some(array_rva)) = symbols.get("MiSystemVaType") else {
        return Ok(blocked_result(
            selected_layout,
            symbol_source,
            kernel_base,
            "The PDB has no MiSystemVaType symbol for the standalone array path.",
        ));
    };
    let Some(Some(system_range_rva)) = symbols.get("MmSystemRangeStart") else {
        return Ok(blocked_result(
            selected_layout,
            symbol_source,
            kernel_base,
            "The matching PDB does not provide the MmSystemRangeStart symbol.",
        ));
    };
    let range_bytes = read_virtual_range_windows_x86_64(
        image,
        system_dtb,
        kernel_base.saturating_add(u64::from(*system_range_rva)),
        8,
    )?;
    let system_range_start = u64::from_le_bytes(range_bytes[..8].try_into()?);
    if system_range_start == 0 {
        return Ok(blocked_result(
            selected_layout,
            symbol_source,
            kernel_base,
            "MmSystemRangeStart resolved to a null pointer.",
        ));
    }
    let entries_to_top =
        ((1u128 << 64) - u128::from(system_range_start)) / u128::from(LARGE_PAGE_SIZE);
    let entry_count = u64::try_from(entries_to_top).unwrap_or(u64::MAX);
    let byte_count = usize::try_from(entry_count)
        .unwrap_or(usize::MAX)
        .min(MAX_TYPE_ARRAY_BYTES);
    if byte_count == 0 {
        return Ok(blocked_result(
            selected_layout,
            symbol_source,
            kernel_base,
            "The standalone MiSystemVaType range is empty or exceeds the supported address model.",
        ));
    }
    let array_address = kernel_base.saturating_add(u64::from(*array_rva));
    let bytes =
        match read_virtual_range_windows_x86_64(image, system_dtb, array_address, byte_count) {
            Ok(bytes) => bytes,
            Err(error) => {
                let mut result = blocked_result(
                    selected_layout,
                    symbol_source,
                    kernel_base,
                    "The standalone MiSystemVaType array could not be read from captured memory.",
                );
                result.diagnostics.push(format!("Read error: {error:#}"));
                return Ok(result);
            }
        };
    let mut regions = Vec::new();
    let mut diagnostics = Vec::new();
    let mut active_type = None::<u64>;
    let mut active_start = system_range_start;
    let mut active_size = 0u64;
    let mut truncated = entry_count > byte_count as u64;
    for (index, raw) in bytes.iter().copied().enumerate() {
        let type_index = u64::from(raw);
        let Some(start) =
            system_range_start.checked_add((index as u64).saturating_mul(LARGE_PAGE_SIZE))
        else {
            diagnostics.push("MiSystemVaType address arithmetic overflowed.".into());
            break;
        };
        if active_type == Some(type_index) {
            active_size = active_size.saturating_add(LARGE_PAGE_SIZE);
            continue;
        }
        if let Some(previous_type) = active_type {
            if regions.len() >= MAX_REGIONS {
                truncated = true;
                break;
            }
            let label = enums
                .get(&previous_type)
                .cloned()
                .unwrap_or_else(|| format!("Unknown({previous_type})"));
            if !enums.contains_key(&previous_type) {
                diagnostics.push(format!(
                    "PDB enum has no _MI_SYSTEM_VA_TYPE label for value {previous_type}."
                ));
            }
            regions.push(WindowsVirtualRegion {
                region_type: label,
                type_index: previous_type,
                start_address: active_start,
                end_address_inclusive: active_start.saturating_add(active_size.saturating_sub(1)),
                size_bytes: active_size,
            });
        }
        active_type = Some(type_index);
        active_start = start;
        active_size = LARGE_PAGE_SIZE;
    }
    if let Some(previous_type) = active_type
        && regions.len() < MAX_REGIONS
        && active_size != 0
    {
        let label = enums
            .get(&previous_type)
            .cloned()
            .unwrap_or_else(|| format!("Unknown({previous_type})"));
        if !enums.contains_key(&previous_type) {
            diagnostics.push(format!(
                "PDB enum has no _MI_SYSTEM_VA_TYPE label for value {previous_type}."
            ));
        }
        regions.push(WindowsVirtualRegion {
            region_type: label,
            type_index: previous_type,
            start_address: active_start,
            end_address_inclusive: active_start.saturating_add(active_size.saturating_sub(1)),
            size_bytes: active_size,
        });
    }
    if truncated {
        diagnostics.push(format!(
            "MiSystemVaType spans {entry_count} entries; read was limited to {byte_count} bytes and {MAX_REGIONS} output regions."
        ));
    }
    regions.sort_by(|left, right| {
        left.region_type
            .cmp(&right.region_type)
            .then(left.start_address.cmp(&right.start_address))
    });
    Ok(WindowsVirtmapResult {
        extractor: "windows_virtmap",
        status: if truncated || !diagnostics.is_empty() {
            "incomplete"
        } else {
            "partial"
        },
        selected_layout,
        symbol_source: Some(symbol_source.to_string()),
        kernel_base: Some(kernel_base),
        regions,
        truncated,
        diagnostics,
        limitations: vec![
            "Supports standalone MiSystemVaType arrays only for AMD64 PDBs with a readable MmSystemRangeStart; x86-specific standalone arrays and image comparison are pending.",
        ],
    })
}

fn blocked_result(
    selected_layout: Option<&'static str>,
    symbol_source: &str,
    kernel_base: u64,
    diagnostic: &str,
) -> WindowsVirtmapResult {
    WindowsVirtmapResult {
        extractor: "windows_virtmap",
        status: "blocked",
        selected_layout,
        symbol_source: Some(symbol_source.to_string()),
        kernel_base: Some(kernel_base),
        regions: Vec::new(),
        truncated: false,
        diagnostics: vec![diagnostic.to_string()],
        limitations: vec![
            "Requires AMD64 and a matching PDB with one of the supported MiVisibleState/SystemVaType symbol layouts; x86-specific layouts and image comparison remain pending.",
        ],
    }
}
