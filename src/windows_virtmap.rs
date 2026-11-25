use anyhow::Result;
use serde::Serialize;
use std::path::Path;

use crate::image::MemoryImage;
use crate::windows_kernel_modules::discover_pdb_kernel_base_for_symbol;
use crate::windows_processes::scan_windows_processes;
use crate::windows_symbols::{
    read_windows_pdb_array_member_count, read_windows_pdb_enum_values,
    read_windows_pdb_symbol_rvas, read_windows_pdb_type_layouts,
};
use crate::x86_paging::read_virtual_range_windows_x86_64;

const MAX_REGIONS: usize = 256;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct WindowsVirtualRegion {
    pub region_type: String,
    pub type_index: u64,
    pub start_address: u64,
    pub end_address_exclusive: u64,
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
                "Currently supports only AMD64 PDBs containing _MI_VISIBLE_STATE.SystemVaRegions.",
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
        return Ok(blocked_result(
            processes.selected_layout,
            symbol_source,
            kernel_base,
            "The matching PDB does not define _MI_VISIBLE_STATE.",
        ));
    };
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
        let Some(end) = start.checked_add(size_bytes) else {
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
            end_address_exclusive: end,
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
            "Requires AMD64 and a matching PDB with MiVisibleState.SystemVaRegions; older SystemVaType and MiSystemVaType layouts and image comparison are pending.",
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
            "Requires AMD64 and a matching PDB with MiVisibleState.SystemVaRegions; older SystemVaType and MiSystemVaType layouts and image comparison are pending.",
        ],
    }
}
