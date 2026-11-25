use anyhow::Result;
use serde::Serialize;
use std::path::Path;

use crate::image::MemoryImage;
use crate::windows_processes::{WindowsProcessResult, scan_windows_processes};
use crate::windows_symbols::{read_windows_pdb_symbol_rva, read_windows_pdb_type_layouts};
use crate::windows_threads::format_filetime;
use crate::x86_paging::read_virtual_range_windows_x86_64;

const MAX_UNLOADED_MODULES: usize = 1024;
const MAX_MODULE_NAME_BYTES: usize = 2048;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsUnloadedModule {
    pub array_index: usize,
    pub name: String,
    pub start_address: u64,
    pub end_address: u64,
    pub current_time_filetime: u64,
    pub current_time: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsUnloadedModulesResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub symbol_source: Option<String>,
    pub kernel_base: Option<u64>,
    pub array_address: Option<u64>,
    pub reported_count: Option<usize>,
    pub modules: Vec<WindowsUnloadedModule>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

/// Read the kernel's bounded MmUnloadedDrivers ring using an image-matched
/// AMD64 PDB and PID 4 page tables.
pub fn scan_windows_unloaded_modules(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsUnloadedModulesResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    extract_windows_unloaded_modules(image, &processes, max_results)
}

pub fn extract_windows_unloaded_modules(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    max_results: usize,
) -> Result<WindowsUnloadedModulesResult> {
    let max_results = max_results.clamp(1, MAX_UNLOADED_MODULES);
    let Some(pdb_path) = processes.symbol_source.as_deref() else {
        return Ok(blocked(
            max_results,
            None,
            "unloaded-module extraction requires an identity-matched AMD64 kernel PDB",
        ));
    };
    if !Path::new(pdb_path).is_file() {
        return Ok(blocked(
            max_results,
            Some(pdb_path.to_string()),
            "the matched kernel PDB is no longer available in the symbol cache",
        ));
    }
    let Some(system) = processes.processes.iter().find(|process| process.pid == 4) else {
        return Ok(blocked(
            max_results,
            Some(pdb_path.to_string()),
            "PID 4 System is unavailable for validated kernel page-table reads",
        ));
    };
    if system.directory_table_base == 0 {
        return Ok(blocked(
            max_results,
            Some(pdb_path.to_string()),
            "PID 4 System has no usable directory-table base",
        ));
    }
    let types = read_windows_pdb_type_layouts(
        Path::new(pdb_path),
        &["_UNLOADED_DRIVER", "_UNICODE_STRING"],
    )?;
    let Some(driver_layout) = types.get("_UNLOADED_DRIVER") else {
        return Ok(blocked(
            max_results,
            Some(pdb_path.to_string()),
            "the matched PDB does not describe _UNLOADED_DRIVER",
        ));
    };
    let Some(unicode_layout) = types.get("_UNICODE_STRING") else {
        return Ok(blocked(
            max_results,
            Some(pdb_path.to_string()),
            "the matched PDB does not describe _UNICODE_STRING",
        ));
    };
    let (Some(name_offset), Some(start_offset), Some(end_offset), Some(time_offset)) = (
        driver_layout.members.get("Name").copied(),
        driver_layout.members.get("StartAddress").copied(),
        driver_layout.members.get("EndAddress").copied(),
        driver_layout.members.get("CurrentTime").copied(),
    ) else {
        return Ok(blocked(
            max_results,
            Some(pdb_path.to_string()),
            "_UNLOADED_DRIVER is missing required members",
        ));
    };
    let (Some(name_length), Some(name_maximum_length), Some(name_buffer)) = (
        unicode_layout.members.get("Length").copied(),
        unicode_layout.members.get("MaximumLength").copied(),
        unicode_layout.members.get("Buffer").copied(),
    ) else {
        return Ok(blocked(
            max_results,
            Some(pdb_path.to_string()),
            "_UNICODE_STRING is missing Length, MaximumLength, or Buffer",
        ));
    };
    if driver_layout.size == 0
        || driver_layout.size > 4096
        || unicode_layout.size == 0
        || unicode_layout.size > 4096
        || !member_fits(name_offset, unicode_layout.size, driver_layout.size)
        || !member_fits(start_offset, 8, driver_layout.size)
        || !member_fits(end_offset, 8, driver_layout.size)
        || !member_fits(time_offset, 8, driver_layout.size)
        || !member_fits(name_length, 2, unicode_layout.size)
        || !member_fits(name_maximum_length, 2, unicode_layout.size)
        || !member_fits(name_buffer, 8, unicode_layout.size)
    {
        return Ok(blocked(
            max_results,
            Some(pdb_path.to_string()),
            "the PDB _UNLOADED_DRIVER or _UNICODE_STRING layout has invalid member bounds",
        ));
    }
    let Some(unloaded_array_rva) =
        read_windows_pdb_symbol_rva(Path::new(pdb_path), "MmUnloadedDrivers")?
    else {
        return Ok(blocked(
            max_results,
            Some(pdb_path.to_string()),
            "the matched kernel PDB has no unique MmUnloadedDrivers symbol",
        ));
    };
    let Some(unloaded_count_rva) =
        read_windows_pdb_symbol_rva(Path::new(pdb_path), "MmLastUnloadedDriver")?
    else {
        return Ok(blocked(
            max_results,
            Some(pdb_path.to_string()),
            "the matched kernel PDB has no unique MmLastUnloadedDriver symbol",
        ));
    };
    let kernel_base = match crate::windows_kernel_modules::discover_pdb_kernel_base_for_symbol(
        image,
        pdb_path,
        system.directory_table_base,
    )? {
        Some(base) => base,
        None => {
            return Ok(blocked(
                max_results,
                Some(pdb_path.to_string()),
                "the kernel base could not be validated against the matching PDB and page tables",
            ));
        }
    };
    let Some(array_pointer_address) = kernel_base.checked_add(u64::from(unloaded_array_rva)) else {
        return Ok(blocked(
            max_results,
            Some(pdb_path.to_string()),
            "MmUnloadedDrivers address overflowed the kernel base",
        ));
    };
    let Some(count_address) = kernel_base.checked_add(u64::from(unloaded_count_rva)) else {
        return Ok(blocked(
            max_results,
            Some(pdb_path.to_string()),
            "MmLastUnloadedDriver address overflowed the kernel base",
        ));
    };
    let array_pointer = read_virtual_range_windows_x86_64(
        image,
        system.directory_table_base,
        array_pointer_address,
        8,
    );
    let array_address = match array_pointer {
        Ok(bytes) => u64::from_le_bytes(bytes[..8].try_into()?),
        Err(error) => {
            return Ok(blocked(
                max_results,
                Some(pdb_path.to_string()),
                &format!("MmUnloadedDrivers is unreadable through PID 4 page tables: {error:#}"),
            ));
        }
    };
    if !is_kernel_pointer(array_address) {
        return Ok(blocked(
            max_results,
            Some(pdb_path.to_string()),
            "MmUnloadedDrivers does not point to a canonical kernel array",
        ));
    }
    let count_bytes =
        read_virtual_range_windows_x86_64(image, system.directory_table_base, count_address, 8);
    let reported_count = match count_bytes {
        Ok(bytes) => {
            usize::try_from(u64::from_le_bytes(bytes[..8].try_into()?)).unwrap_or(usize::MAX)
        }
        Err(error) => {
            return Ok(blocked(
                max_results,
                Some(pdb_path.to_string()),
                &format!("MmLastUnloadedDriver is unreadable through PID 4 page tables: {error:#}"),
            ));
        }
    };
    if reported_count == 0 {
        return Ok(WindowsUnloadedModulesResult {
            extractor: "windows_unloaded_modules",
            status: "complete",
            symbol_source: Some(pdb_path.to_string()),
            kernel_base: Some(kernel_base),
            array_address: Some(array_address),
            reported_count: Some(0),
            modules: Vec::new(),
            result_limit: max_results,
            truncated: false,
            diagnostics: Vec::new(),
            completed_checks: vec!["validated the empty MmUnloadedDrivers array count".into()],
            limitations: limitations(),
        });
    }
    let mut diagnostics = Vec::new();
    let count = if reported_count > MAX_UNLOADED_MODULES {
        diagnostics.push(format!(
            "MmLastUnloadedDriver reported {reported_count}; clamped to Volatility's {MAX_UNLOADED_MODULES}-entry smear bound"
        ));
        MAX_UNLOADED_MODULES
    } else {
        reported_count
    };
    let count = count.min(max_results);
    let mut modules = Vec::new();
    for array_index in 0..count {
        let Some(record_address) =
            array_address.checked_add((array_index as u64).saturating_mul(driver_layout.size))
        else {
            diagnostics.push(format!(
                "unloaded-module array index {array_index} address overflowed"
            ));
            break;
        };
        let record = read_virtual_range_windows_x86_64(
            image,
            system.directory_table_base,
            record_address,
            driver_layout.size as usize,
        );
        let Ok(record) = record else {
            diagnostics.push(format!(
                "unloaded-module record {array_index} at 0x{record_address:x} is unreadable"
            ));
            continue;
        };
        let (Some(start_address), Some(end_address), Some(current_time)) = (
            read_u64(&record, start_offset as usize),
            read_u64(&record, end_offset as usize),
            read_u64(&record, time_offset as usize),
        ) else {
            diagnostics.push(format!(
                "unloaded-module record {array_index} has truncated fields"
            ));
            continue;
        };
        if !is_kernel_pointer(start_address)
            || !is_kernel_pointer(end_address)
            || start_address & 0xfff != 0
            || end_address & 0xfff != 0
            || end_address <= start_address
            || current_time <= 1024
        {
            diagnostics.push(format!(
                "unloaded-module record {array_index} failed address/time validation"
            ));
            continue;
        }
        let Some(name_struct_end) = name_offset
            .checked_add(unicode_layout.size)
            .and_then(|end| usize::try_from(end).ok())
        else {
            diagnostics.push(format!(
                "unloaded-module record {array_index} name offset overflowed"
            ));
            continue;
        };
        let Some(name_struct) = record.get(name_offset as usize..name_struct_end) else {
            diagnostics.push(format!(
                "unloaded-module record {array_index} has a truncated name"
            ));
            continue;
        };
        let (Some(name_length), Some(name_maximum_length), Some(name_buffer)) = (
            read_u16(name_struct, name_length as usize).map(usize::from),
            read_u16(name_struct, name_maximum_length as usize).map(usize::from),
            read_u64(name_struct, name_buffer as usize),
        ) else {
            diagnostics.push(format!(
                "unloaded-module record {array_index} has unreadable name metadata"
            ));
            continue;
        };
        if name_length == 0
            || name_length > MAX_MODULE_NAME_BYTES
            || !name_length.is_multiple_of(2)
            || name_maximum_length < name_length
            || name_maximum_length > MAX_MODULE_NAME_BYTES
            || !is_kernel_pointer(name_buffer)
        {
            diagnostics.push(format!(
                "unloaded-module record {array_index} has invalid Unicode name metadata"
            ));
            continue;
        }
        let name_bytes = read_virtual_range_windows_x86_64(
            image,
            system.directory_table_base,
            name_buffer,
            name_length,
        );
        let Ok(name_bytes) = name_bytes else {
            diagnostics.push(format!(
                "unloaded-module record {array_index} name buffer is unreadable"
            ));
            continue;
        };
        let name = String::from_utf16(
            &name_bytes
                .chunks_exact(2)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .collect::<Vec<_>>(),
        );
        let Ok(name) = name else {
            diagnostics.push(format!(
                "unloaded-module record {array_index} name is invalid UTF-16"
            ));
            continue;
        };
        if name.is_empty() || name.chars().any(char::is_control) {
            diagnostics.push(format!(
                "unloaded-module record {array_index} has an empty or invalid name"
            ));
            continue;
        }
        modules.push(WindowsUnloadedModule {
            array_index,
            name,
            start_address,
            end_address,
            current_time_filetime: current_time,
            current_time: format_filetime(current_time),
        });
    }
    let truncated = reported_count > max_results || reported_count > MAX_UNLOADED_MODULES;
    Ok(WindowsUnloadedModulesResult {
        extractor: "windows_unloaded_modules",
        status: if truncated || !diagnostics.is_empty() { "incomplete" } else { "complete" },
        symbol_source: Some(pdb_path.to_string()),
        kernel_base: Some(kernel_base),
        array_address: Some(array_address),
        reported_count: Some(reported_count),
        modules,
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks: vec![
            "used an image-matched AMD64 kernel PDB and validated PID 4 page tables".into(),
            "read MmUnloadedDrivers and MmLastUnloadedDriver".into(),
            "validated driver address ranges, timestamps, Unicode names, and the bounded array count".into(),
        ],
        limitations: limitations(),
    })
}

fn member_fits(offset: u64, width: u64, size: u64) -> bool {
    offset.checked_add(width).is_some_and(|end| end <= size)
}

fn is_kernel_pointer(pointer: u64) -> bool {
    pointer >= 0xffff_8000_0000_0000
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?,
    ))
}

fn limitations() -> Vec<String> {
    vec![
        "Currently supports AMD64 images with an identity-matched PDB describing _UNLOADED_DRIVER and _UNICODE_STRING; x86 and other architecture paths are not implemented.".into(),
        "MmLastUnloadedDriver values above 1,024 are clamped and reported as smeared, matching Volatility's safety behavior.".into(),
        "Unloaded-module records are historical kernel metadata and do not prove that a driver was malicious or remains loaded.".into(),
        "Image comparison with Volatility remains pending.".into(),
    ]
}

fn blocked(
    result_limit: usize,
    symbol_source: Option<String>,
    diagnostic: &str,
) -> WindowsUnloadedModulesResult {
    WindowsUnloadedModulesResult {
        extractor: "windows_unloaded_modules",
        status: "blocked",
        symbol_source,
        kernel_base: None,
        array_address: None,
        reported_count: None,
        modules: Vec::new(),
        result_limit,
        truncated: false,
        diagnostics: vec![diagnostic.into()],
        completed_checks: Vec::new(),
        limitations: limitations(),
    }
}
