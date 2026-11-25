use anyhow::Result;
use serde::Serialize;
use std::path::Path;

use crate::image::MemoryImage;
use crate::windows_kernel_modules::scan_windows_kernel_modules;
use crate::windows_processes::{WindowsProcessResult, scan_windows_processes};
use crate::windows_symbols::{read_windows_pdb_function_names, read_windows_pdb_symbol_rva};
use crate::x86_paging::read_virtual_range_windows_x86_64;

const MAX_SERVICE_COUNT: usize = 4096;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsSsdtEntry {
    pub table_index: usize,
    pub service_index: usize,
    pub address: u64,
    pub module: Option<String>,
    pub symbol: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsSsdtResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub symbol_source: Option<String>,
    pub kernel_base: Option<u64>,
    pub service_table_address: Option<u64>,
    pub service_count: usize,
    pub module_list_status: Option<&'static str>,
    pub entries: Vec<WindowsSsdtEntry>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

/// Enumerate the native AMD64 Windows service table from an image-matched
/// kernel PDB.
pub fn scan_windows_ssdt(image: &MemoryImage, max_results: usize) -> Result<WindowsSsdtResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    extract_windows_ssdt(image, &processes, max_results)
}

pub fn extract_windows_ssdt(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    max_results: usize,
) -> Result<WindowsSsdtResult> {
    let max_results = max_results.clamp(1, MAX_SERVICE_COUNT);
    let Some(pdb_path) = processes.symbol_source.as_deref() else {
        return Ok(blocked(
            max_results,
            None,
            "Windows SSDT extraction requires an identity-matched AMD64 kernel PDB",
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
    let symbol_table_rva = match read_windows_pdb_symbol_rva(Path::new(pdb_path), "KiServiceTable")?
    {
        Some(rva) => rva,
        None => {
            return Ok(blocked(
                max_results,
                Some(pdb_path.to_string()),
                "the matched kernel PDB has no unique KiServiceTable symbol",
            ));
        }
    };
    let service_limit_rva =
        match read_windows_pdb_symbol_rva(Path::new(pdb_path), "KiServiceLimit")? {
            Some(rva) => rva,
            None => {
                return Ok(blocked(
                    max_results,
                    Some(pdb_path.to_string()),
                    "the matched kernel PDB has no unique KiServiceLimit symbol",
                ));
            }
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
    let Some(service_table_address) = kernel_base.checked_add(u64::from(symbol_table_rva)) else {
        return Ok(blocked(
            max_results,
            Some(pdb_path.to_string()),
            "KiServiceTable address overflowed the kernel base",
        ));
    };
    let Some(service_limit_address) = kernel_base.checked_add(u64::from(service_limit_rva)) else {
        return Ok(blocked(
            max_results,
            Some(pdb_path.to_string()),
            "KiServiceLimit address overflowed the kernel base",
        ));
    };
    let service_limit_bytes = read_virtual_range_windows_x86_64(
        image,
        system.directory_table_base,
        service_limit_address,
        4,
    );
    let service_count = match service_limit_bytes {
        Ok(bytes) => u32::from_le_bytes(bytes[..4].try_into()?) as usize,
        Err(error) => {
            return Ok(blocked(
                max_results,
                Some(pdb_path.to_string()),
                &format!("KiServiceLimit is unreadable through PID 4 page tables: {error:#}"),
            ));
        }
    };
    if service_count == 0 || service_count > MAX_SERVICE_COUNT {
        return Ok(blocked(
            max_results,
            Some(pdb_path.to_string()),
            &format!("KiServiceLimit reports implausible count {service_count}"),
        ));
    }
    let table_len = service_count.checked_mul(4).unwrap_or(usize::MAX);
    let table = match read_virtual_range_windows_x86_64(
        image,
        system.directory_table_base,
        service_table_address,
        table_len,
    ) {
        Ok(bytes) => bytes,
        Err(error) => {
            return Ok(blocked(
                max_results,
                Some(pdb_path.to_string()),
                &format!("KiServiceTable is unreadable through PID 4 page tables: {error:#}"),
            ));
        }
    };
    let modules = scan_windows_kernel_modules(image, 16_384)?;
    let count = service_count.min(max_results);
    let kernel_size = modules
        .modules
        .iter()
        .find(|module| module.active_list_member && module.dll_base == kernel_base)
        .map(|module| u64::from(module.size_of_image));
    let requested_rvas = (0..count)
        .filter_map(|service_index| {
            let offset = service_index * 4;
            let encoded = i32::from_le_bytes(table[offset..offset + 4].try_into().ok()?);
            let relative = i64::from(encoded >> 4);
            let address = service_table_address.checked_add_signed(relative)?;
            if !kernel_size.is_some_and(|size| {
                kernel_base
                    .checked_add(size)
                    .is_some_and(|end| kernel_base <= address && address < end)
            }) {
                return None;
            }
            address
                .checked_sub(kernel_base)
                .and_then(|rva| u32::try_from(rva).ok())
        })
        .collect::<Vec<_>>();
    let (function_names, symbol_scan_truncated) =
        read_windows_pdb_function_names(Path::new(pdb_path), &requested_rvas)?;
    let mut entries = Vec::with_capacity(count);
    let mut diagnostics = Vec::new();
    for service_index in 0..count {
        let offset = service_index * 4;
        let encoded = i32::from_le_bytes(table[offset..offset + 4].try_into()?);
        let relative = i64::from(encoded >> 4);
        let Some(address) = service_table_address.checked_add_signed(relative) else {
            diagnostics.push(format!("service {service_index} address overflowed"));
            continue;
        };
        let owner = modules.modules.iter().find(|module| {
            module.active_list_member
                && module
                    .dll_base
                    .checked_add(u64::from(module.size_of_image))
                    .is_some_and(|end| module.dll_base <= address && address < end)
        });
        let symbol = address
            .checked_sub(kernel_base)
            .and_then(|rva| u32::try_from(rva).ok())
            .and_then(|rva| function_names.get(&rva).cloned());
        entries.push(WindowsSsdtEntry {
            table_index: 0,
            service_index,
            address,
            module: owner.and_then(|module| module.base_name.clone()),
            symbol,
        });
    }
    let truncated = service_count > max_results;
    if modules.list_status != "complete" || modules.truncated {
        diagnostics.push(
            "loaded kernel module list is incomplete; some service owners may be unavailable"
                .into(),
        );
    }
    if symbol_scan_truncated {
        diagnostics.push("PDB function-name scan reached its symbol bound before all requested addresses were resolved".into());
    }
    let status = if truncated || !diagnostics.is_empty() || entries.len() != count {
        "incomplete"
    } else {
        "complete"
    };
    Ok(WindowsSsdtResult {
        extractor: "windows_ssdt",
        status,
        symbol_source: Some(pdb_path.to_string()),
        kernel_base: Some(kernel_base),
        service_table_address: Some(service_table_address),
        service_count,
        module_list_status: Some(modules.list_status),
        entries,
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks: vec![
            "used a kernel PDB identity matched to the memory image".into(),
            "validated the kernel base and read KiServiceLimit/KiServiceTable through PID 4 page tables".into(),
            "decoded signed AMD64 service-table offsets and resolved exact kernel PDB function names where available".into(),
            "attributed service addresses to the loaded kernel-module list where possible".into(),
        ],
        limitations: vec![
            "Only the native AMD64 KiServiceTable is enumerated; the Win32k shadow table, x86 tables, and Volatility 2's descriptor-table discovery are not implemented.".into(),
            "Module owner names require a complete loaded-kernel-module list; function names are resolved only from the kernel PDB, not individual driver PDBs.".into(),
            "PDB function lookup is limited to requested service addresses and scans at most 5,000,000 global symbol records.".into(),
            "Image comparison with Volatility remains pending.".into(),
        ],
    })
}

fn blocked(
    result_limit: usize,
    symbol_source: Option<String>,
    diagnostic: &str,
) -> WindowsSsdtResult {
    WindowsSsdtResult {
        extractor: "windows_ssdt",
        status: "blocked",
        symbol_source,
        kernel_base: None,
        service_table_address: None,
        service_count: 0,
        module_list_status: None,
        entries: Vec::new(),
        result_limit,
        truncated: false,
        diagnostics: vec![diagnostic.into()],
        completed_checks: Vec::new(),
        limitations: vec![
            "No SSDT conclusion is made without an identity-matched PDB and validated kernel page tables.".into(),
        ],
    }
}
