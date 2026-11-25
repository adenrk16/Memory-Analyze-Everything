use anyhow::Result;
use serde::Serialize;
use std::path::Path;

use crate::image::MemoryImage;
use crate::windows_driver_objects::{WindowsDriverObjectResult, extract_windows_driver_objects};
use crate::windows_kernel_modules::{WindowsKernelModuleResult, scan_windows_kernel_modules};
use crate::windows_processes::{WindowsProcessResult, scan_windows_processes};
use crate::windows_symbols::{read_windows_pdb_function_names, read_windows_pdb_type_layouts};

const MAJOR_FUNCTIONS: [&str; 28] = [
    "IRP_MJ_CREATE",
    "IRP_MJ_CREATE_NAMED_PIPE",
    "IRP_MJ_CLOSE",
    "IRP_MJ_READ",
    "IRP_MJ_WRITE",
    "IRP_MJ_QUERY_INFORMATION",
    "IRP_MJ_SET_INFORMATION",
    "IRP_MJ_QUERY_EA",
    "IRP_MJ_SET_EA",
    "IRP_MJ_FLUSH_BUFFERS",
    "IRP_MJ_QUERY_VOLUME_INFORMATION",
    "IRP_MJ_SET_VOLUME_INFORMATION",
    "IRP_MJ_DIRECTORY_CONTROL",
    "IRP_MJ_FILE_SYSTEM_CONTROL",
    "IRP_MJ_DEVICE_CONTROL",
    "IRP_MJ_INTERNAL_DEVICE_CONTROL",
    "IRP_MJ_SHUTDOWN",
    "IRP_MJ_LOCK_CONTROL",
    "IRP_MJ_CLEANUP",
    "IRP_MJ_CREATE_MAILSLOT",
    "IRP_MJ_QUERY_SECURITY",
    "IRP_MJ_SET_SECURITY",
    "IRP_MJ_POWER",
    "IRP_MJ_SYSTEM_CONTROL",
    "IRP_MJ_DEVICE_CHANGE",
    "IRP_MJ_QUERY_QUOTA",
    "IRP_MJ_SET_QUOTA",
    "IRP_MJ_PNP",
];
const MAX_IRP_ROWS: usize = 1_000_000;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsDriverIrp {
    pub driver_object_file_offset: u64,
    pub driver_name: Option<String>,
    pub driver_start: u64,
    pub major_function_index: usize,
    pub major_function: &'static str,
    pub handler_address: u64,
    pub handler_module: Option<String>,
    pub handler_symbol: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsDriverIrpResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub module_list_status: &'static str,
    pub drivers_scanned: usize,
    pub rows_scanned: usize,
    pub handlers: Vec<WindowsDriverIrp>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

/// Enumerate kernel-mode major dispatch routines from validated driver-object candidates.
pub fn scan_windows_driver_irp(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsDriverIrpResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    extract_windows_driver_irp(image, &processes, max_results)
}

pub fn extract_windows_driver_irp(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    max_results: usize,
) -> Result<WindowsDriverIrpResult> {
    let driver_objects = extract_windows_driver_objects(image, processes, 100_000)?;
    let modules = scan_windows_kernel_modules(image, 100_000)?;
    extract_windows_driver_irp_from_scans(image, processes, &driver_objects, &modules, max_results)
}

pub fn extract_windows_driver_irp_from_scans(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    driver_objects: &WindowsDriverObjectResult,
    modules: &WindowsKernelModuleResult,
    max_results: usize,
) -> Result<WindowsDriverIrpResult> {
    let max_results = max_results.clamp(1, MAX_IRP_ROWS);
    let Some(layout) = processes.selected_layout else {
        return Ok(blocked(
            max_results,
            None,
            "Windows process layout is unavailable",
        ));
    };
    let (pointer_width, major_function_offset, object_size) = match layout {
        "Windows 6.1.7601 x64" => (8usize, 0x70usize, 0x150usize),
        "Windows XP SP3 x86" => (4usize, 0x38usize, 0xa8usize),
        "PDB-derived AMD64 EPROCESS" => {
            let Some(pdb_path) = processes.symbol_source.as_deref() else {
                return Ok(blocked(
                    max_results,
                    Some(layout),
                    "PDB-derived dispatch offsets require an identity-matched kernel PDB",
                ));
            };
            let types = read_windows_pdb_type_layouts(Path::new(pdb_path), &["_DRIVER_OBJECT"])?;
            let Some(driver) = types.get("_DRIVER_OBJECT") else {
                return Ok(blocked(
                    max_results,
                    Some(layout),
                    "the matched kernel PDB does not describe _DRIVER_OBJECT",
                ));
            };
            let Some(offset) = driver.members.get("MajorFunction").copied() else {
                return Ok(blocked(
                    max_results,
                    Some(layout),
                    "the matched kernel PDB does not describe _DRIVER_OBJECT.MajorFunction",
                ));
            };
            let Ok(offset) = usize::try_from(offset) else {
                return Ok(blocked(
                    max_results,
                    Some(layout),
                    "the PDB MajorFunction offset exceeds host bounds",
                ));
            };
            let Ok(size) = usize::try_from(driver.size) else {
                return Ok(blocked(
                    max_results,
                    Some(layout),
                    "the PDB _DRIVER_OBJECT size exceeds host bounds",
                ));
            };
            if size < offset.saturating_add(MAJOR_FUNCTIONS.len() * 8) || size > 1024 * 1024 {
                return Ok(blocked(
                    max_results,
                    Some(layout),
                    "PDB _DRIVER_OBJECT bounds do not contain all major-function pointers",
                ));
            }
            (8usize, offset, size)
        }
        _ => {
            return Ok(blocked(
                max_results,
                Some(layout),
                "IRP dispatch scanning supports Windows 7 x64, XP SP3 x86, and PDB-derived AMD64 layouts",
            ));
        }
    };
    if object_size < major_function_offset.saturating_add(MAJOR_FUNCTIONS.len() * pointer_width) {
        return Ok(blocked(
            max_results,
            Some(layout),
            "the selected driver-object layout does not contain all 28 dispatch pointers",
        ));
    }
    let kernel_space_start = if pointer_width == 8 {
        0xffff_8000_0000_0000
    } else {
        0x8000_0000
    };
    let mut handlers = Vec::new();
    let mut diagnostics = Vec::new();
    let mut truncated = driver_objects.truncated || modules.truncated;
    let mut drivers_scanned = 0usize;
    let mut rows_scanned = 0usize;

    for driver in &driver_objects.drivers {
        drivers_scanned += 1;
        let object = match image.read_file_range(driver.file_offset, object_size) {
            Ok(object) => object,
            Err(error) => {
                diagnostics.push(format!(
                    "driver object at file offset 0x{:x} is unreadable: {error:#}",
                    driver.file_offset
                ));
                continue;
            }
        };
        for (index, name) in MAJOR_FUNCTIONS.iter().enumerate() {
            if handlers.len() >= max_results {
                truncated = true;
                break;
            }
            let offset = major_function_offset + index * pointer_width;
            let address = if pointer_width == 8 {
                read_u64(&object, offset)
            } else {
                read_u32(&object, offset).map(u64::from)
            };
            let Some(address) = address.filter(|address| *address >= kernel_space_start) else {
                continue;
            };
            rows_scanned += 1;
            let owner = modules.modules.iter().find(|module| {
                let end = module
                    .dll_base
                    .saturating_add(u64::from(module.size_of_image));
                address >= module.dll_base && address < end
            });
            handlers.push(WindowsDriverIrp {
                driver_object_file_offset: driver.file_offset,
                driver_name: driver
                    .driver_name
                    .clone()
                    .or_else(|| driver.object_name.clone()),
                driver_start: driver.driver_start,
                major_function_index: index,
                major_function: name,
                handler_address: address,
                handler_module: owner.and_then(|module| module.base_name.clone()),
                handler_symbol: None,
            });
        }
        if handlers.len() >= max_results {
            truncated = true;
            break;
        }
    }

    if let Some(pdb_path) = processes.symbol_source.as_deref() {
        let kernel_base = modules
            .modules
            .iter()
            .find(|module| {
                module
                    .base_name
                    .as_deref()
                    .is_some_and(|name| name.eq_ignore_ascii_case("ntoskrnl.exe"))
            })
            .map(|module| module.dll_base);
        if let Some(kernel_base) = kernel_base {
            let requested = handlers
                .iter()
                .filter_map(|handler| {
                    handler
                        .handler_module
                        .as_deref()
                        .filter(|name| name.eq_ignore_ascii_case("ntoskrnl.exe"))
                        .and_then(|_| handler.handler_address.checked_sub(kernel_base))
                        .and_then(|rva| u32::try_from(rva).ok())
                })
                .collect::<Vec<_>>();
            let (names, symbol_truncated) =
                read_windows_pdb_function_names(Path::new(pdb_path), &requested)?;
            for handler in &mut handlers {
                if handler
                    .handler_module
                    .as_deref()
                    .is_some_and(|name| name.eq_ignore_ascii_case("ntoskrnl.exe"))
                    && let Some(rva) = handler
                        .handler_address
                        .checked_sub(kernel_base)
                        .and_then(|rva| u32::try_from(rva).ok())
                {
                    handler.handler_symbol = names.get(&rva).cloned();
                }
            }
            if symbol_truncated {
                diagnostics.push(
                    "kernel PDB function lookup reached its symbol bound before resolving all handler names".into(),
                );
                truncated = true;
            }
        }
    }
    let status = if truncated
        || driver_objects.status == "incomplete"
        || modules.list_status != "complete"
        || !diagnostics.is_empty()
    {
        "incomplete"
    } else {
        "complete"
    };
    Ok(WindowsDriverIrpResult {
        extractor: "windows_driver_irp",
        status,
        selected_layout: Some(layout),
        module_list_status: modules.list_status,
        drivers_scanned,
        rows_scanned,
        handlers,
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks: vec![
            "validated driver-object pool candidates and decoded all 28 IRP major dispatch slots".into(),
            "attributed callback addresses to the linked kernel-module list when ranges matched".into(),
        ],
        limitations: vec![
            "Driver objects are pool candidates and may be stale or freed; this follows Volatility DriverScan semantics rather than proving active dispatch membership.".into(),
            "Exact function names are resolved only for handlers present in the matched kernel PDB; driver PDBs are not fetched.".into(),
            "Windows 7 x64, XP SP3 x86, and supported PDB-derived AMD64 layouts are implemented; broader layouts and independent image comparison are pending.".into(),
        ],
    })
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?,
    ))
}

fn blocked(
    result_limit: usize,
    layout: Option<&'static str>,
    diagnostic: &str,
) -> WindowsDriverIrpResult {
    WindowsDriverIrpResult {
        extractor: "windows_driver_irp",
        status: "blocked",
        selected_layout: layout,
        module_list_status: "unavailable",
        drivers_scanned: 0,
        rows_scanned: 0,
        handlers: Vec::new(),
        result_limit,
        truncated: false,
        diagnostics: vec![diagnostic.to_string()],
        completed_checks: Vec::new(),
        limitations: vec![
            "IRP dispatch extraction requires a supported driver-object layout and captured pool object data.".into(),
        ],
    }
}
