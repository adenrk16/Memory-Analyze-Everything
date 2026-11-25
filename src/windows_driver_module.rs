use anyhow::Result;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::windows_driver_objects::{WindowsDriverObjectResult, extract_windows_driver_objects};
use crate::windows_kernel_modules::{WindowsKernelModuleResult, extract_windows_kernel_modules};
use crate::windows_processes::scan_windows_processes;

const MAX_DRIVER_MODULE_ROWS: usize = 100_000;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsDriverModuleRow {
    pub driver_object_file_offset: u64,
    pub driver_start: u64,
    pub driver_size: u32,
    pub module_name: Option<String>,
    pub module_base: Option<u64>,
    pub module_size: Option<u32>,
    pub object_name: Option<String>,
    pub driver_name: Option<String>,
    pub service_key_name: Option<String>,
    pub module_match_status: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsDriverModuleResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub driver_object_count: usize,
    pub linked_module_count: usize,
    pub matched_driver_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub rows: Vec<WindowsDriverModuleRow>,
    pub driver_object_status: &'static str,
    pub module_list_status: &'static str,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Associate recovered Windows Driver objects with the loaded kernel-module ranges.
pub fn scan_windows_driver_modules(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsDriverModuleResult> {
    let max_results = max_results.clamp(1, MAX_DRIVER_MODULE_ROWS);
    let processes = scan_windows_processes(image, 100_000)?;
    let drivers = extract_windows_driver_objects(image, &processes, max_results)?;
    let modules = extract_windows_kernel_modules(image, &processes, 16_384)?;
    build_driver_module_result(&drivers, &modules, max_results)
}

fn build_driver_module_result(
    drivers: &WindowsDriverObjectResult,
    modules: &WindowsKernelModuleResult,
    max_results: usize,
) -> Result<WindowsDriverModuleResult> {
    let mut rows = Vec::with_capacity(drivers.drivers.len());
    let mut matched_driver_count = 0usize;
    for driver in &drivers.drivers {
        let module = modules.modules.iter().find(|module| {
            let Some(end) = module.dll_base.checked_add(u64::from(module.size_of_image)) else {
                return false;
            };
            driver.driver_start >= module.dll_base && driver.driver_start < end
        });
        if module.is_some() {
            matched_driver_count += 1;
        }
        rows.push(WindowsDriverModuleRow {
            driver_object_file_offset: driver.file_offset,
            driver_start: driver.driver_start,
            driver_size: driver.driver_size,
            module_name: module.and_then(|item| item.base_name.clone()),
            module_base: module.map(|item| item.dll_base),
            module_size: module.map(|item| item.size_of_image),
            object_name: driver.object_name.clone(),
            driver_name: driver.driver_name.clone(),
            service_key_name: driver.service_key_name.clone(),
            module_match_status: if module.is_some() {
                "matched_loaded_module"
            } else if modules.list_status == "complete" {
                "not_in_loaded_module_ranges"
            } else {
                "module_membership_unknown"
            },
        });
    }

    let truncated = drivers.truncated || rows.len() > max_results;
    rows.truncate(max_results);
    let sources_complete = matches!(drivers.status, "found" | "not_found_after_completed_checks")
        && modules.list_status == "complete"
        && !modules.truncated
        && !modules.kdbg_scan_truncated;
    let status = if truncated || !sources_complete {
        "incomplete"
    } else if rows.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    let mut diagnostics = Vec::new();
    if drivers.status != "found" {
        diagnostics.push(format!(
            "windows.driver_objects returned {}",
            drivers.status
        ));
    }
    if modules.list_status != "complete" {
        diagnostics.push(format!(
            "windows.kernel_modules list returned {}",
            modules.list_status
        ));
    }
    if modules.kdbg_scan_truncated {
        diagnostics.push("kernel KDBG candidate scan reached its bound".into());
    }
    if modules.truncated {
        diagnostics.push("loaded kernel-module list reached its result bound".into());
    }
    if truncated {
        diagnostics.push(format!(
            "driver-object rows reached the {max_results} row limit"
        ));
    }
    Ok(WindowsDriverModuleResult {
        extractor: "windows_driver_module",
        status,
        selected_layout: drivers.selected_layout,
        driver_object_count: drivers.drivers.len(),
        linked_module_count: modules.modules.len(),
        matched_driver_count,
        result_limit: max_results,
        truncated,
        rows,
        driver_object_status: drivers.status,
        module_list_status: modules.list_status,
        diagnostics,
        limitations: vec![
            "Driver objects and loaded modules are recovered by separate bounded scans; pool candidates can be stale or freed.",
            "A DriverStart inside a loaded module image is a range association, not proof that the driver is operational or malicious.",
            "Only the supported Windows 7/XP fixed layouts and Windows 10 build 19041/Windows 11 build 26100 PDB layouts are covered.",
            "Volatility 2 drivermodule image comparison and the optional single-address query remain pending.",
        ],
    })
}
