use anyhow::Result;
use serde::Serialize;
use std::path::Path;

use crate::image::MemoryImage;
use crate::windows_kernel_modules::{WindowsKernelModule, extract_windows_kernel_modules};
use crate::windows_processes::{WindowsProcessResult, scan_windows_processes};
use crate::windows_registry_hives::extract_windows_registry_hives;
use crate::windows_symbols::{read_windows_pdb_type_layouts, resolve_windows_kernel_pdb};

const MAX_RESULTS: usize = 100_000;
const MAX_TYPE_SIZE: u64 = 16 * 1024 * 1024;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsGetCellRoutineRow {
    pub hive_name: Option<String>,
    pub hive_file_offset: u64,
    pub get_cell_routine: u64,
    pub module_name: Option<String>,
    pub module_base: Option<u64>,
    pub module_size: Option<u32>,
    pub in_kernel_module: Option<bool>,
    pub status: &'static str,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsGetCellRoutineResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub rows: Vec<WindowsGetCellRoutineRow>,
    pub registry_hive_status: &'static str,
    pub kernel_module_status: &'static str,
    pub handler_layout_source: Option<String>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

pub fn scan_windows_getcellroutine(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsGetCellRoutineResult> {
    let processes = scan_windows_processes(image, MAX_RESULTS)?;
    extract_windows_getcellroutine(image, &processes, max_results)
}

pub fn extract_windows_getcellroutine(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    max_results: usize,
) -> Result<WindowsGetCellRoutineResult> {
    let max_results = max_results.clamp(1, MAX_RESULTS);
    let Some(pointer_width) = pointer_width(processes.selected_layout) else {
        return Ok(blocked(
            processes,
            "blocked",
            "blocked",
            max_results,
            "registry GetCellRoutine recovery currently requires an AMD64 Windows process layout",
        ));
    };
    let hives = extract_windows_registry_hives(image, processes, MAX_RESULTS)?;
    let modules = extract_windows_kernel_modules(image, processes, MAX_RESULTS)?;
    let pdb_path = if let Some(path) = processes.symbol_source.as_deref() {
        Some(std::path::PathBuf::from(path))
    } else {
        resolve_windows_kernel_pdb(image)?
    };
    let Some(pdb_path) = pdb_path else {
        return Ok(blocked(
            processes,
            &hives.status,
            &modules.list_status,
            max_results,
            "a matching kernel PDB is required to locate _CMHIVE.Hive and _HHIVE.GetCellRoutine",
        ));
    };
    let Some((hive_offset, routine_offset)) = read_handler_layout(&pdb_path)? else {
        return Ok(blocked(
            processes,
            &hives.status,
            &modules.list_status,
            max_results,
            "the matching kernel PDB does not expose bounded _CMHIVE.Hive and _HHIVE.GetCellRoutine fields",
        ));
    };

    let mut rows = Vec::new();
    let mut diagnostics = Vec::new();
    let mut truncated = hives.truncated || modules.truncated || processes.truncated;
    for hive in &hives.hives {
        let Some(file_offset) = hive
            .file_offset
            .checked_add(hive_offset)
            .and_then(|offset| offset.checked_add(routine_offset))
        else {
            diagnostics.push(format!(
                "hive at 0x{:x} has an overflowing GetCellRoutine offset",
                hive.file_offset
            ));
            continue;
        };
        let handler_bytes = match image.read_file_range(file_offset, pointer_width) {
            Ok(bytes) => bytes,
            Err(error) => {
                diagnostics.push(format!(
                    "hive at 0x{:x} GetCellRoutine field is unreadable: {error:#}",
                    hive.file_offset
                ));
                continue;
            }
        };
        let handler = match read_pointer(handler_bytes, pointer_width) {
            Some(address) if address != 0 => address,
            _ => {
                diagnostics.push(format!(
                    "hive at 0x{:x} has a null or malformed GetCellRoutine pointer",
                    hive.file_offset
                ));
                continue;
            }
        };
        let owner = find_module(handler, &modules.modules);
        let in_kernel_module =
            owner.and_then(|module| module.base_name.as_deref().map(is_kernel_module));
        if in_kernel_module == Some(true) {
            continue;
        }
        if rows.len() >= max_results {
            truncated = true;
            break;
        }
        rows.push(WindowsGetCellRoutineRow {
            hive_name: hive.name.clone(),
            hive_file_offset: hive.file_offset,
            get_cell_routine: handler,
            module_name: owner.and_then(|module| module.base_name.clone()),
            module_base: owner.map(|module| module.dll_base),
            module_size: owner.map(|module| module.size_of_image),
            in_kernel_module,
            status: if in_kernel_module == Some(false) {
                "outside_kernel_module"
            } else {
                "module_unresolved"
            },
            diagnostic: owner
                .is_none()
                .then(|| {
                    "handler address did not fall inside any recovered loaded kernel module".into()
                })
                .or_else(|| {
                    owner
                        .filter(|module| module.base_name.is_none())
                        .map(|_| "owning kernel module name is unavailable".into())
                }),
        });
    }
    if !diagnostics.is_empty() {
        diagnostics.truncate(1000);
    }
    let incomplete = truncated
        || processes.status != "found"
        || hives.status != "found"
        || modules.list_status != "complete"
        || !diagnostics.is_empty();
    Ok(WindowsGetCellRoutineResult {
        extractor: "windows-getcellroutine",
        status: if incomplete {
            "incomplete"
        } else if rows.is_empty() {
            "not_found"
        } else {
            "found"
        },
        selected_layout: processes.selected_layout,
        rows,
        registry_hive_status: hives.status,
        kernel_module_status: modules.list_status,
        handler_layout_source: Some(format!("matching PDB {}", pdb_path.display())),
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks: vec![
            "_CMHIVE.Hive and _HHIVE.GetCellRoutine offsets were read from the image-matched kernel PDB".into(),
            "each recovered handler pointer was mapped against validated loaded kernel-module address ranges".into(),
            "handlers contained by known Windows kernel-module names were suppressed, matching Volatility findings semantics".into(),
        ],
        limitations: vec![
            "Only PDB-derived AMD64 EPROCESS layouts are supported; XP x86 and fixed-layout PDB discovery are pending.",
            "Module attribution checks loaded-module address ranges rather than exact PDB function-symbol containment.",
            "An unmapped handler can reflect a hidden/unloaded driver, missing pages, or module-list gaps; it is not proof of a hook.",
            "No image-backed comparison with Volatility has been completed.",
        ],
    })
}

fn pointer_width(layout: Option<&str>) -> Option<usize> {
    match layout? {
        "PDB-derived AMD64 EPROCESS" => Some(8),
        _ => None,
    }
}

fn read_handler_layout(path: &Path) -> Result<Option<(u64, u64)>> {
    let types = read_windows_pdb_type_layouts(path, &["_CMHIVE", "_HHIVE"])?;
    let Some(cmhive) = types.get("_CMHIVE") else {
        return Ok(None);
    };
    let Some(hhive) = types.get("_HHIVE") else {
        return Ok(None);
    };
    let Some(hive_offset) = cmhive.members.get("Hive").copied() else {
        return Ok(None);
    };
    let Some(routine_offset) = hhive.members.get("GetCellRoutine").copied() else {
        return Ok(None);
    };
    if cmhive.size > MAX_TYPE_SIZE
        || hhive.size > MAX_TYPE_SIZE
        || !hive_offset
            .checked_add(hhive.size)
            .is_some_and(|end| end <= cmhive.size)
        || !routine_offset
            .checked_add(8)
            .is_some_and(|end| end <= hhive.size)
    {
        return Ok(None);
    }
    Ok(Some((hive_offset, routine_offset)))
}

fn find_module(address: u64, modules: &[WindowsKernelModule]) -> Option<&WindowsKernelModule> {
    modules.iter().find(|module| {
        module
            .dll_base
            .checked_add(u64::from(module.size_of_image))
            .is_some_and(|end| module.dll_base <= address && address < end)
    })
}

fn is_kernel_module(name: &str) -> bool {
    [
        "ntoskrnl.exe",
        "ntkrnlmp.exe",
        "ntkrnlpa.exe",
        "ntkrpamp.exe",
    ]
    .iter()
    .any(|kernel| name.eq_ignore_ascii_case(kernel))
}

fn read_pointer(bytes: &[u8], width: usize) -> Option<u64> {
    match width {
        4 => Some(u64::from(u32::from_le_bytes(
            bytes.get(..4)?.try_into().ok()?,
        ))),
        8 => Some(u64::from_le_bytes(bytes.get(..8)?.try_into().ok()?)),
        _ => None,
    }
}

fn blocked(
    processes: &WindowsProcessResult,
    hives_status: &str,
    module_status: &str,
    max_results: usize,
    diagnostic: &str,
) -> WindowsGetCellRoutineResult {
    WindowsGetCellRoutineResult {
        extractor: "windows-getcellroutine",
        status: "blocked",
        selected_layout: processes.selected_layout,
        rows: Vec::new(),
        registry_hive_status: match hives_status {
            "found" => "found",
            "incomplete" => "incomplete",
            _ => "blocked",
        },
        kernel_module_status: match module_status {
            "complete" => "complete",
            "incomplete" => "incomplete",
            _ => "blocked",
        },
        handler_layout_source: None,
        result_limit: max_results,
        truncated: false,
        diagnostics: vec![diagnostic.into()],
        completed_checks: vec!["Windows process scan completed".into()],
        limitations: vec![
            "Requires a matching AMD64 kernel PDB and a supported PDB-derived process layout.",
        ],
    }
}
