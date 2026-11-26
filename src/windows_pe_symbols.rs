use anyhow::{Context, Result};
use serde::Serialize;
use std::collections::HashMap;
use std::path::Path;

use crate::image::MemoryImage;
use crate::windows_etwpatch::{find_export_names_by_address, find_exports};
use crate::windows_iat::read_virtual;
use crate::windows_kernel_modules::{
    discover_pdb_kernel_base_for_symbol, scan_windows_kernel_modules,
};
use crate::windows_modules::{WindowsModule, extract_windows_modules};
use crate::windows_processes::{
    WindowsProcess, WindowsProcessResult, is_windows_xp_x86_layout, scan_windows_processes,
};
use crate::windows_symbols::{
    read_windows_pdb_function_names, read_windows_pdb_symbol_rvas, resolve_windows_kernel_pdb,
    resolve_windows_pdb_from_codeview_record,
};
use crate::windows_x86_paging::detect_xp_paging_mode;

const MAX_RESULTS: usize = 100_000;
const MAX_MODULES_PER_PROCESS: usize = 128;
const MAX_REQUESTED_SYMBOLS: usize = 4096;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsPeSymbolFinding {
    pub pid: u64,
    pub process_name: String,
    pub module: String,
    pub module_path: Option<String>,
    pub module_base: u64,
    pub symbol: String,
    pub requested_address: Option<u64>,
    pub address: u64,
    pub rva: u32,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsPeSymbolProcess {
    pub pid: u64,
    pub process_name: String,
    pub modules_scanned: usize,
    pub symbols_found: usize,
    pub status: &'static str,
    pub unresolved_symbols: Vec<String>,
    pub unresolved_addresses: Vec<u64>,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsPeSymbolsResult {
    pub extractor: &'static str,
    pub source: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub selected_pid: Option<u64>,
    pub selected_module: String,
    pub requested_symbols: Vec<String>,
    pub requested_addresses: Vec<u64>,
    pub unresolved_addresses: Vec<u64>,
    pub resolved_symbols: usize,
    pub findings: Vec<WindowsPeSymbolFinding>,
    pub processes: Vec<WindowsPeSymbolProcess>,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Resolve requested names against loaded process-module PE exports.
pub fn scan_windows_pe_symbols(
    image: &MemoryImage,
    module_filter: &str,
    requested_symbols: &[String],
    pid_filter: Option<u64>,
    max_results: usize,
) -> Result<WindowsPeSymbolsResult> {
    scan_windows_pe_symbols_with_addresses(
        image,
        module_filter,
        requested_symbols,
        &[],
        pid_filter,
        max_results,
    )
}

/// Resolve requested export names and absolute addresses in loader-listed
/// process PE images.
pub fn scan_windows_pe_symbols_with_addresses(
    image: &MemoryImage,
    module_filter: &str,
    requested_symbols: &[String],
    requested_addresses: &[u64],
    pid_filter: Option<u64>,
    max_results: usize,
) -> Result<WindowsPeSymbolsResult> {
    scan_windows_pe_symbols_from_source(
        image,
        module_filter,
        requested_symbols,
        requested_addresses,
        "processes",
        pid_filter,
        max_results,
    )
}

pub fn scan_windows_pe_symbols_from_source(
    image: &MemoryImage,
    module_filter: &str,
    requested_symbols: &[String],
    requested_addresses: &[u64],
    source: &str,
    pid_filter: Option<u64>,
    max_results: usize,
) -> Result<WindowsPeSymbolsResult> {
    let max_results = max_results.clamp(1, MAX_RESULTS);
    let module_name = module_filter
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(module_filter)
        .to_string();
    if module_name.is_empty() {
        return Ok(empty_result(
            None,
            pid_filter,
            module_name,
            Vec::new(),
            requested_addresses.to_vec(),
            "Provide a process DLL name, for example ntdll.dll.",
        ));
    }
    let mut requested = requested_symbols
        .iter()
        .map(|name| name.trim().to_string())
        .filter(|name| !name.is_empty())
        .collect::<Vec<_>>();
    requested.sort_unstable();
    requested.dedup();
    let mut addresses = requested_addresses.to_vec();
    addresses.sort_unstable();
    addresses.dedup();
    if (requested.is_empty() && addresses.is_empty())
        || requested.len().saturating_add(addresses.len()) > MAX_REQUESTED_SYMBOLS
        || addresses.contains(&0)
        || requested
            .iter()
            .any(|name| name.len() > 255 || !name.is_ascii())
    {
        return Ok(empty_result(
            None,
            pid_filter,
            module_name,
            requested,
            addresses,
            "Provide between one and 4096 total ASCII export names or nonzero absolute addresses.",
        ));
    }
    if !matches!(source, "kernel" | "processes") {
        return Ok(empty_result(
            None,
            pid_filter,
            module_name,
            requested,
            addresses,
            "Source must be either kernel or processes.",
        ));
    }
    if source == "kernel" {
        if pid_filter.is_some() {
            return Ok(empty_kernel_result(
                module_name,
                requested,
                addresses,
                "PID filtering applies only to the processes source.",
            ));
        }
        return scan_kernel_pe_symbols(image, module_name, requested, addresses, max_results);
    }
    let process_result = scan_windows_processes(image, 100_000)?;
    let Some(layout) = process_result.selected_layout else {
        return Ok(empty_result(
            None,
            pid_filter,
            module_name,
            requested,
            addresses,
            "Windows build context is unsupported.",
        ));
    };
    let x64 = matches!(
        layout,
        "Windows 6.1.7601 x64" | "PDB-derived AMD64 EPROCESS"
    );
    let x86 = is_windows_xp_x86_layout(layout);
    if !x64 && !x86 {
        return Ok(empty_result(
            Some(layout),
            pid_filter,
            module_name,
            requested,
            addresses,
            "Process PE export lookup supports Windows 7/PDB AMD64 and XP SP2/SP3 x86 layouts.",
        ));
    }
    let x86_mode = if x86 {
        let Some(system) = process_result
            .processes
            .iter()
            .find(|process| process.pid == 4)
        else {
            return Ok(empty_result(
                Some(layout),
                pid_filter,
                module_name,
                requested,
                addresses,
                "System process page tables are unavailable for XP paging-mode selection.",
            ));
        };
        match detect_xp_paging_mode(image, system.directory_table_base) {
            Ok(mode) => Some(mode),
            Err(error) => {
                return Ok(empty_result(
                    Some(layout),
                    pid_filter,
                    module_name,
                    requested,
                    addresses,
                    &format!("XP paging mode could not be validated: {error:#}"),
                ));
            }
        }
    } else {
        None
    };
    let module_result = extract_windows_modules(image, &process_result, pid_filter, 100_000)?;
    if module_result.status == "blocked" {
        return Ok(WindowsPeSymbolsResult {
            extractor: "windows_pe_symbols",
            source: "processes",
            status: "blocked",
            selected_layout: Some(layout),
            selected_pid: pid_filter,
            selected_module: module_name,
            requested_symbols: requested,
            requested_addresses: addresses.clone(),
            unresolved_addresses: addresses,
            resolved_symbols: 0,
            findings: Vec::new(),
            processes: Vec::new(),
            truncated: false,
            diagnostics: module_result
                .limitations
                .iter()
                .map(|item| (*item).to_string())
                .collect(),
            limitations: limitations(),
        });
    }
    let mut processes: Vec<&WindowsProcess> = process_result
        .processes
        .iter()
        .filter(|process| process.active_list_member == Some(true))
        .filter(|process| pid_filter.is_none_or(|pid| process.pid == pid))
        .collect();
    processes.sort_unstable_by_key(|process| process.pid);
    let mut modules_by_pid: HashMap<u64, Vec<&WindowsModule>> = HashMap::new();
    for module in &module_result.modules {
        if module.base_name.eq_ignore_ascii_case(&module_name) {
            modules_by_pid.entry(module.pid).or_default().push(module);
        }
    }
    let module_status: HashMap<u64, (&'static str, Option<String>)> = module_result
        .processes
        .iter()
        .map(|process| (process.pid, (process.status, process.detail.clone())))
        .collect();

    let requested_refs = requested.iter().map(String::as_str).collect::<Vec<_>>();
    let mut findings = Vec::new();
    let mut process_rows = Vec::new();
    let mut diagnostics = Vec::new();
    let mut truncated = process_result.truncated || module_result.truncated;
    for process in &processes {
        if findings.len() >= max_results {
            truncated = true;
            break;
        }
        if process.peb_address.is_none() {
            process_rows.push(process_row(
                process,
                0,
                0,
                "not_applicable",
                requested.clone(),
                addresses.clone(),
                None,
            ));
            continue;
        }
        let Some(process_modules) = modules_by_pid.get(&process.pid) else {
            let (module_scan_status, module_detail) = module_status
                .get(&process.pid)
                .cloned()
                .unwrap_or(("incomplete", None));
            let status = if module_scan_status == "complete" {
                "not_applicable"
            } else {
                "incomplete"
            };
            if status == "incomplete" {
                diagnostics.push(format!(
                    "PID {} ({}): target module was not recovered; module scan status is {}{}",
                    process.pid,
                    process.image_name,
                    module_scan_status,
                    module_detail
                        .as_deref()
                        .map(|detail| format!(": {detail}"))
                        .unwrap_or_default()
                ));
            }
            process_rows.push(process_row(
                process,
                0,
                0,
                status,
                requested.clone(),
                addresses.clone(),
                module_detail,
            ));
            continue;
        };
        let mut modules_scanned = 0usize;
        let mut process_findings = 0usize;
        let mut resolved_names = Vec::new();
        let mut resolved_addresses = Vec::new();
        let mut process_diagnostics = Vec::new();
        for module in process_modules.iter().take(MAX_MODULES_PER_PROCESS) {
            if findings.len() >= max_results {
                truncated = true;
                break;
            }
            modules_scanned += 1;
            let name_exports = find_exports(image, process, module, x86_mode, &requested_refs);
            let address_exports =
                find_export_names_by_address(image, process, module, x86_mode, &addresses);
            match name_exports {
                Ok(exports) => {
                    for (symbol, address) in exports {
                        if findings.len() >= max_results {
                            truncated = true;
                            break;
                        }
                        resolved_names.push(symbol.clone());
                        process_findings += 1;
                        findings.push(WindowsPeSymbolFinding {
                            pid: process.pid,
                            process_name: process.image_name.clone(),
                            module: module.base_name.clone(),
                            module_path: module.full_name.clone(),
                            module_base: module.dll_base,
                            symbol,
                            requested_address: None,
                            address,
                            rva: address
                                .checked_sub(module.dll_base)
                                .and_then(|value| u32::try_from(value).ok())
                                .unwrap_or_default(),
                        });
                    }
                }
                Err(error) => process_diagnostics.push(format!(
                    "{} at 0x{:x}: {error:#}",
                    module.base_name, module.dll_base
                )),
            }
            match address_exports {
                Ok(exports) => {
                    for (requested_address, symbol) in exports {
                        if findings.len() >= max_results {
                            truncated = true;
                            break;
                        }
                        resolved_addresses.push(requested_address);
                        process_findings += 1;
                        findings.push(WindowsPeSymbolFinding {
                            pid: process.pid,
                            process_name: process.image_name.clone(),
                            module: module.base_name.clone(),
                            module_path: module.full_name.clone(),
                            module_base: module.dll_base,
                            symbol,
                            requested_address: Some(requested_address),
                            address: requested_address,
                            rva: requested_address
                                .checked_sub(module.dll_base)
                                .and_then(|value| u32::try_from(value).ok())
                                .unwrap_or_default(),
                        });
                    }
                }
                Err(error) => process_diagnostics.push(format!(
                    "{} at 0x{:x}: {error:#}",
                    module.base_name, module.dll_base
                )),
            }
        }
        if process_modules.len() > MAX_MODULES_PER_PROCESS {
            truncated = true;
            process_diagnostics.push("target module count exceeded the per-process limit".into());
        }
        let unresolved_symbols = requested
            .iter()
            .filter(|symbol| !resolved_names.iter().any(|resolved| resolved == *symbol))
            .cloned()
            .collect::<Vec<_>>();
        let unresolved_addresses = addresses
            .iter()
            .filter(|address| !resolved_addresses.contains(address))
            .copied()
            .collect::<Vec<_>>();
        let (module_scan_status, module_detail) = module_status
            .get(&process.pid)
            .cloned()
            .unwrap_or(("incomplete", Some("module status is unavailable".into())));
        if module_scan_status != "complete" {
            process_diagnostics.push(format!(
                "module scan status is {module_scan_status}: {}",
                module_detail.as_deref().unwrap_or("no detail")
            ));
        }
        if !process_diagnostics.is_empty() {
            diagnostics.extend(
                process_diagnostics.iter().map(|detail| {
                    format!("PID {} ({}): {detail}", process.pid, process.image_name)
                }),
            );
        }
        let status = if !process_diagnostics.is_empty() {
            "incomplete"
        } else if modules_scanned == 0 {
            "not_applicable"
        } else {
            "complete"
        };
        process_rows.push(process_row(
            process,
            modules_scanned,
            process_findings,
            status,
            unresolved_symbols,
            unresolved_addresses,
            (!process_diagnostics.is_empty()).then(|| process_diagnostics.join("; ")),
        ));
    }
    if pid_filter.is_some_and(|pid| !processes.iter().any(|process| process.pid == pid)) {
        diagnostics.push(format!(
            "PID {} was not present in the recovered active process list.",
            pid_filter.unwrap()
        ));
    }
    if process_result.status != "found" || process_result.active_list_status != "complete" {
        diagnostics.push(format!(
            "Process discovery is partial: status={}, active-list status={}",
            process_result.status, process_result.active_list_status
        ));
    }
    let incomplete = truncated
        || !diagnostics.is_empty()
        || process_rows.iter().any(|row| row.status == "incomplete");
    let resolved_symbols = findings.len();
    let unresolved_addresses = addresses
        .iter()
        .filter(|address| {
            !findings
                .iter()
                .any(|finding| finding.requested_address == Some(**address))
        })
        .copied()
        .collect();
    process_rows.sort_unstable_by_key(|row| row.pid);
    Ok(WindowsPeSymbolsResult {
        extractor: "windows_pe_symbols",
        source: "processes",
        status: if incomplete {
            "incomplete"
        } else if findings.is_empty() {
            "not_found"
        } else {
            "found"
        },
        selected_layout: Some(layout),
        selected_pid: pid_filter,
        selected_module: module_name,
        requested_symbols: requested,
        requested_addresses: addresses,
        unresolved_addresses,
        resolved_symbols,
        findings,
        processes: process_rows,
        truncated,
        diagnostics,
        limitations: limitations(),
    })
}

fn process_row(
    process: &WindowsProcess,
    modules_scanned: usize,
    symbols_found: usize,
    status: &'static str,
    unresolved_symbols: Vec<String>,
    unresolved_addresses: Vec<u64>,
    diagnostic: Option<String>,
) -> WindowsPeSymbolProcess {
    WindowsPeSymbolProcess {
        pid: process.pid,
        process_name: process.image_name.clone(),
        modules_scanned,
        symbols_found,
        status,
        unresolved_symbols,
        unresolved_addresses,
        diagnostic,
    }
}

fn empty_result(
    layout: Option<&'static str>,
    pid_filter: Option<u64>,
    module_name: String,
    requested_symbols: Vec<String>,
    requested_addresses: Vec<u64>,
    diagnostic: &str,
) -> WindowsPeSymbolsResult {
    WindowsPeSymbolsResult {
        extractor: "windows_pe_symbols",
        source: "processes",
        status: if layout.is_some() {
            "blocked"
        } else {
            "incomplete"
        },
        selected_layout: layout,
        selected_pid: pid_filter,
        selected_module: module_name,
        requested_symbols,
        unresolved_addresses: requested_addresses.clone(),
        requested_addresses,
        resolved_symbols: 0,
        findings: Vec::new(),
        processes: Vec::new(),
        truncated: false,
        diagnostics: vec![diagnostic.to_string()],
        limitations: limitations(),
    }
}

fn empty_kernel_result(
    module_name: String,
    requested_symbols: Vec<String>,
    requested_addresses: Vec<u64>,
    diagnostic: &str,
) -> WindowsPeSymbolsResult {
    WindowsPeSymbolsResult {
        extractor: "windows_pe_symbols",
        source: "kernel",
        status: "blocked",
        selected_layout: None,
        selected_pid: None,
        selected_module: module_name,
        requested_symbols,
        unresolved_addresses: requested_addresses.clone(),
        requested_addresses,
        resolved_symbols: 0,
        findings: Vec::new(),
        processes: Vec::new(),
        truncated: false,
        diagnostics: vec![diagnostic.to_string()],
        limitations: limitations(),
    }
}

fn scan_kernel_pe_symbols(
    image: &MemoryImage,
    module_name: String,
    requested_symbols: Vec<String>,
    requested_addresses: Vec<u64>,
    max_results: usize,
) -> Result<WindowsPeSymbolsResult> {
    let process_result = scan_windows_processes(image, 100_000)?;
    if !matches!(
        process_result.selected_layout,
        Some("Windows 6.1.7601 x64" | "PDB-derived AMD64 EPROCESS")
    ) {
        return Ok(empty_kernel_result(
            module_name,
            requested_symbols,
            requested_addresses,
            "Kernel PE symbol lookup currently requires an AMD64 Windows layout.",
        ));
    }
    let Some(system) = process_result
        .processes
        .iter()
        .find(|process| process.pid == 4)
    else {
        return Ok(empty_kernel_result(
            module_name,
            requested_symbols,
            requested_addresses,
            "System process page tables are unavailable for kernel symbol resolution.",
        ));
    };
    let modules = scan_windows_kernel_modules(image, 16_384)?;
    if !is_base_kernel_module_name(&module_name) {
        let Some(module) = modules.modules.iter().find(|module| {
            module
                .base_name
                .as_deref()
                .is_some_and(|name| name.eq_ignore_ascii_case(&module_name))
        }) else {
            return Ok(empty_kernel_result(
                module_name,
                requested_symbols,
                requested_addresses,
                "The requested kernel module was not found in the recovered loaded-module list.",
            ));
        };
        return scan_loaded_kernel_module_exports(
            image,
            &process_result,
            system,
            module,
            &requested_symbols,
            &requested_addresses,
            max_results,
            modules.list_status,
        );
    }
    let symbol_path = if let Some(path) = process_result.symbol_source.as_deref() {
        std::path::PathBuf::from(path)
    } else {
        match resolve_windows_kernel_pdb(image) {
            Ok(Some(path)) => path,
            Ok(None) => {
                return Ok(empty_kernel_result(
                    module_name,
                    requested_symbols,
                    requested_addresses,
                    "No identity-matched kernel PDB was found for this image.",
                ));
            }
            Err(error) => {
                return Ok(empty_kernel_result(
                    module_name,
                    requested_symbols,
                    requested_addresses,
                    &format!("Kernel PDB resolution failed: {error:#}"),
                ));
            }
        }
    };
    let Some(kernel_base) = discover_pdb_kernel_base_for_symbol(
        image,
        &symbol_path.display().to_string(),
        system.directory_table_base,
    )?
    else {
        return Ok(empty_kernel_result(
            module_name,
            requested_symbols,
            requested_addresses,
            "The image-matched kernel PDB could not be correlated to an in-memory kernel base.",
        ));
    };
    let kernel_module = modules
        .modules
        .iter()
        .find(|module| module.dll_base == kernel_base);
    let selected_name = kernel_module
        .and_then(|module| module.base_name.as_deref())
        .unwrap_or("ntoskrnl.exe")
        .to_string();
    if !module_name.eq_ignore_ascii_case("ntoskrnl.exe")
        && !module_name.eq_ignore_ascii_case(&selected_name)
    {
        return Ok(empty_kernel_result(
            module_name,
            requested_symbols,
            requested_addresses,
            "Kernel PDB lookup currently supports only the base kernel image; loaded driver PDBs are not resolved.",
        ));
    }
    let image_size = kernel_module.map(|module| module.size_of_image);
    let requested_refs = requested_symbols
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    let symbol_rvas = if requested_refs.is_empty() {
        HashMap::new()
    } else {
        read_windows_pdb_symbol_rvas(&symbol_path, &requested_refs)?
    };
    let mut findings = Vec::new();
    let mut resolved_names = Vec::new();
    let mut diagnostics = Vec::new();
    for name in &requested_symbols {
        let Some(Some(rva)) = symbol_rvas.get(name) else {
            continue;
        };
        if image_size.is_some_and(|size| *rva >= size) {
            diagnostics.push(format!(
                "kernel PDB symbol {name} has RVA 0x{rva:x} outside the loaded kernel image"
            ));
            continue;
        }
        let Some(address) = kernel_base.checked_add(u64::from(*rva)) else {
            diagnostics.push(format!("kernel PDB symbol {name} address overflowed"));
            continue;
        };
        resolved_names.push(name.clone());
        findings.push(WindowsPeSymbolFinding {
            pid: 4,
            process_name: "System".into(),
            module: selected_name.clone(),
            module_path: kernel_module.and_then(|module| module.full_name.clone()),
            module_base: kernel_base,
            symbol: name.clone(),
            requested_address: None,
            address,
            rva: *rva,
        });
        if findings.len() >= max_results {
            break;
        }
    }
    let mut address_rvas = Vec::new();
    for address in &requested_addresses {
        let Some(rva) = address
            .checked_sub(kernel_base)
            .and_then(|rva| u32::try_from(rva).ok())
            .filter(|rva| image_size.is_none_or(|size| *rva < size))
        else {
            continue;
        };
        address_rvas.push(rva);
    }
    address_rvas.sort_unstable();
    address_rvas.dedup();
    let (address_names, symbols_truncated) =
        read_windows_pdb_function_names(&symbol_path, &address_rvas)?;
    if symbols_truncated {
        diagnostics.push("kernel PDB function lookup reached its symbol scan bound".into());
    }
    let mut resolved_addresses = Vec::new();
    for address in &requested_addresses {
        if findings.len() >= max_results {
            break;
        }
        let Some(rva) = address
            .checked_sub(kernel_base)
            .and_then(|rva| u32::try_from(rva).ok())
        else {
            continue;
        };
        let Some(symbol) = address_names.get(&rva) else {
            continue;
        };
        resolved_addresses.push(*address);
        findings.push(WindowsPeSymbolFinding {
            pid: 4,
            process_name: "System".into(),
            module: selected_name.clone(),
            module_path: kernel_module.and_then(|module| module.full_name.clone()),
            module_base: kernel_base,
            symbol: symbol.clone(),
            requested_address: Some(*address),
            address: *address,
            rva,
        });
    }
    if let Some(kernel_module) = kernel_module {
        let export_module = WindowsModule {
            pid: system.pid,
            process_image_name: system.image_name.clone(),
            process_object_file_offset: system.file_offset,
            list_entry_virtual_address: kernel_module.list_entry_virtual_address,
            dll_base: kernel_module.dll_base,
            entry_point: kernel_module.entry_point,
            size_of_image: kernel_module.size_of_image,
            full_name: kernel_module.full_name.clone(),
            base_name: selected_name.clone(),
            mapped_file_path: None,
            discovery_source: "kernel_module_list",
            in_load_order: true,
            in_initialization_order: true,
            in_memory_order: true,
        };
        let missing_names = requested_symbols
            .iter()
            .filter(|name| !resolved_names.contains(name))
            .map(String::as_str)
            .collect::<Vec<_>>();
        if !missing_names.is_empty() {
            match find_exports(image, system, &export_module, None, &missing_names) {
                Ok(exports) => {
                    for (symbol, address) in exports {
                        if findings.len() >= max_results {
                            break;
                        }
                        let Some(rva) = address
                            .checked_sub(kernel_base)
                            .and_then(|value| u32::try_from(value).ok())
                        else {
                            continue;
                        };
                        resolved_names.push(symbol.clone());
                        findings.push(WindowsPeSymbolFinding {
                            pid: 4,
                            process_name: "System".into(),
                            module: selected_name.clone(),
                            module_path: kernel_module.full_name.clone(),
                            module_base: kernel_base,
                            symbol,
                            requested_address: None,
                            address,
                            rva,
                        });
                    }
                }
                Err(error) => {
                    diagnostics.push(format!("kernel PE exports could not be read: {error:#}"))
                }
            }
        }
        let missing_addresses = requested_addresses
            .iter()
            .filter(|address| !resolved_addresses.contains(address))
            .copied()
            .collect::<Vec<_>>();
        if !missing_addresses.is_empty() {
            match find_export_names_by_address(
                image,
                system,
                &export_module,
                None,
                &missing_addresses,
            ) {
                Ok(exports) => {
                    for (address, symbol) in exports {
                        if findings.len() >= max_results {
                            break;
                        }
                        let Some(rva) = address
                            .checked_sub(kernel_base)
                            .and_then(|value| u32::try_from(value).ok())
                        else {
                            continue;
                        };
                        resolved_addresses.push(address);
                        findings.push(WindowsPeSymbolFinding {
                            pid: 4,
                            process_name: "System".into(),
                            module: selected_name.clone(),
                            module_path: kernel_module.full_name.clone(),
                            module_base: kernel_base,
                            symbol,
                            requested_address: Some(address),
                            address,
                            rva,
                        });
                    }
                }
                Err(error) => diagnostics.push(format!(
                    "kernel PE export addresses could not be read: {error:#}"
                )),
            }
        }
    } else {
        diagnostics.push(
            "kernel module list did not expose the base image; PE export lookup is unavailable"
                .into(),
        );
    }
    let unresolved_symbols = requested_symbols
        .iter()
        .filter(|name| !resolved_names.contains(name))
        .cloned()
        .collect::<Vec<_>>();
    let unresolved_addresses = requested_addresses
        .iter()
        .filter(|address| !resolved_addresses.contains(address))
        .copied()
        .collect::<Vec<_>>();
    let mut truncated =
        findings.len() >= max_results || (modules.truncated && kernel_module.is_none());
    if modules.list_status != "complete" {
        diagnostics.push(format!(
            "kernel module list status is {}; image size validation may be unavailable",
            modules.list_status
        ));
    }
    if findings.len() > max_results {
        findings.truncate(max_results);
        truncated = true;
    }
    let status = if !diagnostics.is_empty() || truncated {
        "incomplete"
    } else if findings.is_empty() {
        "not_found"
    } else {
        "found"
    };
    Ok(WindowsPeSymbolsResult {
        extractor: "windows_pe_symbols",
        source: "kernel",
        status,
        selected_layout: process_result.selected_layout,
        selected_pid: None,
        selected_module: selected_name,
        requested_symbols: requested_symbols.clone(),
        requested_addresses: requested_addresses.clone(),
        unresolved_addresses: unresolved_addresses.clone(),
        resolved_symbols: findings.len(),
        findings,
        processes: vec![WindowsPeSymbolProcess {
            pid: 4,
            process_name: "System".into(),
            modules_scanned: 1,
            symbols_found: requested_symbols.len() + requested_addresses.len()
                - unresolved_symbols.len()
                - unresolved_addresses.len(),
            status: if diagnostics.is_empty() {
                "complete"
            } else {
                "incomplete"
            },
            unresolved_symbols,
            unresolved_addresses,
            diagnostic: (!diagnostics.is_empty()).then(|| diagnostics.join("; ")),
        }],
        truncated,
        diagnostics,
        limitations: limitations(),
    })
}

fn is_base_kernel_module_name(name: &str) -> bool {
    [
        "ntoskrnl.exe",
        "ntkrnlmp.exe",
        "ntkrnlpa.exe",
        "ntkrpamp.exe",
    ]
    .iter()
    .any(|kernel_name| name.eq_ignore_ascii_case(kernel_name))
}

fn scan_loaded_kernel_module_exports(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    system: &WindowsProcess,
    module: &crate::windows_kernel_modules::WindowsKernelModule,
    requested_symbols: &[String],
    requested_addresses: &[u64],
    max_results: usize,
    module_list_status: &str,
) -> Result<WindowsPeSymbolsResult> {
    let selected_name = module
        .base_name
        .as_deref()
        .unwrap_or("unknown.sys")
        .to_string();
    let export_module = WindowsModule {
        pid: system.pid,
        process_image_name: system.image_name.clone(),
        process_object_file_offset: system.file_offset,
        list_entry_virtual_address: module.list_entry_virtual_address,
        dll_base: module.dll_base,
        entry_point: module.entry_point,
        size_of_image: module.size_of_image,
        full_name: module.full_name.clone(),
        base_name: selected_name.clone(),
        mapped_file_path: None,
        discovery_source: "kernel_module_list",
        in_load_order: true,
        in_initialization_order: true,
        in_memory_order: true,
    };
    let requested_refs = requested_symbols
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    let mut findings = Vec::new();
    let mut resolved_names = Vec::new();
    let mut resolved_addresses = Vec::new();
    let mut diagnostics = Vec::new();
    if !requested_refs.is_empty() {
        match find_exports(image, system, &export_module, None, &requested_refs) {
            Ok(exports) => {
                for (symbol, address) in exports {
                    if findings.len() >= max_results {
                        break;
                    }
                    let Some(rva) = address
                        .checked_sub(module.dll_base)
                        .and_then(|value| u32::try_from(value).ok())
                    else {
                        continue;
                    };
                    resolved_names.push(symbol.clone());
                    findings.push(WindowsPeSymbolFinding {
                        pid: 4,
                        process_name: "System".into(),
                        module: selected_name.clone(),
                        module_path: module.full_name.clone(),
                        module_base: module.dll_base,
                        symbol,
                        requested_address: None,
                        address,
                        rva,
                    });
                }
            }
            Err(error) => diagnostics.push(format!(
                "kernel module PE exports could not be read: {error:#}"
            )),
        }
    }
    if !requested_addresses.is_empty() {
        match find_export_names_by_address(image, system, &export_module, None, requested_addresses)
        {
            Ok(exports) => {
                for (address, symbol) in exports {
                    if findings.len() >= max_results {
                        break;
                    }
                    let Some(rva) = address
                        .checked_sub(module.dll_base)
                        .and_then(|value| u32::try_from(value).ok())
                    else {
                        continue;
                    };
                    resolved_addresses.push(address);
                    findings.push(WindowsPeSymbolFinding {
                        pid: 4,
                        process_name: "System".into(),
                        module: selected_name.clone(),
                        module_path: module.full_name.clone(),
                        module_base: module.dll_base,
                        symbol,
                        requested_address: Some(address),
                        address,
                        rva,
                    });
                }
            }
            Err(error) => diagnostics.push(format!(
                "kernel module PE export addresses could not be read: {error:#}"
            )),
        }
    }
    let mut pdb_diagnostic = None;
    let missing_names = requested_symbols
        .iter()
        .filter(|name| !resolved_names.contains(name))
        .cloned()
        .collect::<Vec<_>>();
    let missing_addresses = requested_addresses
        .iter()
        .filter(|address| !resolved_addresses.contains(address))
        .copied()
        .collect::<Vec<_>>();
    if !missing_names.is_empty() || !missing_addresses.is_empty() {
        match read_module_codeview_record(image, system, &export_module) {
            Ok(Some(record)) => match resolve_windows_pdb_from_codeview_record(&record) {
                Ok(Some(pdb_path)) => {
                    let name_refs = missing_names.iter().map(String::as_str).collect::<Vec<_>>();
                    let rvas = if name_refs.is_empty() {
                        HashMap::new()
                    } else {
                        read_windows_pdb_symbol_rvas(&pdb_path, &name_refs)?
                    };
                    for name in &missing_names {
                        let Some(Some(rva)) = rvas.get(name) else {
                            continue;
                        };
                        if *rva >= module.size_of_image {
                            diagnostics.push(format!(
                                "driver PDB symbol {name} RVA 0x{rva:x} is outside the loaded image"
                            ));
                            continue;
                        }
                        let Some(address) = module.dll_base.checked_add(u64::from(*rva)) else {
                            diagnostics
                                .push(format!("driver PDB symbol {name} address overflowed"));
                            continue;
                        };
                        resolved_names.push(name.clone());
                        findings.push(WindowsPeSymbolFinding {
                            pid: 4,
                            process_name: "System".into(),
                            module: selected_name.clone(),
                            module_path: module.full_name.clone(),
                            module_base: module.dll_base,
                            symbol: name.clone(),
                            requested_address: None,
                            address,
                            rva: *rva,
                        });
                    }
                    let address_rvas = missing_addresses
                        .iter()
                        .filter_map(|address| {
                            address
                                .checked_sub(module.dll_base)
                                .and_then(|rva| u32::try_from(rva).ok())
                                .filter(|rva| *rva < module.size_of_image)
                        })
                        .collect::<Vec<_>>();
                    let (function_names, function_scan_truncated) =
                        read_windows_pdb_function_names(&pdb_path, &address_rvas)?;
                    if function_scan_truncated {
                        diagnostics.push(
                            "driver PDB function lookup reached its symbol scan bound".into(),
                        );
                    }
                    for address in &missing_addresses {
                        let Some(rva) = address
                            .checked_sub(module.dll_base)
                            .and_then(|rva| u32::try_from(rva).ok())
                        else {
                            continue;
                        };
                        let Some(symbol) = function_names.get(&rva) else {
                            continue;
                        };
                        resolved_addresses.push(*address);
                        findings.push(WindowsPeSymbolFinding {
                            pid: 4,
                            process_name: "System".into(),
                            module: selected_name.clone(),
                            module_path: module.full_name.clone(),
                            module_base: module.dll_base,
                            symbol: symbol.clone(),
                            requested_address: Some(*address),
                            address: *address,
                            rva,
                        });
                    }
                }
                Ok(None) => {
                    pdb_diagnostic = Some(
                        "driver CodeView identity did not resolve to a matching PDB".to_string(),
                    );
                }
                Err(error) => {
                    pdb_diagnostic = Some(format!("driver PDB resolution failed: {error:#}"))
                }
            },
            Ok(None) => {
                pdb_diagnostic = Some("driver image has no readable CodeView RSDS identity".into())
            }
            Err(error) => {
                pdb_diagnostic = Some(format!(
                    "driver CodeView record could not be read: {error:#}"
                ))
            }
        }
    }
    if (!missing_names.is_empty() || !missing_addresses.is_empty())
        && let Some(diagnostic) = pdb_diagnostic
    {
        diagnostics.push(diagnostic);
    }
    if module_list_status != "complete" {
        diagnostics.push(format!("kernel module list status is {module_list_status}"));
    }
    let unresolved_symbols = requested_symbols
        .iter()
        .filter(|name| !resolved_names.contains(name))
        .cloned()
        .collect::<Vec<_>>();
    let unresolved_addresses = requested_addresses
        .iter()
        .filter(|address| !resolved_addresses.contains(address))
        .copied()
        .collect::<Vec<_>>();
    let truncated = findings.len() >= max_results;
    if truncated {
        diagnostics.push(format!(
            "kernel module symbol results reached the {max_results}-row limit"
        ));
    }
    Ok(WindowsPeSymbolsResult {
        extractor: "windows_pe_symbols",
        source: "kernel",
        status: if !diagnostics.is_empty() {
            "incomplete"
        } else if findings.is_empty() {
            "not_found"
        } else {
            "found"
        },
        selected_layout: processes.selected_layout,
        selected_pid: None,
        selected_module: selected_name,
        requested_symbols: requested_symbols.to_vec(),
        requested_addresses: requested_addresses.to_vec(),
        unresolved_addresses: unresolved_addresses.clone(),
        resolved_symbols: findings.len(),
        findings,
        processes: vec![WindowsPeSymbolProcess {
            pid: 4,
            process_name: "System".into(),
            modules_scanned: 1,
            symbols_found: requested_symbols.len() + requested_addresses.len()
                - unresolved_symbols.len()
                - unresolved_addresses.len(),
            status: if diagnostics.is_empty() {
                "complete"
            } else {
                "incomplete"
            },
            unresolved_symbols,
            unresolved_addresses,
            diagnostic: (!diagnostics.is_empty()).then(|| diagnostics.join("; ")),
        }],
        truncated,
        diagnostics,
        limitations: limitations(),
    })
}

fn read_module_codeview_record(
    image: &MemoryImage,
    process: &WindowsProcess,
    module: &WindowsModule,
) -> Result<Option<Vec<u8>>> {
    const MAX_PE_HEADER_OFFSET: u32 = 1024 * 1024;
    const MAX_DEBUG_ENTRIES: u32 = 4096;
    const MAX_PDB_PATH_BYTES: usize = 4096;
    let read =
        |address, length| read_virtual(image, process.directory_table_base, None, address, length);
    let dos = read(module.dll_base, 0x40)?;
    if dos.get(..2) != Some(b"MZ") {
        return Ok(None);
    }
    let Some(pe_offset) = pe_u32(&dos, 0x3c) else {
        return Ok(None);
    };
    if pe_offset > MAX_PE_HEADER_OFFSET
        || pe_offset
            .checked_add(24)
            .is_none_or(|end| end > module.size_of_image)
    {
        return Ok(None);
    }
    let nt_address = module
        .dll_base
        .checked_add(u64::from(pe_offset))
        .context("driver PE header address overflow")?;
    let nt = read(nt_address, 24)?;
    if nt.get(..4) != Some(b"PE\0\0") {
        return Ok(None);
    }
    let Some(optional_size) = pe_u16(&nt, 20).map(usize::from) else {
        return Ok(None);
    };
    if optional_size < 112 + 7 * 8 || optional_size > 4096 {
        return Ok(None);
    }
    let optional_address = nt_address
        .checked_add(24)
        .context("driver optional-header address overflow")?;
    if pe_offset
        .checked_add(24)
        .and_then(|offset| offset.checked_add(optional_size as u32))
        .is_none_or(|end| end > module.size_of_image)
    {
        return Ok(None);
    }
    let optional = read(optional_address, optional_size)?;
    if pe_u16(&optional, 0) != Some(0x20b) {
        return Ok(None);
    }
    let directory_count = pe_u32(&optional, 108).unwrap_or(0);
    if directory_count <= 6 {
        return Ok(None);
    }
    let Some(debug_rva) = pe_u32(&optional, 112 + 6 * 8) else {
        return Ok(None);
    };
    let Some(debug_size) = pe_u32(&optional, 112 + 6 * 8 + 4) else {
        return Ok(None);
    };
    if debug_rva == 0
        || debug_size < 28
        || debug_size > 28 * MAX_DEBUG_ENTRIES
        || debug_size % 28 != 0
        || debug_rva
            .checked_add(debug_size)
            .is_none_or(|end| end > module.size_of_image)
    {
        return Ok(None);
    }
    let debug_address = module
        .dll_base
        .checked_add(u64::from(debug_rva))
        .context("driver debug-directory address overflow")?;
    let entries = read(debug_address, debug_size as usize)?;
    for entry in entries.chunks_exact(28) {
        if pe_u32(entry, 12) != Some(2) {
            continue;
        }
        let Some(data_size) = pe_u32(entry, 16) else {
            continue;
        };
        let Some(data_rva) = pe_u32(entry, 20) else {
            continue;
        };
        if !(25..=MAX_PDB_PATH_BYTES + 24).contains(&(data_size as usize))
            || data_rva
                .checked_add(data_size)
                .is_none_or(|end| end > module.size_of_image)
        {
            continue;
        }
        let Some(data_address) = module.dll_base.checked_add(u64::from(data_rva)) else {
            continue;
        };
        let data = read(data_address, data_size as usize)?;
        if data.get(..4) != Some(b"RSDS") {
            continue;
        }
        let path_bytes = &data[24..];
        let Some(path_end) = path_bytes.iter().position(|byte| *byte == 0) else {
            continue;
        };
        let Ok(path) = std::str::from_utf8(&path_bytes[..path_end]) else {
            continue;
        };
        if Path::new(path)
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("pdb"))
        {
            return Ok(Some(data));
        }
    }
    Ok(None)
}

fn pe_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn pe_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn limitations() -> Vec<&'static str> {
    vec![
        "The processes source resolves named exports and exact absolute-address matches through loader-listed process PE images. The kernel source resolves base-kernel symbols through its identity-matched AMD64 PDB and loaded-module symbols through each image's own CodeView-identity-matched PDB, with PE exports as a fallback. Modules without readable RSDS records or retrievable PDBs fall back to exports; imports, forwarded-export recursion, manually mapped images, broader layouts, and image comparison remain pending.",
        "Supports Windows 7/PDB-derived AMD64 and XP SP2/SP3 x86 process/module layouts; other builds and incomplete PEB loader lists are reported as blocked or incomplete.",
    ]
}
