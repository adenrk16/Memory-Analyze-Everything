use anyhow::Result;
use serde::Serialize;
use std::collections::HashMap;

use crate::image::MemoryImage;
use crate::windows_etwpatch::{find_export_names_by_address, find_exports};
use crate::windows_modules::{WindowsModule, extract_windows_modules};
use crate::windows_processes::{WindowsProcess, is_windows_xp_x86_layout, scan_windows_processes};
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

fn limitations() -> Vec<&'static str> {
    vec![
        "Resolves requested named exports and exact absolute-address matches through named export tables in loader-listed process PE images. Kernel PDB symbols, imports, forwarded-export recursion, manually mapped DLLs, and image comparison are not implemented.",
        "Supports Windows 7/PDB-derived AMD64 and XP SP2/SP3 x86 process/module layouts; other builds and incomplete PEB loader lists are reported as blocked or incomplete.",
    ]
}
