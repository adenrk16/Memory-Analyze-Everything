use anyhow::{Context, Result, bail};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};

use crate::image::MemoryImage;
use crate::windows_etwpatch::find_exports;
use crate::windows_iat::read_virtual;
use crate::windows_modules::{WindowsModule, extract_windows_modules};
use crate::windows_processes::{WindowsProcess, is_windows_xp_x86_layout, scan_windows_processes};
use crate::windows_x86_paging::{WindowsX86PagingMode, detect_xp_paging_mode};

const MAX_PROCESS_MODULES: usize = 64;
const MAX_MODULES_TOTAL: usize = 50_000;
const MAX_SAMPLES: usize = 1_000_000;
const MAX_RESULTS: usize = 100_000;
const STUB_BYTES: usize = 0x20;
const SYSCALL_NAMES: &[&str] = &[
    "NtCreateThread",
    "NtProtectVirtualMemory",
    "NtReadVirtualMemory",
    "NtOpenProcess",
    "NtWriteFile",
    "NtQueryVirtualMemory",
    "NtAllocateVirtualMemory",
    "NtWorkerFactoryWorkerReady",
    "NtAcceptConnectPort",
    "NtAddDriverEntry",
    "NtAdjustPrivilegesToken",
    "NtAlpcCreatePort",
    "NtClose",
    "NtCreateFile",
    "NtCreateMutant",
    "NtOpenFile",
    "NtOpenIoCompletion",
    "NtOpenJobObject",
    "NtOpenKey",
    "NtOpenKeyEx",
    "NtOpenThread",
    "NtOpenThreadToken",
    "NtOpenThreadTokenEx",
    "NtWriteVirtualMemory",
    "NtTraceEvent",
    "NtTranslateFilePath",
    "NtUmsThreadYield",
    "NtUnloadDriver",
    "NtUnloadKey",
    "NtUnloadKey2",
    "NtUnloadKeyEx",
    "NtCreateKey",
    "NtCreateSection",
    "NtDeleteKey",
    "NtDeleteValueKey",
    "NtDuplicateObject",
    "NtQueryValueKey",
    "NtReplaceKey",
    "NtRequestWaitReplyPort",
    "NtRestoreKey",
    "NtSetContextThread",
    "NtSetSecurityObject",
    "NtSetValueKey",
    "NtSystemDebugControl",
    "NtTerminateProcess",
];

#[derive(Clone, Debug, Serialize)]
pub struct WindowsUnhookedSyscallProcess {
    pub pid: u64,
    pub process_name: String,
    pub modules_scanned: usize,
    pub functions_scanned: usize,
    pub status: &'static str,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsSyscallImplementationProcess {
    pub pid: u64,
    pub process_name: String,
    pub module_base: u64,
    pub module_path: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsSyscallImplementation {
    pub implementation_id: String,
    pub bytes_hex: String,
    pub process_count: usize,
    pub processes: Vec<WindowsSyscallImplementationProcess>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsUnhookedSyscallFinding {
    pub function: String,
    pub architecture: &'static str,
    pub distinct_implementations: usize,
    pub total_implementations: usize,
    pub classification: &'static str,
    pub implementations: Vec<WindowsSyscallImplementation>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsUnhookedSyscallsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub selected_pid: Option<u64>,
    pub functions_scanned: usize,
    pub distinct_implementation_count: usize,
    pub findings: Vec<WindowsUnhookedSyscallFinding>,
    pub processes: Vec<WindowsUnhookedSyscallProcess>,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

type ProcessIdentity = WindowsSyscallImplementationProcess;
type FunctionVariants = BTreeMap<Vec<u8>, Vec<ProcessIdentity>>;

/// Compare selected ntdll syscall-stub bytes across processes in the same image.
pub fn scan_windows_unhooked_syscalls(
    image: &MemoryImage,
    pid_filter: Option<u64>,
    max_results: usize,
) -> Result<WindowsUnhookedSyscallsResult> {
    let max_results = max_results.clamp(1, MAX_RESULTS);
    let process_result = scan_windows_processes(image, 100_000)?;
    let Some(layout) = process_result.selected_layout else {
        return Ok(empty_result(
            None,
            pid_filter,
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
            "Syscall-stub comparison supports Windows 7/PDB AMD64 and XP SP2/SP3 x86 layouts.",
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
                "System process page tables are unavailable for XP paging-mode selection.",
            ));
        };
        match detect_xp_paging_mode(image, system.directory_table_base) {
            Ok(mode) => Some(mode),
            Err(error) => {
                return Ok(empty_result(
                    Some(layout),
                    pid_filter,
                    &format!("XP paging mode could not be validated: {error:#}"),
                ));
            }
        }
    } else {
        None
    };
    let module_result = extract_windows_modules(image, &process_result, pid_filter, 100_000)?;
    if module_result.status == "blocked" {
        return Ok(WindowsUnhookedSyscallsResult {
            extractor: "windows_unhooked_syscalls",
            status: "blocked",
            selected_layout: Some(layout),
            selected_pid: pid_filter,
            functions_scanned: 0,
            distinct_implementation_count: 0,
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

    let mut modules_by_pid: HashMap<u64, Vec<&WindowsModule>> = HashMap::new();
    for module in &module_result.modules {
        if module.base_name.eq_ignore_ascii_case("ntdll.dll") {
            modules_by_pid.entry(module.pid).or_default().push(module);
        }
    }
    let module_status: HashMap<u64, (&'static str, Option<String>)> = module_result
        .processes
        .iter()
        .map(|process| (process.pid, (process.status, process.detail.clone())))
        .collect();
    let mut processes: Vec<_> = process_result
        .processes
        .iter()
        .filter(|process| process.active_list_member == Some(true))
        .filter(|process| pid_filter.is_none_or(|pid| process.pid == pid))
        .collect();
    processes.sort_unstable_by_key(|process| process.pid);

    let mut process_rows = Vec::new();
    let mut diagnostics = Vec::new();
    let mut code_by_function: BTreeMap<(String, &'static str), FunctionVariants> = BTreeMap::new();
    let mut functions_scanned = 0usize;
    let mut samples_scanned = 0usize;
    let mut modules_scanned = 0usize;
    let mut truncated = module_result.truncated || process_result.truncated;

    for process in &processes {
        if samples_scanned >= MAX_SAMPLES || modules_scanned >= MAX_MODULES_TOTAL {
            truncated = true;
            break;
        }
        if process.peb_address.is_none() {
            process_rows.push(process_row(process, 0, 0, "not_applicable", None));
            continue;
        }
        let Some(process_modules) = modules_by_pid.get(&process.pid) else {
            let detail = "The process has no recovered ntdll.dll loader module.".to_string();
            diagnostics.push(format!(
                "PID {} ({}): {detail}",
                process.pid, process.image_name
            ));
            process_rows.push(process_row(process, 0, 0, "incomplete", Some(detail)));
            continue;
        };
        let mut process_module_count = 0usize;
        let mut process_functions = 0usize;
        let mut process_diagnostics = Vec::new();
        for module in process_modules.iter().take(MAX_PROCESS_MODULES) {
            if samples_scanned >= MAX_SAMPLES || modules_scanned >= MAX_MODULES_TOTAL {
                truncated = true;
                break;
            }
            modules_scanned += 1;
            process_module_count += 1;
            let architecture = match module_architecture(image, process, module, x86_mode) {
                Ok(architecture) => architecture,
                Err(error) => {
                    process_diagnostics
                        .push(format!("ntdll.dll at 0x{:x}: {error:#}", module.dll_base));
                    continue;
                }
            };
            let exports = match find_exports(image, process, module, x86_mode, SYSCALL_NAMES) {
                Ok(exports) => exports,
                Err(error) => {
                    process_diagnostics.push(format!(
                        "ntdll.dll export table at 0x{:x}: {error:#}",
                        module.dll_base
                    ));
                    continue;
                }
            };
            for (function, address) in exports {
                if samples_scanned >= MAX_SAMPLES {
                    truncated = true;
                    break;
                }
                match read_virtual(
                    image,
                    process.directory_table_base,
                    x86_mode,
                    address,
                    STUB_BYTES,
                ) {
                    Ok(bytes) => {
                        process_functions += 1;
                        functions_scanned += 1;
                        samples_scanned += 1;
                        code_by_function
                            .entry((function, architecture))
                            .or_default()
                            .entry(bytes)
                            .or_default()
                            .push(ProcessIdentity {
                                pid: process.pid,
                                process_name: process.image_name.clone(),
                                module_base: module.dll_base,
                                module_path: module.full_name.clone(),
                            });
                    }
                    Err(error) => process_diagnostics
                        .push(format!("Nt stub {function} at 0x{address:x}: {error:#}")),
                }
            }
        }
        if process_modules.len() > MAX_PROCESS_MODULES {
            truncated = true;
            process_diagnostics.push("ntdll module count exceeded the per-process limit".into());
        }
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
        process_rows.push(process_row(
            process,
            process_module_count,
            process_functions,
            if process_diagnostics.is_empty() {
                "complete"
            } else {
                "incomplete"
            },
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
    if functions_scanned == 0 {
        diagnostics.push(
            "No selected ntdll syscall export implementations were readable for comparison.".into(),
        );
    }

    let mut findings = Vec::new();
    let mut distinct_implementation_count = 0usize;
    for ((function, architecture), variants) in code_by_function {
        if findings.len() >= max_results {
            truncated = true;
            break;
        }
        let total_implementations: usize = variants.values().map(Vec::len).sum();
        let distinct_implementations = variants.len();
        distinct_implementation_count += distinct_implementations;
        let implementations = variants
            .into_iter()
            .enumerate()
            .map(|(index, (bytes, mut hosts))| {
                hosts.sort_unstable_by_key(|host| (host.pid, host.module_base));
                WindowsSyscallImplementation {
                    implementation_id: format!("{}-{:04}", architecture, index + 1),
                    bytes_hex: bytes.iter().map(|byte| format!("{byte:02x}")).collect(),
                    process_count: hosts.len(),
                    processes: hosts,
                }
            })
            .collect();
        findings.push(WindowsUnhookedSyscallFinding {
            function,
            architecture,
            distinct_implementations,
            total_implementations,
            classification: if distinct_implementations > 1 {
                "implementation_difference_review"
            } else if total_implementations < 2 {
                "single_implementation_observed"
            } else {
                "consistent_across_observed_processes"
            },
            implementations,
        });
    }
    process_rows.sort_unstable_by_key(|row| row.pid);
    let insufficient_comparison = findings
        .iter()
        .any(|finding| finding.total_implementations < 2);
    if insufficient_comparison {
        diagnostics.push(
            "At least one syscall function has fewer than two process implementations for comparison."
                .into(),
        );
    }
    let incomplete = truncated
        || !diagnostics.is_empty()
        || insufficient_comparison
        || process_rows.iter().any(|row| row.status == "incomplete");
    let has_differences = findings
        .iter()
        .any(|finding| finding.distinct_implementations > 1);
    Ok(WindowsUnhookedSyscallsResult {
        extractor: "windows_unhooked_syscalls",
        status: if incomplete {
            "incomplete"
        } else if has_differences {
            "found"
        } else if findings.is_empty() {
            "not_found"
        } else {
            "clean"
        },
        selected_layout: Some(layout),
        selected_pid: pid_filter,
        functions_scanned,
        distinct_implementation_count,
        findings,
        processes: process_rows,
        truncated,
        diagnostics,
        limitations: limitations(),
    })
}

fn module_architecture(
    image: &MemoryImage,
    process: &WindowsProcess,
    module: &WindowsModule,
    x86_mode: Option<WindowsX86PagingMode>,
) -> Result<&'static str> {
    let read = |address, length| {
        read_virtual(
            image,
            process.directory_table_base,
            x86_mode,
            address,
            length,
        )
    };
    let dos = read(module.dll_base, 0x40)?;
    if dos.get(..2) != Some(b"MZ") {
        bail!("module has no DOS signature");
    }
    let nt_rva = u64::from(u32::from_le_bytes(
        dos.get(0x3c..0x40)
            .context("DOS e_lfanew is truncated")?
            .try_into()?,
    ));
    if nt_rva > 1024 * 1024 {
        bail!("PE header offset exceeds 1 MiB");
    }
    let nt_address = module
        .dll_base
        .checked_add(nt_rva)
        .context("PE header address overflow")?;
    let nt = read(nt_address, 26)?;
    if nt.get(..4) != Some(b"PE\0\0") {
        bail!("module has no PE signature");
    }
    match u16::from_le_bytes(
        nt.get(24..26)
            .context("optional magic is truncated")?
            .try_into()?,
    ) {
        0x10b => Ok("x86"),
        0x20b => Ok("x64"),
        magic => bail!("unsupported PE optional-header magic 0x{magic:x}"),
    }
}

fn process_row(
    process: &WindowsProcess,
    modules_scanned: usize,
    functions_scanned: usize,
    status: &'static str,
    diagnostic: Option<String>,
) -> WindowsUnhookedSyscallProcess {
    WindowsUnhookedSyscallProcess {
        pid: process.pid,
        process_name: process.image_name.clone(),
        modules_scanned,
        functions_scanned,
        status,
        diagnostic,
    }
}

fn empty_result(
    layout: Option<&'static str>,
    pid_filter: Option<u64>,
    diagnostic: &str,
) -> WindowsUnhookedSyscallsResult {
    WindowsUnhookedSyscallsResult {
        extractor: "windows_unhooked_syscalls",
        status: if layout.is_some() {
            "blocked"
        } else {
            "incomplete"
        },
        selected_layout: layout,
        selected_pid: pid_filter,
        functions_scanned: 0,
        distinct_implementation_count: 0,
        findings: Vec::new(),
        processes: Vec::new(),
        truncated: false,
        diagnostics: vec![diagnostic.to_string()],
        limitations: limitations(),
    }
}

fn limitations() -> Vec<&'static str> {
    vec![
        "Compares 32 bytes of 45 selected named exports from loader-listed ntdll.dll modules across processes in one image. It does not inspect all syscall stubs or kernel exports.",
        "Groups x86 and x64 modules separately. Different bytes are review indicators; legitimate OS-build, module-version, and process-specific differences can explain them, so the less common implementation is not automatically treated as malicious.",
        "Supports Windows 7/PDB-derived AMD64 and XP SP2/SP3 x86 process/module layouts. Manually mapped or unlinked modules, broader layouts, and image comparison are pending.",
    ]
}
