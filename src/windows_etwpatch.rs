use anyhow::{Context, Result, bail};
use serde::Serialize;
use std::collections::HashMap;

use crate::image::MemoryImage;
use crate::windows_iat::read_virtual;
use crate::windows_modules::{WindowsModule, extract_windows_modules};
use crate::windows_processes::{WindowsProcess, is_windows_xp_x86_layout, scan_windows_processes};
use crate::windows_x86_paging::{WindowsX86PagingMode, detect_xp_paging_mode};

const MAX_MODULES_PER_PROCESS: usize = 128;
const MAX_MODULES_TOTAL: usize = 50_000;
const MAX_EXPORT_NAMES: u32 = 50_000;
const MAX_EXPORT_FUNCTIONS: u32 = 100_000;
const MAX_EXPORT_NAME_LENGTH: usize = 256;
const MAX_RESULTS: usize = 100_000;

const NTDLL_FUNCTIONS: &[&str] = &[
    "EtwEventWrite",
    "EtwEventWriteFull",
    "NtTraceEvent",
    "ZwTraceEvent",
    "NtTraceControl",
    "ZwTraceControl",
    "EtwpEventWriteFull",
];
const ADVAPI32_FUNCTIONS: &[&str] = &["EventWrite", "TraceEvent"];

#[derive(Clone, Debug, Serialize)]
pub struct WindowsEtwPatchFinding {
    pub pid: u64,
    pub process_name: String,
    pub dll: String,
    pub function: String,
    pub address: u64,
    pub first_byte: u8,
    pub opcode: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsEtwPatchProcess {
    pub pid: u64,
    pub process_name: String,
    pub modules_scanned: usize,
    pub functions_scanned: usize,
    pub suspicious_functions: usize,
    pub status: &'static str,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsEtwPatchResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub selected_pid: Option<u64>,
    pub functions_scanned: usize,
    pub findings: Vec<WindowsEtwPatchFinding>,
    pub processes: Vec<WindowsEtwPatchProcess>,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Inspect the first byte of selected ETW exports in loaded process modules.
pub fn scan_windows_etwpatch(
    image: &MemoryImage,
    pid_filter: Option<u64>,
    max_results: usize,
) -> Result<WindowsEtwPatchResult> {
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
            "ETW export inspection supports Windows 7/PDB AMD64 and XP SP2/SP3 x86 layouts.",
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
        return Ok(WindowsEtwPatchResult {
            extractor: "windows_etwpatch",
            status: "blocked",
            selected_layout: Some(layout),
            selected_pid: pid_filter,
            functions_scanned: 0,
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
    let processes: Vec<&WindowsProcess> = process_result
        .processes
        .iter()
        .filter(|process| process.active_list_member == Some(true))
        .filter(|process| pid_filter.is_none_or(|pid| process.pid == pid))
        .collect();
    let mut modules_by_pid: HashMap<u64, Vec<&WindowsModule>> = HashMap::new();
    for module in &module_result.modules {
        if is_target_dll(&module.base_name) {
            modules_by_pid.entry(module.pid).or_default().push(module);
        }
    }
    let module_status: HashMap<u64, (&'static str, Option<String>)> = module_result
        .processes
        .iter()
        .map(|process| (process.pid, (process.status, process.detail.clone())))
        .collect();

    let mut findings = Vec::new();
    let mut process_rows = Vec::new();
    let mut diagnostics = Vec::new();
    let mut functions_scanned = 0usize;
    let mut modules_total_scanned = 0usize;
    let mut truncated = module_result.truncated || process_result.truncated;
    for process in &processes {
        if findings.len() >= max_results || modules_total_scanned >= MAX_MODULES_TOTAL {
            truncated = true;
            break;
        }
        if process.peb_address.is_none() {
            process_rows.push(process_row(process, 0, 0, 0, "not_applicable", None));
            continue;
        }
        let Some(process_modules) = modules_by_pid.get(&process.pid) else {
            let (module_scan_status, module_detail) = module_status
                .get(&process.pid)
                .cloned()
                .unwrap_or(("incomplete", None));
            let detail = Some(format!(
                "Neither target ETW DLL was recovered; module scan status is {module_scan_status}{}",
                module_detail
                    .as_deref()
                    .map(|detail| format!(": {detail}"))
                    .unwrap_or_default()
            ));
            diagnostics.push(format!(
                "PID {} ({}): {}",
                process.pid,
                process.image_name,
                detail.as_deref().unwrap_or_default()
            ));
            process_rows.push(process_row(process, 0, 0, 0, "incomplete", detail));
            continue;
        };
        let mut module_count = 0usize;
        let mut process_functions = 0usize;
        let mut process_findings = 0usize;
        let mut process_diagnostics = Vec::new();
        for module in process_modules
            .iter()
            .take(MAX_MODULES_PER_PROCESS.min(MAX_MODULES_TOTAL - modules_total_scanned))
        {
            if findings.len() >= max_results {
                truncated = true;
                break;
            }
            module_count += 1;
            modules_total_scanned += 1;
            let wanted = if module.base_name.eq_ignore_ascii_case("ntdll.dll") {
                NTDLL_FUNCTIONS
            } else {
                ADVAPI32_FUNCTIONS
            };
            match find_exports(image, process, *module, x86_mode, wanted) {
                Ok(exports) => {
                    for (function, address) in exports {
                        if findings.len() >= max_results {
                            truncated = true;
                            break;
                        }
                        match read_virtual(
                            image,
                            process.directory_table_base,
                            x86_mode,
                            address,
                            1,
                        ) {
                            Ok(bytes) => {
                                process_functions += 1;
                                functions_scanned += 1;
                                let first_byte = bytes[0];
                                let opcode = match first_byte {
                                    0xc3 => Some("RET"),
                                    0xe9 => Some("JMP"),
                                    _ => None,
                                };
                                if let Some(opcode) = opcode {
                                    findings.push(WindowsEtwPatchFinding {
                                        pid: process.pid,
                                        process_name: process.image_name.clone(),
                                        dll: module.base_name.clone(),
                                        function,
                                        address,
                                        first_byte,
                                        opcode,
                                    });
                                    process_findings += 1;
                                }
                            }
                            Err(error) => process_diagnostics.push(format!(
                                "{}!{} at 0x{address:x}: {error:#}",
                                module.base_name, function
                            )),
                        }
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
            process_diagnostics
                .push("target DLL module count exceeded the per-process limit".into());
        }
        let (upstream_status, upstream_detail) =
            module_status.get(&process.pid).cloned().unwrap_or((
                "incomplete",
                Some("module list status is unavailable".into()),
            ));
        if upstream_status != "complete" {
            process_diagnostics.push(format!(
                "module enumeration status is {upstream_status}: {}",
                upstream_detail.as_deref().unwrap_or("no detail")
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
        } else if module_count == 0 {
            "not_applicable"
        } else {
            "complete"
        };
        process_rows.push(process_row(
            process,
            module_count,
            process_functions,
            process_findings,
            status,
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
    process_rows.sort_unstable_by_key(|row| row.pid);
    Ok(WindowsEtwPatchResult {
        extractor: "windows_etwpatch",
        status: if incomplete {
            "incomplete"
        } else if findings.is_empty() {
            "not_found"
        } else {
            "found"
        },
        selected_layout: Some(layout),
        selected_pid: pid_filter,
        functions_scanned,
        findings,
        processes: process_rows,
        truncated,
        diagnostics,
        limitations: limitations(),
    })
}

pub(crate) fn find_exports(
    image: &MemoryImage,
    process: &WindowsProcess,
    module: &WindowsModule,
    x86_mode: Option<WindowsX86PagingMode>,
    wanted: &[&str],
) -> Result<Vec<(String, u64)>> {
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
        bail!("module has no DOS MZ signature");
    }
    let nt_offset = u64::from(u32le(&dos, 0x3c)?);
    if nt_offset > 1024 * 1024 {
        bail!("PE header offset exceeds the 1 MiB bound");
    }
    let nt_address = module
        .dll_base
        .checked_add(nt_offset)
        .context("PE header address overflow")?;
    let nt = read(nt_address, 24)?;
    if nt.get(..4) != Some(b"PE\0\0") {
        bail!("module has no PE signature");
    }
    let optional_size = usize::from(u16le(&nt, 20)?);
    if optional_size < 2 || optional_size > 4096 {
        bail!("PE optional header size is invalid");
    }
    let optional = read(
        nt_address
            .checked_add(24)
            .context("optional header address overflow")?,
        optional_size,
    )?;
    let (directory_offset, directory_count_offset) = match u16le(&optional, 0)? {
        0x10b => (96usize, 92usize),
        0x20b => (112usize, 108usize),
        magic => bail!("unsupported PE optional-header magic 0x{magic:x}"),
    };
    if u32le(&optional, directory_count_offset)? == 0 {
        bail!("PE image has no data directories");
    }
    let export_rva = u32le(&optional, directory_offset)?;
    let export_size = u32le(&optional, directory_offset + 4)?;
    if export_rva == 0 || export_size < 40 {
        bail!("PE image has no usable export directory");
    }
    if export_rva
        .checked_add(export_size)
        .is_none_or(|end| end > module.size_of_image)
    {
        bail!("export directory extends beyond SizeOfImage");
    }
    let directory = read(
        module
            .dll_base
            .checked_add(u64::from(export_rva))
            .context("export directory address overflow")?,
        40,
    )?;
    let function_count = u32le(&directory, 20)?;
    let name_count = u32le(&directory, 24)?;
    if function_count > MAX_EXPORT_FUNCTIONS || name_count > MAX_EXPORT_NAMES {
        bail!("export table exceeds the configured entry limit");
    }
    if name_count == 0 || function_count == 0 {
        return Ok(Vec::new());
    }
    let function_table_rva = u32le(&directory, 28)?;
    let name_table_rva = u32le(&directory, 32)?;
    let ordinal_table_rva = u32le(&directory, 36)?;
    let name_table_size = name_count
        .checked_mul(4)
        .context("export-name table size overflow")?;
    let ordinal_table_size = name_count
        .checked_mul(2)
        .context("export-ordinal table size overflow")?;
    let function_table_size = function_count
        .checked_mul(4)
        .context("export-function table size overflow")?;
    for (rva, size) in [
        (name_table_rva, name_table_size),
        (ordinal_table_rva, ordinal_table_size),
        (function_table_rva, function_table_size),
    ] {
        if rva
            .checked_add(size)
            .is_none_or(|end| end > module.size_of_image)
        {
            bail!("export address table extends beyond SizeOfImage");
        }
    }
    let names = read(
        module
            .dll_base
            .checked_add(u64::from(name_table_rva))
            .context("export name table address overflow")?,
        name_table_size as usize,
    )?;
    let ordinals = read(
        module
            .dll_base
            .checked_add(u64::from(ordinal_table_rva))
            .context("export ordinal table address overflow")?,
        ordinal_table_size as usize,
    )?;
    let functions = read(
        module
            .dll_base
            .checked_add(u64::from(function_table_rva))
            .context("export function table address overflow")?,
        function_table_size as usize,
    )?;
    let mut found = Vec::new();
    for requested in wanted {
        if let Some(index) = binary_search_export_name(
            &read,
            &names,
            name_count,
            module.dll_base,
            module.size_of_image,
            requested,
        )? {
            let ordinal = usize::from(u16le(&ordinals, index * 2)?);
            if ordinal >= function_count as usize {
                bail!("export ordinal index exceeds the function table");
            }
            let function_rva = u32le(&functions, ordinal * 4)?;
            if function_rva == 0 {
                continue;
            }
            let export_end = export_rva
                .checked_add(export_size)
                .context("export-directory end overflow")?;
            if (export_rva..export_end).contains(&function_rva) {
                // Forwarded exports contain a module.function string, not code.
                continue;
            }
            if function_rva >= module.size_of_image {
                bail!("export address exceeds SizeOfImage");
            }
            found.push((
                (*requested).to_string(),
                module
                    .dll_base
                    .checked_add(u64::from(function_rva))
                    .context("export function address overflow")?,
            ));
        }
    }
    Ok(found)
}

/// Resolve absolute addresses to the first matching named export in a loaded
/// process PE image. Ordinal-only exports cannot be named by this path.
pub(crate) fn find_export_names_by_address(
    image: &MemoryImage,
    process: &WindowsProcess,
    module: &WindowsModule,
    x86_mode: Option<WindowsX86PagingMode>,
    wanted: &[u64],
) -> Result<Vec<(u64, String)>> {
    if wanted.is_empty() {
        return Ok(Vec::new());
    }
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
        bail!("module has no DOS MZ signature");
    }
    let nt_offset = u64::from(u32le(&dos, 0x3c)?);
    if nt_offset > 1024 * 1024 {
        bail!("PE header offset exceeds the 1 MiB bound");
    }
    let nt_address = module
        .dll_base
        .checked_add(nt_offset)
        .context("PE header address overflow")?;
    let nt = read(nt_address, 24)?;
    if nt.get(..4) != Some(b"PE\0\0") {
        bail!("module has no PE signature");
    }
    let optional_size = usize::from(u16le(&nt, 20)?);
    if optional_size < 2 || optional_size > 4096 {
        bail!("PE optional header size is invalid");
    }
    let optional = read(
        nt_address
            .checked_add(24)
            .context("optional header address overflow")?,
        optional_size,
    )?;
    let (directory_offset, directory_count_offset) = match u16le(&optional, 0)? {
        0x10b => (96usize, 92usize),
        0x20b => (112usize, 108usize),
        magic => bail!("unsupported PE optional-header magic 0x{magic:x}"),
    };
    if u32le(&optional, directory_count_offset)? == 0 {
        bail!("PE image has no data directories");
    }
    let export_rva = u32le(&optional, directory_offset)?;
    let export_size = u32le(&optional, directory_offset + 4)?;
    if export_rva == 0 || export_size < 40 {
        bail!("PE image has no usable export directory");
    }
    if export_rva
        .checked_add(export_size)
        .is_none_or(|end| end > module.size_of_image)
    {
        bail!("export directory extends beyond SizeOfImage");
    }
    let directory = read(
        module
            .dll_base
            .checked_add(u64::from(export_rva))
            .context("export directory address overflow")?,
        40,
    )?;
    let function_count = u32le(&directory, 20)?;
    let name_count = u32le(&directory, 24)?;
    if function_count > MAX_EXPORT_FUNCTIONS || name_count > MAX_EXPORT_NAMES {
        bail!("export table exceeds the configured entry limit");
    }
    if name_count == 0 || function_count == 0 {
        return Ok(Vec::new());
    }
    let function_table_rva = u32le(&directory, 28)?;
    let name_table_rva = u32le(&directory, 32)?;
    let ordinal_table_rva = u32le(&directory, 36)?;
    let function_table_size = function_count
        .checked_mul(4)
        .context("export-function table size overflow")?;
    let name_table_size = name_count
        .checked_mul(4)
        .context("export-name table size overflow")?;
    let ordinal_table_size = name_count
        .checked_mul(2)
        .context("export ordinal table size overflow")?;
    for (rva, size) in [
        (function_table_rva, function_table_size),
        (name_table_rva, name_table_size),
        (ordinal_table_rva, ordinal_table_size),
    ] {
        if rva
            .checked_add(size)
            .is_none_or(|end| end > module.size_of_image)
        {
            bail!("export address table extends beyond SizeOfImage");
        }
    }
    let functions = read(
        module
            .dll_base
            .checked_add(u64::from(function_table_rva))
            .context("export function table address overflow")?,
        function_table_size as usize,
    )?;
    let names = read(
        module
            .dll_base
            .checked_add(u64::from(name_table_rva))
            .context("export name table address overflow")?,
        name_table_size as usize,
    )?;
    let ordinals = read(
        module
            .dll_base
            .checked_add(u64::from(ordinal_table_rva))
            .context("export ordinal table address overflow")?,
        ordinal_table_size as usize,
    )?;

    let mut wanted_rvas = HashMap::new();
    for address in wanted {
        let Some(rva) = address
            .checked_sub(module.dll_base)
            .and_then(|value| u32::try_from(value).ok())
            .filter(|rva| *rva < module.size_of_image)
        else {
            continue;
        };
        wanted_rvas.insert(rva, *address);
    }
    let mut wanted_functions = HashMap::new();
    let mut matched_rvas = std::collections::HashSet::new();
    for function_index in 0..function_count as usize {
        let function_rva = u32le(&functions, function_index * 4)?;
        if function_rva == 0 {
            continue;
        }
        if let Some(address) = wanted_rvas.get(&function_rva)
            && matched_rvas.insert(function_rva)
        {
            wanted_functions.entry(function_index).or_insert(*address);
        }
    }
    let mut function_names = HashMap::new();
    for name_index in 0..name_count as usize {
        let function_index = usize::from(u16le(&ordinals, name_index * 2)?);
        if !wanted_functions.contains_key(&function_index)
            || function_names.contains_key(&function_index)
        {
            continue;
        }
        let name_rva = u32le(&names, name_index * 4)?;
        if name_rva >= module.size_of_image {
            bail!("export name RVA exceeds SizeOfImage");
        }
        let name_address = module
            .dll_base
            .checked_add(u64::from(name_rva))
            .context("export name address overflow")?;
        let raw_name = read_pe_string(&read, name_address, name_rva, module.size_of_image)?;
        let name = std::str::from_utf8(&raw_name).context("export name is not UTF-8")?;
        function_names.insert(function_index, name.to_string());
    }
    let mut found = wanted_functions
        .into_iter()
        .filter_map(|(function_index, address)| {
            function_names
                .remove(&function_index)
                .map(|name| (address, name))
        })
        .collect::<Vec<_>>();
    found.sort_unstable_by_key(|(address, _)| *address);
    Ok(found)
}

fn binary_search_export_name<F>(
    read: &F,
    names: &[u8],
    count: u32,
    image_base: u64,
    image_size: u32,
    target: &str,
) -> Result<Option<usize>>
where
    F: Fn(u64, usize) -> Result<Vec<u8>>,
{
    let mut lower = 0u32;
    let mut upper = count;
    while lower < upper {
        let middle = lower + (upper - lower) / 2;
        let name_rva = u32le(names, middle as usize * 4)?;
        if name_rva >= image_size {
            bail!("export name RVA exceeds SizeOfImage");
        }
        let name_address = image_base
            .checked_add(u64::from(name_rva))
            .context("export name address overflow")?;
        let raw = read_pe_string(read, name_address, name_rva, image_size)?;
        let name = std::str::from_utf8(&raw).context("export name is not UTF-8")?;
        match name.cmp(target) {
            std::cmp::Ordering::Less => lower = middle + 1,
            std::cmp::Ordering::Greater => upper = middle,
            std::cmp::Ordering::Equal => return Ok(Some(middle as usize)),
        }
    }
    Ok(None)
}

fn read_pe_string<F>(read: &F, address: u64, rva: u32, image_size: u32) -> Result<Vec<u8>>
where
    F: Fn(u64, usize) -> Result<Vec<u8>>,
{
    let available = usize::try_from(image_size.saturating_sub(rva))?.min(MAX_EXPORT_NAME_LENGTH);
    let mut output = Vec::with_capacity(available.min(64));
    let mut offset = 0usize;
    while offset < available {
        let current_address = address
            .checked_add(offset as u64)
            .context("export string address overflow")?;
        let page_remaining = 0x1000 - (current_address as usize & 0xfff);
        let amount = (available - offset).min(page_remaining);
        let chunk = read(current_address, amount)?;
        if let Some(end) = chunk.iter().position(|byte| *byte == 0) {
            output.extend_from_slice(&chunk[..end]);
            return Ok(output);
        }
        output.extend_from_slice(&chunk);
        offset += amount;
    }
    bail!("export name is not NUL-terminated within its bound")
}

fn is_target_dll(name: &str) -> bool {
    name.eq_ignore_ascii_case("ntdll.dll") || name.eq_ignore_ascii_case("advapi32.dll")
}

fn process_row(
    process: &WindowsProcess,
    modules_scanned: usize,
    functions_scanned: usize,
    suspicious_functions: usize,
    status: &'static str,
    diagnostic: Option<String>,
) -> WindowsEtwPatchProcess {
    WindowsEtwPatchProcess {
        pid: process.pid,
        process_name: process.image_name.clone(),
        modules_scanned,
        functions_scanned,
        suspicious_functions,
        status,
        diagnostic,
    }
}

fn empty_result(
    layout: Option<&'static str>,
    pid_filter: Option<u64>,
    diagnostic: &str,
) -> WindowsEtwPatchResult {
    WindowsEtwPatchResult {
        extractor: "windows_etwpatch",
        status: if layout.is_some() {
            "blocked"
        } else {
            "incomplete"
        },
        selected_layout: layout,
        selected_pid: pid_filter,
        functions_scanned: 0,
        findings: Vec::new(),
        processes: Vec::new(),
        truncated: false,
        diagnostics: vec![diagnostic.to_string()],
        limitations: limitations(),
    }
}

fn limitations() -> Vec<&'static str> {
    vec![
        "Checks only the first byte of selected ETW exports in loader-listed ntdll.dll and advapi32.dll images. Forwarded exports are skipped; other hook patterns and image comparison are not implemented.",
        "RET (0xC3) and near JMP (0xE9) first-byte results follow Volatility's heuristic. They are suspicious indicators, not proof of malicious patching; short jumps and other modifications are not detected.",
        "Supports Windows 7/PDB-derived AMD64 and XP SP2/SP3 x86 process layouts. Module discovery depends on recovered PEB loader lists; manually mapped or unlinked DLLs are not covered.",
    ]
}

fn u16le(bytes: &[u8], offset: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(
        bytes
            .get(offset..offset + 2)
            .context("truncated PE 16-bit field")?
            .try_into()?,
    ))
}

fn u32le(bytes: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        bytes
            .get(offset..offset + 4)
            .context("truncated PE 32-bit field")?
            .try_into()?,
    ))
}
