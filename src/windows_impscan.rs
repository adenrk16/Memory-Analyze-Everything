use anyhow::{Context, Result, bail};
use iced_x86::{Decoder, DecoderOptions, FlowControl, OpKind, Register};
use serde::Serialize;
use std::collections::HashMap;

use crate::image::MemoryImage;
use crate::windows_iat::{WindowsIatEntry, extract_windows_iat, read_virtual};
use crate::windows_processes::{WindowsProcess, scan_windows_processes};
use crate::windows_x86_paging::{WindowsX86PagingMode, detect_xp_paging_mode};

const MAX_IMPORT_CALLS: usize = 500_000;
const MAX_EXECUTABLE_SECTIONS: usize = 96;
const MAX_SECTION_SIZE: usize = 64 * 1024 * 1024;
const MAX_CODE_BYTES_PER_PROCESS: usize = 128 * 1024 * 1024;
const MAX_CODE_BYTES_TOTAL: usize = 512 * 1024 * 1024;
const MAX_IMAGE_SIZE: u32 = 1024 * 1024 * 1024;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsImportCall {
    pub pid: u64,
    pub process_name: String,
    pub instruction_address: u64,
    pub import_slot_address: u64,
    pub branch: &'static str,
    pub library: String,
    pub function: String,
    pub resolved_address: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsImpScanProcess {
    pub pid: u64,
    pub process_name: String,
    pub image_base: Option<u64>,
    pub executable_sections: usize,
    pub bytes_scanned: usize,
    pub call_count: usize,
    pub status: &'static str,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsImpScanResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub selected_pid: Option<u64>,
    pub import_scan_status: &'static str,
    pub call_site_count: usize,
    pub calls: Vec<WindowsImportCall>,
    pub processes: Vec<WindowsImpScanProcess>,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

struct ExecutableSection {
    address: u64,
    bytes: Vec<u8>,
}

/// Disassemble executable sections in each process's main image and match
/// indirect CALL/JMP instructions against the image's parsed IAT slots.
pub fn scan_windows_impscan(
    image: &MemoryImage,
    pid_filter: Option<u64>,
    max_results: usize,
) -> Result<WindowsImpScanResult> {
    let max_results = max_results.clamp(1, MAX_IMPORT_CALLS);
    let processes = scan_windows_processes(image, 100_000)?;
    let iat = extract_windows_iat(image, &processes, pid_filter, 1_000_000)?;
    if iat.status == "blocked" {
        return Ok(WindowsImpScanResult {
            extractor: "windows_impscan",
            status: "blocked",
            selected_layout: iat.selected_layout,
            selected_pid: pid_filter,
            import_scan_status: iat.status,
            call_site_count: 0,
            calls: Vec::new(),
            processes: Vec::new(),
            truncated: false,
            diagnostics: iat.diagnostics,
            limitations: limitations(),
        });
    }
    let x64 = matches!(
        iat.selected_layout,
        Some("Windows 6.1.7601 x64" | "PDB-derived AMD64 EPROCESS")
    );
    let x86 = iat
        .selected_layout
        .is_some_and(crate::windows_processes::is_windows_xp_x86_layout);
    if !x64 && !x86 {
        return Ok(WindowsImpScanResult {
            extractor: "windows_impscan",
            status: "blocked",
            selected_layout: iat.selected_layout,
            selected_pid: pid_filter,
            import_scan_status: iat.status,
            call_site_count: 0,
            calls: Vec::new(),
            processes: Vec::new(),
            truncated: false,
            diagnostics: vec![
                "Import-call scanning supports Windows 7/PDB AMD64 and XP SP2/SP3 x86 layouts."
                    .into(),
            ],
            limitations: limitations(),
        });
    }
    let x86_mode = if x86 {
        let Some(system) = processes.processes.iter().find(|process| process.pid == 4) else {
            return Ok(WindowsImpScanResult {
                extractor: "windows_impscan",
                status: "blocked",
                selected_layout: iat.selected_layout,
                selected_pid: pid_filter,
                import_scan_status: iat.status,
                call_site_count: 0,
                calls: Vec::new(),
                processes: Vec::new(),
                truncated: false,
                diagnostics: vec![
                    "System process page tables are unavailable for XP paging-mode selection."
                        .into(),
                ],
                limitations: limitations(),
            });
        };
        match detect_xp_paging_mode(image, system.directory_table_base) {
            Ok(mode) => Some(mode),
            Err(error) => {
                return Ok(WindowsImpScanResult {
                    extractor: "windows_impscan",
                    status: "blocked",
                    selected_layout: iat.selected_layout,
                    selected_pid: pid_filter,
                    import_scan_status: iat.status,
                    call_site_count: 0,
                    calls: Vec::new(),
                    processes: Vec::new(),
                    truncated: false,
                    diagnostics: vec![format!("XP paging mode could not be validated: {error:#}")],
                    limitations: limitations(),
                });
            }
        }
    } else {
        None
    };

    let mut calls = Vec::new();
    let mut process_rows = Vec::new();
    let mut diagnostics = iat.diagnostics.clone();
    let mut truncated = iat.truncated;
    let mut total_code_bytes = 0usize;
    let active_processes = processes
        .processes
        .iter()
        .filter(|process| process.active_list_member == Some(true))
        .filter(|process| pid_filter.is_none_or(|pid| process.pid == pid));
    for process in active_processes {
        if calls.len() >= max_results {
            truncated = true;
            break;
        }
        let remaining_code_budget = MAX_CODE_BYTES_TOTAL.saturating_sub(total_code_bytes);
        if remaining_code_budget == 0 {
            truncated = true;
            diagnostics.push(format!(
                "disassembly reached the {} MiB image-wide code scan bound",
                MAX_CODE_BYTES_TOTAL / (1024 * 1024)
            ));
            break;
        }
        let Some(iat_process) = iat.processes.iter().find(|row| row.pid == process.pid) else {
            continue;
        };
        let Some(image_base) = iat_process.image_base else {
            process_rows.push(WindowsImpScanProcess {
                pid: process.pid,
                process_name: process.image_name.clone(),
                image_base: None,
                executable_sections: 0,
                bytes_scanned: 0,
                call_count: 0,
                status: "incomplete",
                diagnostic: Some(
                    "main executable image base was unavailable from the import scan".into(),
                ),
            });
            continue;
        };
        let imports: HashMap<u64, &WindowsIatEntry> = iat
            .entries
            .iter()
            .filter(|entry| entry.pid == process.pid)
            .map(|entry| (entry.address, entry))
            .collect();
        if imports.is_empty() {
            process_rows.push(WindowsImpScanProcess {
                pid: process.pid,
                process_name: process.image_name.clone(),
                image_base: Some(image_base),
                executable_sections: 0,
                bytes_scanned: 0,
                call_count: 0,
                status: "not_applicable",
                diagnostic: Some("the main image has no recoverable named IAT entries".into()),
            });
            continue;
        }
        let before = calls.len();
        match executable_sections(
            image,
            process,
            x64,
            x86_mode,
            image_base,
            remaining_code_budget,
        ) {
            Ok((sections, section_diagnostics)) => {
                total_code_bytes = total_code_bytes.saturating_add(
                    sections
                        .iter()
                        .map(|section| section.bytes.len())
                        .sum::<usize>(),
                );
                diagnostics.extend(section_diagnostics.iter().map(|detail| {
                    format!("PID {} ({}): {detail}", process.pid, process.image_name)
                }));
                let mut bytes_scanned = 0usize;
                let mut process_incomplete = !section_diagnostics.is_empty();
                for section in sections.iter().take(MAX_EXECUTABLE_SECTIONS) {
                    if calls.len() >= max_results {
                        truncated = true;
                        break;
                    }
                    bytes_scanned = bytes_scanned.saturating_add(section.bytes.len());
                    let mut decoder = Decoder::with_ip(
                        if x64 { 64 } else { 32 },
                        &section.bytes,
                        section.address,
                        DecoderOptions::NONE,
                    );
                    while decoder.can_decode() {
                        let instruction = decoder.decode();
                        if instruction.is_invalid()
                            || instruction.op_count() == 0
                            || instruction.op0_kind() != OpKind::Memory
                        {
                            continue;
                        }
                        let branch = match instruction.flow_control() {
                            FlowControl::IndirectCall => "CALL",
                            FlowControl::IndirectBranch => "JMP",
                            _ => continue,
                        };
                        let slot = if instruction.is_ip_rel_memory_operand() {
                            instruction.ip_rel_memory_address()
                        } else if instruction.memory_base() == Register::None
                            && instruction.memory_index() == Register::None
                        {
                            instruction.memory_displacement64()
                        } else {
                            continue;
                        };
                        let Some(import) = imports.get(&slot) else {
                            continue;
                        };
                        if calls.len() >= max_results {
                            truncated = true;
                            process_incomplete = true;
                            break;
                        }
                        calls.push(WindowsImportCall {
                            pid: process.pid,
                            process_name: process.image_name.clone(),
                            instruction_address: instruction.ip(),
                            import_slot_address: slot,
                            branch,
                            library: import.library.clone(),
                            function: import.function.clone(),
                            resolved_address: import.resolved_address,
                        });
                    }
                }
                process_rows.push(WindowsImpScanProcess {
                    pid: process.pid,
                    process_name: process.image_name.clone(),
                    image_base: Some(image_base),
                    executable_sections: sections.len(),
                    bytes_scanned,
                    call_count: calls.len() - before,
                    status: if process_incomplete { "incomplete" } else { "complete" },
                    diagnostic: if process_incomplete {
                        Some("one or more executable sections could not be fully scanned or the result limit was reached".into())
                    } else {
                        None
                    },
                });
            }
            Err(error) => {
                let detail = format!("PID {} ({}): {error:#}", process.pid, process.image_name);
                diagnostics.push(detail.clone());
                process_rows.push(WindowsImpScanProcess {
                    pid: process.pid,
                    process_name: process.image_name.clone(),
                    image_base: Some(image_base),
                    executable_sections: 0,
                    bytes_scanned: 0,
                    call_count: 0,
                    status: "incomplete",
                    diagnostic: Some(detail),
                });
            }
        }
        if truncated {
            break;
        }
    }
    calls.sort_unstable_by_key(|call| (call.pid, call.instruction_address));
    let incomplete_process = process_rows
        .iter()
        .any(|process| process.status == "incomplete");
    let status = if truncated || !diagnostics.is_empty() || incomplete_process {
        "incomplete"
    } else if calls.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    Ok(WindowsImpScanResult {
        extractor: "windows_impscan",
        status,
        selected_layout: iat.selected_layout,
        selected_pid: pid_filter,
        import_scan_status: iat.status,
        call_site_count: calls.len(),
        calls,
        processes: process_rows,
        truncated,
        diagnostics,
        limitations: limitations(),
    })
}

fn executable_sections(
    image: &MemoryImage,
    process: &WindowsProcess,
    x64: bool,
    x86_mode: Option<WindowsX86PagingMode>,
    image_base: u64,
    max_bytes: usize,
) -> Result<(Vec<ExecutableSection>, Vec<String>)> {
    let dos = read_virtual(
        image,
        process.directory_table_base,
        x86_mode,
        image_base,
        0x40,
    )?;
    if dos.get(..2) != Some(b"MZ") {
        bail!("main executable has no DOS MZ signature");
    }
    let pe_offset = u64::from(read_u32(&dos, 0x3c)?);
    if !(0x40..=1024 * 1024).contains(&pe_offset) {
        bail!("PE header offset is outside the bounded range");
    }
    let nt_address = image_base
        .checked_add(pe_offset)
        .context("PE address overflow")?;
    let nt = read_virtual(
        image,
        process.directory_table_base,
        x86_mode,
        nt_address,
        24,
    )?;
    if nt.get(..4) != Some(b"PE\0\0") {
        bail!("main executable has no PE signature");
    }
    let section_count = usize::from(read_u16(&nt, 6)?);
    if section_count == 0 || section_count > MAX_EXECUTABLE_SECTIONS {
        bail!("PE section count is invalid or exceeds the bound");
    }
    let optional_size = usize::from(read_u16(&nt, 20)?);
    if optional_size < 60 || optional_size > 4096 {
        bail!("PE optional header size is invalid");
    }
    let optional_address = nt_address
        .checked_add(24)
        .context("optional header address overflow")?;
    let optional = read_virtual(
        image,
        process.directory_table_base,
        x86_mode,
        optional_address,
        optional_size,
    )?;
    let magic = read_u16(&optional, 0)?;
    if (magic == 0x20b) != x64 || (magic != 0x10b && magic != 0x20b) {
        bail!("PE bitness does not match the recovered process layout");
    }
    let image_size = read_u32(&optional, 56)?;
    if image_size == 0 || image_size > MAX_IMAGE_SIZE {
        bail!("PE SizeOfImage is invalid or exceeds 1 GiB");
    }
    let section_table = optional_address
        .checked_add(optional_size as u64)
        .context("section table address overflow")?;
    let mut sections = Vec::new();
    let mut diagnostics = Vec::new();
    let mut total_bytes = 0usize;
    for index in 0..section_count {
        let offset = (index * 40) as u64;
        let address = section_table
            .checked_add(offset)
            .context("section address overflow")?;
        let header = read_virtual(image, process.directory_table_base, x86_mode, address, 40)
            .with_context(|| format!("executable section header {index} is unreadable"))?;
        let virtual_size = read_u32(&header, 8)?;
        let virtual_address = read_u32(&header, 12)?;
        let raw_size = read_u32(&header, 16)?;
        let characteristics = read_u32(&header, 36)?;
        if characteristics & 0x2000_0000 == 0 {
            continue;
        }
        if virtual_address >= image_size {
            diagnostics.push(format!(
                "executable section {index} starts outside SizeOfImage"
            ));
            continue;
        }
        let declared_size = virtual_size.max(raw_size).min(image_size - virtual_address) as usize;
        if declared_size == 0 {
            continue;
        }
        let process_bound = MAX_CODE_BYTES_PER_PROCESS.min(max_bytes);
        let available = process_bound.saturating_sub(total_bytes);
        let scan_size = declared_size.min(MAX_SECTION_SIZE).min(available);
        if scan_size == 0 {
            diagnostics.push(
                "executable section scan reached its per-process or image-wide byte bound".into(),
            );
            break;
        }
        if scan_size < declared_size {
            diagnostics.push(format!(
                "executable section {index} was capped at {scan_size} bytes"
            ));
        }
        let section_start = image_base
            .checked_add(u64::from(virtual_address))
            .context("executable section address overflow")?;
        match read_virtual(
            image,
            process.directory_table_base,
            x86_mode,
            section_start,
            scan_size,
        ) {
            Ok(bytes) => {
                total_bytes = total_bytes.saturating_add(bytes.len());
                sections.push(ExecutableSection {
                    address: section_start,
                    bytes,
                });
            }
            Err(error) => diagnostics.push(format!(
                "executable section {index} could not be read: {error:#}"
            )),
        }
    }
    Ok((sections, diagnostics))
}

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(
        bytes
            .get(offset..offset + 2)
            .context("short PE structure")?
            .try_into()?,
    ))
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        bytes
            .get(offset..offset + 4)
            .context("short PE structure")?
            .try_into()?,
    ))
}

fn limitations() -> Vec<&'static str> {
    vec![
        "Scans executable sections of each active process's main PE image and matches indirect CALL/JMP instructions to that image's parsed IAT slots; loaded DLL code and kernel-mode ranges are not scanned.",
        "Supports Windows 7/PDB AMD64 and XP SP2/SP3 x86, with 128 MiB per-process and 512 MiB image-wide code scan bounds. Volatility 2's caller-selected base/size, physical EPROCESS offset, kernel mode, forwarded-export resolution, and image comparison are pending.",
        "Only currently captured executable bytes and named IAT entries can produce matches; missing pages, bound imports without names, and non-IAT import-resolution patterns can reduce coverage.",
        "A decoded call or jump to an IAT slot shows a code reference, not proof that the instruction executed.",
    ]
}
