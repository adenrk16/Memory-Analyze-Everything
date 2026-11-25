use anyhow::{Context, Result};
use iced_x86::{
    Decoder, DecoderOptions, Formatter, InstructionInfoFactory, IntelFormatter, Mnemonic, OpAccess,
    Register,
};
use memchr::memmem;
use serde::Serialize;
use std::collections::{HashMap, HashSet};

use crate::image::MemoryImage;
use crate::windows_iat::read_virtual;
use crate::windows_memory_regions::{WindowsMemoryRegion, extract_windows_memory_regions};
use crate::windows_processes::{WindowsProcess, scan_windows_processes};

const MAX_REGION_BYTES: u64 = 10_000_000;
const MAX_PROCESS_BYTES: usize = 64 * 1024 * 1024;
const MAX_TOTAL_BYTES: usize = 512 * 1024 * 1024;
const MAX_FINDINGS: usize = 100_000;
const SYSCALL_OPCODE: &[u8; 2] = b"\x0f\x05";

#[derive(Clone, Debug, Serialize)]
pub struct WindowsDirectSyscallFinding {
    pub pid: u64,
    pub process_name: String,
    pub range_path: Option<String>,
    pub range_start: u64,
    pub range_end: u64,
    pub address: u64,
    pub syscall_instruction: u64,
    pub disassembly: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsDirectSyscallProcess {
    pub pid: u64,
    pub process_name: String,
    pub regions_scanned: usize,
    pub bytes_scanned: usize,
    pub findings: usize,
    pub status: &'static str,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsDirectSyscallsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub selected_pid: Option<u64>,
    pub processes_scanned: usize,
    pub regions_scanned: usize,
    pub bytes_scanned: usize,
    pub findings: Vec<WindowsDirectSyscallFinding>,
    pub processes: Vec<WindowsDirectSyscallProcess>,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

pub type WindowsIndirectSyscallsResult = WindowsDirectSyscallsResult;

#[derive(Clone, Copy)]
enum SyscallTechnique {
    Direct,
    Indirect,
}

impl SyscallTechnique {
    fn extractor(self) -> &'static str {
        match self {
            Self::Direct => "windows_direct_syscalls",
            Self::Indirect => "windows_indirect_syscalls",
        }
    }
}

/// Locate validated x64 direct-syscall blocks in supported process VADs.
pub fn scan_windows_direct_syscalls(
    image: &MemoryImage,
    pid_filter: Option<u64>,
    max_results: usize,
) -> Result<WindowsDirectSyscallsResult> {
    scan_windows_syscalls(image, pid_filter, max_results, SyscallTechnique::Direct)
}

pub fn scan_windows_indirect_syscalls(
    image: &MemoryImage,
    pid_filter: Option<u64>,
    max_results: usize,
) -> Result<WindowsIndirectSyscallsResult> {
    scan_windows_syscalls(image, pid_filter, max_results, SyscallTechnique::Indirect)
}

fn scan_windows_syscalls(
    image: &MemoryImage,
    pid_filter: Option<u64>,
    max_results: usize,
    technique: SyscallTechnique,
) -> Result<WindowsDirectSyscallsResult> {
    let max_results = max_results.clamp(1, MAX_FINDINGS);
    let process_result = scan_windows_processes(image, 100_000)?;
    let Some(layout) = process_result.selected_layout else {
        return Ok(empty_result(
            technique,
            None,
            pid_filter,
            "Windows build context is unsupported.",
        ));
    };
    let supported = matches!(
        layout,
        "Windows 6.1.7601 x64" | "PDB-derived AMD64 EPROCESS"
    );
    if !supported {
        return Ok(empty_result(
            technique,
            Some(layout),
            pid_filter,
            "System-call technique detection currently supports AMD64 Windows layouts only.",
        ));
    }
    let regions = extract_windows_memory_regions(image, &process_result, pid_filter, 100_000)?;
    if regions.status == "blocked" {
        return Ok(WindowsDirectSyscallsResult {
            extractor: technique.extractor(),
            status: "blocked",
            selected_layout: Some(layout),
            selected_pid: pid_filter,
            processes_scanned: 0,
            regions_scanned: 0,
            bytes_scanned: 0,
            findings: Vec::new(),
            processes: Vec::new(),
            truncated: false,
            diagnostics: regions
                .limitations
                .iter()
                .map(|item| (*item).to_string())
                .collect(),
            limitations: limitations(technique),
        });
    }
    let process_candidates: Vec<_> = process_result
        .processes
        .iter()
        .filter(|process| process.active_list_member == Some(true))
        .filter(|process| pid_filter.is_none_or(|pid| process.pid == pid))
        .collect();
    let mut active_processes = Vec::new();
    let mut process_rows = Vec::new();
    let mut diagnostics = Vec::new();
    if process_candidates.is_empty() && pid_filter.is_some() {
        diagnostics.push(format!(
            "PID {} was not present in the recovered active process list.",
            pid_filter.unwrap()
        ));
    }
    for process in process_candidates {
        if process.peb_address.is_none() {
            process_rows.push(process_row(
                process,
                0,
                0,
                0,
                "not_applicable",
                Some("Process has no recovered user-mode PEB.".into()),
            ));
            continue;
        }
        match process_is_amd64(image, process) {
            Ok(true) => active_processes.push(process),
            Ok(false) => process_rows.push(process_row(
                process,
                0,
                0,
                0,
                "skipped",
                Some("32-bit/WOW64 process; this scanner uses the AMD64 instruction set.".into()),
            )),
            Err(error) => {
                let detail = format!("Process architecture could not be verified: {error:#}");
                diagnostics.push(format!(
                    "PID {} ({}): {detail}",
                    process.pid, process.image_name
                ));
                process_rows.push(process_row(process, 0, 0, 0, "incomplete", Some(detail)));
            }
        }
    }
    let mut regions_by_pid: HashMap<u64, Vec<&WindowsMemoryRegion>> = HashMap::new();
    for region in &regions.regions {
        regions_by_pid.entry(region.pid).or_default().push(region);
    }

    let mut findings = Vec::new();
    let mut total_bytes = 0usize;
    let mut total_regions = 0usize;
    let mut truncated = regions.truncated || process_result.truncated;
    for process in active_processes {
        if findings.len() >= max_results || total_bytes >= MAX_TOTAL_BYTES {
            truncated = true;
            break;
        }
        if process.image_name.eq_ignore_ascii_case("MsMpEng.exe") {
            process_rows.push(process_row(process, 0, 0, 0, "skipped", None));
            continue;
        }
        let Some(process_regions) = regions_by_pid.get(&process.pid) else {
            process_rows.push(process_row(
                process,
                0,
                0,
                0,
                "incomplete",
                Some("No VAD regions were recovered for this active process.".into()),
            ));
            continue;
        };
        let mut process_bytes = 0usize;
        let mut process_region_count = 0usize;
        let mut process_findings = 0usize;
        let mut process_diagnostics = Vec::new();
        for region in process_regions {
            if findings.len() >= max_results
                || process_bytes >= MAX_PROCESS_BYTES
                || total_bytes >= MAX_TOTAL_BYTES
            {
                truncated = true;
                break;
            }
            if region.size_bytes == 0
                || region.size_bytes >= MAX_REGION_BYTES
                || is_system_call_dll(region.mapped_file_name.as_deref())
            {
                continue;
            }
            let size = usize::try_from(region.size_bytes)
                .context("VAD length does not fit the host address space")?;
            let remaining = (MAX_PROCESS_BYTES - process_bytes)
                .min(MAX_TOTAL_BYTES - total_bytes)
                .min(size);
            if remaining < size {
                truncated = true;
                continue;
            }
            let bytes = match read_virtual(
                image,
                process.directory_table_base,
                None,
                region.start_address,
                size,
            ) {
                Ok(bytes) => bytes,
                Err(error) => {
                    process_diagnostics.push(format!(
                        "VAD 0x{:x}-0x{:x}: {error:#}",
                        region.start_address, region.end_address
                    ));
                    continue;
                }
            };
            process_region_count += 1;
            total_regions += 1;
            process_bytes += bytes.len();
            total_bytes += bytes.len();
            let mut emitted = HashSet::new();
            let candidates = match technique {
                SyscallTechnique::Direct => memmem::find_iter(&bytes, SYSCALL_OPCODE)
                    .filter_map(|hit| {
                        validate_direct_syscall_block(&bytes, hit).map(|(block, disasm)| {
                            (block, region.start_address + hit as u64, disasm)
                        })
                    })
                    .collect::<Vec<_>>(),
                SyscallTechnique::Indirect => memmem::find_iter(&bytes, b"\xff\x25")
                    .filter_map(|hit| {
                        validate_indirect_syscall_block(
                            image,
                            process,
                            region,
                            process_regions,
                            &bytes,
                            hit,
                        )
                        .map(|(block, target, disasm)| (block, target, disasm))
                    })
                    .collect::<Vec<_>>(),
            };
            for (block_offset, syscall_offset, disassembly) in candidates {
                let syscall_address = syscall_offset;
                let address = region.start_address + block_offset as u64;
                if !emitted.insert(address) {
                    continue;
                }
                if findings.len() >= max_results {
                    truncated = true;
                    break;
                }
                findings.push(WindowsDirectSyscallFinding {
                    pid: process.pid,
                    process_name: process.image_name.clone(),
                    range_path: region.mapped_file_name.clone(),
                    range_start: region.start_address,
                    range_end: region.end_address,
                    address,
                    syscall_instruction: syscall_address,
                    disassembly,
                });
                process_findings += 1;
            }
        }
        if !process_diagnostics.is_empty() {
            diagnostics.extend(
                process_diagnostics.iter().map(|detail| {
                    format!("PID {} ({}): {detail}", process.pid, process.image_name)
                }),
            );
        }
        let incomplete = !process_diagnostics.is_empty() || process.image_name.is_empty();
        process_rows.push(process_row(
            process,
            process_region_count,
            process_bytes,
            process_findings,
            if incomplete { "incomplete" } else { "complete" },
            incomplete.then(|| process_diagnostics.join("; ")),
        ));
    }
    if process_result.status != "found" || process_result.active_list_status != "complete" {
        diagnostics.push(format!(
            "Process discovery is partial: status={}, active-list status={}",
            process_result.status, process_result.active_list_status
        ));
    }
    if regions.status != "found" {
        diagnostics.push(format!("VAD discovery status is {}.", regions.status));
    }
    let incomplete = truncated
        || !diagnostics.is_empty()
        || process_rows.iter().any(|row| row.status == "incomplete");
    process_rows.sort_unstable_by_key(|row| row.pid);
    Ok(WindowsDirectSyscallsResult {
        extractor: technique.extractor(),
        status: if incomplete {
            "incomplete"
        } else if findings.is_empty() {
            "not_found"
        } else {
            "found"
        },
        selected_layout: Some(layout),
        selected_pid: pid_filter,
        processes_scanned: process_rows.len(),
        regions_scanned: total_regions,
        bytes_scanned: total_bytes,
        findings,
        processes: process_rows,
        truncated,
        diagnostics,
        limitations: limitations(technique),
    })
}

fn process_is_amd64(image: &MemoryImage, process: &WindowsProcess) -> Result<bool> {
    let peb = process.peb_address.context("PEB address is absent")?;
    let peb_bytes = read_virtual(image, process.directory_table_base, None, peb, 0x18)?;
    let image_base = u64::from_le_bytes(
        peb_bytes
            .get(0x10..0x18)
            .context("PEB ImageBaseAddress is truncated")?
            .try_into()?,
    );
    anyhow::ensure!(image_base != 0, "PEB ImageBaseAddress is null");
    let dos = read_virtual(image, process.directory_table_base, None, image_base, 0x40)?;
    anyhow::ensure!(
        dos.get(..2) == Some(b"MZ"),
        "main image has no DOS signature"
    );
    let nt_offset = u32::from_le_bytes(
        dos.get(0x3c..0x40)
            .context("DOS header has no e_lfanew field")?
            .try_into()?,
    );
    anyhow::ensure!(nt_offset <= 1024 * 1024, "PE header offset exceeds 1 MiB");
    let nt = read_virtual(
        image,
        process.directory_table_base,
        None,
        image_base + u64::from(nt_offset),
        6,
    )?;
    anyhow::ensure!(
        nt.get(..4) == Some(b"PE\0\0"),
        "main image has no PE signature"
    );
    let machine = u16::from_le_bytes(
        nt.get(4..6)
            .context("PE machine field is truncated")?
            .try_into()?,
    );
    Ok(machine == 0x8664)
}

fn validate_direct_syscall_block(bytes: &[u8], syscall_offset: usize) -> Option<(usize, String)> {
    let first_offset = syscall_offset.saturating_sub(32);
    for start in first_offset..=syscall_offset {
        let mut decoder = Decoder::with_ip(
            64,
            bytes.get(start..)?,
            0x1000_0000 + start as u64,
            DecoderOptions::NONE,
        );
        let mut factory = InstructionInfoFactory::new();
        let mut wrote_rax = false;
        let mut wrote_r10 = false;
        let mut saw_syscall = false;
        let mut disassembly = Vec::new();
        let mut terminated = false;
        while decoder.can_decode() {
            let instruction = decoder.decode();
            if instruction.is_invalid() || instruction.len() == 0 {
                break;
            }
            let instruction_offset =
                usize::try_from(instruction.ip() - (0x1000_0000 + start as u64)).ok()?;
            if instruction_offset > syscall_offset.saturating_sub(start) + 24 {
                break;
            }
            let instruction_end = start.checked_add(decoder.position())?;
            if bytes
                .get(start..instruction_end)?
                .iter()
                .all(|byte| *byte == 0)
            {
                break;
            }
            if instruction.ip() == 0x1000_0000 + syscall_offset as u64
                && instruction.mnemonic() != Mnemonic::Syscall
            {
                break;
            }
            match instruction.mnemonic() {
                Mnemonic::Jmp | Mnemonic::Call | Mnemonic::Leave | Mnemonic::Int3 => break,
                Mnemonic::Ret => {
                    if saw_syscall && wrote_rax && wrote_r10 {
                        disassembly.push(format_instruction(&instruction));
                        terminated = true;
                    }
                    break;
                }
                Mnemonic::Syscall => {
                    if instruction.ip() != 0x1000_0000 + syscall_offset as u64 {
                        break;
                    }
                    if !wrote_rax || !wrote_r10 {
                        break;
                    }
                    saw_syscall = true;
                }
                _ => {
                    let info = factory.info(&instruction);
                    for used in info.used_registers() {
                        if !matches!(
                            used.access(),
                            OpAccess::Write
                                | OpAccess::CondWrite
                                | OpAccess::ReadWrite
                                | OpAccess::ReadCondWrite
                        ) {
                            continue;
                        }
                        match used.register() {
                            Register::RAX
                            | Register::EAX
                            | Register::AX
                            | Register::AL
                            | Register::AH => wrote_rax = true,
                            Register::R10 | Register::R10D | Register::R10W | Register::R10L => {
                                wrote_r10 = true
                            }
                            _ => {}
                        }
                    }
                }
            }
            disassembly.push(format_instruction(&instruction));
        }
        if terminated {
            return Some((start, disassembly.join("; ")));
        }
    }
    None
}

fn validate_indirect_syscall_block(
    image: &MemoryImage,
    process: &WindowsProcess,
    region: &WindowsMemoryRegion,
    process_regions: &[&WindowsMemoryRegion],
    bytes: &[u8],
    jmp_offset: usize,
) -> Option<(usize, u64, String)> {
    let jmp_instruction_address = 0x1000_0000 + jmp_offset as u64;
    let first_offset = jmp_offset.saturating_sub(32);
    for start in first_offset..=jmp_offset {
        let mut decoder = Decoder::with_ip(
            64,
            bytes.get(start..)?,
            0x1000_0000 + start as u64,
            DecoderOptions::NONE,
        );
        let mut factory = InstructionInfoFactory::new();
        let mut wrote_rax = false;
        let mut wrote_r10 = false;
        let mut disassembly = Vec::new();
        while decoder.can_decode() {
            let instruction = decoder.decode();
            if instruction.is_invalid() || instruction.len() == 0 {
                break;
            }
            let instruction_offset =
                usize::try_from(instruction.ip() - (0x1000_0000 + start as u64)).ok()?;
            if instruction_offset > jmp_offset.saturating_sub(start) + 24 {
                break;
            }
            let instruction_end = start.checked_add(decoder.position())?;
            if bytes
                .get(start..instruction_end)?
                .iter()
                .all(|byte| *byte == 0)
            {
                break;
            }
            if instruction.ip() == jmp_instruction_address {
                if instruction.mnemonic() != Mnemonic::Jmp || !wrote_rax || !wrote_r10 {
                    break;
                }
                let jump_bytes = bytes.get(jmp_offset..jmp_offset.checked_add(6)?)?;
                if jump_bytes.get(..2) != Some(b"\xff\x25") || instruction.len() != 6 {
                    break;
                }
                let after_jump = bytes.get(jmp_offset.checked_add(6)?..)?;
                if after_jump
                    .iter()
                    .take(25)
                    .position(|byte| *byte == 0xc3)
                    .is_none()
                {
                    break;
                }
                let displacement = i32::from_le_bytes(jump_bytes[2..6].try_into().ok()?);
                let slot_address = region
                    .start_address
                    .checked_add(jmp_offset as u64)?
                    .checked_add(6)?
                    .checked_add_signed(i64::from(displacement))?;
                let pointer =
                    read_virtual(image, process.directory_table_base, None, slot_address, 8)
                        .ok()?;
                let target = u64::from_le_bytes(pointer.get(..8)?.try_into().ok()?);
                let target_is_system_dll = process_regions.iter().any(|candidate| {
                    candidate.start_address <= target
                        && target < candidate.end_address
                        && is_system_call_dll(candidate.mapped_file_name.as_deref())
                });
                if !target_is_system_dll {
                    break;
                }
                let target_opcode =
                    read_virtual(image, process.directory_table_base, None, target, 2).ok()?;
                if target_opcode.as_slice() != SYSCALL_OPCODE {
                    break;
                }
                disassembly.push(format_instruction(&instruction));
                return Some((start, target, disassembly.join("; ")));
            }
            match instruction.mnemonic() {
                Mnemonic::Call | Mnemonic::Leave | Mnemonic::Int3 | Mnemonic::Ret => break,
                Mnemonic::Jmp => break,
                _ => {
                    let info = factory.info(&instruction);
                    for used in info.used_registers() {
                        if !matches!(
                            used.access(),
                            OpAccess::Write
                                | OpAccess::CondWrite
                                | OpAccess::ReadWrite
                                | OpAccess::ReadCondWrite
                        ) {
                            continue;
                        }
                        match used.register() {
                            Register::RAX
                            | Register::EAX
                            | Register::AX
                            | Register::AL
                            | Register::AH => wrote_rax = true,
                            Register::R10 | Register::R10D | Register::R10W | Register::R10L => {
                                wrote_r10 = true
                            }
                            _ => {}
                        }
                    }
                }
            }
            disassembly.push(format_instruction(&instruction));
        }
    }
    None
}

fn format_instruction(instruction: &iced_x86::Instruction) -> String {
    let mut formatter = IntelFormatter::new();
    let mut output = String::new();
    formatter.format(instruction, &mut output);
    output
}

fn is_system_call_dll(path: Option<&str>) -> bool {
    path.is_some_and(|path| {
        let name = path.rsplit(['\\', '/']).next().unwrap_or(path);
        name.eq_ignore_ascii_case("ntdll.dll") || name.eq_ignore_ascii_case("win32u.dll")
    })
}

fn process_row(
    process: &WindowsProcess,
    regions_scanned: usize,
    bytes_scanned: usize,
    findings: usize,
    status: &'static str,
    diagnostic: Option<String>,
) -> WindowsDirectSyscallProcess {
    WindowsDirectSyscallProcess {
        pid: process.pid,
        process_name: process.image_name.clone(),
        regions_scanned,
        bytes_scanned,
        findings,
        status,
        diagnostic,
    }
}

fn empty_result(
    technique: SyscallTechnique,
    layout: Option<&'static str>,
    pid_filter: Option<u64>,
    diagnostic: &str,
) -> WindowsDirectSyscallsResult {
    WindowsDirectSyscallsResult {
        extractor: technique.extractor(),
        status: if layout.is_some() {
            "blocked"
        } else {
            "incomplete"
        },
        selected_layout: layout,
        selected_pid: pid_filter,
        processes_scanned: 0,
        regions_scanned: 0,
        bytes_scanned: 0,
        findings: Vec::new(),
        processes: Vec::new(),
        truncated: false,
        diagnostics: vec![diagnostic.to_string()],
        limitations: limitations(technique),
    }
}

fn limitations(technique: SyscallTechnique) -> Vec<&'static str> {
    let detection = match technique {
        SyscallTechnique::Direct => {
            "Recognizes direct x64 blocks that write RAX and R10, execute SYSCALL, and return without an intervening call, jump, leave, or int3."
        }
        SyscallTechnique::Indirect => {
            "Recognizes x64 blocks that write RAX and R10, then use a RIP-relative indirect jump whose target begins with SYSCALL in ntdll.dll or win32u.dll."
        }
    };
    vec![
        "Scans supported AMD64 Windows process VADs smaller than 10,000,000 bytes, excluding ntdll.dll and win32u.dll; total scan size is bounded to 64 MiB per process and 512 MiB per image.",
        detection,
        "WOW64, XP x86, non-VAD executable mappings, image comparison, and Volatility's YARA rule customization are not implemented. A match is a technique indicator, not proof of malicious intent.",
    ]
}
