use anyhow::{Context, Result, bail};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::Path;

use crate::image::MemoryImage;
use crate::linux_memory_regions::{
    scan_linux_memory_regions, scan_linux_memory_regions_for_yara_filtered,
};
use crate::linux_processes::scan_linux_processes;

const MAX_GOOD_FILE_BYTES: usize = 512 * 1024 * 1024;
const MAX_FUNCTION_BYTES: usize = 4 * 1024 * 1024;
const MAX_FUNCTIONS: usize = 1_000_000;
const MAX_SELECTED_VMA_BYTES: u64 = 512 * 1024 * 1024;
const MAX_FINDINGS: usize = 100_000;
const PREVIEW_BYTES: usize = 32;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxProcessHollowFinding {
    pub pid: u32,
    pub tgid: u32,
    pub comm: String,
    pub active_list_member: Option<bool>,
    pub symbol: String,
    pub virtual_address: u64,
    pub file_offset: u64,
    pub length: usize,
    pub memory_sha256: String,
    pub known_good_sha256: String,
    pub memory_preview_hex: String,
    pub known_good_preview_hex: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxProcessHollowScan {
    pub pid: u32,
    pub tgid: u32,
    pub comm: String,
    pub active_list_member: Option<bool>,
    pub base_address: u64,
    pub load_bias: Option<u64>,
    pub functions_checked: usize,
    pub mismatch_count: usize,
    pub unavailable_count: usize,
    pub status: &'static str,
    pub findings: Vec<LinuxProcessHollowFinding>,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxProcessHollowResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub known_good_path: String,
    pub known_good_sha256: String,
    pub base_address: u64,
    pub pid_filter: Option<u32>,
    pub process_count: usize,
    pub functions_checked: usize,
    pub mismatch_count: usize,
    pub unavailable_count: usize,
    pub findings: Vec<LinuxProcessHollowFinding>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Debug)]
struct LoadSegment {
    virtual_address: u64,
    file_offset: u64,
    file_size: u64,
    memory_size: u64,
    executable: bool,
}

#[derive(Clone, Debug)]
struct ElfFunction {
    name: String,
    value: u64,
    size: u64,
}

#[derive(Clone, Debug)]
struct KnownGoodElf {
    bytes: Vec<u8>,
    load_segments: Vec<LoadSegment>,
    functions: Vec<ElfFunction>,
    sha256: String,
}

pub fn scan_linux_process_hollow(
    image: &MemoryImage,
    base_address: u64,
    known_good_path: impl AsRef<Path>,
    pid_filter: Option<u32>,
    max_results: usize,
) -> Result<LinuxProcessHollowResult> {
    let known_good_path = known_good_path.as_ref();
    let max_results = max_results.clamp(1, MAX_FINDINGS);
    let metadata = std::fs::metadata(known_good_path).with_context(|| {
        format!(
            "reading known-good ELF metadata {}",
            known_good_path.display()
        )
    })?;
    let file_size = usize::try_from(metadata.len()).context("known-good ELF is too large")?;
    if file_size == 0 || file_size > MAX_GOOD_FILE_BYTES {
        bail!("known-good ELF must be between 1 byte and 512 MiB");
    }
    let known_good_bytes = std::fs::read(known_good_path)
        .with_context(|| format!("reading known-good ELF {}", known_good_path.display()))?;
    let elf = parse_known_good_elf(known_good_bytes)?;
    let tasks = scan_linux_processes(image, 100_000)?;
    let maps = scan_linux_memory_regions(image, &tasks, pid_filter, 100_000)?;
    let mut targets = Vec::new();
    let mut selected_ranges = HashSet::new();
    for process in &maps.processes {
        if !process
            .regions
            .iter()
            .any(|region| region.start == base_address)
        {
            continue;
        }
        let min_vaddr = elf
            .load_segments
            .iter()
            .map(|segment| segment.virtual_address & !0xfff)
            .min()
            .unwrap_or(0);
        let Some(load_bias) = base_address.checked_sub(min_vaddr) else {
            continue;
        };
        let mut executable_ranges = Vec::new();
        for segment in elf
            .load_segments
            .iter()
            .filter(|segment| segment.executable)
        {
            let Some(start) = load_bias.checked_add(segment.virtual_address & !0xfff) else {
                continue;
            };
            let Some(segment_end) = segment
                .virtual_address
                .checked_add(segment.memory_size)
                .and_then(|end| end.checked_add(0xfff))
            else {
                continue;
            };
            let end = load_bias
                .checked_add(segment_end & !0xfff)
                .unwrap_or(u64::MAX);
            executable_ranges.push((start, end));
        }
        let mut ranges = Vec::new();
        for region in &process.regions {
            if executable_ranges
                .iter()
                .any(|(start, end)| region.start < *end && *start < region.end)
            {
                selected_ranges.insert((process.pid, region.start, region.end));
                ranges.push((region.start, region.end));
            }
        }
        targets.push(TargetProcess {
            pid: process.pid,
            tgid: process.tgid,
            comm: process.comm.clone(),
            active_list_member: process.active_list_member,
            load_bias,
            ranges,
            map_diagnostic: process.diagnostic.clone(),
        });
    }
    if targets.is_empty() {
        return Ok(empty_result(
            &tasks,
            known_good_path,
            &elf,
            base_address,
            pid_filter,
            max_results,
            "incomplete",
            "no recovered process VMA matched the requested base address",
        ));
    }
    if selected_ranges.is_empty() {
        return Ok(empty_result(
            &tasks,
            known_good_path,
            &elf,
            base_address,
            pid_filter,
            max_results,
            "incomplete",
            "no executable PT_LOAD range intersected a recovered process VMA",
        ));
    }
    let mut memory_by_range = HashMap::<(u32, u64), Vec<u8>>::new();
    let mut diagnostics = Vec::new();
    for target in &targets {
        if let Some(message) = target.map_diagnostic.as_ref() {
            diagnostics.push(format!("PID {}: {message}", target.pid));
        }
    }
    let mut captured_bytes = 0u64;
    let mut truncated = false;
    let scan_filter = |pid, start, end| selected_ranges.contains(&(pid, start, end));
    let region_scan = scan_linux_memory_regions_for_yara_filtered(
        image,
        &tasks,
        pid_filter,
        Some(&scan_filter),
        &mut |pid, _tgid, _comm, start, _run_start, bytes| {
            captured_bytes = captured_bytes.saturating_add(bytes.len() as u64);
            if captured_bytes > MAX_SELECTED_VMA_BYTES {
                truncated = true;
                diagnostics.push(
                    "selected executable VMAs exceeded the 512 MiB aggregate memory-read bound"
                        .into(),
                );
                return false;
            }
            memory_by_range.insert((pid, start), bytes.to_vec());
            true
        },
    )?;
    for scan in &region_scan.processes {
        if let Some(message) = scan.diagnostic.as_ref() {
            diagnostics.push(format!("PID {}: {message}", scan.pid));
        }
    }
    if region_scan.status != "found" && diagnostics.is_empty() {
        diagnostics.push(format!(
            "selected process VMA scan returned status {}",
            region_scan.status
        ));
    }
    let mut scans = Vec::new();
    let mut findings = Vec::new();
    let mut total_checked = 0usize;
    let mut total_mismatch = 0usize;
    let mut total_unavailable = 0usize;
    for target in targets {
        let mut process_findings = Vec::new();
        let mut functions_checked = 0usize;
        let mut mismatch_count = 0usize;
        let mut unavailable_count = 0usize;
        for function in &elf.functions {
            if function.size == 0 || function.size as usize > MAX_FUNCTION_BYTES {
                unavailable_count += 1;
                continue;
            }
            let Some(segment) = elf.load_segments.iter().find(|segment| {
                segment.executable
                    && function.value >= segment.virtual_address
                    && function
                        .value
                        .checked_add(function.size)
                        .is_some_and(|end| {
                            end <= segment.virtual_address.saturating_add(segment.file_size)
                        })
            }) else {
                continue;
            };
            let Some(file_offset) = segment
                .file_offset
                .checked_add(function.value.saturating_sub(segment.virtual_address))
            else {
                unavailable_count += 1;
                continue;
            };
            let Some(file_end) = file_offset.checked_add(function.size) else {
                unavailable_count += 1;
                continue;
            };
            let Ok(file_start) = usize::try_from(file_offset) else {
                unavailable_count += 1;
                continue;
            };
            let Ok(file_end) = usize::try_from(file_end) else {
                unavailable_count += 1;
                continue;
            };
            let Some(disk_bytes) = elf.bytes.get(file_start..file_end) else {
                unavailable_count += 1;
                continue;
            };
            let Some(runtime_address) = target.load_bias.checked_add(function.value) else {
                unavailable_count += 1;
                continue;
            };
            let function_end = runtime_address.saturating_add(function.size);
            let memory = target.ranges.iter().find_map(|(start, end)| {
                if runtime_address < *start || function_end > *end {
                    return None;
                }
                let bytes = memory_by_range.get(&(target.pid, *start))?;
                let offset = usize::try_from(runtime_address.checked_sub(*start)?).ok()?;
                bytes.get(offset..offset.checked_add(disk_bytes.len())?)
            });
            let Some(memory_bytes) = memory else {
                unavailable_count += 1;
                continue;
            };
            functions_checked += 1;
            if memory_bytes != disk_bytes {
                mismatch_count += 1;
                let finding = LinuxProcessHollowFinding {
                    pid: target.pid,
                    tgid: target.tgid,
                    comm: target.comm.clone(),
                    active_list_member: target.active_list_member,
                    symbol: function.name.clone(),
                    virtual_address: runtime_address,
                    file_offset,
                    length: disk_bytes.len(),
                    memory_sha256: format!("{:x}", Sha256::digest(memory_bytes)),
                    known_good_sha256: format!("{:x}", Sha256::digest(disk_bytes)),
                    memory_preview_hex: encode_hex(
                        &memory_bytes[..memory_bytes.len().min(PREVIEW_BYTES)],
                    ),
                    known_good_preview_hex: encode_hex(
                        &disk_bytes[..disk_bytes.len().min(PREVIEW_BYTES)],
                    ),
                };
                if findings.len() < max_results {
                    findings.push(finding.clone());
                    process_findings.push(finding);
                } else {
                    truncated = true;
                    break;
                }
            }
        }
        total_checked += functions_checked;
        total_mismatch += mismatch_count;
        total_unavailable += unavailable_count;
        scans.push(LinuxProcessHollowScan {
            pid: target.pid,
            tgid: target.tgid,
            comm: target.comm,
            active_list_member: target.active_list_member,
            base_address,
            load_bias: Some(target.load_bias),
            functions_checked,
            mismatch_count,
            unavailable_count,
            status: if functions_checked == 0 || target.map_diagnostic.is_some() {
                "incomplete"
            } else {
                "complete"
            },
            findings: process_findings,
            diagnostic: target.map_diagnostic,
        });
        if truncated {
            break;
        }
    }
    if total_checked == 0 {
        diagnostics.push(
            "no executable function symbols could be compared in captured process memory".into(),
        );
    }
    let status = if truncated
        || !diagnostics.is_empty()
        || region_scan.status != "found"
        || scans.iter().any(|scan| scan.status != "complete")
    {
        "incomplete"
    } else if total_mismatch > 0 {
        "found"
    } else if total_checked > 0 {
        "not_found_after_completed_checks"
    } else {
        "incomplete"
    };
    Ok(LinuxProcessHollowResult {
        extractor: "linux_process_hollow",
        status,
        kernel_release: tasks.kernel_release,
        profile_source: region_scan.profile_source,
        known_good_path: known_good_path.display().to_string(),
        known_good_sha256: elf.sha256,
        base_address,
        pid_filter,
        process_count: scans.len(),
        functions_checked: total_checked,
        mismatch_count: total_mismatch,
        unavailable_count: total_unavailable,
        findings,
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks: vec![
            "parsed known-good ELF PT_LOAD segments and defined STT_FUNC symbols".into(),
            format!("compared {total_checked} recovered function bodies across {} process mappings", scans.len()),
            format!("found {total_mismatch} byte-mismatching functions"),
        ],
        limitations: vec![
            "The caller must supply the correct known-good ELF and a base address that matches a recovered process VMA.".into(),
            "Only defined STT_FUNC symbols within executable file-backed PT_LOAD segments are compared; stripped executables may yield no functions.".into(),
            "Functions larger than 4 MiB are skipped. Selected executable VMAs are capped at 512 MiB aggregate and 64 MiB per VMA.".into(),
            "Differences can result from legitimate runtime patching, relocations, breakpoints, or version mismatch; a mismatch is a lead, not proof of hollowing.".into(),
            "Image comparison with Volatility remains pending.".into(),
        ],
    })
}

#[derive(Clone)]
struct TargetProcess {
    pid: u32,
    tgid: u32,
    comm: String,
    active_list_member: Option<bool>,
    load_bias: u64,
    ranges: Vec<(u64, u64)>,
    map_diagnostic: Option<String>,
}

fn parse_known_good_elf(bytes: Vec<u8>) -> Result<KnownGoodElf> {
    if bytes.get(..4) != Some(b"\x7fELF") || bytes.get(5) != Some(&1) {
        bail!("known-good file must be a little-endian ELF executable");
    }
    let is_64 = match bytes.get(4) {
        Some(1) => false,
        Some(2) => true,
        _ => bail!("known-good ELF class is unsupported"),
    };
    let ehsize = if is_64 { 64 } else { 52 };
    if bytes.len() < ehsize {
        bail!("known-good ELF header is truncated");
    }
    let (phoff, phentsize, phnum, shoff, shentsize, shnum) = if is_64 {
        (
            read_u64(&bytes, 32),
            read_u16(&bytes, 54),
            read_u16(&bytes, 56),
            read_u64(&bytes, 40),
            read_u16(&bytes, 58),
            read_u16(&bytes, 60),
        )
    } else {
        (
            read_u32(&bytes, 28).map(u64::from),
            read_u16(&bytes, 42),
            read_u16(&bytes, 44),
            read_u32(&bytes, 32).map(u64::from),
            read_u16(&bytes, 46),
            read_u16(&bytes, 48),
        )
    };
    let (Some(phoff), Some(phentsize), Some(phnum), Some(shoff), Some(shentsize), Some(shnum)) =
        (phoff, phentsize, phnum, shoff, shentsize, shnum)
    else {
        bail!("known-good ELF table metadata is unreadable");
    };
    let expected_ph = if is_64 { 56 } else { 32 };
    let expected_sh = if is_64 { 64 } else { 40 };
    if phnum == 0
        || phnum > 4096
        || phentsize < expected_ph
        || (shnum > 0 && shentsize < expected_sh)
    {
        bail!("known-good ELF program or section table dimensions are outside supported bounds");
    }
    let ph_start = usize::try_from(phoff)?;
    let ph_bytes_len = usize::from(phentsize)
        .checked_mul(usize::from(phnum))
        .context("ELF program table size overflow")?;
    let program_headers = bytes
        .get(
            ph_start
                ..ph_start
                    .checked_add(ph_bytes_len)
                    .context("ELF program table overflow")?,
        )
        .context("ELF program header table is truncated")?;
    let mut load_segments = Vec::new();
    for index in 0..usize::from(phnum) {
        let offset = index * usize::from(phentsize);
        if read_u32(program_headers, offset) != Some(1) {
            continue;
        }
        let (flags, file_offset, virtual_address, file_size, memory_size) = if is_64 {
            (
                read_u32(program_headers, offset + 4),
                read_u64(program_headers, offset + 8),
                read_u64(program_headers, offset + 16),
                read_u64(program_headers, offset + 32),
                read_u64(program_headers, offset + 40),
            )
        } else {
            (
                read_u32(program_headers, offset + 24),
                read_u32(program_headers, offset + 4).map(u64::from),
                read_u32(program_headers, offset + 8).map(u64::from),
                read_u32(program_headers, offset + 16).map(u64::from),
                read_u32(program_headers, offset + 20).map(u64::from),
            )
        };
        let (
            Some(flags),
            Some(file_offset),
            Some(virtual_address),
            Some(file_size),
            Some(memory_size),
        ) = (flags, file_offset, virtual_address, file_size, memory_size)
        else {
            continue;
        };
        if file_offset
            .checked_add(file_size)
            .is_none_or(|end| end > bytes.len() as u64)
        {
            continue;
        }
        load_segments.push(LoadSegment {
            virtual_address,
            file_offset,
            file_size,
            memory_size,
            executable: flags & 1 != 0,
        });
    }
    if !load_segments
        .iter()
        .any(|segment| segment.executable && segment.file_size > 0)
    {
        bail!("known-good ELF has no file-backed executable PT_LOAD segment");
    }
    let sh_start = usize::try_from(shoff)?;
    let sh_bytes_len = usize::from(shentsize)
        .checked_mul(usize::from(shnum))
        .context("ELF section table size overflow")?;
    let section_headers = bytes
        .get(
            sh_start
                ..sh_start
                    .checked_add(sh_bytes_len)
                    .context("ELF section table overflow")?,
        )
        .context("ELF section header table is truncated")?;
    let mut functions = Vec::new();
    let mut seen = HashSet::new();
    for index in 0..usize::from(shnum) {
        let offset = index * usize::from(shentsize);
        let section_type = read_u32(section_headers, offset + 4);
        if !matches!(section_type, Some(2 | 11)) {
            continue;
        }
        let (symbol_offset, symbol_size, link, entry_size) = if is_64 {
            (
                read_u64(section_headers, offset + 24),
                read_u64(section_headers, offset + 32),
                read_u32(section_headers, offset + 40),
                read_u64(section_headers, offset + 56),
            )
        } else {
            (
                read_u32(section_headers, offset + 16).map(u64::from),
                read_u32(section_headers, offset + 20).map(u64::from),
                read_u32(section_headers, offset + 24),
                read_u32(section_headers, offset + 36).map(u64::from),
            )
        };
        let (Some(symbol_offset), Some(symbol_size), Some(link), Some(entry_size)) =
            (symbol_offset, symbol_size, link, entry_size)
        else {
            continue;
        };
        let symbol_width = if is_64 { 24 } else { 16 };
        if entry_size < symbol_width as u64 || symbol_size / entry_size > MAX_FUNCTIONS as u64 {
            continue;
        }
        let string_header_offset = usize::try_from(link)
            .ok()
            .and_then(|link_index| link_index.checked_mul(usize::from(shentsize)));
        let Some(string_header_offset) = string_header_offset else {
            continue;
        };
        let (string_offset, string_size) = if is_64 {
            (
                read_u64(section_headers, string_header_offset + 24),
                read_u64(section_headers, string_header_offset + 32),
            )
        } else {
            (
                read_u32(section_headers, string_header_offset + 16).map(u64::from),
                read_u32(section_headers, string_header_offset + 20).map(u64::from),
            )
        };
        let (Some(string_offset), Some(string_size)) = (string_offset, string_size) else {
            continue;
        };
        let Ok(string_start) = usize::try_from(string_offset) else {
            continue;
        };
        let Ok(string_end) = usize::try_from(string_offset.saturating_add(string_size)) else {
            continue;
        };
        let Some(string_table) = bytes.get(string_start..string_end) else {
            continue;
        };
        let Ok(symbol_start) = usize::try_from(symbol_offset) else {
            continue;
        };
        let Ok(symbol_end) = usize::try_from(symbol_offset.saturating_add(symbol_size)) else {
            continue;
        };
        let Some(symbol_table) = bytes.get(symbol_start..symbol_end) else {
            continue;
        };
        let count = usize::try_from(symbol_size / entry_size)
            .unwrap_or(0)
            .min(MAX_FUNCTIONS);
        for symbol_index in 0..count {
            let symbol_at = symbol_index.saturating_mul(entry_size as usize);
            let (name_offset, value, size, info, section_index) = if is_64 {
                (
                    read_u32(symbol_table, symbol_at),
                    read_u64(symbol_table, symbol_at + 8),
                    read_u64(symbol_table, symbol_at + 16),
                    symbol_table.get(symbol_at + 4).copied(),
                    read_u16(symbol_table, symbol_at + 6),
                )
            } else {
                (
                    read_u32(symbol_table, symbol_at),
                    read_u32(symbol_table, symbol_at + 4).map(u64::from),
                    read_u32(symbol_table, symbol_at + 8).map(u64::from),
                    symbol_table.get(symbol_at + 12).copied(),
                    read_u16(symbol_table, symbol_at + 14),
                )
            };
            let (Some(name_offset), Some(value), Some(size), Some(info), Some(section_index)) =
                (name_offset, value, size, info, section_index)
            else {
                continue;
            };
            if info & 0xf != 2 || section_index == 0 || value == 0 || size == 0 {
                continue;
            }
            let name_start = name_offset as usize;
            let Some(name_bytes) = string_table.get(name_start..) else {
                continue;
            };
            let name_end = name_bytes
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(name_bytes.len());
            if name_end == 0 {
                continue;
            }
            let name = String::from_utf8_lossy(&name_bytes[..name_end]).into_owned();
            if seen.insert((name.clone(), value, size)) {
                functions.push(ElfFunction { name, value, size });
            }
            if functions.len() >= MAX_FUNCTIONS {
                break;
            }
        }
    }
    functions.sort_by_key(|function| (function.value, function.name.clone()));
    Ok(KnownGoodElf {
        sha256: format!("{:x}", Sha256::digest(&bytes)),
        bytes,
        load_segments,
        functions,
    })
}

fn empty_result(
    tasks: &crate::linux_processes::LinuxProcessResult,
    path: &Path,
    elf: &KnownGoodElf,
    base_address: u64,
    pid_filter: Option<u32>,
    max_results: usize,
    status: &'static str,
    diagnostic: &str,
) -> LinuxProcessHollowResult {
    LinuxProcessHollowResult {
        extractor: "linux_process_hollow",
        status,
        kernel_release: tasks.kernel_release.clone(),
        profile_source: tasks.profile_source.clone(),
        known_good_path: path.display().to_string(),
        known_good_sha256: elf.sha256.clone(),
        base_address,
        pid_filter,
        process_count: 0,
        functions_checked: 0,
        mismatch_count: 0,
        unavailable_count: 0,
        findings: Vec::new(),
        result_limit: max_results,
        truncated: false,
        diagnostics: vec![diagnostic.into()],
        completed_checks: vec!["parsed and hashed the supplied known-good ELF".into()],
        limitations: limitations(),
    }
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?,
    ))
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

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0xf) as usize] as char);
    }
    output
}

fn limitations() -> Vec<String> {
    vec![
        "The caller must supply the correct known-good ELF and a base address matching a recovered process VMA.".into(),
        "Only defined function symbols located in executable file-backed PT_LOAD segments can be compared; stripped files may provide no function table.".into(),
        "Functions larger than 4 MiB are skipped, selected VMAs are capped at 64 MiB each and 512 MiB aggregate, and unreadable ranges remain unavailable.".into(),
        "Differences can result from legitimate runtime patching, relocations, breakpoints, or binary-version mismatch and do not prove process hollowing.".into(),
        "Image comparison with Volatility remains pending.".into(),
    ]
}
