use anyhow::Result;
use serde::Serialize;
use std::collections::HashMap;

use crate::image::MemoryImage;
use crate::linux_banner::extract_linux_banners;
use crate::linux_memory_regions::{
    scan_linux_memory_regions, scan_linux_memory_regions_for_yara_filtered,
};
use crate::linux_processes::{
    LinuxProcessResult, parse_task_layout_from_profile, scan_linux_processes,
    visit_linux_profiles_with,
};

const MAX_PASSPHRASES: usize = 10_000;
const MAX_HEAP_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxTruecryptPassphrase {
    pub pid: u32,
    pub comm: String,
    pub structure_address: u64,
    pub signature_address: u64,
    pub text_address: u64,
    pub length: usize,
    pub max_length: usize,
    pub passphrase: String,
    pub passphrase_hex: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxTruecryptProcessScan {
    pub pid: u32,
    pub comm: String,
    pub heap_start: Option<u64>,
    pub heap_end: Option<u64>,
    pub bytes_scanned: u64,
    pub status: &'static str,
    pub passphrases: Vec<LinuxTruecryptPassphrase>,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxTruecryptResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub process_count: usize,
    pub passphrase_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub processes: Vec<LinuxTruecryptProcessScan>,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

pub fn scan_linux_truecrypt_passphrases(
    image: &MemoryImage,
    max_results: usize,
) -> Result<LinuxTruecryptResult> {
    let max_results = max_results.clamp(1, MAX_PASSPHRASES);
    let mut tasks = scan_linux_processes(image, 100_000)?;
    tasks
        .tasks
        .retain(|task| task.pid == task.tgid && task.comm == "truecrypt");
    if tasks.tasks.is_empty() {
        return Ok(empty_result(
            &tasks,
            max_results,
            "not_found_after_completed_checks",
            None,
        ));
    }
    let pointer_width = match resolve_pointer_width(image, &tasks)? {
        Some(width) => width,
        None => {
            return Ok(empty_result(
                &tasks,
                max_results,
                "blocked",
                Some("exact-release process pointer width is unavailable".into()),
            ));
        }
    };
    let maps = scan_linux_memory_regions(image, &tasks, None, 100_000)?;
    let mut processes = Vec::new();
    let mut heap_by_pid = HashMap::new();
    for task in &tasks.tasks {
        let heap = maps
            .processes
            .iter()
            .find(|process| process.pid == task.pid)
            .and_then(|process| {
                process
                    .regions
                    .iter()
                    .find(|region| region.file_path.as_deref() == Some("[heap]"))
                    .map(|region| (region.start, region.end))
            });
        if let Some((start, end)) = heap {
            heap_by_pid.insert(task.pid, (start, end));
        }
        processes.push(LinuxTruecryptProcessScan {
            pid: task.pid,
            comm: task.comm.clone(),
            heap_start: heap.map(|range| range.0),
            heap_end: heap.map(|range| range.1),
            bytes_scanned: 0,
            status: "incomplete",
            passphrases: Vec::new(),
            diagnostic: heap
                .is_none()
                .then(|| "process heap VMA was not recovered".into()),
        });
    }
    if heap_by_pid.is_empty() {
        return Ok(LinuxTruecryptResult {
            extractor: "linux_truecrypt_passphrase",
            status: "incomplete",
            kernel_release: tasks.kernel_release,
            profile_source: tasks.profile_source,
            process_count: processes.len(),
            passphrase_count: 0,
            result_limit: max_results,
            truncated: false,
            processes,
            diagnostics: vec!["no truecrypt process heap was available for scanning".into()],
            completed_checks: vec!["selected active process leaders named truecrypt".into()],
            limitations: limitations(),
        });
    }
    let mut hits_by_pid = HashMap::<u32, Vec<LinuxTruecryptPassphrase>>::new();
    let mut bytes_by_pid = HashMap::<u32, u64>::new();
    let mut diagnostics_by_pid = HashMap::<u32, Vec<String>>::new();
    let mut hit_count = 0usize;
    let mut truncated = false;
    let scan_filter = |pid, start, end| {
        heap_by_pid
            .get(&pid)
            .is_some_and(|range| *range == (start, end))
    };
    let scan_result = scan_linux_memory_regions_for_yara_filtered(
        image,
        &tasks,
        None,
        Some(&scan_filter),
        &mut |pid, _tgid, comm, start, _run_start, bytes| {
            let Some((heap_start, heap_end)) = heap_by_pid.get(&pid).copied() else {
                return true;
            };
            if start != heap_start {
                return true;
            }
            if heap_end.saturating_sub(heap_start) > MAX_HEAP_BYTES {
                diagnostics_by_pid.entry(pid).or_default().push(format!(
                    "heap 0x{heap_start:x}-0x{heap_end:x} exceeds the 64 MiB scan bound"
                ));
                return true;
            }
            *bytes_by_pid.entry(pid).or_default() = bytes.len() as u64;
            let max_offset = pointer_width;
            let length_offset = pointer_width + 4;
            if pointer_width != 4 && pointer_width != 8 {
                diagnostics_by_pid.entry(pid).or_default().push(format!(
                    "unsupported {pointer_width}-byte process pointer width"
                ));
                return true;
            }
            for signature_offset in max_offset..bytes.len().saturating_sub(4) {
                if read_u32(bytes, signature_offset) != Some(64) {
                    continue;
                }
                let Some(structure_offset) = signature_offset.checked_sub(pointer_width) else {
                    continue;
                };
                let Some(length) = read_u32(bytes, structure_offset + length_offset)
                    .map(|length| length as usize)
                    .filter(|length| (1..64).contains(length))
                else {
                    continue;
                };
                let Some(text_address) = read_pointer(bytes, structure_offset, pointer_width)
                    .filter(|address| *address != 0)
                else {
                    continue;
                };
                let Some(text_offset) = text_address
                    .checked_sub(heap_start)
                    .and_then(|offset| usize::try_from(offset).ok())
                else {
                    continue;
                };
                let Some(password) = bytes.get(text_offset..text_offset.saturating_add(length))
                else {
                    diagnostics_by_pid.entry(pid).or_default().push(format!(
                        "candidate string at 0x{text_address:x} falls outside the recovered heap bytes"
                    ));
                    continue;
                };
                if password.contains(&0)
                    || bytes.get(text_offset.saturating_add(length)) != Some(&0)
                {
                    continue;
                }
                if hit_count >= max_results {
                    truncated = true;
                    return false;
                }
                let signature_address = start.saturating_add(signature_offset as u64);
                hits_by_pid
                    .entry(pid)
                    .or_default()
                    .push(LinuxTruecryptPassphrase {
                        pid,
                        comm: comm.to_string(),
                        structure_address: start.saturating_add(structure_offset as u64),
                        signature_address,
                        text_address,
                        length,
                        max_length: 64,
                        passphrase: String::from_utf8_lossy(password).into_owned(),
                        passphrase_hex: encode_hex(password),
                    });
                hit_count += 1;
            }
            true
        },
    )?;
    for process in &mut processes {
        process.bytes_scanned = bytes_by_pid.remove(&process.pid).unwrap_or(0);
        process.passphrases = hits_by_pid.remove(&process.pid).unwrap_or_default();
        let mut diagnostics = diagnostics_by_pid.remove(&process.pid).unwrap_or_default();
        if let Some(scan_diagnostic) = scan_result
            .processes
            .iter()
            .find(|scan| scan.pid == process.pid)
            .and_then(|scan| scan.diagnostic.as_ref())
        {
            diagnostics.push(scan_diagnostic.clone());
        }
        let heap_found = process.heap_start.is_some();
        process.status = if heap_found && diagnostics.is_empty() && process.bytes_scanned > 0 {
            "complete"
        } else {
            "incomplete"
        };
        if !diagnostics.is_empty() {
            process.diagnostic = Some(diagnostics.join("; "));
        } else if process.bytes_scanned == 0 {
            process.diagnostic =
                Some("heap bytes were not fully readable or did not fit the scan limit".into());
        }
    }
    let scan_incomplete = scan_result.status != "found"
        || scan_result
            .processes
            .iter()
            .any(|process| process.status == "incomplete");
    let status = if truncated
        || scan_incomplete
        || processes
            .iter()
            .any(|process| process.status == "incomplete")
    {
        "incomplete"
    } else if hit_count > 0 {
        "found"
    } else {
        "not_found_after_completed_checks"
    };
    let mut diagnostics = scan_result
        .processes
        .iter()
        .filter_map(|process| process.diagnostic.clone())
        .collect::<Vec<_>>();
    diagnostics.extend(processes.iter().filter_map(|process| {
        process
            .diagnostic
            .as_ref()
            .map(|message| format!("PID {}: {message}", process.pid))
    }));
    Ok(LinuxTruecryptResult {
        extractor: "linux_truecrypt_passphrase",
        status,
        kernel_release: tasks.kernel_release,
        profile_source: scan_result.profile_source,
        process_count: processes.len(),
        passphrase_count: hit_count,
        result_limit: max_results,
        truncated,
        processes,
        diagnostics,
        completed_checks: vec![
            "selected active process leaders whose comm field is truecrypt".into(),
            format!(
                "inspected recovered [heap] VMAs and validated {hit_count} bounded password-structure candidates"
            ),
        ],
        limitations: limitations(),
    })
}

fn empty_result(
    tasks: &LinuxProcessResult,
    max_results: usize,
    status: &'static str,
    diagnostic: Option<String>,
) -> LinuxTruecryptResult {
    let processes = tasks
        .tasks
        .iter()
        .map(|task| LinuxTruecryptProcessScan {
            pid: task.pid,
            comm: task.comm.clone(),
            heap_start: None,
            heap_end: None,
            bytes_scanned: 0,
            status: if status == "not_found_after_completed_checks" {
                "complete"
            } else {
                "incomplete"
            },
            passphrases: Vec::new(),
            diagnostic: diagnostic.clone(),
        })
        .collect::<Vec<_>>();
    LinuxTruecryptResult {
        extractor: "linux_truecrypt_passphrase",
        status,
        kernel_release: tasks.kernel_release.clone(),
        profile_source: tasks.profile_source.clone(),
        process_count: processes.len(),
        passphrase_count: 0,
        result_limit: max_results,
        truncated: false,
        processes,
        diagnostics: diagnostic.into_iter().collect(),
        completed_checks: vec![
            "searched the active task list for process leaders named truecrypt".into(),
        ],
        limitations: limitations(),
    }
}

fn resolve_pointer_width(image: &MemoryImage, tasks: &LinuxProcessResult) -> Result<Option<usize>> {
    let Some(release) = tasks.kernel_release.as_deref() else {
        return Ok(None);
    };
    let banners = extract_linux_banners(image, 100)?;
    let Some(banner) = banners.banners.first() else {
        return Ok(None);
    };
    let mut width = None;
    visit_linux_profiles_with(
        release,
        &banner.banner,
        parse_task_layout_from_profile,
        |profile, layout| {
            if tasks.profile_source.as_deref() != Some(profile.source.as_str()) {
                return Ok(false);
            }
            width = Some(layout.pointer_width);
            Ok(true)
        },
    )?;
    Ok(width)
}

fn read_pointer(bytes: &[u8], offset: usize, width: usize) -> Option<u64> {
    match width {
        4 => Some(read_u32(bytes, offset)? as u64),
        8 => Some(u64::from_le_bytes(
            bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?,
        )),
        _ => None,
    }
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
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
        "Only active process leaders named exactly truecrypt are scanned, following Volatility 2's plugin filter.".into(),
        "Only recovered [heap] VMAs up to 64 MiB are searched; unreadable pages and other heap layouts remain incomplete.".into(),
        "The scanner recognizes the Volatility PASSPHRASE layout with MaxLength 64 and Length below 64; other TrueCrypt versions or layouts may differ.".into(),
        "Image comparison with Volatility remains pending; candidates are structurally validated but should be independently verified.".into(),
    ]
}
