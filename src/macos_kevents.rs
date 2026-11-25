use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashSet;
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_processes::{
    MacosProcessResult, load_isf, read_virtual_bytes, read_virtual_u64, scan_macos_processes,
};

const MAX_RESULTS: usize = 100_000;
const MAX_KLISTS_PER_PROCESS: usize = 4096;
const MAX_KNOTES_PER_PROCESS: usize = 65_536;
const MAX_TOTAL_KNOTES: usize = 1_000_000;
const MAX_STRUCTURE_SIZE: usize = 16 * 1024;
const KERNEL_BASE: u64 = 0xffff_ff80_0000_0000;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct MacosKevent {
    pub process_id: i32,
    pub process_name: String,
    pub knote_address: u64,
    pub identifier: u64,
    pub filter: String,
    pub context: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosKeventsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub kaslr_slide: Option<u64>,
    pub kernel_page_table_root: Option<u64>,
    pub symbol_source: Option<String>,
    pub process_count: usize,
    pub knote_count: usize,
    pub events: Vec<MacosKevent>,
    pub result_limit: usize,
    pub pid_filter: Option<i32>,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Recover active kqueue filters from per-process klist arrays and p_klist.
pub fn scan_macos_kevents(
    image: &MemoryImage,
    pid_filter: Option<i32>,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosKeventsResult> {
    let max_results = max_results.clamp(1, MAX_RESULTS);
    let process_scan = scan_macos_processes(image, 100_000, symbols_path)?;
    let (Some(symbol_source), Some(kernel_root), Some(slide)) = (
        process_scan.symbol_source.as_deref(),
        process_scan.kernel_page_table_root,
        process_scan.kaslr_slide,
    ) else {
        return Ok(blocked_result(process_scan, pid_filter, max_results));
    };
    let isf = load_isf(Path::new(symbol_source))?;
    let pointer_size = isf
        .pointer("/base_types/pointer/size")
        .and_then(Value::as_u64)
        .context("ISF does not define the macOS pointer width")?;
    if pointer_size != 8 {
        bail!("macOS kqueue extraction currently requires 64-bit pointers");
    }

    let proc_type = type_info(&isf, "proc")?;
    let proc_size = structure_size(proc_type, "proc")?;
    let p_fd_offset = field_offset(proc_type, "p_fd")?;
    let p_klist_offset = field_offset(proc_type, "p_klist")?;
    let filedesc_type = type_info(&isf, "filedesc")?;
    let filedesc_size = structure_size(filedesc_type, "filedesc")?;
    let fd_knlist_offset = field_offset(filedesc_type, "fd_knlist")?;
    let fd_knlistsize_offset = field_offset(filedesc_type, "fd_knlistsize")?;
    let fd_knhash_offset = field_offset(filedesc_type, "fd_knhash")?;
    let fd_knhashmask_offset = field_offset(filedesc_type, "fd_knhashmask")?;
    let klist_type = type_info(&isf, "klist")?;
    let klist_size = structure_size(klist_type, "klist")?;
    let klist_first_offset = field_offset(klist_type, "slh_first")?;
    let knote_type = type_info(&isf, "knote")?;
    let knote_size = structure_size(knote_type, "knote")?;
    let kn_link_offset = field_offset(knote_type, "kn_link")?;
    let kn_link_type = field_type(knote_type, "kn_link")?
        .get("name")
        .and_then(Value::as_str)
        .context("ISF knote.kn_link has no structure type")?;
    let knote_next_offset = kn_link_offset
        .checked_add(field_offset(type_info(&isf, kn_link_type)?, "sle_next")?)
        .context("ISF knote next-link offset overflows")?;
    let event_offset = field_offset(knote_type, "kn_kevent")?;
    let event_type = field_type(knote_type, "kn_kevent")?
        .get("name")
        .and_then(Value::as_str)
        .context("ISF knote.kn_kevent has no structure type")?;
    let event_info = type_info(&isf, event_type)?;
    let event_size = structure_size(event_info, event_type)?;
    let ident_offset = field_offset(event_info, "ident")?;
    let filter_offset = field_offset(event_info, "filter")?;
    let flags_offset = field_offset(knote_type, "kn_sfflags")?;
    for (offset, size, limit, field) in [
        (p_fd_offset, 8usize, proc_size, "proc.p_fd"),
        (p_klist_offset, klist_size, proc_size, "proc.p_klist"),
        (fd_knlist_offset, 8, filedesc_size, "filedesc.fd_knlist"),
        (
            fd_knlistsize_offset,
            4,
            filedesc_size,
            "filedesc.fd_knlistsize",
        ),
        (fd_knhash_offset, 8, filedesc_size, "filedesc.fd_knhash"),
        (
            fd_knhashmask_offset,
            8,
            filedesc_size,
            "filedesc.fd_knhashmask",
        ),
        (klist_first_offset, 8, klist_size, "klist.slh_first"),
        (knote_next_offset, 8, knote_size, "knote.kn_link.sle_next"),
        (event_offset, event_size, knote_size, "knote.kn_kevent"),
        (flags_offset, 4, knote_size, "knote.kn_sfflags"),
        (ident_offset, 8, event_size, "kevent64_s.ident"),
        (filter_offset, 2, event_size, "kevent64_s.filter"),
    ] {
        if offset.checked_add(size).is_none_or(|end| end > limit) {
            bail!("ISF field {field} exceeds its containing structure");
        }
    }

    let mut events = Vec::new();
    let mut diagnostics = Vec::new();
    let mut truncated = process_scan.status != "complete";
    let mut total_knote_count = 0usize;
    let mut process_count = 0usize;
    'processes: for process in &process_scan.processes {
        if pid_filter.is_some_and(|pid| process.pid != pid) {
            continue;
        }
        process_count += 1;
        let process_bytes = match read_virtual_bytes(
            image,
            kernel_root,
            process.kernel_virtual_address,
            proc_size,
        ) {
            Ok(bytes) => bytes,
            Err(error) => {
                diagnostics.push(format!(
                    "PID {} proc at 0x{:x} is unreadable: {error:#}",
                    process.pid, process.kernel_virtual_address
                ));
                continue;
            }
        };
        let mut list_heads = Vec::new();
        let filedesc_address = read_u64(&process_bytes, p_fd_offset)?;
        if filedesc_address != 0 {
            if !is_kernel_pointer(filedesc_address) {
                diagnostics.push(format!(
                    "PID {} has an invalid p_fd pointer 0x{filedesc_address:x}",
                    process.pid
                ));
            } else {
                let filedesc =
                    match read_virtual_bytes(image, kernel_root, filedesc_address, filedesc_size) {
                        Ok(bytes) => Some(bytes),
                        Err(error) => {
                            diagnostics.push(format!(
                            "PID {} filedesc at 0x{filedesc_address:x} is unreadable: {error:#}",
                            process.pid
                        ));
                            None
                        }
                    };
                if let Some(filedesc) = filedesc {
                    let knlist_array = read_u64(&filedesc, fd_knlist_offset)?;
                    let knlist_size = read_u32(&filedesc, fd_knlistsize_offset)? as i32;
                    if knlist_array != 0 {
                        let count = knlist_size.saturating_add(1);
                        if !is_kernel_pointer(knlist_array) || count < 0 {
                            diagnostics.push(format!(
                                "PID {} has invalid fd_knlist pointer/count (0x{knlist_array:x}, {count})",
                                process.pid
                            ));
                        } else if count as usize > MAX_KLISTS_PER_PROCESS {
                            diagnostics.push(format!(
                                "PID {} fd_knlist count {count} exceeds the safety bound",
                                process.pid
                            ));
                            truncated = true;
                        } else {
                            for index in 0..count as usize {
                                let head_address = knlist_array
                                    .checked_add((index as u64) * klist_size as u64)
                                    .context("fd_knlist array address overflows")?;
                                list_heads.push(head_address);
                            }
                        }
                    }
                    let knhash_array = read_u64(&filedesc, fd_knhash_offset)?;
                    let knhash_mask = read_u64(&filedesc, fd_knhashmask_offset)?;
                    if knhash_array != 0 {
                        if !is_kernel_pointer(knhash_array) {
                            diagnostics.push(format!(
                                "PID {} has invalid fd_knhash pointer 0x{knhash_array:x}",
                                process.pid
                            ));
                        } else {
                            match knhash_mask.checked_add(1) {
                                None => {
                                    diagnostics.push(format!(
                                        "PID {} fd_knhash mask overflows",
                                        process.pid
                                    ));
                                    truncated = true;
                                }
                                Some(count) if count as usize > MAX_KLISTS_PER_PROCESS => {
                                    diagnostics.push(format!(
                                        "PID {} fd_knhash count {count} exceeds the safety bound",
                                        process.pid
                                    ));
                                    truncated = true;
                                }
                                Some(count) => {
                                    for index in 0..count as usize {
                                        let head_address = knhash_array
                                            .checked_add((index as u64) * klist_size as u64)
                                            .context("fd_knhash array address overflows")?;
                                        list_heads.push(head_address);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        let p_klist_head = process
            .kernel_virtual_address
            .checked_add(p_klist_offset as u64)
            .context("proc.p_klist address overflows")?;
        list_heads.push(p_klist_head);
        if list_heads.len() > MAX_KLISTS_PER_PROCESS + 1 {
            diagnostics.push(format!(
                "PID {} klist count exceeds safety bound",
                process.pid
            ));
            truncated = true;
            list_heads.truncate(MAX_KLISTS_PER_PROCESS + 1);
        }
        let mut seen_knots = HashSet::new();
        for list_head in list_heads {
            let Some(first_address) = list_head.checked_add(klist_first_offset as u64) else {
                diagnostics.push(format!("PID {} klist head address overflows", process.pid));
                continue;
            };
            let mut current = match read_virtual_u64(image, kernel_root, first_address) {
                Ok(pointer) => pointer,
                Err(error) => {
                    diagnostics.push(format!(
                        "PID {} klist is unreadable: {error:#}",
                        process.pid
                    ));
                    continue;
                }
            };
            let mut list_seen = HashSet::new();
            while current != 0 {
                if total_knote_count >= MAX_TOTAL_KNOTES
                    || seen_knots.len() >= MAX_KNOTES_PER_PROCESS
                {
                    diagnostics.push(format!(
                        "PID {} exceeded the knote safety bound",
                        process.pid
                    ));
                    truncated = true;
                    break;
                }
                if !is_kernel_pointer(current) || current % 8 != 0 {
                    diagnostics.push(format!(
                        "PID {} klist contains invalid knote pointer 0x{current:x}",
                        process.pid
                    ));
                    break;
                }
                if !list_seen.insert(current) {
                    diagnostics.push(format!(
                        "PID {} klist cycle repeated knote 0x{current:x}",
                        process.pid
                    ));
                    break;
                }
                let knote = match read_virtual_bytes(image, kernel_root, current, knote_size) {
                    Ok(bytes) => bytes,
                    Err(error) => {
                        diagnostics.push(format!(
                            "PID {} knote at 0x{current:x} is unreadable: {error:#}",
                            process.pid
                        ));
                        break;
                    }
                };
                let next = read_u64(&knote, knote_next_offset)?;
                if !seen_knots.insert(current) {
                    current = next;
                    continue;
                }
                total_knote_count += 1;
                let event = &knote[event_offset..event_offset + event_size];
                let raw_filter = read_i16(event, filter_offset)?;
                let filter_index = -(raw_filter as i32);
                let filter = filter_name(filter_index);
                if let Some(filter_name) = filter {
                    if events.len() >= max_results {
                        truncated = true;
                        break 'processes;
                    }
                    let identifier = read_u64(event, ident_offset)?;
                    let flags = read_u32(&knote, flags_offset)?;
                    events.push(MacosKevent {
                        process_id: process.pid,
                        process_name: process.name.clone(),
                        knote_address: current,
                        identifier,
                        filter: filter_name.to_string(),
                        context: parse_flags(filter_index, flags),
                    });
                }
                current = next;
            }
        }
    }
    let status = if truncated || !diagnostics.is_empty() {
        "incomplete"
    } else if events.is_empty() {
        "not_found"
    } else {
        "found"
    };
    Ok(MacosKeventsResult {
        extractor: "macos_kevents",
        status,
        kernel_banner: process_scan.kernel_banner,
        kaslr_slide: Some(slide),
        kernel_page_table_root: Some(kernel_root),
        symbol_source: Some(symbol_source.to_string()),
        process_count,
        knote_count: total_knote_count,
        events,
        result_limit: max_results,
        pid_filter,
        truncated,
        diagnostics,
        limitations: vec![
            "Walks profile-described fd_knlist, fd_knhash, and p_klist collections for recovered active processes, deduplicating knotes per process and decoding EVFILT_VNODE, PROC, and TIMER flags.",
            "Requires exact-banner macOS symbols and captured x86_64 kernel page tables. The initial profile path covers Mavericks 10.9.3 x64; additional releases and image comparison remain pending.",
            "Processes outside allproc and event filters not recognized by the pinned Volatility plugin are not reported. Bounds on list-array and knote sizes can make a scan incomplete.",
        ],
    })
}

fn filter_name(index: i32) -> Option<&'static str> {
    match index {
        1 => Some("EVFILT_READ"),
        2 => Some("EVFILT_WRITE"),
        3 => Some("EVFILT_AIO"),
        4 => Some("EVFILT_VNODE"),
        5 => Some("EVFILT_PROC"),
        6 => Some("EVFILT_SIGNAL"),
        7 => Some("EVFILT_TIMER"),
        8 => Some("EVFILT_MACHPORT"),
        9 => Some("EVFILT_FS"),
        10 => Some("EVFILT_USER"),
        12 => Some("EVFILT_VM"),
        _ => None,
    }
}

fn parse_flags(filter: i32, flags: u32) -> String {
    let values: &[(&str, u32)] = match filter {
        4 => &[
            ("NOTE_DELETE", 1),
            ("NOTE_WRITE", 2),
            ("NOTE_EXTEND", 4),
            ("NOTE_ATTRIB", 8),
            ("NOTE_LINK", 0x10),
            ("NOTE_RENAME", 0x20),
            ("NOTE_REVOKE", 0x40),
        ],
        5 => &[
            ("NOTE_EXIT", 0x8000_0000),
            ("NOTE_EXITSTATUS", 0x0400_0000),
            ("NOTE_FORK", 0x4000_0000),
            ("NOTE_EXEC", 0x2000_0000),
            ("NOTE_SIGNAL", 0x0800_0000),
            ("NOTE_REAP", 0x1000_0000),
        ],
        7 => &[
            ("NOTE_SECONDS", 1),
            ("NOTE_USECONDS", 2),
            ("NOTE_NSECONDS", 4),
            ("NOTE_ABSOLUTE", 8),
        ],
        _ => &[],
    };
    values
        .iter()
        .filter_map(|(name, mask)| (flags & mask == *mask).then_some(*name))
        .collect::<Vec<_>>()
        .join(",")
}

fn type_info<'a>(isf: &'a Value, name: &str) -> Result<&'a Value> {
    isf.pointer(&format!("/user_types/{name}"))
        .with_context(|| format!("ISF does not describe {name}"))
}

fn structure_size(info: &Value, name: &str) -> Result<usize> {
    info.get("size")
        .and_then(Value::as_u64)
        .and_then(|size| usize::try_from(size).ok())
        .filter(|size| (8..=MAX_STRUCTURE_SIZE).contains(size))
        .with_context(|| format!("ISF {name} structure size is invalid"))
}

fn field_type<'a>(info: &'a Value, name: &str) -> Result<&'a Value> {
    info.pointer(&format!("/fields/{name}/type"))
        .with_context(|| format!("ISF does not provide {name} field type"))
}

fn field_offset(info: &Value, name: &str) -> Result<usize> {
    info.pointer(&format!("/fields/{name}/offset"))
        .and_then(Value::as_u64)
        .and_then(|offset| usize::try_from(offset).ok())
        .with_context(|| format!("ISF does not provide {name} field offset"))
}

fn read_u64(bytes: &[u8], offset: usize) -> Result<u64> {
    let value = bytes
        .get(offset..offset + 8)
        .context("macOS kevent pointer field is truncated")?;
    Ok(u64::from_le_bytes(value.try_into().expect("8-byte slice")))
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32> {
    let value = bytes
        .get(offset..offset + 4)
        .context("macOS kevent integer field is truncated")?;
    Ok(u32::from_le_bytes(value.try_into().expect("4-byte slice")))
}

fn read_i16(bytes: &[u8], offset: usize) -> Result<i16> {
    let value = bytes
        .get(offset..offset + 2)
        .context("macOS kevent filter field is truncated")?;
    Ok(i16::from_le_bytes(value.try_into().expect("2-byte slice")))
}

fn is_kernel_pointer(address: u64) -> bool {
    address >= KERNEL_BASE || address >= 0x0000_00ff_8000_0000
}

fn blocked_result(
    process_scan: MacosProcessResult,
    pid_filter: Option<i32>,
    max_results: usize,
) -> MacosKeventsResult {
    MacosKeventsResult {
        extractor: "macos_kevents",
        status: "blocked",
        kernel_banner: process_scan.kernel_banner,
        kaslr_slide: process_scan.kaslr_slide,
        kernel_page_table_root: process_scan.kernel_page_table_root,
        symbol_source: process_scan.symbol_source,
        process_count: 0,
        knote_count: 0,
        events: Vec::new(),
        result_limit: max_results,
        pid_filter,
        truncated: false,
        diagnostics: process_scan.limitations,
        limitations: vec![
            "Requires exact-banner macOS symbols and captured x86_64 kernel page tables.",
            "The initial profile path covers Mavericks 10.9.3 x64; additional releases and image comparison remain pending.",
        ],
    }
}
