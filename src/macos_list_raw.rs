use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_processes::{
    load_isf, read_virtual_bytes, read_virtual_u64, scan_macos_processes,
};
use crate::macos_tasks::{MacosTaskProcess, scan_macos_tasks_with_process_scan};

const MAX_PROCESSES: usize = 100_000;
const MAX_FDS_PER_PROCESS: usize = 4096;
const MAX_RAWCB_ENTRIES: usize = 100_000;
const MAX_TOTAL_FDS: usize = 2_000_000;
const MAX_RESULTS: usize = 100_000;
const MAX_STRUCTURE_SIZE: usize = 16 * 1024;
const KERNEL_BASE: u64 = 0xffff_ff80_0000_0000;

#[derive(Clone, Debug, Serialize)]
pub struct MacosRawSocket {
    pub rawcb_address: u64,
    pub socket_address: u64,
    pub process_id: i32,
    pub process_name: String,
    pub file_descriptor: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosListRawResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub symbol_source: Option<String>,
    pub task_count: usize,
    pub socket_descriptor_count: usize,
    pub rawcb_count: usize,
    pub matched_count: usize,
    pub unmatched_rawcb_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub sockets: Vec<MacosRawSocket>,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq, Hash)]
pub(crate) struct MacosSocketDescriptorOwner {
    pub socket_address: u64,
    pub process_id: i32,
    pub process_name: String,
    pub file_descriptor: usize,
}

pub(crate) struct MacosSocketDescriptorScan {
    pub owners: Vec<MacosSocketDescriptorOwner>,
    pub task_count: usize,
    pub scanned_descriptors: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
}

#[derive(Clone, Copy)]
struct Layout {
    pointer_width: usize,
    proc_size: usize,
    proc_fd: u64,
    filedesc_size: usize,
    fd_ofiles: u64,
    fd_nfiles: u64,
    fd_lastfile: u64,
    fileproc_size: usize,
    fileproc_fglob: u64,
    fileglob_size: usize,
    fileglob_data: u64,
    fileglob_ops: u64,
    fileops_size: usize,
    fileops_type: u64,
    socket_type: u32,
    rawcb_size: usize,
    rawcb_next: u64,
    rawcb_socket: u64,
    list_head_first: u64,
}

/// Join raw protocol-control-block sockets to the file descriptors that own them.
pub fn scan_macos_list_raw(
    image: &MemoryImage,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosListRawResult> {
    let max_results = max_results.clamp(1, MAX_RESULTS);
    let process_scan = scan_macos_processes(image, MAX_PROCESSES, symbols_path)?;
    let (Some(symbol_source), Some(kernel_root), Some(slide)) = (
        process_scan.symbol_source.clone(),
        process_scan.kernel_page_table_root,
        process_scan.kaslr_slide,
    ) else {
        return Ok(blocked_result(&process_scan, max_results));
    };
    let task_scan = scan_macos_tasks_with_process_scan(image, &process_scan, MAX_PROCESSES)?;
    let isf = load_isf(Path::new(&symbol_source))?;
    let layout = derive_layout(&isf)?;
    let rawcb_head = isf
        .pointer("/symbols/rawcb_list/address")
        .and_then(Value::as_u64)
        .context("matched ISF has no rawcb_list global")?
        .checked_add(slide)
        .context("slid rawcb_list address overflows")?;
    let rawcb_head_first = rawcb_head
        .checked_add(layout.list_head_first)
        .context("rawcb_list_head first-entry address overflows")?;
    let mut rawcb_address = read_virtual_u64(image, kernel_root, rawcb_head_first)
        .context("cannot read rawcb_list_head.lh_first")?;

    let mut owners = HashMap::<u64, Vec<(i32, String, usize)>>::new();
    let mut diagnostics = task_scan.diagnostics.clone();
    let mut scanned_fds = 0usize;
    let mut truncated = task_scan.truncated;
    for task in &task_scan.processes {
        if scan_process_descriptors(
            image,
            kernel_root,
            task,
            &layout,
            &mut owners,
            &mut scanned_fds,
            &mut diagnostics,
        )? {
            truncated = true;
        }
        if scanned_fds >= MAX_TOTAL_FDS {
            truncated = true;
            add_diagnostic(
                &mut diagnostics,
                format!(
                    "socket ownership scan reached the {MAX_TOTAL_FDS} descriptor safety bound"
                ),
            );
            break;
        }
    }

    let mut sockets = Vec::new();
    let mut rawcb_count = 0usize;
    let mut unmatched_rawcb_count = 0usize;
    let mut seen_rawcb = HashSet::new();
    let mut truncated = truncated;
    while rawcb_address != 0 {
        if rawcb_count >= MAX_RAWCB_ENTRIES {
            truncated = true;
            add_diagnostic(
                &mut diagnostics,
                "rawcb list exceeded its safety bound".into(),
            );
            break;
        }
        if !is_kernel_pointer(rawcb_address)
            || rawcb_address % layout.pointer_width as u64 != 0
            || !seen_rawcb.insert(rawcb_address)
        {
            truncated = true;
            add_diagnostic(
                &mut diagnostics,
                format!("rawcb list contains invalid or repeated pointer 0x{rawcb_address:x}"),
            );
            break;
        }
        let rawcb = match read_virtual_bytes(image, kernel_root, rawcb_address, layout.rawcb_size) {
            Ok(rawcb) => rawcb,
            Err(error) => {
                truncated = true;
                add_diagnostic(
                    &mut diagnostics,
                    format!("rawcb 0x{rawcb_address:x} is unreadable: {error:#}"),
                );
                break;
            }
        };
        rawcb_count += 1;
        let socket_address = read_u64(&rawcb, layout.rawcb_socket)?;
        if let Some(socket_owners) = owners.get(&socket_address) {
            for (process_id, process_name, file_descriptor) in socket_owners {
                if sockets.len() >= max_results {
                    truncated = true;
                    break;
                }
                sockets.push(MacosRawSocket {
                    rawcb_address,
                    socket_address,
                    process_id: *process_id,
                    process_name: process_name.clone(),
                    file_descriptor: *file_descriptor,
                });
            }
        } else {
            unmatched_rawcb_count += 1;
        }
        let next_address = rawcb_address
            .checked_add(layout.rawcb_next)
            .context("rawcb next-link address overflows")?;
        rawcb_address = match read_virtual_u64(image, kernel_root, next_address) {
            Ok(next) => next,
            Err(error) => {
                truncated = true;
                add_diagnostic(
                    &mut diagnostics,
                    format!("rawcb next link is unreadable: {error:#}"),
                );
                break;
            }
        };
        if sockets.len() >= max_results && rawcb_address != 0 {
            truncated = true;
            break;
        }
    }
    let status = if truncated || !diagnostics.is_empty() {
        "incomplete"
    } else if sockets.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    Ok(MacosListRawResult {
        extractor: "macos_list_raw",
        status,
        kernel_banner: process_scan.kernel_banner,
        symbol_source: Some(symbol_source),
        task_count: task_scan.processes.len(),
        socket_descriptor_count: scanned_fds,
        rawcb_count,
        matched_count: sockets.len(),
        unmatched_rawcb_count,
        result_limit: max_results,
        truncated,
        sockets,
        diagnostics,
        limitations: vec![
            "Matches rawcb_list_head sockets to DTYPE_SOCKET file descriptors in the global task queue, following Volatility 2 mac_list_raw semantics.",
            "Only active task-queue processes and their bounded current descriptor tables are considered; unowned sockets, exited tasks, other releases, and image comparison remain pending.",
        ],
    })
}

pub(crate) fn scan_macos_socket_descriptors(
    image: &MemoryImage,
    process_scan: &crate::macos_processes::MacosProcessResult,
    pid_filter: Option<i32>,
) -> Result<MacosSocketDescriptorScan> {
    let (Some(symbol_source), Some(kernel_root)) = (
        process_scan.symbol_source.as_deref(),
        process_scan.kernel_page_table_root,
    ) else {
        return Ok(MacosSocketDescriptorScan {
            owners: Vec::new(),
            task_count: 0,
            scanned_descriptors: 0,
            truncated: process_scan.truncated,
            diagnostics: process_scan
                .limitations
                .iter()
                .map(|item| (*item).to_string())
                .collect(),
        });
    };
    let isf = load_isf(Path::new(symbol_source))?;
    let layout = derive_layout(&isf)?;
    let mut owner_map = HashMap::<u64, Vec<(i32, String, usize)>>::new();
    let mut diagnostics = Vec::new();
    let mut scanned_descriptors = 0usize;
    let mut truncated = process_scan.truncated;
    for process in &process_scan.processes {
        if pid_filter.is_some_and(|pid| pid != process.pid) {
            continue;
        }
        let task = MacosTaskProcess {
            source: "allproc_scan",
            task_address: 0,
            process_address: process.kernel_virtual_address,
            process_id: process.pid,
            parent_process_id: process.parent_pid,
            user_id: process.user_id,
            group_id: process.group_id,
            name: process.name.clone(),
        };
        if scan_process_descriptors(
            image,
            kernel_root,
            &task,
            &layout,
            &mut owner_map,
            &mut scanned_descriptors,
            &mut diagnostics,
        )? {
            truncated = true;
        }
        if scanned_descriptors >= MAX_TOTAL_FDS {
            truncated = true;
            add_diagnostic(
                &mut diagnostics,
                format!(
                    "socket ownership scan reached the {MAX_TOTAL_FDS} descriptor safety bound"
                ),
            );
            break;
        }
    }
    let owners = owner_map
        .into_iter()
        .flat_map(|(socket_address, entries)| {
            entries
                .into_iter()
                .map(move |(process_id, process_name, file_descriptor)| {
                    MacosSocketDescriptorOwner {
                        socket_address,
                        process_id,
                        process_name,
                        file_descriptor,
                    }
                })
        })
        .collect();
    Ok(MacosSocketDescriptorScan {
        owners,
        task_count: process_scan.processes.len(),
        scanned_descriptors,
        truncated: truncated || !diagnostics.is_empty(),
        diagnostics,
    })
}

fn derive_layout(isf: &Value) -> Result<Layout> {
    let pointer_width = isf
        .pointer("/base_types/pointer/size")
        .and_then(Value::as_u64)
        .and_then(|size| usize::try_from(size).ok())
        .context("ISF pointer width is unavailable")?;
    if pointer_width != 8 {
        bail!("macOS raw-socket descriptor walk currently requires 64-bit pointers");
    }
    let process = type_info(isf, "proc")?;
    let filedesc = type_info(isf, "filedesc")?;
    let fileproc = type_info(isf, "fileproc")?;
    let fileglob = type_info(isf, "fileglob")?;
    let fileops = type_info(isf, "fileops")?;
    let rawcb = type_info(isf, "rawcb")?;
    let rawcb_head = type_info(isf, "rawcb_list_head")?;
    let rawcb_list = type_info(
        isf,
        field_type(rawcb, "list")?
            .get("name")
            .and_then(Value::as_str)
            .context("rawcb.list has no link type")?,
    )?;
    let enum_name = field_type(fileops, "fo_type")?
        .get("name")
        .and_then(Value::as_str)
        .context("fileops.fo_type has no enum name")?;
    let socket_type = isf
        .pointer(&format!("/enums/{enum_name}/constants/DTYPE_SOCKET"))
        .and_then(Value::as_i64)
        .and_then(|value| u32::try_from(value).ok())
        .context("ISF fileops enum does not define DTYPE_SOCKET")?;
    let layout = Layout {
        pointer_width,
        proc_size: structure_size(process, "proc")?,
        proc_fd: field_offset(process, "p_fd")?,
        filedesc_size: structure_size(filedesc, "filedesc")?,
        fd_ofiles: field_offset(filedesc, "fd_ofiles")?,
        fd_nfiles: field_offset(filedesc, "fd_nfiles")?,
        fd_lastfile: field_offset(filedesc, "fd_lastfile")?,
        fileproc_size: structure_size(fileproc, "fileproc")?,
        fileproc_fglob: field_offset(fileproc, "f_fglob")?,
        fileglob_size: structure_size(fileglob, "fileglob")?,
        fileglob_data: field_offset(fileglob, "fg_data")?,
        fileglob_ops: field_offset(fileglob, "fg_ops")?,
        fileops_size: structure_size(fileops, "fileops")?,
        fileops_type: field_offset(fileops, "fo_type")?,
        socket_type,
        rawcb_size: structure_size(rawcb, "rawcb")?,
        rawcb_next: field_offset(rawcb, "list")?
            .checked_add(field_offset(rawcb_list, "le_next")?)
            .context("rawcb next-link offset overflows")?,
        rawcb_socket: field_offset(rawcb, "rcb_socket")?,
        list_head_first: field_offset(rawcb_head, "lh_first")?,
    };
    for (offset, width, size, label) in [
        (layout.proc_fd, 8, layout.proc_size, "proc.p_fd"),
        (
            layout.fd_ofiles,
            8,
            layout.filedesc_size,
            "filedesc.fd_ofiles",
        ),
        (
            layout.fd_nfiles,
            4,
            layout.filedesc_size,
            "filedesc.fd_nfiles",
        ),
        (
            layout.fd_lastfile,
            4,
            layout.filedesc_size,
            "filedesc.fd_lastfile",
        ),
        (
            layout.fileproc_fglob,
            8,
            layout.fileproc_size,
            "fileproc.f_fglob",
        ),
        (
            layout.fileglob_data,
            8,
            layout.fileglob_size,
            "fileglob.fg_data",
        ),
        (
            layout.fileglob_ops,
            8,
            layout.fileglob_size,
            "fileglob.fg_ops",
        ),
        (
            layout.fileops_type,
            4,
            layout.fileops_size,
            "fileops.fo_type",
        ),
        (
            layout.rawcb_next,
            8,
            layout.rawcb_size,
            "rawcb.list.le_next",
        ),
        (
            layout.rawcb_socket,
            8,
            layout.rawcb_size,
            "rawcb.rcb_socket",
        ),
        (
            layout.list_head_first,
            8,
            structure_size(rawcb_head, "rawcb_list_head")?,
            "rawcb_list_head.lh_first",
        ),
    ] {
        if offset
            .checked_add(width)
            .is_none_or(|end| end > size as u64)
        {
            bail!("ISF field {label} exceeds its containing structure");
        }
    }
    Ok(layout)
}

fn scan_process_descriptors(
    image: &MemoryImage,
    root: u64,
    process: &MacosTaskProcess,
    layout: &Layout,
    owners: &mut HashMap<u64, Vec<(i32, String, usize)>>,
    scanned_fds: &mut usize,
    diagnostics: &mut Vec<String>,
) -> Result<bool> {
    let process_bytes =
        match read_virtual_bytes(image, root, process.process_address, layout.proc_size) {
            Ok(bytes) => bytes,
            Err(error) => {
                add_diagnostic(
                    diagnostics,
                    format!("PID {} proc is unreadable: {error:#}", process.process_id),
                );
                return Ok(false);
            }
        };
    let fd_address = read_u64(&process_bytes, layout.proc_fd)?;
    if fd_address == 0 {
        return Ok(false);
    }
    if !is_kernel_pointer(fd_address) {
        add_diagnostic(
            diagnostics,
            format!(
                "PID {} has invalid p_fd pointer 0x{fd_address:x}",
                process.process_id
            ),
        );
        return Ok(false);
    }
    let fd = match read_virtual_bytes(image, root, fd_address, layout.filedesc_size) {
        Ok(bytes) => bytes,
        Err(error) => {
            add_diagnostic(
                diagnostics,
                format!(
                    "PID {} filedesc is unreadable: {error:#}",
                    process.process_id
                ),
            );
            return Ok(false);
        }
    };
    let table = read_u64(&fd, layout.fd_ofiles)?;
    let nfiles = read_u32(&fd, layout.fd_nfiles)? as usize;
    let lastfile = read_i32(&fd, layout.fd_lastfile)?;
    let count = nfiles.max(lastfile.saturating_add(1).max(0) as usize);
    let mut truncated = count > MAX_FDS_PER_PROCESS;
    if count > MAX_FDS_PER_PROCESS {
        add_diagnostic(
            diagnostics,
            format!(
                "PID {} descriptor table exceeds {MAX_FDS_PER_PROCESS}",
                process.process_id
            ),
        );
    }
    if table == 0 {
        return Ok(truncated);
    }
    if !is_kernel_pointer(table) {
        add_diagnostic(
            diagnostics,
            format!(
                "PID {} has invalid fd_ofiles pointer 0x{table:x}",
                process.process_id
            ),
        );
        return Ok(truncated);
    }
    for descriptor in 0..count.min(MAX_FDS_PER_PROCESS) {
        if *scanned_fds >= MAX_TOTAL_FDS {
            truncated = true;
            break;
        }
        *scanned_fds = scanned_fds.saturating_add(1);
        let Some(slot) = table.checked_add((descriptor as u64) * layout.pointer_width as u64)
        else {
            add_diagnostic(
                diagnostics,
                format!(
                    "PID {} descriptor slot address overflows",
                    process.process_id
                ),
            );
            truncated = true;
            break;
        };
        let fileproc = match read_virtual_u64(image, root, slot) {
            Ok(value) if value != 0 && is_kernel_pointer(value) => value,
            Ok(0) => continue,
            Ok(value) => {
                add_diagnostic(
                    diagnostics,
                    format!(
                        "PID {} fd {descriptor} has invalid fileproc pointer 0x{value:x}",
                        process.process_id
                    ),
                );
                continue;
            }
            Err(error) => {
                add_diagnostic(
                    diagnostics,
                    format!(
                        "PID {} fd {descriptor} pointer unreadable: {error:#}",
                        process.process_id
                    ),
                );
                continue;
            }
        };
        let fp = match read_virtual_bytes(image, root, fileproc, layout.fileproc_size) {
            Ok(bytes) => bytes,
            Err(error) => {
                add_diagnostic(
                    diagnostics,
                    format!(
                        "PID {} fd {descriptor} fileproc unreadable: {error:#}",
                        process.process_id
                    ),
                );
                continue;
            }
        };
        let fileglob_address = read_u64(&fp, layout.fileproc_fglob)?;
        if !is_kernel_pointer(fileglob_address) {
            continue;
        }
        let fg = match read_virtual_bytes(image, root, fileglob_address, layout.fileglob_size) {
            Ok(bytes) => bytes,
            Err(error) => {
                add_diagnostic(
                    diagnostics,
                    format!(
                        "PID {} fd {descriptor} fileglob unreadable: {error:#}",
                        process.process_id
                    ),
                );
                continue;
            }
        };
        let ops_address = read_u64(&fg, layout.fileglob_ops)?;
        if !is_kernel_pointer(ops_address) {
            continue;
        }
        let ops = match read_virtual_bytes(image, root, ops_address, layout.fileops_size) {
            Ok(bytes) => bytes,
            Err(error) => {
                add_diagnostic(
                    diagnostics,
                    format!(
                        "PID {} fd {descriptor} fileops unreadable: {error:#}",
                        process.process_id
                    ),
                );
                continue;
            }
        };
        if read_u32(&ops, layout.fileops_type)? != layout.socket_type {
            continue;
        }
        let socket_address = read_u64(&fg, layout.fileglob_data)?;
        if !is_kernel_pointer(socket_address) {
            continue;
        }
        owners.entry(socket_address).or_default().push((
            process.process_id,
            process.name.clone(),
            descriptor,
        ));
    }
    Ok(truncated)
}

fn type_info<'a>(isf: &'a Value, name: &str) -> Result<&'a Value> {
    isf.pointer(&format!("/user_types/{name}"))
        .with_context(|| format!("ISF does not describe {name}"))
}

fn field_type<'a>(info: &'a Value, name: &str) -> Result<&'a Value> {
    info.pointer(&format!("/fields/{name}/type"))
        .with_context(|| format!("ISF field {name} has no type"))
}

fn field_offset(info: &Value, name: &str) -> Result<u64> {
    info.pointer(&format!("/fields/{name}/offset"))
        .and_then(Value::as_u64)
        .with_context(|| format!("ISF does not describe {name} offset"))
}

fn structure_size(info: &Value, name: &str) -> Result<usize> {
    info.get("size")
        .and_then(Value::as_u64)
        .and_then(|size| usize::try_from(size).ok())
        .filter(|size| (1..=MAX_STRUCTURE_SIZE).contains(size))
        .with_context(|| format!("ISF {name} structure size is invalid"))
}

fn read_u32(bytes: &[u8], offset: u64) -> Result<u32> {
    let start = usize::try_from(offset)?;
    let value: [u8; 4] = bytes
        .get(start..start.checked_add(4).context("integer extent overflows")?)
        .context("integer field is truncated")?
        .try_into()?;
    Ok(u32::from_le_bytes(value))
}

fn read_i32(bytes: &[u8], offset: u64) -> Result<i32> {
    Ok(read_u32(bytes, offset)? as i32)
}

fn read_u64(bytes: &[u8], offset: u64) -> Result<u64> {
    let start = usize::try_from(offset)?;
    let value: [u8; 8] = bytes
        .get(start..start.checked_add(8).context("pointer extent overflows")?)
        .context("pointer field is truncated")?
        .try_into()?;
    Ok(u64::from_le_bytes(value))
}

fn is_kernel_pointer(address: u64) -> bool {
    address >= KERNEL_BASE && address != u64::MAX
}

fn add_diagnostic(diagnostics: &mut Vec<String>, message: String) {
    if diagnostics.len() < 100 {
        diagnostics.push(message);
    }
}

fn blocked_result(
    process_scan: &crate::macos_processes::MacosProcessResult,
    max_results: usize,
) -> MacosListRawResult {
    MacosListRawResult {
        extractor: "macos_list_raw",
        status: process_scan.status,
        kernel_banner: process_scan.kernel_banner.clone(),
        symbol_source: process_scan.symbol_source.clone(),
        task_count: 0,
        socket_descriptor_count: 0,
        rawcb_count: 0,
        matched_count: 0,
        unmatched_rawcb_count: 0,
        result_limit: max_results,
        truncated: process_scan.truncated,
        sockets: Vec::new(),
        diagnostics: process_scan
            .limitations
            .iter()
            .map(|value| (*value).to_string())
            .collect(),
        limitations: vec![
            "Requires exact-banner macOS symbols and captured x86_64 kernel page tables.",
        ],
    }
}
