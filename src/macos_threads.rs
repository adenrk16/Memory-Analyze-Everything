use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashSet;
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_processes::{
    MacosProcessResult, load_isf, read_virtual_bytes, read_virtual_u64, scan_macos_processes,
};

const MAX_THREADS: usize = 1_000_000;
const MAX_THREADS_PER_PROCESS: usize = 65_536;
const MAX_STRUCTURE_SIZE: usize = 16 * 1024;
const KERNEL_BASE: u64 = 0xffff_ff80_0000_0000;

#[derive(Clone, Debug, Serialize)]
pub struct MacosThread {
    pub process_id: i32,
    pub process_name: String,
    pub thread_address: u64,
    pub thread_id: Option<u64>,
    pub state: Option<i32>,
    pub priority: Option<i64>,
    pub continuation: Option<u64>,
    pub kernel_stack: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosThreadsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub symbol_source: Option<String>,
    pub pid_filter: Option<i32>,
    pub process_count: usize,
    pub thread_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub threads: Vec<MacosThread>,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Walk each active process task's ISF-described thread queue.
pub fn scan_macos_threads(
    image: &MemoryImage,
    pid_filter: Option<i32>,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosThreadsResult> {
    let process_scan = scan_macos_processes(image, 100_000, symbols_path)?;
    scan_macos_threads_with_process_scan(image, &process_scan, pid_filter, max_results)
}

pub(crate) fn scan_macos_threads_with_process_scan(
    image: &MemoryImage,
    process_scan: &MacosProcessResult,
    pid_filter: Option<i32>,
    max_results: usize,
) -> Result<MacosThreadsResult> {
    let max_results = max_results.clamp(1, MAX_THREADS);
    let (Some(symbol_source), Some(kernel_root)) = (
        process_scan.symbol_source.as_deref(),
        process_scan.kernel_page_table_root,
    ) else {
        return Ok(MacosThreadsResult {
            extractor: "macos_threads",
            status: process_scan.status,
            kernel_banner: process_scan.kernel_banner.clone(),
            symbol_source: process_scan.symbol_source.clone(),
            pid_filter,
            process_count: 0,
            thread_count: 0,
            result_limit: max_results,
            truncated: process_scan.status != "complete",
            threads: Vec::new(),
            diagnostics: process_scan.limitations.clone(),
            limitations: limitations(),
        });
    };
    let isf = load_isf(Path::new(symbol_source))?;
    let pointer_width = isf
        .pointer("/base_types/pointer/size")
        .and_then(Value::as_u64)
        .context("ISF does not define pointer width")? as usize;
    if pointer_width != 8 {
        bail!("macOS thread walk currently requires 64-bit pointers");
    }
    let proc_type = type_info(&isf, "proc")?;
    let task_type_name = field_type(proc_type, "task")?
        .get("subtype")
        .and_then(|value| value.get("name"))
        .and_then(Value::as_str)
        .context("ISF proc.task has no structure subtype")?;
    let task_type = type_info(&isf, task_type_name)?;
    let thread_type_name = field_type(task_type, "threads")?
        .get("name")
        .and_then(Value::as_str)
        .context("ISF task.threads has no queue structure type")?;
    let queue_type = type_info(&isf, thread_type_name)?;
    let thread_type = type_info(&isf, "thread")?;
    let link_type_name = field_type(thread_type, "links")?
        .get("name")
        .and_then(Value::as_str)
        .context("ISF thread.links has no queue structure type")?;
    let link_type = type_info(&isf, link_type_name)?;
    let proc_size = structure_size(proc_type, "proc")?;
    let task_size = structure_size(task_type, task_type_name)?;
    let thread_size = structure_size(thread_type, "thread")?;
    let queue_size = structure_size(queue_type, thread_type_name)?;
    let link_size = structure_size(link_type, link_type_name)?;
    let proc_task_offset = field_offset(proc_type, "task")?;
    let task_threads_offset = field_offset(task_type, "threads")?;
    let queue_next_offset = field_offset(queue_type, "next")?;
    let link_next_offset = field_offset(link_type, "next")?;
    let thread_links_offset = field_offset(thread_type, "links")?;
    let fields = [
        (
            field_offset(thread_type, "thread_id")?,
            field_width(&isf, thread_type, "thread_id")?,
            "thread.thread_id",
        ),
        (
            field_offset(thread_type, "state")?,
            field_width(&isf, thread_type, "state")?,
            "thread.state",
        ),
        (
            field_offset(thread_type, "sched_pri")?,
            field_width(&isf, thread_type, "sched_pri")?,
            "thread.sched_pri",
        ),
        (
            field_offset(thread_type, "continuation")?,
            field_width(&isf, thread_type, "continuation")?,
            "thread.continuation",
        ),
        (
            field_offset(thread_type, "kernel_stack")?,
            field_width(&isf, thread_type, "kernel_stack")?,
            "thread.kernel_stack",
        ),
    ];
    for (offset, width, name) in fields {
        if width == 0 || width > 8 {
            bail!("ISF field {name} has unsupported width {width}");
        }
        if offset
            .checked_add(width as u64)
            .is_none_or(|end| end > thread_size as u64)
        {
            bail!("ISF field {name} exceeds the thread structure");
        }
    }
    for (offset, width, size, name) in [
        (proc_task_offset, pointer_width, proc_size, "proc.task"),
        (task_threads_offset, queue_size, task_size, "task.threads"),
        (
            queue_next_offset,
            pointer_width,
            queue_size,
            "queue_entry.next",
        ),
        (
            link_next_offset,
            pointer_width,
            link_size,
            "thread.links.next",
        ),
        (thread_links_offset, link_size, thread_size, "thread.links"),
    ] {
        if offset
            .checked_add(width as u64)
            .is_none_or(|end| end > size as u64)
        {
            bail!("ISF field {name} exceeds its containing structure");
        }
    }

    let mut threads = Vec::new();
    let mut diagnostics = Vec::new();
    let mut process_count = 0usize;
    let mut truncated = process_scan.status != "complete";
    'processes: for process in &process_scan.processes {
        if pid_filter.is_some_and(|pid| pid != process.pid) {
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
                add_diagnostic(
                    &mut diagnostics,
                    format!("PID {} proc is unreadable: {error:#}", process.pid),
                );
                continue;
            }
        };
        let task = read_u64(&process_bytes, proc_task_offset as usize)?;
        if task == 0 || !is_kernel_pointer(task) {
            add_diagnostic(
                &mut diagnostics,
                format!("PID {} has invalid task pointer 0x{task:x}", process.pid),
            );
            continue;
        }
        let head = task
            .checked_add(task_threads_offset)
            .context("task.threads address overflows")?;
        let first_link_address = head
            .checked_add(queue_next_offset)
            .context("task thread-queue first-link address overflows")?;
        let first_link = match read_virtual_u64(image, kernel_root, first_link_address) {
            Ok(address) => address,
            Err(error) => {
                add_diagnostic(
                    &mut diagnostics,
                    format!(
                        "PID {} thread queue head is unreadable: {error:#}",
                        process.pid
                    ),
                );
                continue;
            }
        };
        if first_link == head {
            continue;
        }
        let mut current_link = first_link;
        let mut seen = HashSet::new();
        while current_link != head {
            if threads.len() >= max_results || threads.len() >= MAX_THREADS {
                truncated = true;
                break 'processes;
            }
            if seen.len() >= MAX_THREADS_PER_PROCESS {
                truncated = true;
                add_diagnostic(
                    &mut diagnostics,
                    format!(
                        "PID {} thread queue exceeded the per-process safety bound",
                        process.pid
                    ),
                );
                break;
            }
            if !is_kernel_pointer(current_link)
                || current_link % pointer_width as u64 != 0
                || current_link < thread_links_offset
                || !seen.insert(current_link)
            {
                truncated = true;
                add_diagnostic(
                    &mut diagnostics,
                    format!(
                        "PID {} thread queue contains an invalid or repeated link 0x{current_link:x}",
                        process.pid
                    ),
                );
                break;
            }
            let thread_address = current_link - thread_links_offset;
            let thread_bytes =
                match read_virtual_bytes(image, kernel_root, thread_address, thread_size) {
                    Ok(bytes) => bytes,
                    Err(error) => {
                        truncated = true;
                        add_diagnostic(
                            &mut diagnostics,
                            format!(
                                "PID {} thread at 0x{thread_address:x} is unreadable: {error:#}",
                                process.pid
                            ),
                        );
                        break;
                    }
                };
            threads.push(MacosThread {
                process_id: process.pid,
                process_name: process.name.clone(),
                thread_address,
                thread_id: Some(read_u64_field(&thread_bytes, fields[0].0, fields[0].1)?),
                state: Some(read_signed_field(&thread_bytes, fields[1].0, fields[1].1)? as i32),
                priority: Some(read_signed_field(&thread_bytes, fields[2].0, fields[2].1)?),
                continuation: Some(read_u64_field(&thread_bytes, fields[3].0, fields[3].1)?),
                kernel_stack: Some(read_u64_field(&thread_bytes, fields[4].0, fields[4].1)?),
            });
            let next_address = thread_address
                .checked_add(thread_links_offset)
                .and_then(|address| address.checked_add(link_next_offset))
                .context("thread next-link field address overflows")?;
            current_link = match read_virtual_u64(image, kernel_root, next_address) {
                Ok(address) => address,
                Err(error) => {
                    truncated = true;
                    add_diagnostic(
                        &mut diagnostics,
                        format!(
                            "PID {} next thread link is unreadable: {error:#}",
                            process.pid
                        ),
                    );
                    break;
                }
            };
        }
    }
    if process_scan.truncated {
        truncated = true;
    }
    let status = if truncated || !diagnostics.is_empty() {
        "incomplete"
    } else if threads.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    Ok(MacosThreadsResult {
        extractor: "macos_threads",
        status,
        kernel_banner: process_scan.kernel_banner.clone(),
        symbol_source: Some(symbol_source.to_owned()),
        pid_filter,
        process_count,
        thread_count: threads.len(),
        result_limit: max_results,
        truncated,
        threads,
        diagnostics,
        limitations: limitations(),
    })
}

fn limitations() -> Vec<&'static str> {
    vec![
        "Walks thread queues attached to active allproc processes; orphaned or terminated threads are not found.",
        "Requires an exact-profile ISF with task.threads and thread.links; the initial profile path covers Mavericks 10.9.3 x64.",
        "Thread start time, stack mapping size, register state, and continuation symbol/module attribution are not currently decoded; image comparison remains pending.",
    ]
}

fn is_kernel_pointer(address: u64) -> bool {
    address >= KERNEL_BASE && address != u64::MAX
}

fn add_diagnostic(diagnostics: &mut Vec<String>, message: String) {
    if diagnostics.len() < 100 {
        diagnostics.push(message);
    }
}

fn type_info<'a>(isf: &'a Value, name: &str) -> Result<&'a Value> {
    isf.pointer(&format!("/user_types/{name}"))
        .with_context(|| format!("ISF does not describe {name}"))
}

fn structure_size(info: &Value, name: &str) -> Result<usize> {
    info.get("size")
        .and_then(Value::as_u64)
        .and_then(|size| usize::try_from(size).ok())
        .filter(|size| (1..=MAX_STRUCTURE_SIZE).contains(size))
        .with_context(|| format!("ISF {name} structure size is invalid"))
}

fn field_type<'a>(info: &'a Value, name: &str) -> Result<&'a Value> {
    info.pointer(&format!("/fields/{name}/type"))
        .with_context(|| format!("ISF field {name} has no type"))
}

fn field_offset(info: &Value, name: &str) -> Result<u64> {
    info.pointer(&format!("/fields/{name}/offset"))
        .and_then(Value::as_u64)
        .with_context(|| format!("ISF does not describe field {name}"))
}

fn field_width(isf: &Value, info: &Value, name: &str) -> Result<usize> {
    let field_type = field_type(info, name)?;
    match field_type.get("kind").and_then(Value::as_str) {
        Some("pointer") => isf
            .pointer("/base_types/pointer/size")
            .and_then(Value::as_u64)
            .and_then(|size| usize::try_from(size).ok())
            .context("ISF pointer size is invalid"),
        Some("base") => {
            let type_name = field_type
                .get("name")
                .and_then(Value::as_str)
                .context("ISF base type has no name")?;
            isf.pointer(&format!("/base_types/{type_name}/size"))
                .and_then(Value::as_u64)
                .and_then(|size| usize::try_from(size).ok())
                .with_context(|| format!("ISF base type {type_name} size is invalid"))
        }
        Some("enum") => {
            let type_name = field_type
                .get("name")
                .and_then(Value::as_str)
                .context("ISF enum type has no name")?;
            isf.pointer(&format!("/enums/{type_name}/size"))
                .and_then(Value::as_u64)
                .and_then(|size| usize::try_from(size).ok())
                .with_context(|| format!("ISF enum type {type_name} size is invalid"))
        }
        other => bail!("unsupported ISF field type for {name}: {other:?}"),
    }
}

fn read_u64(bytes: &[u8], offset: usize) -> Result<u64> {
    let value = bytes
        .get(offset..offset + 8)
        .context("ISF-described pointer field is truncated")?;
    Ok(u64::from_le_bytes(value.try_into()?))
}

fn read_u64_field(bytes: &[u8], offset: u64, width: usize) -> Result<u64> {
    let value = bytes
        .get(offset as usize..offset as usize + width)
        .context("ISF-described integer field is truncated")?;
    let mut padded = [0u8; 8];
    let copy_length = value.len().min(8);
    padded[..copy_length].copy_from_slice(&value[..copy_length]);
    Ok(u64::from_le_bytes(padded))
}

fn read_signed_field(bytes: &[u8], offset: u64, width: usize) -> Result<i64> {
    let value = bytes
        .get(offset as usize..offset as usize + width)
        .context("ISF-described signed field is truncated")?;
    let sign = value.last().is_some_and(|byte| byte & 0x80 != 0);
    let fill = if sign { 0xff } else { 0x00 };
    let mut padded = [fill; 8];
    let copy_length = value.len().min(8);
    padded[..copy_length].copy_from_slice(&value[..copy_length]);
    Ok(i64::from_le_bytes(padded))
}
