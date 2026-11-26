use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashSet;
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_processes::{
    MacosProcessResult, load_isf, read_virtual_bytes, read_virtual_u64, scan_macos_processes,
};

const MAX_TASKS: usize = 100_000;
const MAX_STRUCTURE_SIZE: usize = 16 * 1024;
const MAX_PROCESS_NAME_LENGTH: usize = 256;
const KERNEL_BASE: u64 = 0xffff_ff80_0000_0000;

#[derive(Clone, Debug, Serialize)]
pub struct MacosTaskProcess {
    pub source: &'static str,
    pub task_address: u64,
    pub process_address: u64,
    pub process_id: i32,
    pub parent_process_id: i32,
    pub user_id: u32,
    pub group_id: u32,
    pub name: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosTasksResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub kaslr_slide: Option<u64>,
    pub kernel_page_table_root: Option<u64>,
    pub symbol_source: Option<String>,
    pub task_count: usize,
    pub process_count: usize,
    pub allproc_fallback_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub processes: Vec<MacosTaskProcess>,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Enumerate processes reachable through the kernel's global task queue.
pub fn scan_macos_tasks(
    image: &MemoryImage,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosTasksResult> {
    let process_scan = scan_macos_processes(image, MAX_TASKS, symbols_path)?;
    scan_macos_tasks_with_process_scan(image, &process_scan, max_results)
}

pub(crate) fn scan_macos_tasks_with_process_scan(
    image: &MemoryImage,
    process_scan: &MacosProcessResult,
    max_results: usize,
) -> Result<MacosTasksResult> {
    let max_results = max_results.clamp(1, MAX_TASKS);
    let (Some(symbol_source), Some(kernel_root), Some(slide)) = (
        process_scan.symbol_source.as_deref(),
        process_scan.kernel_page_table_root,
        process_scan.kaslr_slide,
    ) else {
        return Ok(blocked_result(&process_scan, max_results));
    };
    let isf = load_isf(Path::new(symbol_source))?;
    let pointer_width = isf
        .pointer("/base_types/pointer/size")
        .and_then(Value::as_u64)
        .and_then(|width| usize::try_from(width).ok())
        .context("ISF pointer width is missing")?;
    if pointer_width != 8 {
        bail!("macOS task-list walk currently requires 64-bit pointers");
    }
    let task_type = type_info(&isf, "task")?;
    let proc_type = type_info(&isf, "proc")?;
    let task_size = structure_size(task_type, "task")?;
    let proc_size = structure_size(proc_type, "proc")?;
    let queue_type_name = field_type(task_type, "tasks")?
        .get("name")
        .and_then(Value::as_str)
        .context("ISF task.tasks has no queue structure type")?;
    let queue_type = type_info(&isf, queue_type_name)?;
    let queue_size = structure_size(queue_type, queue_type_name)?;
    let task_link_offset = field_offset(task_type, "tasks")?;
    let bsd_info_offset = field_offset(task_type, "bsd_info")?;
    let next_offset = field_offset(queue_type, "next")?;
    let prev_offset = field_offset(queue_type, "prev")?;
    let bsd_info_width = field_width(&isf, task_type, "bsd_info")?;
    let process_id = field_spec(&isf, proc_type, "p_pid")?;
    let parent_process_id = field_spec(&isf, proc_type, "p_ppid")?;
    let user_id = field_spec(&isf, proc_type, "p_uid")?;
    let group_id = field_spec(&isf, proc_type, "p_gid")?;
    let name_offset = field_offset(proc_type, "p_comm")?;
    let name_length = array_length(proc_type, "p_comm")?.min(MAX_PROCESS_NAME_LENGTH);
    let proc_task = field_spec(&isf, proc_type, "task").ok();
    for (offset, width, size, field) in [
        (task_link_offset, queue_size, task_size, "task.tasks"),
        (bsd_info_offset, bsd_info_width, task_size, "task.bsd_info"),
        (next_offset, pointer_width, queue_size, "queue_entry.next"),
        (prev_offset, pointer_width, queue_size, "queue_entry.prev"),
        (process_id.offset, process_id.width, proc_size, "proc.p_pid"),
        (
            parent_process_id.offset,
            parent_process_id.width,
            proc_size,
            "proc.p_ppid",
        ),
        (user_id.offset, user_id.width, proc_size, "proc.p_uid"),
        (group_id.offset, group_id.width, proc_size, "proc.p_gid"),
        (name_offset, name_length, proc_size, "proc.p_comm"),
    ] {
        if width == 0
            || width > size
            || offset
                .checked_add(width as u64)
                .is_none_or(|end| end > size as u64)
        {
            bail!("ISF field {field} exceeds its containing structure");
        }
    }
    let tasks_symbol = isf
        .pointer("/symbols/tasks/address")
        .and_then(Value::as_u64)
        .context("matched ISF has no tasks global")?;
    let head = tasks_symbol
        .checked_add(slide)
        .context("slid tasks symbol address overflows")?;
    if !is_kernel_pointer(head) {
        bail!("slid tasks symbol address is not a kernel pointer");
    }
    let first_link_address = head
        .checked_add(next_offset)
        .context("tasks queue first-link address overflows")?;
    let mut current = read_virtual_u64(image, kernel_root, first_link_address)?;
    let mut previous = head;
    let mut seen_links = HashSet::new();
    let mut seen_processes = HashSet::new();
    let mut processes = Vec::new();
    let mut diagnostics = Vec::new();
    let mut truncated = process_scan.truncated;
    while current != head {
        if processes.len() >= max_results || seen_links.len() >= MAX_TASKS {
            truncated = true;
            break;
        }
        if !is_kernel_pointer(current)
            || current % pointer_width as u64 != 0
            || current < task_link_offset
            || !seen_links.insert(current)
        {
            add_diagnostic(
                &mut diagnostics,
                format!("task queue contains an invalid or repeated link 0x{current:x}"),
            );
            truncated = true;
            break;
        }
        let task_address = current - task_link_offset;
        let queue_entry_address = task_address
            .checked_add(task_link_offset)
            .context("task queue-entry address overflows")?;
        let link_bytes =
            match read_virtual_bytes(image, kernel_root, queue_entry_address, queue_size) {
                Ok(bytes) => bytes,
                Err(error) => {
                    add_diagnostic(
                        &mut diagnostics,
                        format!("task queue link at 0x{current:x} is unreadable: {error:#}"),
                    );
                    truncated = true;
                    break;
                }
            };
        let next = read_pointer(&link_bytes, next_offset, pointer_width)?;
        let back = read_pointer(&link_bytes, prev_offset, pointer_width)?;
        if back != previous {
            add_diagnostic(
                &mut diagnostics,
                format!(
                    "task at 0x{task_address:x} links back to 0x{back:x}, expected 0x{previous:x}"
                ),
            );
            truncated = true;
        }
        let task_bytes = match read_virtual_bytes(image, kernel_root, task_address, task_size) {
            Ok(bytes) => bytes,
            Err(error) => {
                add_diagnostic(
                    &mut diagnostics,
                    format!("task at 0x{task_address:x} is unreadable: {error:#}"),
                );
                truncated = true;
                break;
            }
        };
        let process_address = read_integer(&task_bytes, bsd_info_offset, bsd_info_width)?;
        if process_address != 0 {
            if !is_kernel_pointer(process_address) {
                add_diagnostic(
                    &mut diagnostics,
                    format!(
                        "task at 0x{task_address:x} has invalid bsd_info pointer 0x{process_address:x}"
                    ),
                );
            } else if seen_processes.insert(process_address) {
                match read_virtual_bytes(image, kernel_root, process_address, proc_size) {
                    Ok(proc_bytes) => {
                        let name_bytes = proc_bytes
                            .get(name_offset as usize..name_offset as usize + name_length)
                            .context("ISF proc.p_comm field is truncated")?;
                        let name_end = name_bytes
                            .iter()
                            .position(|byte| *byte == 0)
                            .unwrap_or(name_bytes.len());
                        let name = String::from_utf8_lossy(&name_bytes[..name_end])
                            .trim()
                            .to_string();
                        processes.push(MacosTaskProcess {
                            source: "tasks_queue",
                            task_address,
                            process_address,
                            process_id: read_integer(
                                &proc_bytes,
                                process_id.offset,
                                process_id.width,
                            )? as i32,
                            parent_process_id: read_integer(
                                &proc_bytes,
                                parent_process_id.offset,
                                parent_process_id.width,
                            )? as i32,
                            user_id: read_integer(&proc_bytes, user_id.offset, user_id.width)?
                                as u32,
                            group_id: read_integer(&proc_bytes, group_id.offset, group_id.width)?
                                as u32,
                            name,
                        });
                    }
                    Err(error) => add_diagnostic(
                        &mut diagnostics,
                        format!(
                            "task bsd_info proc at 0x{process_address:x} is unreadable: {error:#}"
                        ),
                    ),
                }
            }
        }
        previous = current;
        current = next;
    }
    if current == head {
        let tail_address = head
            .checked_add(prev_offset)
            .context("tasks queue tail address overflows")?;
        let tail = read_virtual_u64(image, kernel_root, tail_address)?;
        if tail != previous {
            add_diagnostic(
                &mut diagnostics,
                format!("tasks queue tail is 0x{tail:x}, expected 0x{previous:x}"),
            );
            truncated = true;
        }
    }
    let mut allproc_fallback_count = 0;
    for process in &process_scan.processes {
        if seen_processes.contains(&process.kernel_virtual_address) {
            continue;
        }
        if processes.len() >= max_results {
            truncated = true;
            break;
        }
        let task_address = proc_task
            .and_then(|field| {
                read_virtual_u64(
                    image,
                    kernel_root,
                    process.kernel_virtual_address.checked_add(field.offset)?,
                )
                .ok()
            })
            .filter(|address| is_kernel_pointer(*address))
            .unwrap_or(0);
        processes.push(MacosTaskProcess {
            source: "allproc_fallback",
            task_address,
            process_address: process.kernel_virtual_address,
            process_id: process.pid,
            parent_process_id: process.parent_pid,
            user_id: process.user_id,
            group_id: process.group_id,
            name: process.name.clone(),
        });
        allproc_fallback_count += 1;
    }
    if allproc_fallback_count > 0 {
        add_diagnostic(
            &mut diagnostics,
            format!(
                "recovered {allproc_fallback_count} active processes through allproc because they were not validated in the tasks queue"
            ),
        );
    }
    let status = if truncated || !diagnostics.is_empty() {
        "incomplete"
    } else if processes.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "complete"
    };
    Ok(MacosTasksResult {
        extractor: "macos_tasks",
        status,
        kernel_banner: process_scan.kernel_banner.clone(),
        kaslr_slide: Some(slide),
        kernel_page_table_root: Some(kernel_root),
        symbol_source: Some(symbol_source.to_owned()),
        task_count: seen_links.len(),
        process_count: processes.len(),
        allproc_fallback_count,
        result_limit: max_results,
        truncated,
        processes,
        diagnostics,
        limitations: vec![
            "Rows sourced from allproc_fallback come from the validated active-process list and do not prove membership in the global tasks queue.",
            "Does not recover standalone tasks without a BSD process record.",
            "The initial exact-profile layout supports Mavericks 10.9.3 x64; list integrity is checked, but other macOS releases and image comparison remain pending.",
        ],
    })
}

fn blocked_result(process_scan: &MacosProcessResult, max_results: usize) -> MacosTasksResult {
    MacosTasksResult {
        extractor: "macos_tasks",
        status: process_scan.status,
        kernel_banner: process_scan.kernel_banner.clone(),
        kaslr_slide: process_scan.kaslr_slide,
        kernel_page_table_root: process_scan.kernel_page_table_root,
        symbol_source: process_scan.symbol_source.clone(),
        task_count: 0,
        process_count: 0,
        allproc_fallback_count: 0,
        result_limit: max_results,
        truncated: process_scan.truncated,
        processes: Vec::new(),
        diagnostics: process_scan.limitations.clone(),
        limitations: vec![
            "Requires exact-banner macOS symbols and captured x86_64 kernel page tables.",
        ],
    }
}

#[derive(Clone, Copy)]
struct FieldSpec {
    offset: u64,
    width: usize,
}

fn field_spec(isf: &Value, info: &Value, name: &str) -> Result<FieldSpec> {
    Ok(FieldSpec {
        offset: field_offset(info, name)?,
        width: field_width(isf, info, name)?,
    })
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
    let type_info = field_type(info, name)?;
    match type_info.get("kind").and_then(Value::as_str) {
        Some("pointer") => isf
            .pointer("/base_types/pointer/size")
            .and_then(Value::as_u64)
            .and_then(|size| usize::try_from(size).ok())
            .context("ISF pointer width is invalid"),
        Some("base") => {
            let type_name = type_info
                .get("name")
                .and_then(Value::as_str)
                .context("ISF base type has no name")?;
            isf.pointer(&format!("/base_types/{type_name}/size"))
                .and_then(Value::as_u64)
                .and_then(|size| usize::try_from(size).ok())
                .with_context(|| format!("ISF base type {type_name} has invalid size"))
        }
        other => bail!("unsupported ISF field type for {name}: {other:?}"),
    }
}

fn array_length(info: &Value, name: &str) -> Result<usize> {
    info.pointer(&format!("/fields/{name}/type/count"))
        .and_then(Value::as_u64)
        .and_then(|length| usize::try_from(length).ok())
        .context("ISF process name array length is unavailable")
}

fn read_pointer(bytes: &[u8], offset: u64, width: usize) -> Result<u64> {
    read_integer(bytes, offset, width)
}

fn read_integer(bytes: &[u8], offset: u64, width: usize) -> Result<u64> {
    if width == 0 || width > 8 {
        bail!("unsupported integer width {width}");
    }
    let start = usize::try_from(offset).context("field offset does not fit memory")?;
    let end = start.checked_add(width).context("field extent overflows")?;
    let value = bytes
        .get(start..end)
        .context("ISF-described integer field is truncated")?;
    let mut padded = [0u8; 8];
    padded[..width].copy_from_slice(value);
    Ok(u64::from_le_bytes(padded))
}

fn is_kernel_pointer(address: u64) -> bool {
    address >= KERNEL_BASE && address != u64::MAX
}

fn add_diagnostic(diagnostics: &mut Vec<String>, message: String) {
    if diagnostics.len() < 100 {
        diagnostics.push(message);
    }
}
