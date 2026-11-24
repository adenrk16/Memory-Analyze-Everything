use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_processes::{
    MacosProcess, load_isf, read_virtual_bytes, read_virtual_u32, read_virtual_u64,
    scan_macos_processes, translate_x64,
};

const MAX_PROCESSES: usize = 100_000;
const MAX_ARGUMENTS: usize = 1024;
const MAX_ARGUMENT_BYTES: usize = 1024 * 1024;
const MAX_ARGUMENT_STRING_BYTES: usize = 256;

#[derive(Clone, Debug, Serialize)]
pub struct MacosProcessArguments {
    pub pid: i32,
    pub name: String,
    pub kernel_virtual_address: u64,
    pub user_stack: Option<u64>,
    pub argument_bytes: Option<u32>,
    pub argument_count: Option<i32>,
    pub arguments: Option<String>,
    pub status: &'static str,
    pub limitation: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosProcessArgumentsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub symbol_source: Option<String>,
    pub processes: Vec<MacosProcessArguments>,
    pub process_count: usize,
    pub nonempty_argument_count: usize,
    pub unavailable_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

/// Recover `proc` argument strings through each process's captured x86_64
/// task page tables. This uses the same exact-banner symbols and validated
/// active `allproc` population as the native macOS process walker.
pub fn scan_macos_process_arguments(
    image: &MemoryImage,
    pid_filter: Option<i32>,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosProcessArgumentsResult> {
    let max_results = max_results.clamp(1, MAX_PROCESSES);
    let process_scan = scan_macos_processes(image, MAX_PROCESSES, symbols_path)?;
    let mut limitations = process_scan.limitations.clone();
    let Some(symbol_source) = process_scan.symbol_source.clone() else {
        return Ok(MacosProcessArgumentsResult {
            extractor: "macos_process_arguments",
            status: process_scan.status,
            kernel_banner: process_scan.kernel_banner,
            symbol_source: None,
            processes: Vec::new(),
            process_count: 0,
            nonempty_argument_count: 0,
            unavailable_count: 0,
            result_limit: max_results,
            truncated: false,
            completed_checks: Vec::new(),
            limitations,
        });
    };
    let Some(kernel_root) = process_scan.kernel_page_table_root else {
        return Ok(MacosProcessArgumentsResult {
            extractor: "macos_process_arguments",
            status: process_scan.status,
            kernel_banner: process_scan.kernel_banner,
            symbol_source: Some(symbol_source),
            processes: Vec::new(),
            process_count: 0,
            nonempty_argument_count: 0,
            unavailable_count: 0,
            result_limit: max_results,
            truncated: false,
            completed_checks: Vec::new(),
            limitations,
        });
    };
    let isf = load_isf(Path::new(&symbol_source))?;
    let proc_fields = isf
        .pointer("/user_types/proc/fields")
        .context("ISF does not describe proc fields")?;
    let proc_offset = |field: &str| -> Result<u64> {
        field_offset(proc_fields, field)
            .with_context(|| format!("ISF does not describe proc.{field}"))
    };
    let task_offset = proc_offset("task")?;
    let stack_offset = proc_offset("user_stack")?;
    let args_len_offset = proc_offset("p_argslen")?;
    let argc_offset = proc_offset("p_argc")?;
    // In some Mac ISFs proc.task is typed as void*, so the kernel's `task`
    // structure name comes from its own symbol type rather than that pointer.
    let task_name = "task";
    let task_fields = isf
        .pointer(&format!("/user_types/{task_name}/fields"))
        .with_context(|| format!("ISF does not describe {task_name} fields"))?;
    let vm_map_offset = field_offset(task_fields, "map")?;
    let vm_map_name = pointer_subtype_name(task_fields, "map")?;
    let vm_map_fields = isf
        .pointer(&format!("/user_types/{vm_map_name}/fields"))
        .with_context(|| format!("ISF does not describe {vm_map_name} fields"))?;
    let pmap_offset = field_offset(vm_map_fields, "pmap")?;
    let pmap_name = pointer_subtype_name(vm_map_fields, "pmap")?;
    let pmap_fields = isf
        .pointer(&format!("/user_types/{pmap_name}/fields"))
        .with_context(|| format!("ISF does not describe {pmap_name} fields"))?;
    let cr3_offset = field_offset(pmap_fields, "pm_cr3")?;
    let task_map_offset = field_offset(pmap_fields, "pm_task_map")?;
    let map_enum = pmap_fields
        .pointer("/pm_task_map/type/name")
        .and_then(Value::as_str)
        .context("ISF does not describe the pmap.pm_task_map enum")?;
    let x64_map_value = isf
        .pointer(&format!("/enums/{map_enum}/constants/TASK_MAP_64BIT"))
        .and_then(Value::as_u64)
        .context("ISF does not define TASK_MAP_64BIT")? as u32;

    let selected: Vec<&MacosProcess> = process_scan
        .processes
        .iter()
        .filter(|process| pid_filter.is_none_or(|pid| process.pid == pid))
        .collect();
    let truncated = selected.len() > max_results;
    let mut processes = Vec::with_capacity(selected.len().min(max_results));
    for process in selected.into_iter().take(max_results) {
        processes.push(recover_process_arguments(
            image,
            kernel_root,
            process,
            task_offset,
            vm_map_offset,
            pmap_offset,
            cr3_offset,
            task_map_offset,
            x64_map_value,
            stack_offset,
            args_len_offset,
            argc_offset,
        ));
    }
    let nonempty_argument_count = processes
        .iter()
        .filter(|process| {
            process
                .arguments
                .as_deref()
                .is_some_and(|args| !args.is_empty())
        })
        .count();
    let unavailable_count = processes
        .iter()
        .filter(|process| process.status != "complete")
        .count();
    if unavailable_count > 0 {
        limitations.push(format!(
            "user-space arguments were unavailable or unsupported for {unavailable_count} of {} selected process records",
            processes.len()
        ));
    }
    if truncated {
        limitations.push(format!(
            "result limit {max_results} stopped argument extraction after {max_results} process records"
        ));
    }
    let status = if process_scan.status == "complete" && unavailable_count == 0 && !truncated {
        "complete"
    } else {
        "incomplete"
    };
    Ok(MacosProcessArgumentsResult {
        extractor: "macos_process_arguments",
        status,
        kernel_banner: process_scan.kernel_banner,
        symbol_source: Some(symbol_source),
        process_count: processes.len(),
        nonempty_argument_count,
        unavailable_count,
        processes,
        result_limit: max_results,
        truncated,
        completed_checks: vec![
            "used the exact-banner ISF and validated active allproc process records".into(),
            "resolved proc.task, task.map, vm_map.pmap, and process-specific pm_cr3 from ISF fields".into(),
            "walked x86_64 user page tables and decoded bounded NUL-terminated argument strings".into(),
        ],
        limitations,
    })
}

#[allow(clippy::too_many_arguments)]
fn recover_process_arguments(
    image: &MemoryImage,
    kernel_root: u64,
    process: &MacosProcess,
    task_offset: u64,
    vm_map_offset: u64,
    pmap_offset: u64,
    cr3_offset: u64,
    task_map_offset: u64,
    x64_map_value: u32,
    stack_offset: u64,
    args_len_offset: u64,
    argc_offset: u64,
) -> MacosProcessArguments {
    let unavailable = |limitation: String,
                       user_stack: Option<u64>,
                       argument_bytes: Option<u32>,
                       argument_count: Option<i32>| MacosProcessArguments {
        pid: process.pid,
        name: process.name.clone(),
        kernel_virtual_address: process.kernel_virtual_address,
        user_stack,
        argument_bytes,
        argument_count,
        arguments: None,
        status: "unavailable",
        limitation: Some(limitation),
    };
    let read = |offset, length| {
        read_virtual_bytes(
            image,
            kernel_root,
            process.kernel_virtual_address + offset,
            length,
        )
    };
    let read_u64 = |offset| -> Result<u64> {
        Ok(u64::from_le_bytes(
            read(offset, 8)?.try_into().expect("8-byte kernel read"),
        ))
    };
    let read_u32 = |offset| -> Result<u32> {
        Ok(u32::from_le_bytes(
            read(offset, 4)?.try_into().expect("4-byte kernel read"),
        ))
    };
    let read_i32 = |offset| -> Result<i32> { Ok(read_u32(offset)? as i32) };
    let user_stack = match read_u64(stack_offset) {
        Ok(value) => value,
        Err(error) => {
            return unavailable(
                format!("cannot read proc.user_stack: {error:#}"),
                None,
                None,
                None,
            );
        }
    };
    let argument_bytes = match read_u32(args_len_offset) {
        Ok(value) => value,
        Err(error) => {
            return unavailable(
                format!("cannot read proc.p_argslen: {error:#}"),
                Some(user_stack),
                None,
                None,
            );
        }
    };
    let argument_count = match read_i32(argc_offset) {
        Ok(value) => value,
        Err(error) => {
            return unavailable(
                format!("cannot read proc.p_argc: {error:#}"),
                Some(user_stack),
                Some(argument_bytes),
                None,
            );
        }
    };
    if argument_bytes == 0 || argument_count == 0 {
        return MacosProcessArguments {
            pid: process.pid,
            name: process.name.clone(),
            kernel_virtual_address: process.kernel_virtual_address,
            user_stack: Some(user_stack),
            argument_bytes: Some(argument_bytes),
            argument_count: Some(argument_count),
            arguments: Some(String::new()),
            status: "complete",
            limitation: None,
        };
    }
    if !(0..MAX_ARGUMENTS as i32).contains(&argument_count)
        || argument_bytes as usize > MAX_ARGUMENT_BYTES
    {
        return unavailable(
            format!(
                "implausible proc argument bounds: p_argslen={argument_bytes}, p_argc={argument_count}"
            ),
            Some(user_stack),
            Some(argument_bytes),
            Some(argument_count),
        );
    }
    let task = match read_u64(task_offset) {
        Ok(value) if value != 0 => value,
        Ok(_) => {
            return unavailable(
                "proc.task is null".into(),
                Some(user_stack),
                Some(argument_bytes),
                Some(argument_count),
            );
        }
        Err(error) => {
            return unavailable(
                format!("cannot read proc.task: {error:#}"),
                Some(user_stack),
                Some(argument_bytes),
                Some(argument_count),
            );
        }
    };
    let task_map = match read_virtual_u64(image, kernel_root, task + vm_map_offset) {
        Ok(value) if value != 0 => value,
        Ok(_) => {
            return unavailable(
                "task.map is null".into(),
                Some(user_stack),
                Some(argument_bytes),
                Some(argument_count),
            );
        }
        Err(error) => {
            return unavailable(
                format!("cannot read task.map: {error:#}"),
                Some(user_stack),
                Some(argument_bytes),
                Some(argument_count),
            );
        }
    };
    let pmap = match read_virtual_u64(image, kernel_root, task_map + pmap_offset) {
        Ok(value) if value != 0 => value,
        Ok(_) => {
            return unavailable(
                "vm_map.pmap is null".into(),
                Some(user_stack),
                Some(argument_bytes),
                Some(argument_count),
            );
        }
        Err(error) => {
            return unavailable(
                format!("cannot read vm_map.pmap: {error:#}"),
                Some(user_stack),
                Some(argument_bytes),
                Some(argument_count),
            );
        }
    };
    let map_kind = match read_virtual_u32(image, kernel_root, pmap + task_map_offset) {
        Ok(value) => value,
        Err(error) => {
            return unavailable(
                format!("cannot read pmap.pm_task_map: {error:#}"),
                Some(user_stack),
                Some(argument_bytes),
                Some(argument_count),
            );
        }
    };
    if map_kind != x64_map_value {
        return unavailable(
            format!("process page-table mode {map_kind} is not the validated 64-bit task map"),
            Some(user_stack),
            Some(argument_bytes),
            Some(argument_count),
        );
    }
    let cr3 = match read_virtual_u64(image, kernel_root, pmap + cr3_offset) {
        Ok(value) if value != 0 => value & 0xffff_ffff_ffff_ffe0,
        Ok(_) => {
            return unavailable(
                "pmap.pm_cr3 is zero".into(),
                Some(user_stack),
                Some(argument_bytes),
                Some(argument_count),
            );
        }
        Err(error) => {
            return unavailable(
                format!("cannot read pmap.pm_cr3: {error:#}"),
                Some(user_stack),
                Some(argument_bytes),
                Some(argument_count),
            );
        }
    };
    let Some(mut cursor) = user_stack.checked_sub(u64::from(argument_bytes)) else {
        return unavailable(
            "proc.user_stack - proc.p_argslen underflows".into(),
            Some(user_stack),
            Some(argument_bytes),
            Some(argument_count),
        );
    };
    let mut args = Vec::<String>::new();
    for index in 0..=argument_count {
        let Some(remaining_stack_bytes) = user_stack
            .checked_sub(cursor)
            .and_then(|remaining| usize::try_from(remaining).ok())
            .filter(|remaining| *remaining > 0)
        else {
            return unavailable(
                format!("argument {} starts outside proc.user_stack", index + 1),
                Some(user_stack),
                Some(argument_bytes),
                Some(argument_count),
            );
        };
        let value = match read_user_string(
            image,
            cr3,
            cursor,
            remaining_stack_bytes.min(MAX_ARGUMENT_STRING_BYTES),
        ) {
            Ok((value, length)) => {
                cursor = match cursor.checked_add(length as u64 + 1) {
                    Some(value) => value,
                    None => {
                        return unavailable(
                            "argument pointer overflows".into(),
                            Some(user_stack),
                            Some(argument_bytes),
                            Some(argument_count),
                        );
                    }
                };
                value
            }
            Err(error) => {
                return unavailable(
                    format!("cannot read argument {}: {error:#}", index + 1),
                    Some(user_stack),
                    Some(argument_bytes),
                    Some(argument_count),
                );
            }
        };
        if args.is_empty() {
            while cursor < user_stack {
                match read_user_byte(image, cr3, cursor) {
                    Ok(0) => cursor += 1,
                    Ok(_) => break,
                    Err(error) => {
                        return unavailable(
                            format!("cannot align first argument: {error:#}"),
                            Some(user_stack),
                            Some(argument_bytes),
                            Some(argument_count),
                        );
                    }
                }
            }
            args.push(value);
        } else if value != args[0] {
            args.push(value);
        }
    }
    MacosProcessArguments {
        pid: process.pid,
        name: process.name.clone(),
        kernel_virtual_address: process.kernel_virtual_address,
        user_stack: Some(user_stack),
        argument_bytes: Some(argument_bytes),
        argument_count: Some(argument_count),
        arguments: Some(args.join(" ")),
        status: "complete",
        limitation: None,
    }
}

fn read_user_string(
    image: &MemoryImage,
    root: u64,
    address: u64,
    max_length: usize,
) -> Result<(String, usize)> {
    let mut bytes = Vec::new();
    for offset in 0..max_length {
        let byte = read_user_byte(image, root, address + offset as u64)?;
        if byte == 0 {
            return Ok((String::from_utf8_lossy(&bytes).into_owned(), bytes.len()));
        }
        bytes.push(byte);
    }
    if max_length == MAX_ARGUMENT_STRING_BYTES {
        return Ok((String::from_utf8_lossy(&bytes).into_owned(), bytes.len()));
    }
    Err(anyhow::anyhow!(
        "NUL terminator is absent before the end of the process argument stack"
    ))
}

fn read_user_byte(image: &MemoryImage, root: u64, address: u64) -> Result<u8> {
    let physical = translate_x64(image, root, address)?;
    Ok(image.read_page_frame_range(physical, 1)?[0])
}

fn field_offset(fields: &Value, field: &str) -> Result<u64> {
    fields
        .get(field)
        .and_then(|value| value.get("offset"))
        .and_then(Value::as_u64)
        .with_context(|| format!("ISF does not provide field offset for {field}"))
}

fn pointer_subtype_name<'a>(fields: &'a Value, field: &str) -> Result<&'a str> {
    fields
        .pointer(&format!("/{field}/type/subtype/name"))
        .and_then(Value::as_str)
        .with_context(|| format!("ISF does not describe the pointed-to type for {field}"))
}
