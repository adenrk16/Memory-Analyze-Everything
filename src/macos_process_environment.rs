use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_processes::{
    MacosProcess, load_isf, read_virtual_bytes, read_virtual_u32, read_virtual_u64,
    scan_macos_processes,
};

const MAX_PROCESSES: usize = 100_000;
const MAX_ARGUMENT_BYTES: usize = 1024 * 1024;
const MAX_STRING_BYTES: usize = 256;
const MAX_VARIABLES_PER_PROCESS: usize = 4096;

#[derive(Clone, Debug, Serialize)]
pub struct MacosEnvironmentVariable {
    pub name: String,
    pub value: String,
    pub user_virtual_address: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosProcessEnvironment {
    pub pid: i32,
    pub name: String,
    pub kernel_virtual_address: u64,
    pub user_stack: Option<u64>,
    pub environment_variables: Vec<MacosEnvironmentVariable>,
    pub status: &'static str,
    pub limitation: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosProcessEnvironmentResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub source: &'static str,
    pub kernel_banner: Option<String>,
    pub symbol_source: Option<String>,
    pub processes: Vec<MacosProcessEnvironment>,
    pub process_count: usize,
    pub environment_variable_count: usize,
    pub unavailable_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

/// Recover initial process environment strings from the bounded argument and
/// environment region recorded on the user stack. Runtime changes and shell
/// variable tables are outside this extractor's coverage.
pub fn scan_macos_process_environment(
    image: &MemoryImage,
    pid_filter: Option<i32>,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosProcessEnvironmentResult> {
    let max_results = max_results.clamp(1, MAX_PROCESSES);
    let process_scan = scan_macos_processes(image, MAX_PROCESSES, symbols_path)?;
    let mut limitations = process_scan.limitations.clone();
    let Some(symbol_source) = process_scan.symbol_source.clone() else {
        return Ok(blocked_result(
            process_scan.status,
            process_scan.kernel_banner,
            max_results,
            limitations,
        ));
    };
    let Some(kernel_root) = process_scan.kernel_page_table_root else {
        return Ok(blocked_result(
            process_scan.status,
            process_scan.kernel_banner,
            max_results,
            limitations,
        ));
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
    let task_fields = isf
        .pointer("/user_types/task/fields")
        .context("ISF does not describe task fields")?;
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
        processes.push(recover_process_environment(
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
    let environment_variable_count = processes
        .iter()
        .map(|process| process.environment_variables.len())
        .sum();
    let unavailable_count = processes
        .iter()
        .filter(|process| process.status != "complete")
        .count();
    if unavailable_count > 0 {
        limitations.push(format!(
            "initial environment stack data was unavailable or unsupported for {unavailable_count} of {} selected process records",
            processes.len()
        ));
    }
    if truncated {
        limitations.push(format!(
            "result limit {max_results} stopped environment extraction after {max_results} process records"
        ));
    }
    limitations.push(
        "Only environment strings in the initial process stack are covered; runtime changes and shell-specific variable tables are not scanned.".into(),
    );
    let status = if process_scan.status == "complete" && unavailable_count == 0 && !truncated {
        "complete"
    } else {
        "incomplete"
    };
    Ok(MacosProcessEnvironmentResult {
        extractor: "macos_process_environment",
        status,
        source: "initial_process_stack",
        kernel_banner: process_scan.kernel_banner,
        symbol_source: Some(symbol_source),
        process_count: processes.len(),
        environment_variable_count,
        unavailable_count,
        processes,
        result_limit: max_results,
        truncated,
        completed_checks: vec![
            "used the exact-banner ISF and validated active allproc process records".into(),
            "resolved proc.task, task.map, vm_map.pmap, and process-specific pm_cr3 from ISF fields".into(),
            "walked bounded x86_64 user stack data and accepted only syntactically valid KEY=VALUE entries".into(),
        ],
        limitations,
    })
}

#[allow(clippy::too_many_arguments)]
fn recover_process_environment(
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
) -> MacosProcessEnvironment {
    let unavailable = |limitation: String, user_stack: Option<u64>| MacosProcessEnvironment {
        pid: process.pid,
        name: process.name.clone(),
        kernel_virtual_address: process.kernel_virtual_address,
        user_stack,
        environment_variables: Vec::new(),
        status: "unavailable",
        limitation: Some(limitation),
    };
    let read_kernel = |offset, length| {
        read_virtual_bytes(
            image,
            kernel_root,
            process.kernel_virtual_address + offset,
            length,
        )
    };
    let read_kernel_u64 = |offset| -> Result<u64> {
        Ok(u64::from_le_bytes(
            read_kernel(offset, 8)?
                .try_into()
                .expect("8-byte kernel read"),
        ))
    };
    let read_kernel_u32 = |offset| -> Result<u32> {
        Ok(u32::from_le_bytes(
            read_kernel(offset, 4)?
                .try_into()
                .expect("4-byte kernel read"),
        ))
    };
    let read_kernel_i32 = |offset| -> Result<i32> { Ok(read_kernel_u32(offset)? as i32) };
    let user_stack = match read_kernel_u64(stack_offset) {
        Ok(value) => value,
        Err(error) => return unavailable(format!("cannot read proc.user_stack: {error:#}"), None),
    };
    let argument_bytes = match read_kernel_u32(args_len_offset) {
        Ok(value) => value,
        Err(error) => {
            return unavailable(
                format!("cannot read proc.p_argslen: {error:#}"),
                Some(user_stack),
            );
        }
    };
    let argument_count = match read_kernel_i32(argc_offset) {
        Ok(value) => value,
        Err(error) => {
            return unavailable(
                format!("cannot read proc.p_argc: {error:#}"),
                Some(user_stack),
            );
        }
    };
    if argument_bytes == 0 {
        return MacosProcessEnvironment {
            pid: process.pid,
            name: process.name.clone(),
            kernel_virtual_address: process.kernel_virtual_address,
            user_stack: Some(user_stack),
            environment_variables: Vec::new(),
            status: "complete",
            limitation: None,
        };
    }
    if argument_bytes as usize > MAX_ARGUMENT_BYTES || !(0..1024).contains(&argument_count) {
        return unavailable(
            format!(
                "implausible process stack bounds: p_argslen={argument_bytes}, p_argc={argument_count}"
            ),
            Some(user_stack),
        );
    }
    let task = match read_kernel_u64(task_offset) {
        Ok(value) if value != 0 => value,
        Ok(_) => return unavailable("proc.task is null".into(), Some(user_stack)),
        Err(error) => {
            return unavailable(
                format!("cannot read proc.task: {error:#}"),
                Some(user_stack),
            );
        }
    };
    let task_map = match read_virtual_u64(image, kernel_root, task + vm_map_offset) {
        Ok(value) if value != 0 => value,
        Ok(_) => return unavailable("task.map is null".into(), Some(user_stack)),
        Err(error) => {
            return unavailable(format!("cannot read task.map: {error:#}"), Some(user_stack));
        }
    };
    let pmap = match read_virtual_u64(image, kernel_root, task_map + pmap_offset) {
        Ok(value) if value != 0 => value,
        Ok(_) => return unavailable("vm_map.pmap is null".into(), Some(user_stack)),
        Err(error) => {
            return unavailable(
                format!("cannot read vm_map.pmap: {error:#}"),
                Some(user_stack),
            );
        }
    };
    let map_kind = match read_virtual_u32(image, kernel_root, pmap + task_map_offset) {
        Ok(value) => value,
        Err(error) => {
            return unavailable(
                format!("cannot read pmap.pm_task_map: {error:#}"),
                Some(user_stack),
            );
        }
    };
    if map_kind != x64_map_value {
        return unavailable(
            format!("process page-table mode {map_kind} is not the validated 64-bit task map"),
            Some(user_stack),
        );
    }
    let process_root = match read_virtual_u64(image, kernel_root, pmap + cr3_offset) {
        Ok(value) if value != 0 => value & 0xffff_ffff_ffff_ffe0,
        Ok(_) => return unavailable("pmap.pm_cr3 is zero".into(), Some(user_stack)),
        Err(error) => {
            return unavailable(
                format!("cannot read pmap.pm_cr3: {error:#}"),
                Some(user_stack),
            );
        }
    };
    let Some(stack_start) = user_stack.checked_sub(u64::from(argument_bytes)) else {
        return unavailable(
            "proc.user_stack - proc.p_argslen underflows".into(),
            Some(user_stack),
        );
    };
    let stack_end = stack_start + u64::from(argument_bytes);
    let mut cursor = stack_start;
    for argument_index in 0..=argument_count {
        let Some(remaining) = stack_end
            .checked_sub(cursor)
            .and_then(|length| usize::try_from(length).ok())
            .filter(|length| *length > 0)
        else {
            return unavailable(
                "argument list extends past the recorded process stack".into(),
                Some(user_stack),
            );
        };
        let (argument, length) =
            match read_user_string(image, process_root, cursor, remaining.min(MAX_STRING_BYTES)) {
                Ok(value) => value,
                Err(error) => {
                    return unavailable(
                        format!(
                            "cannot skip process argument {}: {error:#}",
                            argument_index + 1
                        ),
                        Some(user_stack),
                    );
                }
            };
        let _ = argument;
        cursor = match cursor.checked_add(length as u64 + 1) {
            Some(value) => value,
            None => return unavailable("argument pointer overflows".into(), Some(user_stack)),
        };
        if argument_index == 0 {
            while cursor < stack_end {
                match read_user_byte(image, process_root, cursor) {
                    Ok(0) => cursor += 1,
                    Ok(_) => break,
                    Err(error) => {
                        return unavailable(
                            format!("cannot align first argument: {error:#}"),
                            Some(user_stack),
                        );
                    }
                }
            }
        }
    }
    if cursor >= stack_end {
        return MacosProcessEnvironment {
            pid: process.pid,
            name: process.name.clone(),
            kernel_virtual_address: process.kernel_virtual_address,
            user_stack: Some(user_stack),
            environment_variables: Vec::new(),
            status: "complete",
            limitation: None,
        };
    }
    let remaining = match usize::try_from(stack_end - cursor) {
        Ok(value) if value <= MAX_ARGUMENT_BYTES => value,
        _ => {
            return unavailable(
                "remaining environment range exceeds the safety bound".into(),
                Some(user_stack),
            );
        }
    };
    let bytes = match read_virtual_bytes(image, process_root, cursor, remaining) {
        Ok(bytes) => bytes,
        Err(error) => {
            return unavailable(
                format!("cannot read initial environment stack: {error:#}"),
                Some(user_stack),
            );
        }
    };
    let mut variables = Vec::new();
    let mut entry_offset = 0usize;
    for entry in bytes.split(|byte| *byte == 0) {
        let entry_address = cursor + entry_offset as u64;
        entry_offset += entry.len() + 1;
        if entry.is_empty() {
            continue;
        }
        let Some(equal) = entry.iter().position(|byte| *byte == b'=') else {
            continue;
        };
        let key = &entry[..equal];
        if !valid_environment_key(key) {
            continue;
        }
        variables.push(MacosEnvironmentVariable {
            name: String::from_utf8_lossy(key).into_owned(),
            value: String::from_utf8_lossy(&entry[equal + 1..]).into_owned(),
            user_virtual_address: entry_address,
        });
        if variables.len() >= MAX_VARIABLES_PER_PROCESS {
            return MacosProcessEnvironment {
                pid: process.pid,
                name: process.name.clone(),
                kernel_virtual_address: process.kernel_virtual_address,
                user_stack: Some(user_stack),
                environment_variables: variables,
                status: "incomplete",
                limitation: Some(format!(
                    "environment scan reached the {MAX_VARIABLES_PER_PROCESS}-variable bound"
                )),
            };
        }
    }
    MacosProcessEnvironment {
        pid: process.pid,
        name: process.name.clone(),
        kernel_virtual_address: process.kernel_virtual_address,
        user_stack: Some(user_stack),
        environment_variables: variables,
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
    if max_length == MAX_STRING_BYTES {
        Ok((String::from_utf8_lossy(&bytes).into_owned(), bytes.len()))
    } else {
        anyhow::bail!("NUL terminator is absent before the end of the process stack")
    }
}

fn read_user_byte(image: &MemoryImage, root: u64, address: u64) -> Result<u8> {
    let physical = crate::macos_processes::translate_x64(image, root, address)?;
    Ok(image.read_page_frame_range(physical, 1)?[0])
}

fn valid_environment_key(key: &[u8]) -> bool {
    let Some(first) = key.first() else {
        return false;
    };
    (first.is_ascii_alphabetic() || *first == b'_')
        && key[1..]
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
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

fn blocked_result(
    status: &'static str,
    kernel_banner: Option<String>,
    limit: usize,
    limitations: Vec<String>,
) -> MacosProcessEnvironmentResult {
    MacosProcessEnvironmentResult {
        extractor: "macos_process_environment",
        status,
        source: "initial_process_stack",
        kernel_banner,
        symbol_source: None,
        processes: Vec::new(),
        process_count: 0,
        environment_variable_count: 0,
        unavailable_count: 0,
        result_limit: limit,
        truncated: false,
        completed_checks: Vec::new(),
        limitations,
    }
}
