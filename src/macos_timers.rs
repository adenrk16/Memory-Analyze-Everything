use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_processes::{
    load_isf, read_virtual_bytes, read_virtual_u32, read_virtual_u64, scan_macos_processes,
};

const MAX_CPUS: usize = 256;
const MAX_TIMERS_PER_CPU: usize = 16_384;
const MAX_TOTAL_TIMERS: usize = 65_536;
const MAX_STRUCTURE_SIZE: usize = 64 * 1024;
const KERNEL_BASE: u64 = 0xffff_ff80_0000_0000;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct MacosTimer {
    pub cpu_index: usize,
    pub cpu_number: i32,
    pub timer_address: u64,
    pub handler_address: u64,
    pub handler_symbol: Option<String>,
    pub param0: u64,
    pub param1: u64,
    pub deadline: u64,
    pub entry_time: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosTimersResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub kaslr_slide: Option<u64>,
    pub kernel_page_table_root: Option<u64>,
    pub symbol_source: Option<String>,
    pub cpu_count: usize,
    pub timers: Vec<MacosTimer>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Enumerate XNU real-time-clock timer queues across the active CPU pointers.
pub fn scan_macos_timers(
    image: &MemoryImage,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosTimersResult> {
    let max_results = max_results.clamp(1, MAX_TOTAL_TIMERS);
    let process_scan = scan_macos_processes(image, 100_000, symbols_path)?;
    let (Some(symbol_source), Some(kernel_root), Some(slide)) = (
        process_scan.symbol_source.as_deref(),
        process_scan.kernel_page_table_root,
        process_scan.kaslr_slide,
    ) else {
        return Ok(blocked_result(
            process_scan.kernel_banner,
            process_scan.kaslr_slide,
            process_scan.kernel_page_table_root,
            process_scan.symbol_source,
            max_results,
            process_scan.limitations.join("; "),
        ));
    };
    let isf = load_isf(Path::new(symbol_source))?;
    let pointer_size = isf
        .pointer("/base_types/pointer/size")
        .and_then(Value::as_u64)
        .context("ISF does not define the macOS pointer width")?;
    if pointer_size != 8 {
        bail!("macOS timer extraction currently requires 64-bit pointers");
    }

    let real_ncpus_symbol = symbol_address(&isf, "real_ncpus", slide)?;
    let cpu_count = read_virtual_u32(image, kernel_root, real_ncpus_symbol)? as usize;
    if cpu_count == 0 || cpu_count > MAX_CPUS {
        return Ok(blocked_with_context(
            process_scan.kernel_banner,
            Some(slide),
            Some(kernel_root),
            Some(symbol_source.to_string()),
            max_results,
            format!("real_ncpus value {cpu_count} is outside the supported 1..={MAX_CPUS} range"),
        ));
    }
    let cpu_pointer_symbol = isf
        .pointer("/symbols/cpu_data_ptr")
        .context("matched ISF has no cpu_data_ptr symbol")?;
    let cpu_pointer_count = cpu_pointer_symbol
        .pointer("/type/count")
        .and_then(Value::as_u64)
        .and_then(|count| usize::try_from(count).ok())
        .filter(|count| (1..=MAX_CPUS).contains(count))
        .context("ISF cpu_data_ptr symbol is not a bounded CPU pointer array")?;
    if cpu_count > cpu_pointer_count {
        return Ok(blocked_with_context(
            process_scan.kernel_banner,
            Some(slide),
            Some(kernel_root),
            Some(symbol_source.to_string()),
            max_results,
            format!(
                "real_ncpus {cpu_count} exceeds the ISF cpu_data_ptr array capacity {cpu_pointer_count}"
            ),
        ));
    }
    let cpu_pointer_array = symbol_address(&isf, "cpu_data_ptr", slide)?;

    let cpu_type = type_info(&isf, "cpu_data")?;
    let cpu_size = structure_size(cpu_type, "cpu_data")?;
    let cpu_number_offset = field_offset(cpu_type, "cpu_number")?;
    let rtclock_offset = field_offset(cpu_type, "rtclock_timer")?;
    let rtclock_type = field_type(cpu_type, "rtclock_timer")?
        .get("name")
        .and_then(Value::as_str)
        .context("ISF cpu_data.rtclock_timer has no structure type")?;
    let rtclock_info = type_info(&isf, rtclock_type)?;
    let rtclock_size = structure_size(rtclock_info, rtclock_type)?;
    let queue_offset = field_offset(rtclock_info, "queue")?;
    let queue_type = field_type(rtclock_info, "queue")?
        .get("name")
        .and_then(Value::as_str)
        .context("ISF rtclock_timer.queue has no structure type")?;
    let queue_info = type_info(&isf, queue_type)?;
    let queue_size = structure_size(queue_info, queue_type)?;
    let head_offset = field_offset(queue_info, "head")?;
    let head_type = field_type(queue_info, "head")?
        .get("name")
        .and_then(Value::as_str)
        .context("ISF mpqueue_head.head has no structure type")?;
    let queue_entry_info = type_info(&isf, head_type)?;
    let queue_entry_size = structure_size(queue_entry_info, head_type)?;
    let next_offset = field_offset(queue_entry_info, "next")?;
    let prev_offset = field_offset(queue_entry_info, "prev")?;
    let timer_call_type = type_info(&isf, "timer_call")?;
    let timer_call_size = structure_size(timer_call_type, "timer_call")?;
    let call_entry_offset = field_offset(timer_call_type, "call_entry")?;
    let call_entry_type = field_type(timer_call_type, "call_entry")?
        .get("name")
        .and_then(Value::as_str)
        .context("ISF timer_call.call_entry has no structure type")?;
    let call_entry_info = type_info(&isf, call_entry_type)?;
    let call_entry_size = structure_size(call_entry_info, call_entry_type)?;
    let call_link_offset = field_offset(call_entry_info, "q_link")?;
    let func_offset = field_offset(call_entry_info, "func")?;
    let param0_offset = field_offset(call_entry_info, "param0")?;
    let param1_offset = field_offset(call_entry_info, "param1")?;
    let deadline_offset = field_offset(call_entry_info, "deadline")?;
    let entry_time_offset = field_offset(call_entry_info, "entry_time")?;
    for (offset, size, limit, field) in [
        (cpu_number_offset, 4usize, cpu_size, "cpu_data.cpu_number"),
        (
            rtclock_offset,
            rtclock_size,
            cpu_size,
            "cpu_data.rtclock_timer",
        ),
        (
            queue_offset,
            queue_size,
            rtclock_size,
            "rtclock_timer.queue",
        ),
        (
            head_offset,
            queue_entry_size,
            queue_size,
            "mpqueue_head.head",
        ),
        (next_offset, 8, queue_entry_size, "queue_entry.next"),
        (prev_offset, 8, queue_entry_size, "queue_entry.prev"),
        (
            call_entry_offset,
            call_entry_size,
            timer_call_size,
            "timer_call.call_entry",
        ),
        (call_link_offset, 8, call_entry_size, "call_entry.q_link"),
        (func_offset, 8, call_entry_size, "call_entry.func"),
        (param0_offset, 8, call_entry_size, "call_entry.param0"),
        (param1_offset, 8, call_entry_size, "call_entry.param1"),
        (deadline_offset, 8, call_entry_size, "call_entry.deadline"),
        (
            entry_time_offset,
            8,
            call_entry_size,
            "call_entry.entry_time",
        ),
    ] {
        if offset.checked_add(size).is_none_or(|end| end > limit) {
            bail!("ISF field {field} exceeds its containing structure");
        }
    }

    let symbols = exact_symbol_names(&isf, slide);
    let mut timers = Vec::new();
    let mut diagnostics = Vec::new();
    let mut truncated = process_scan.status != "complete";
    for cpu_index in 0..cpu_count {
        let cpu_pointer_address = cpu_pointer_array
            .checked_add((cpu_index as u64) * 8)
            .context("cpu_data_ptr slot address overflows")?;
        let cpu_address = read_virtual_u64(image, kernel_root, cpu_pointer_address)?;
        if !is_kernel_pointer(cpu_address) {
            diagnostics.push(format!(
                "cpu_data_ptr[{cpu_index}] is invalid: 0x{cpu_address:x}"
            ));
            continue;
        }
        let cpu_number_address = cpu_address
            .checked_add(cpu_number_offset as u64)
            .context("cpu_data.cpu_number address overflows")?;
        let cpu_number = read_virtual_u32(image, kernel_root, cpu_number_address)? as i32;
        let head_address = cpu_address
            .checked_add(rtclock_offset as u64)
            .and_then(|address| address.checked_add(queue_offset as u64))
            .and_then(|address| address.checked_add(head_offset as u64))
            .context("per-CPU timer queue head address overflows")?;
        let head_bytes =
            match read_virtual_bytes(image, kernel_root, head_address, queue_entry_size) {
                Ok(bytes) => bytes,
                Err(error) => {
                    diagnostics.push(format!(
                        "CPU {cpu_number} timer head is unreadable: {error:#}"
                    ));
                    continue;
                }
            };
        let mut current = read_u64(&head_bytes, next_offset)?;
        let head_previous = read_u64(&head_bytes, prev_offset)?;
        let mut expected_previous = head_address;
        let mut visited = HashSet::new();
        while current != head_address {
            if visited.len() >= MAX_TIMERS_PER_CPU {
                diagnostics.push(format!(
                    "CPU {cpu_number} timer queue exceeded the {MAX_TIMERS_PER_CPU}-entry safety bound"
                ));
                truncated = true;
                break;
            }
            if !is_kernel_pointer(current) || current % 8 != 0 {
                diagnostics.push(format!(
                    "CPU {cpu_number} timer queue contains invalid link 0x{current:x}"
                ));
                break;
            }
            if !visited.insert(current) {
                diagnostics.push(format!(
                    "CPU {cpu_number} timer queue cycle repeated 0x{current:x}"
                ));
                break;
            }
            let link = match read_virtual_bytes(image, kernel_root, current, queue_entry_size) {
                Ok(bytes) => bytes,
                Err(error) => {
                    diagnostics.push(format!(
                        "CPU {cpu_number} timer link 0x{current:x} is unreadable: {error:#}"
                    ));
                    break;
                }
            };
            let previous = read_u64(&link, prev_offset)?;
            let next = read_u64(&link, next_offset)?;
            if previous != expected_previous {
                diagnostics.push(format!(
                    "CPU {cpu_number} timer queue previous-link mismatch at 0x{current:x}"
                ));
                break;
            }
            if next != head_address && (!is_kernel_pointer(next) || next % 8 != 0) {
                diagnostics.push(format!(
                    "CPU {cpu_number} timer queue has invalid next link 0x{next:x}"
                ));
                break;
            }
            let Some(call_entry_address) = current.checked_sub(call_link_offset as u64) else {
                diagnostics.push(format!(
                    "CPU {cpu_number} call_entry address underflows from link 0x{current:x}"
                ));
                break;
            };
            let Some(timer_address) = call_entry_address.checked_sub(call_entry_offset as u64)
            else {
                diagnostics.push(format!(
                    "CPU {cpu_number} timer_call address underflows from 0x{call_entry_address:x}"
                ));
                break;
            };
            let call_entry = match read_virtual_bytes(
                image,
                kernel_root,
                call_entry_address,
                call_entry_size,
            ) {
                Ok(bytes) => bytes,
                Err(error) => {
                    diagnostics.push(format!(
                        "CPU {cpu_number} call_entry at 0x{call_entry_address:x} is unreadable: {error:#}"
                    ));
                    expected_previous = current;
                    current = next;
                    continue;
                }
            };
            let handler = read_u64(&call_entry, func_offset)?;
            if handler != 0 {
                if timers.len() >= max_results {
                    truncated = true;
                    break;
                }
                timers.push(MacosTimer {
                    cpu_index,
                    cpu_number,
                    timer_address,
                    handler_address: handler,
                    handler_symbol: symbols.get(&handler).cloned(),
                    param0: read_u64(&call_entry, param0_offset)?,
                    param1: read_u64(&call_entry, param1_offset)?,
                    deadline: read_u64(&call_entry, deadline_offset)?,
                    entry_time: read_u64(&call_entry, entry_time_offset)?,
                });
            }
            expected_previous = current;
            current = next;
        }
        if current == head_address && head_previous != expected_previous {
            diagnostics.push(format!(
                "CPU {cpu_number} timer queue tail does not match its head"
            ));
        }
        if truncated && timers.len() >= max_results {
            break;
        }
    }
    let status = if truncated || !diagnostics.is_empty() {
        "incomplete"
    } else if timers.is_empty() {
        "not_found"
    } else {
        "found"
    };
    Ok(MacosTimersResult {
        extractor: "macos_timers",
        status,
        kernel_banner: process_scan.kernel_banner,
        kaslr_slide: Some(slide),
        kernel_page_table_root: Some(kernel_root),
        symbol_source: Some(symbol_source.to_string()),
        cpu_count,
        timers,
        result_limit: max_results,
        truncated,
        diagnostics,
        limitations: vec![
            "Walks each active CPU's profile-described rtclock_timer queue and decodes call_entry callback, parameters, deadline, and entry time; exact kernel ISF symbol matches are named.",
            "Requires exact-banner macOS symbols and captured x86_64 kernel page tables. The initial profile path covers Mavericks 10.9.3 x64; additional releases and image comparison remain pending.",
            "Kext callback attribution is not included. Timers outside the active per-CPU real-time-clock queues are not found, and a non-null callback is not by itself evidence of a hook.",
        ],
    })
}

fn exact_symbol_names(isf: &Value, slide: u64) -> HashMap<u64, String> {
    isf.get("symbols")
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(|symbols| symbols.iter())
        .filter_map(|(name, symbol)| {
            symbol
                .get("address")
                .and_then(Value::as_u64)
                .and_then(|address| address.checked_add(slide))
                .map(|address| (address, name.clone()))
        })
        .collect()
}

fn symbol_address(isf: &Value, name: &str, slide: u64) -> Result<u64> {
    isf.pointer(&format!("/symbols/{name}/address"))
        .and_then(Value::as_u64)
        .and_then(|address| address.checked_add(slide))
        .with_context(|| format!("ISF symbol {name} is missing or overflows after KASLR slide"))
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
        .context("macOS timer pointer field is truncated")?;
    Ok(u64::from_le_bytes(value.try_into().expect("8-byte slice")))
}

fn is_kernel_pointer(address: u64) -> bool {
    address >= KERNEL_BASE || address >= 0x0000_00ff_8000_0000
}

fn blocked_result(
    banner: Option<String>,
    slide: Option<u64>,
    kernel_root: Option<u64>,
    symbol_source: Option<String>,
    max_results: usize,
    diagnostic: String,
) -> MacosTimersResult {
    blocked_with_context(
        banner,
        slide,
        kernel_root,
        symbol_source,
        max_results,
        diagnostic,
    )
}

fn blocked_with_context(
    banner: Option<String>,
    slide: Option<u64>,
    kernel_root: Option<u64>,
    symbol_source: Option<String>,
    max_results: usize,
    diagnostic: String,
) -> MacosTimersResult {
    MacosTimersResult {
        extractor: "macos_timers",
        status: "blocked",
        kernel_banner: banner,
        kaslr_slide: slide,
        kernel_page_table_root: kernel_root,
        symbol_source,
        cpu_count: 0,
        timers: Vec::new(),
        result_limit: max_results,
        truncated: false,
        diagnostics: vec![diagnostic],
        limitations: vec![
            "Requires exact-banner macOS symbols and captured x86_64 kernel page tables.",
            "The initial profile path covers Mavericks 10.9.3 x64; additional releases and image comparison remain pending.",
        ],
    }
}
