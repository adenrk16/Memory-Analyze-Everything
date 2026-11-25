use anyhow::Result;
use serde::Serialize;
use std::collections::HashSet;
use std::path::Path;

use crate::image::MemoryImage;
use crate::windows_kernel_modules::{WindowsKernelModuleResult, scan_windows_kernel_modules};
use crate::windows_kpcrs::WindowsKpcrsResult;
use crate::windows_processes::{WindowsProcessResult, scan_windows_processes};
use crate::windows_symbols::{read_windows_pdb_function_names, read_windows_pdb_type_layouts};
use crate::x86_paging::read_virtual_range_windows_x86_64;

const MAX_CPUS: usize = 256;
const MAX_TIMER_TABLE_ENTRIES: usize = 4096;
const MAX_LIST_ENTRIES: usize = 65_536;
const MAX_TIMERS: usize = 250_000;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsTimer {
    pub processor_index: usize,
    pub timer_address: u64,
    pub timer_list_entry_address: u64,
    pub due_time_raw: u64,
    pub due_time_signed: i64,
    pub period_ms: u32,
    pub signaled_state: i32,
    pub dpc_address: Option<u64>,
    pub deferred_routine: Option<u64>,
    pub module: Option<String>,
    pub symbol: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsTimersResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub symbol_source: Option<String>,
    pub kernel_base: Option<u64>,
    pub reported_processor_count: Option<usize>,
    pub timer_table_entries_per_cpu: usize,
    pub module_list_status: Option<&'static str>,
    pub timers: Vec<WindowsTimer>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

/// Walk the AMD64 per-processor timer tables using PDB-described structure layouts.
pub fn scan_windows_timers(image: &MemoryImage, max_results: usize) -> Result<WindowsTimersResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    let kpcrs = crate::windows_kpcrs::extract_windows_kpcrs(image, &processes, MAX_CPUS)?;
    let modules = scan_windows_kernel_modules(image, 100_000)?;
    extract_windows_timers(image, &processes, &kpcrs, &modules, max_results)
}

pub fn extract_windows_timers(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    kpcrs: &WindowsKpcrsResult,
    modules: &WindowsKernelModuleResult,
    max_results: usize,
) -> Result<WindowsTimersResult> {
    let max_results = max_results.clamp(1, MAX_TIMERS);
    let Some(pdb_path) = processes.symbol_source.as_deref() else {
        return Ok(blocked(
            max_results,
            None,
            "timer enumeration requires an identity-matched AMD64 kernel PDB",
        ));
    };
    if kpcrs.status == "blocked" || kpcrs.processors.is_empty() {
        return Ok(blocked(
            max_results,
            Some(pdb_path.to_string()),
            "timer enumeration requires validated KPCR and PRCB addresses",
        ));
    }
    let Some(system) = processes
        .processes
        .iter()
        .find(|process| process.pid == 4 && process.directory_table_base != 0)
    else {
        return Ok(blocked(
            max_results,
            Some(pdb_path.to_string()),
            "PID 4 System has no usable page-table root",
        ));
    };
    let types = read_windows_pdb_type_layouts(
        Path::new(pdb_path),
        &[
            "_KPCR",
            "_KPRCB",
            "_KTIMER_TABLE",
            "_KTIMER_TABLE_ENTRY",
            "_KTIMER",
            "_KDPC",
            "_DISPATCHER_HEADER",
        ],
    )?;
    let get = |type_name: &str, member: &str| {
        types
            .get(type_name)
            .and_then(|layout| layout.members.get(member))
            .copied()
    };
    let required = [
        ("_KPRCB", "TimerTable"),
        ("_KTIMER_TABLE", "TimerEntries"),
        ("_KTIMER_TABLE_ENTRY", "Entry"),
        ("_KTIMER", "TimerListEntry"),
        ("_KTIMER", "DueTime"),
        ("_KTIMER", "Period"),
        ("_KTIMER", "Dpc"),
        ("_KTIMER", "Header"),
        ("_KDPC", "DeferredRoutine"),
        ("_DISPATCHER_HEADER", "SignalState"),
    ];
    if let Some((type_name, member)) = required
        .iter()
        .find(|(type_name, member)| get(type_name, member).is_none())
    {
        return Ok(blocked(
            max_results,
            Some(pdb_path.to_string()),
            &format!("the matched PDB lacks required {type_name}.{member} timer fields"),
        ));
    }
    let (Some(timer_table), Some(table_entry), Some(timer_type), Some(dpc_type), Some(header_type)) = (
        types.get("_KTIMER_TABLE"),
        types.get("_KTIMER_TABLE_ENTRY"),
        types.get("_KTIMER"),
        types.get("_KDPC"),
        types.get("_DISPATCHER_HEADER"),
    ) else {
        return Ok(blocked(
            max_results,
            Some(pdb_path.to_string()),
            "the matched PDB does not describe all timer table, timer, DPC, and dispatcher types",
        ));
    };
    let Some(entries_offset) =
        usize::try_from(get("_KTIMER_TABLE", "TimerEntries").unwrap_or(0)).ok()
    else {
        return Ok(blocked(
            max_results,
            Some(pdb_path.to_string()),
            "TimerEntries offset exceeds host bounds",
        ));
    };
    let Some(entry_size) = usize::try_from(table_entry.size)
        .ok()
        .filter(|size| *size >= 16 && *size <= 0x1000)
    else {
        return Ok(blocked(
            max_results,
            Some(pdb_path.to_string()),
            "_KTIMER_TABLE_ENTRY size is outside validated bounds",
        ));
    };
    let Some(table_size) = usize::try_from(timer_table.size).ok() else {
        return Ok(blocked(
            max_results,
            Some(pdb_path.to_string()),
            "_KTIMER_TABLE size exceeds host bounds",
        ));
    };
    let Some(entry_array_bytes) = table_size.checked_sub(entries_offset) else {
        return Ok(blocked(
            max_results,
            Some(pdb_path.to_string()),
            "TimerEntries falls outside _KTIMER_TABLE",
        ));
    };
    if !entry_array_bytes.is_multiple_of(entry_size) {
        return Ok(blocked(
            max_results,
            Some(pdb_path.to_string()),
            "_KTIMER_TABLE size is not divisible by its entry size",
        ));
    }
    let entries_per_cpu = entry_array_bytes / entry_size;
    if entries_per_cpu == 0 || entries_per_cpu > MAX_TIMER_TABLE_ENTRIES {
        return Ok(blocked(
            max_results,
            Some(pdb_path.to_string()),
            "TimerEntries count is outside the 1..=4096 bound",
        ));
    }
    let Some(entry_link_offset) =
        usize::try_from(get("_KTIMER_TABLE_ENTRY", "Entry").unwrap_or(0)).ok()
    else {
        return Ok(blocked(
            max_results,
            Some(pdb_path.to_string()),
            "timer list-head offset exceeds host bounds",
        ));
    };
    if entry_link_offset
        .checked_add(16)
        .is_none_or(|end| end > entry_size)
    {
        return Ok(blocked(
            max_results,
            Some(pdb_path.to_string()),
            "timer list head falls outside _KTIMER_TABLE_ENTRY",
        ));
    }
    let timer_list_offset = get("_KTIMER", "TimerListEntry").unwrap_or(0);
    let due_time_offset = get("_KTIMER", "DueTime").unwrap_or(0);
    let period_offset = get("_KTIMER", "Period").unwrap_or(0);
    let dpc_offset = get("_KTIMER", "Dpc").unwrap_or(0);
    let header_offset = get("_KTIMER", "Header").unwrap_or(0);
    let deferred_routine_offset = get("_KDPC", "DeferredRoutine").unwrap_or(0);
    let signal_state_offset = get("_DISPATCHER_HEADER", "SignalState").unwrap_or(0);
    let timer_size = usize::try_from(timer_type.size).unwrap_or(usize::MAX);
    let dpc_size = usize::try_from(dpc_type.size).unwrap_or(usize::MAX);
    let header_size = usize::try_from(header_type.size).unwrap_or(usize::MAX);
    if timer_size > 0x1000
        || dpc_size > 0x1000
        || !field_fits(due_time_offset, 8, timer_size as u64)
        || !field_fits(period_offset, 4, timer_size as u64)
        || !field_fits(dpc_offset, 8, timer_size as u64)
        || !field_fits(header_offset, header_size as u64, timer_size as u64)
        || !field_fits(signal_state_offset, 4, header_size as u64)
        || !field_fits(deferred_routine_offset, 8, dpc_size as u64)
    {
        return Ok(blocked(
            max_results,
            Some(pdb_path.to_string()),
            "timer-related PDB field offsets exceed their structures",
        ));
    }
    let Some(prcb_timer_table_offset) = get("_KPRCB", "TimerTable") else {
        unreachable!("required field checked")
    };
    let Some(kernel_base) = kpcrs.kernel_base else {
        return Ok(blocked(
            max_results,
            Some(pdb_path.to_string()),
            "KPCR scan did not validate a kernel base",
        ));
    };
    let mut timers = Vec::new();
    let mut diagnostics = Vec::new();
    let mut visited_timers = HashSet::new();
    let mut truncated = kpcrs.truncated || modules.truncated;
    for processor in &kpcrs.processors {
        let timer_table_address = match processor.prcb_address.checked_add(prcb_timer_table_offset)
        {
            Some(address) if is_kernel_pointer(address) => address,
            _ => {
                diagnostics.push(format!(
                    "CPU {} TimerTable address is invalid",
                    processor.processor_index
                ));
                continue;
            }
        };
        for entry_index in 0..entries_per_cpu {
            if timers.len() >= max_results {
                truncated = true;
                break;
            }
            let Some(head_address) = timer_table_address
                .checked_add(entries_offset as u64)
                .and_then(|address| {
                    address.checked_add((entry_index * entry_size + entry_link_offset) as u64)
                })
            else {
                diagnostics.push(format!(
                    "CPU {} timer bucket {entry_index} address overflowed",
                    processor.processor_index
                ));
                break;
            };
            let head_bytes = match read_virtual_range_windows_x86_64(
                image,
                system.directory_table_base,
                head_address,
                16,
            ) {
                Ok(bytes) => bytes,
                Err(_) => {
                    diagnostics.push(format!(
                        "CPU {} timer bucket {entry_index} head is unreadable",
                        processor.processor_index
                    ));
                    continue;
                }
            };
            let Some(first) = read_u64(&head_bytes, 0) else {
                continue;
            };
            let Some(last) = read_u64(&head_bytes, 8) else {
                continue;
            };
            if first == head_address && last == head_address {
                continue;
            }
            if !is_kernel_pointer(first) || !is_kernel_pointer(last) {
                diagnostics.push(format!(
                    "CPU {} timer bucket {entry_index} has invalid list links",
                    processor.processor_index
                ));
                continue;
            }
            let mut current = first;
            let mut previous = head_address;
            let mut visited_entries = HashSet::new();
            let mut bucket_complete = false;
            for _ in 0..MAX_LIST_ENTRIES {
                if current == head_address {
                    bucket_complete = previous == last;
                    if !bucket_complete {
                        diagnostics.push(format!(
                            "CPU {} timer bucket {entry_index} tail does not match the head",
                            processor.processor_index
                        ));
                    }
                    break;
                }
                if !is_kernel_pointer(current) || !visited_entries.insert(current) {
                    diagnostics.push(format!(
                        "CPU {} timer bucket {entry_index} contains an invalid or cyclic link",
                        processor.processor_index
                    ));
                    break;
                }
                let links = match read_virtual_range_windows_x86_64(
                    image,
                    system.directory_table_base,
                    current,
                    16,
                ) {
                    Ok(bytes) => bytes,
                    Err(_) => {
                        diagnostics.push(format!(
                            "CPU {} timer bucket {entry_index} link 0x{current:x} is unreadable",
                            processor.processor_index
                        ));
                        break;
                    }
                };
                let Some(next) = read_u64(&links, 0) else {
                    break;
                };
                let Some(back) = read_u64(&links, 8) else {
                    break;
                };
                if back != previous || !is_kernel_pointer(next) {
                    diagnostics.push(format!("CPU {} timer bucket {entry_index} list reciprocity failed at 0x{current:x}", processor.processor_index));
                    break;
                }
                let next_links = match read_virtual_range_windows_x86_64(
                    image,
                    system.directory_table_base,
                    next,
                    16,
                ) {
                    Ok(bytes) => bytes,
                    Err(_) => {
                        diagnostics.push(format!(
                            "CPU {} timer bucket {entry_index} next link 0x{next:x} is unreadable",
                            processor.processor_index
                        ));
                        break;
                    }
                };
                if read_u64(&next_links, 8) != Some(current) {
                    diagnostics.push(format!("CPU {} timer bucket {entry_index} next-link reciprocity failed at 0x{current:x}", processor.processor_index));
                    break;
                }
                let Some(timer_address) = current.checked_sub(timer_list_offset) else {
                    diagnostics.push(format!(
                        "CPU {} timer address underflowed",
                        processor.processor_index
                    ));
                    break;
                };
                if !is_kernel_pointer(timer_address) {
                    diagnostics.push(format!(
                        "CPU {} timer address is not canonical",
                        processor.processor_index
                    ));
                    break;
                }
                if visited_timers.insert(timer_address) {
                    if let Some(timer) = read_timer(
                        image,
                        system.directory_table_base,
                        processor.processor_index,
                        timer_address,
                        current,
                        timer_size,
                        due_time_offset,
                        period_offset,
                        dpc_offset,
                        header_offset,
                        signal_state_offset,
                        deferred_routine_offset,
                        dpc_size,
                        &modules.modules,
                    ) {
                        timers.push(timer);
                    } else {
                        diagnostics.push(format!(
                            "timer object 0x{timer_address:x} is unreadable or malformed"
                        ));
                    }
                }
                previous = current;
                current = next;
                if timers.len() >= max_results {
                    truncated = true;
                    break;
                }
            }
            if !bucket_complete && current == head_address {
                diagnostics.push(format!(
                    "CPU {} timer bucket {entry_index} traversal is incomplete",
                    processor.processor_index
                ));
            }
            if !bucket_complete && visited_entries.len() >= MAX_LIST_ENTRIES {
                diagnostics.push(format!(
                    "CPU {} timer bucket {entry_index} reached its list bound",
                    processor.processor_index
                ));
                truncated = true;
            }
        }
        if timers.len() >= max_results {
            break;
        }
    }
    if let Some(pdb_path) = processes.symbol_source.as_deref() {
        let kernel_module = modules.modules.iter().find(|module| {
            module
                .base_name
                .as_deref()
                .is_some_and(|name| name.eq_ignore_ascii_case("ntoskrnl.exe"))
        });
        if let Some(kernel_module) = kernel_module {
            let requested = timers
                .iter()
                .filter_map(|timer| {
                    (timer.module.as_deref() == kernel_module.base_name.as_deref())
                        .then(|| timer.deferred_routine?.checked_sub(kernel_module.dll_base))
                        .flatten()
                        .and_then(|rva| u32::try_from(rva).ok())
                })
                .collect::<Vec<_>>();
            let (names, symbol_truncated) =
                read_windows_pdb_function_names(Path::new(pdb_path), &requested)?;
            for timer in &mut timers {
                if timer.module.as_deref() == kernel_module.base_name.as_deref()
                    && let Some(rva) = timer
                        .deferred_routine
                        .and_then(|address| address.checked_sub(kernel_module.dll_base))
                        .and_then(|rva| u32::try_from(rva).ok())
                {
                    timer.symbol = names.get(&rva).cloned();
                }
            }
            if symbol_truncated {
                diagnostics.push("kernel PDB function lookup reached its symbol bound".into());
                truncated = true;
            }
        }
    }
    Ok(WindowsTimersResult {
        extractor: "windows_timers",
        status: if truncated || !diagnostics.is_empty() || kpcrs.status == "incomplete" || modules.list_status != "complete" {
            "incomplete"
        } else if timers.is_empty() {
            "not_found_after_completed_checks"
        } else {
            "found"
        },
        symbol_source: Some(pdb_path.to_string()),
        kernel_base: Some(kernel_base),
        reported_processor_count: kpcrs.reported_processor_count,
        timer_table_entries_per_cpu: entries_per_cpu,
        module_list_status: Some(modules.list_status),
        timers,
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks: vec![
            "used image-matched AMD64 PDB layouts and validated PID 4 page tables".into(),
            "enumerated per-CPU TimerTable buckets and validated reciprocal timer-list links".into(),
            "decoded timer due time, period, signaled state, and DPC deferred routine".into(),
        ],
        limitations: vec![
            "Currently supports AMD64 timer tables described by a matching PDB; x86 layouts and image comparison are pending.".into(),
            "Timer due times are reported as raw signed and unsigned kernel time values; no wall-clock conversion is applied.".into(),
            "Only timers linked from a recovered per-CPU timer table are found; timers outside these lists are not covered.".into(),
        ],
    })
}

#[allow(clippy::too_many_arguments)]
fn read_timer(
    image: &MemoryImage,
    dtb: u64,
    processor_index: usize,
    timer_address: u64,
    list_entry_address: u64,
    timer_size: usize,
    due_time_offset: u64,
    period_offset: u64,
    dpc_offset: u64,
    header_offset: u64,
    signal_state_offset: u64,
    deferred_routine_offset: u64,
    dpc_size: usize,
    modules: &[crate::windows_kernel_modules::WindowsKernelModule],
) -> Option<WindowsTimer> {
    let timer = read_virtual_range_windows_x86_64(image, dtb, timer_address, timer_size).ok()?;
    let due_time_raw = read_u64(&timer, usize::try_from(due_time_offset).ok()?)?;
    let period_ms = read_u32(&timer, usize::try_from(period_offset).ok()?)?;
    let dpc_address = read_u64(&timer, usize::try_from(dpc_offset).ok()?)?;
    let signal_address = timer_address
        .checked_add(header_offset)?
        .checked_add(signal_state_offset)?;
    let signal_bytes = read_virtual_range_windows_x86_64(image, dtb, signal_address, 4).ok()?;
    let signaled_state = i32::from_le_bytes(signal_bytes[..4].try_into().ok()?);
    let (dpc_address, deferred_routine) = if is_kernel_pointer(dpc_address) {
        let dpc_bytes =
            read_virtual_range_windows_x86_64(image, dtb, dpc_address, dpc_size).ok()?;
        let routine = read_u64(&dpc_bytes, usize::try_from(deferred_routine_offset).ok()?)
            .filter(|address| is_kernel_pointer(*address));
        (Some(dpc_address), routine)
    } else {
        (None, None)
    };
    let deferred_routine = deferred_routine?;
    let module = {
        let routine = deferred_routine;
        modules.iter().find_map(|module| {
            let end = module
                .dll_base
                .checked_add(u64::from(module.size_of_image))?;
            (routine >= module.dll_base && routine < end)
                .then(|| module.base_name.clone())
                .flatten()
        })
    };
    Some(WindowsTimer {
        processor_index,
        timer_address,
        timer_list_entry_address: list_entry_address,
        due_time_raw,
        due_time_signed: due_time_raw as i64,
        period_ms,
        signaled_state,
        dpc_address,
        deferred_routine: Some(deferred_routine),
        module,
        symbol: None,
    })
}

fn field_fits(offset: u64, width: u64, size: u64) -> bool {
    offset.checked_add(width).is_some_and(|end| end <= size)
}

fn is_kernel_pointer(address: u64) -> bool {
    address >= 0xffff_8000_0000_0000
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

fn blocked(
    result_limit: usize,
    symbol_source: Option<String>,
    diagnostic: &str,
) -> WindowsTimersResult {
    WindowsTimersResult {
        extractor: "windows_timers",
        status: "blocked",
        symbol_source,
        kernel_base: None,
        reported_processor_count: None,
        timer_table_entries_per_cpu: 0,
        module_list_status: None,
        timers: Vec::new(),
        result_limit,
        truncated: false,
        diagnostics: vec![diagnostic.into()],
        completed_checks: Vec::new(),
        limitations: vec![
            "No timers are reported without a matching AMD64 PDB, validated KPCRs, and PID 4 page tables.".into(),
        ],
    }
}
