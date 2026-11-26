use anyhow::Result;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::linux_dmesg::{read_kernel_virtual_range, resolve_kernel_symbol_runtime};
use crate::linux_kallsyms::{LinuxKernelSymbol, scan_linux_kallsyms_with_tasks};
use crate::linux_process_memory::{
    dwarf_member_offset, infer_direct_map_base, isf_member_offset, read_pointer,
};
use crate::linux_processes::{
    LinuxProcessResult, LinuxProfile, LinuxTask, isf_pointer_width, parse_task_layout_from_profile,
    scan_linux_processes_with_threads, visit_linux_profiles_with,
};

const MAX_TASKS: usize = 100_000;
const MAX_STACK_BYTES: usize = 64 * 1024;
const DEFAULT_STACK_BYTES: usize = 16 * 1024;
const MAX_RESULTS: usize = 100_000;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxCallStackEntry {
    pub pid: u32,
    pub tgid: u32,
    pub process_name: String,
    pub active_list_member: Option<bool>,
    pub position: usize,
    pub stack_address: u64,
    pub value: u64,
    pub symbol_name: Option<String>,
    pub symbol_type: Option<char>,
    pub module_name: Option<String>,
    pub symbol_offset: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxCallStackTask {
    pub pid: u32,
    pub tgid: u32,
    pub process_name: String,
    pub active_list_member: Option<bool>,
    pub stack_pointer: Option<u64>,
    pub stack_limit_bytes: usize,
    pub entries: Vec<LinuxCallStackEntry>,
    pub status: &'static str,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxCallStackResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub pid_filter: Option<u32>,
    pub include_unresolved: bool,
    pub task_count: usize,
    pub stack_entry_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub tasks: Vec<LinuxCallStackTask>,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CallStackLayout {
    task_size: usize,
    stack_offset: usize,
    stack_pointer_offset: usize,
}

/// Scan saved x86_64 task stacks and resolve stack words against core kallsyms.
pub fn scan_linux_pscallstack(
    image: &MemoryImage,
    pid_filter: Option<u32>,
    include_unresolved: bool,
    max_results: usize,
) -> Result<LinuxCallStackResult> {
    let max_results = max_results.clamp(1, MAX_RESULTS);
    let process_scan = scan_linux_processes_with_threads(image, MAX_TASKS)?;
    let Some(release) = process_scan.kernel_release.clone() else {
        return Ok(empty_result(
            &process_scan,
            pid_filter,
            include_unresolved,
            max_results,
            "blocked",
            "Linux kernel release is unavailable",
        ));
    };
    let symbol_scan = scan_linux_kallsyms_with_tasks(image, &process_scan, 2_000_000)?;
    if symbol_scan.profile_source.is_none() || symbol_scan.symbols.is_empty() {
        let mut result = empty_result(
            &process_scan,
            pid_filter,
            include_unresolved,
            max_results,
            "blocked",
            "exact-profile core kallsyms could not be recovered",
        );
        result
            .diagnostics
            .extend(symbol_scan.completed_checks.iter().cloned());
        result
            .diagnostics
            .extend(symbol_scan.limitations.iter().cloned());
        result
            .limitations
            .extend(symbol_scan.limitations.iter().cloned());
        return Ok(result);
    }
    let Some(banner) = crate::linux_banner::extract_linux_banners(image, 100)?
        .banners
        .into_iter()
        .find(|banner| banner.banner.split_whitespace().nth(2) == Some(release.as_str()))
    else {
        return Ok(empty_result(
            &process_scan,
            pid_filter,
            include_unresolved,
            max_results,
            "blocked",
            "matching Linux kernel banner is unavailable",
        ));
    };
    let direct_map = infer_direct_map_base(&process_scan.tasks);
    let mut symbols = symbol_scan.symbols;
    // kallsyms appends module, BPF, and ftrace symbols after core symbols.
    // Address lookup uses binary search, so merge all sources into address order.
    symbols.sort_by_key(|symbol| symbol.address);
    let mut symbol_source_diagnostics = Vec::new();
    for (source, status) in [
        ("module", symbol_scan.module_symbol_status),
        ("BPF", symbol_scan.bpf_symbol_status),
        ("ftrace", symbol_scan.ftrace_symbol_status),
    ] {
        if !matches!(status, "found" | "not_found" | "not_requested") {
            symbol_source_diagnostics.push(format!(
                "{source} kallsyms status is {status}; some stack values may lack names"
            ));
        }
    }
    let mut selected = None;
    visit_linux_profiles_with(&release, &banner.banner, parse_layout, |profile, layout| {
        if process_scan.profile_source.as_deref() != Some(profile.source.as_str())
            || symbol_scan.profile_source.as_deref() != Some(profile.source.as_str())
        {
            return Ok(false);
        }
        let Some((root, _)) = resolve_kernel_symbol_runtime(
            image,
            &profile,
            &process_scan.tasks,
            direct_map,
            "init_task",
        ) else {
            selected = Some(empty_result(
                &process_scan,
                pid_filter,
                include_unresolved,
                max_results,
                "incomplete",
                "init_task could not validate kernel page-table translation",
            ));
            return Ok(true);
        };
        let mut result = scan_tasks(
            image,
            &process_scan,
            &profile,
            layout,
            root,
            direct_map,
            &symbols,
            pid_filter,
            include_unresolved,
            max_results,
        );
        if symbol_scan.truncated {
            result.status = "incomplete";
            result.truncated = true;
            result
                .diagnostics
                .push("kallsyms results reached the 2,000,000-symbol bound".into());
        }
        if !symbol_source_diagnostics.is_empty() {
            result.status = "incomplete";
            result
                .diagnostics
                .extend(symbol_source_diagnostics.iter().cloned());
            result
                .limitations
                .extend(symbol_source_diagnostics.iter().cloned());
        }
        selected = Some(result);
        Ok(true)
    })?;
    Ok(selected.unwrap_or_else(|| {
        empty_result(
            &process_scan,
            pid_filter,
            include_unresolved,
            max_results,
            "unsupported",
            "the matching profile does not describe an x86_64 task kernel stack and saved stack pointer",
        )
    }))
}

fn parse_layout(profile: &LinuxProfile) -> Option<CallStackLayout> {
    if profile
        .isf
        .as_ref()
        .and_then(isf_pointer_width)
        .or_else(|| parse_task_layout_from_profile(profile).map(|layout| layout.pointer_width))
        != Some(8)
    {
        return None;
    }
    let task = parse_task_layout_from_profile(profile)?;
    let (stack_offset, stack_pointer_offset) = if let Some(isf) = &profile.isf {
        (
            isf_member_offset(isf, "task_struct", "stack")?,
            isf_member_offset(isf, "task_struct", "sp")?,
        )
    } else {
        (
            dwarf_member_offset(&profile.dwarf, "task_struct", "stack")?,
            dwarf_member_offset(&profile.dwarf, "task_struct", "sp")?,
        )
    };
    (stack_offset.checked_add(8)? <= task.size && stack_pointer_offset.checked_add(8)? <= task.size)
        .then_some(CallStackLayout {
            task_size: task.size,
            stack_offset,
            stack_pointer_offset,
        })
}

#[allow(clippy::too_many_arguments)]
fn scan_tasks(
    image: &MemoryImage,
    process_scan: &LinuxProcessResult,
    profile: &LinuxProfile,
    layout: CallStackLayout,
    root: u64,
    direct_map: Option<u64>,
    symbols: &[LinuxKernelSymbol],
    pid_filter: Option<u32>,
    include_unresolved: bool,
    max_results: usize,
) -> LinuxCallStackResult {
    let mut tasks = Vec::new();
    let mut diagnostics = Vec::new();
    if process_scan.active_list_status != "complete" {
        diagnostics.push(format!(
            "active task-list traversal is {}: {}",
            process_scan.active_list_status,
            process_scan
                .active_list_diagnostic
                .as_deref()
                .unwrap_or("no traversal diagnostic")
        ));
    }
    if process_scan.thread_list_status != "complete" {
        diagnostics.push(format!(
            "user thread-list traversal is {}: {}",
            process_scan.thread_list_status,
            process_scan
                .thread_list_diagnostic
                .as_deref()
                .unwrap_or("no traversal diagnostic")
        ));
    }
    let candidates = process_scan
        .tasks
        .iter()
        .filter(|task| task.active_list_member == Some(true))
        .filter(|task| pid_filter.is_none_or(|pid| pid == task.pid))
        .collect::<Vec<_>>();
    let mut remaining = max_results;
    let mut truncated = process_scan.truncated;
    for task in candidates {
        let recovered = scan_task(
            image,
            root,
            direct_map,
            task,
            layout,
            symbols,
            include_unresolved,
            remaining,
        );
        if recovered.entries.len() >= remaining && remaining == 0 {
            truncated = true;
            break;
        }
        remaining = remaining.saturating_sub(recovered.entries.len());
        if let Some(diagnostic) = &recovered.diagnostic {
            diagnostics.push(format!("PID {} {}: {diagnostic}", task.pid, task.comm));
        }
        truncated |= recovered.status == "truncated";
        tasks.push(recovered);
        if remaining == 0 {
            truncated = true;
            break;
        }
    }
    let stack_entry_count = tasks.iter().map(|task| task.entries.len()).sum();
    let incomplete = process_scan.active_list_status != "complete"
        || process_scan.thread_list_status != "complete"
        || truncated
        || tasks.iter().any(|task| task.status != "complete");
    let status = if incomplete {
        "incomplete"
    } else if stack_entry_count > 0 {
        "found"
    } else {
        "not_found_after_completed_checks"
    };
    LinuxCallStackResult {
        extractor: "linux_pscallstack",
        status,
        kernel_release: Some(process_scan.kernel_release.clone().unwrap_or_default()),
        profile_source: Some(profile.source.clone()),
        pid_filter,
        include_unresolved,
        task_count: tasks.len(),
        stack_entry_count,
        result_limit: max_results,
        truncated,
        tasks,
        diagnostics,
        limitations: vec![
            "Only x86_64 tasks with a profile-described task_struct.stack and saved thread_struct.sp are covered; the stack window defaults to 16 KiB and is capped at 64 KiB. KASAN or nonstandard THREAD_SIZE layouts may differ.",
            "Symbol names use recovered core, loaded-module, BPF, and ftrace kallsyms. An unavailable or incomplete source can leave stack values unresolved; unresolved values are omitted unless requested.",
            "This is a scan of pointer-sized values from the saved stack pointer to the stack window end, not a complete architecture-aware unwinder. Values can be data rather than return addresses, and stack frames can be stale.",
            "Image comparison with Volatility PsCallStack is pending.",
        ]
        .into_iter()
        .map(str::to_string)
        .collect(),
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_task(
    image: &MemoryImage,
    root: u64,
    direct_map: Option<u64>,
    task: &LinuxTask,
    layout: CallStackLayout,
    symbols: &[LinuxKernelSymbol],
    include_unresolved: bool,
    max_results: usize,
) -> LinuxCallStackTask {
    let mut result = LinuxCallStackTask {
        pid: task.pid,
        tgid: task.tgid,
        process_name: task.comm.clone(),
        active_list_member: task.active_list_member,
        stack_pointer: None,
        stack_limit_bytes: DEFAULT_STACK_BYTES,
        entries: Vec::new(),
        status: "incomplete",
        diagnostic: None,
    };
    let Some(task_physical) = task.physical_address else {
        result.diagnostic = Some("task physical address is unavailable".into());
        return result;
    };
    let Ok(task_bytes) = image.read_page_frame_range(task_physical, layout.task_size) else {
        result.diagnostic = Some("task_struct bytes are unreadable".into());
        return result;
    };
    let Some(stack_base) =
        read_pointer(&task_bytes, layout.stack_offset, 8).filter(|address| *address != 0)
    else {
        result.diagnostic = Some("task_struct.stack is null or unreadable".into());
        return result;
    };
    let Some(stack_pointer) =
        read_pointer(&task_bytes, layout.stack_pointer_offset, 8).filter(|address| *address != 0)
    else {
        result.diagnostic = Some("thread_struct.sp is null or unreadable".into());
        return result;
    };
    result.stack_pointer = Some(stack_pointer);
    let stack_size = [DEFAULT_STACK_BYTES, 32 * 1024, MAX_STACK_BYTES]
        .into_iter()
        .find(|size| {
            stack_base.is_multiple_of(*size as u64)
                && stack_base
                    .checked_add(*size as u64)
                    .is_some_and(|end| stack_pointer >= stack_base && stack_pointer < end)
        });
    let Some(stack_size) = stack_size else {
        result.diagnostic =
            Some("saved stack pointer is outside supported aligned kernel stack sizes".into());
        return result;
    };
    result.stack_limit_bytes = stack_size;
    let Some(stack_end) = stack_base.checked_add(stack_size as u64) else {
        result.diagnostic = Some("kernel stack end address overflows".into());
        return result;
    };
    let Some(length) = usize::try_from(stack_end - stack_pointer).ok() else {
        result.diagnostic = Some("saved stack range is too large".into());
        return result;
    };
    let Some(bytes) = read_kernel_virtual_range(image, root, direct_map, stack_pointer, length)
    else {
        result.diagnostic = Some("saved kernel stack range is unreadable".into());
        return result;
    };
    for (position, word) in bytes.chunks_exact(8).enumerate() {
        if result.entries.len() >= max_results {
            result.status = "truncated";
            result.diagnostic = Some("global stack-entry limit was reached".into());
            return result;
        }
        let value = u64::from_le_bytes(word.try_into().unwrap_or_default());
        if value == 0 {
            continue;
        }
        let symbol = lookup_symbol(symbols, value);
        if symbol.is_none() && !include_unresolved {
            continue;
        }
        result.entries.push(LinuxCallStackEntry {
            pid: task.pid,
            tgid: task.tgid,
            process_name: task.comm.clone(),
            active_list_member: task.active_list_member,
            position,
            stack_address: stack_pointer + position as u64 * 8,
            value,
            symbol_name: symbol.and_then(|entry| entry.name.clone()),
            symbol_type: symbol.and_then(|entry| entry.symbol_type),
            module_name: symbol
                .and_then(|entry| (entry.subsystem != "core").then(|| entry.module_name.clone())),
            symbol_offset: symbol.and_then(|entry| value.checked_sub(entry.address)),
        });
    }
    result.status = "complete";
    result
}

fn lookup_symbol(symbols: &[LinuxKernelSymbol], address: u64) -> Option<&LinuxKernelSymbol> {
    let index = symbols.partition_point(|symbol| symbol.address <= address);
    let symbol = symbols.get(index.checked_sub(1)?)?;
    let end = symbol.address.checked_add(symbol.size?)?;
    (address < end).then_some(symbol)
}

fn empty_result(
    process_scan: &LinuxProcessResult,
    pid_filter: Option<u32>,
    include_unresolved: bool,
    max_results: usize,
    status: &'static str,
    diagnostic: &str,
) -> LinuxCallStackResult {
    LinuxCallStackResult {
        extractor: "linux_pscallstack",
        status,
        kernel_release: process_scan.kernel_release.clone(),
        profile_source: process_scan.profile_source.clone(),
        pid_filter,
        include_unresolved,
        task_count: 0,
        stack_entry_count: 0,
        result_limit: max_results,
        truncated: false,
        tasks: Vec::new(),
        diagnostics: vec![diagnostic.to_string()],
        limitations: vec![diagnostic.to_string()],
    }
}
