use anyhow::Result;
use serde::Serialize;
use std::collections::HashSet;

use crate::image::MemoryImage;
use crate::linux_info_regs::{LinuxThreadRegisters, scan_linux_info_regs_with_tasks};
use crate::linux_maps::{LinuxMapEntry, scan_linux_maps_with_tasks};
use crate::linux_process_memory::{read_pointer, read_user_range, recover_linux_page_table_roots};
use crate::linux_processes::{LinuxProcessResult, LinuxTask, scan_linux_processes_with_threads};

const MAX_STACKS: usize = 10_000;
const MAX_FRAMES: usize = 128;
const MAX_FRAME_READ: usize = 16;
const MAX_STACK_SCAN_BYTES: u64 = 64 * 1024;
const STACK_SCAN_PAGE_BYTES: usize = 4096;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxStackFrame {
    pub stack_slot: u64,
    pub frame_pointer: Option<u64>,
    pub return_address: u64,
    pub executable_mapping: Option<String>,
    pub recovery_method: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxProcessStack {
    pub pid: u32,
    pub tgid: u32,
    pub comm: String,
    pub task_kernel_virtual_address: Option<u64>,
    pub instruction_pointer: Option<u64>,
    pub stack_pointer: Option<u64>,
    pub frame_pointer: Option<u64>,
    pub stack_range: Option<[u64; 2]>,
    pub recovery_status: &'static str,
    pub frames: Vec<LinuxStackFrame>,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxProcessStackResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub pid_filter: Option<u32>,
    pub task_count: usize,
    pub frame_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub tasks: Vec<LinuxProcessStack>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

/// Recover bounded user-mode stack frames for active Linux tasks.
///
/// This implements bounded frame-pointer and direct-call recovery related to
/// Volatility 2's `linux_process_stack`; it does not fully disassemble or symbolize frames.
pub fn scan_linux_process_stack(
    image: &MemoryImage,
    pid_filter: Option<u32>,
    max_results: usize,
) -> Result<LinuxProcessStackResult> {
    let tasks = scan_linux_processes_with_threads(image, 100_000)?;
    scan_linux_process_stack_with_tasks(image, &tasks, pid_filter, max_results)
}

pub(crate) fn scan_linux_process_stack_with_tasks(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    pid_filter: Option<u32>,
    max_results: usize,
) -> Result<LinuxProcessStackResult> {
    let max_results = max_results.clamp(1, MAX_STACKS);
    let Some(release) = tasks.kernel_release.clone() else {
        return Ok(empty(
            tasks,
            pid_filter,
            max_results,
            "Linux kernel release is unavailable",
        ));
    };
    let info = scan_linux_info_regs_with_tasks(image, tasks, MAX_STACKS)?;
    let maps = scan_linux_maps_with_tasks(image, tasks, pid_filter, &[], MAX_STACKS)?;
    let selected_pids = tasks
        .tasks
        .iter()
        .filter(|task| task.pid == task.tgid && task.active_list_member == Some(true))
        .filter(|task| pid_filter.is_none_or(|pid| pid == task.pid))
        .map(|task| task.pid)
        .collect::<HashSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let roots = recover_linux_page_table_roots(image, tasks, &selected_pids, true)?;
    let pointer_width = info.tasks.iter().find_map(|row| {
        register(row, "rsp", "rsp")
            .map(|_| 8usize)
            .or_else(|| register(row, "esp", "esp").map(|_| 4usize))
    });
    let Some(pointer_width) = pointer_width else {
        return Ok(empty(
            tasks,
            pid_filter,
            max_results,
            "saved register profile did not expose a supported x86 stack pointer",
        ));
    };
    let selected_tasks = tasks
        .tasks
        .iter()
        .filter(|task| {
            task.active_list_member == Some(true) || task.thread_group_member == Some(true)
        })
        .filter(|task| pid_filter.is_none_or(|pid| pid == task.pid || pid == task.tgid))
        .collect::<Vec<_>>();
    let truncated = selected_tasks.len() > max_results;
    let mut recovered_tasks = Vec::with_capacity(selected_tasks.len().min(max_results));
    for task in selected_tasks.into_iter().take(max_results) {
        let registers = info
            .tasks
            .iter()
            .find(|row| row.pid == task.pid && row.tgid == task.tgid && row.status == "found");
        let process_maps = maps
            .mappings
            .iter()
            .filter(|mapping| mapping.pid == task.tgid)
            .collect::<Vec<_>>();
        recovered_tasks.push(unwind_process(
            task,
            registers,
            &process_maps,
            roots.roots_by_file_offset.get(&task.file_offset).copied(),
            pointer_width,
            image,
        ));
    }
    let frame_count = recovered_tasks.iter().map(|task| task.frames.len()).sum();
    let complete = !truncated
        && info.status == "complete"
        && maps.status == "found"
        && roots.diagnostics.is_empty()
        && recovered_tasks
            .iter()
            .all(|task| task.recovery_status == "found" || task.recovery_status == "not_found");
    let status = if complete { "complete" } else { "partial" };
    let mut limitations = vec![
        "Only active tasks with recovered saved registers are returned; user mappings are shared through the thread group's page table root.".into(),
        "Frame-pointer walks require frame pointers to be preserved; the fallback recognizes direct E8 near calls only.".into(),
        "Return addresses are checked against executable VMAs but are not disassembled or symbolized.".into(),
        "This does not reproduce Volatility 2's stack-word scanning and heuristic libc/main annotations.".into(),
    ];
    if maps.status != "found" {
        limitations.extend(maps.process_diagnostics.iter().cloned());
    }
    if !roots.diagnostics.is_empty() {
        limitations.extend(roots.diagnostics.iter().cloned());
    }
    if truncated {
        limitations.push(format!("task output reached its {max_results} row limit"));
    }
    Ok(LinuxProcessStackResult {
        extractor: "linux_process_stack",
        status,
        kernel_release: Some(release),
        profile_source: tasks.profile_source.clone(),
        pid_filter,
        task_count: recovered_tasks.len(),
        frame_count,
        result_limit: max_results,
        truncated,
        tasks: recovered_tasks,
        completed_checks: vec![
            "matched active tasks with saved x86/x86_64 register records".into(),
            "located each saved user stack pointer within the owning process's profile-backed VMAs"
                .into(),
            format!("walked {frame_count} bounded user-stack return addresses across active tasks"),
        ],
        limitations,
    })
}

fn unwind_process(
    task: &LinuxTask,
    registers: Option<&LinuxThreadRegisters>,
    mappings: &[&LinuxMapEntry],
    root: Option<u64>,
    pointer_width: usize,
    image: &MemoryImage,
) -> LinuxProcessStack {
    let mut result = LinuxProcessStack {
        pid: task.pid,
        tgid: task.tgid,
        comm: task.comm.clone(),
        task_kernel_virtual_address: task.kernel_virtual_address,
        instruction_pointer: None,
        stack_pointer: None,
        frame_pointer: None,
        stack_range: None,
        recovery_status: "incomplete",
        frames: Vec::new(),
        diagnostic: None,
    };
    let Some(registers) = registers else {
        result.diagnostic = Some("saved register frame is unavailable".into());
        return result;
    };
    let (ip_name, sp_name, bp_name) = if pointer_width == 8 {
        ("rip", "rsp", "rbp")
    } else {
        ("eip", "esp", "ebp")
    };
    let get = |name| {
        registers
            .registers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| *value)
    };
    let ip = get(ip_name);
    let sp = get(sp_name);
    let bp = get(bp_name);
    result.instruction_pointer = ip;
    result.stack_pointer = sp;
    result.frame_pointer = bp;
    if registers
        .registers
        .iter()
        .find(|(name, _)| name == "cs")
        .is_some_and(|(_, selector)| selector & 3 != 3)
    {
        result.recovery_status = "not_found";
        result.diagnostic =
            Some("saved register frame describes kernel mode, not a user stack".into());
        return result;
    }
    let Some(stack_pointer) = sp else {
        result.diagnostic = Some("saved stack-pointer register is missing".into());
        return result;
    };
    let Some(stack) = mappings
        .iter()
        .copied()
        .find(|mapping| mapping.start <= stack_pointer && stack_pointer < mapping.end)
    else {
        result.diagnostic =
            Some("saved stack pointer is outside all recovered process mappings".into());
        return result;
    };
    result.stack_range = Some([stack.start, stack.end]);
    let Some(frame_pointer) = bp.filter(|bp| *bp >= stack_pointer && *bp < stack.end) else {
        result.recovery_status = "not_found";
        result.diagnostic = Some("no valid frame pointer was saved for this process".into());
        return result;
    };
    let Some(root) = root else {
        result.diagnostic = Some("user page-table root is unavailable".into());
        return result;
    };
    let Some(known_mapping) = task.kernel_virtual_address.zip(task.physical_address) else {
        result.diagnostic = Some("task kernel-to-physical mapping is unavailable".into());
        return result;
    };
    let mut current = frame_pointer;
    let mut seen = HashSet::new();
    let mut diagnostic = None;
    while result.frames.len() < MAX_FRAMES {
        if !seen.insert(current)
            || current < stack.start
            || current
                .checked_add((pointer_width * 2) as u64)
                .is_none_or(|end| end > stack.end)
        {
            diagnostic =
                Some("frame pointer repeated or fell outside the recovered stack mapping".into());
            break;
        }
        let Some(words) = read_user_range(
            image,
            root,
            pointer_width,
            current,
            current + (pointer_width * 2) as u64,
            MAX_FRAME_READ,
            Some(known_mapping),
        ) else {
            diagnostic = Some(format!("user stack words at 0x{current:x} are unreadable"));
            break;
        };
        let Some(previous) = read_pointer(&words, 0, pointer_width) else {
            diagnostic = Some("saved previous frame pointer is truncated".into());
            break;
        };
        let Some(return_address) = read_pointer(&words, pointer_width, pointer_width) else {
            diagnostic = Some("saved return address is truncated".into());
            break;
        };
        if !mappings.iter().any(|mapping| {
            mapping.permissions.contains('x')
                && mapping.start <= return_address
                && return_address < mapping.end
        }) {
            diagnostic = Some(format!(
                "return address 0x{return_address:x} is outside executable mappings"
            ));
            break;
        }
        let executable_mapping = mappings
            .iter()
            .find(|mapping| {
                mapping.permissions.contains('x')
                    && mapping.start <= return_address
                    && return_address < mapping.end
            })
            .and_then(|mapping| mapping.path.clone());
        result.frames.push(LinuxStackFrame {
            stack_slot: current + pointer_width as u64,
            frame_pointer: Some(current),
            return_address,
            executable_mapping,
            recovery_method: "frame_pointer",
        });
        if previous == 0 {
            break;
        }
        if previous <= current || previous >= stack.end || previous % pointer_width as u64 != 0 {
            diagnostic = Some(
                "frame-pointer chain is non-monotonic, misaligned, or outside the stack".into(),
            );
            break;
        }
        current = previous;
    }
    if result.frames.len() == MAX_FRAMES {
        diagnostic = Some(format!(
            "frame-pointer walk reached its {MAX_FRAMES} frame limit"
        ));
    }
    if result.frames.is_empty() {
        result.frames = scan_direct_call_returns(
            image,
            root,
            pointer_width,
            stack_pointer,
            stack,
            mappings,
            known_mapping,
        );
        if !result.frames.is_empty() {
            diagnostic = Some(
                "frame pointers were unavailable; recovered return addresses by bounded direct-call validation".into(),
            );
        }
    }
    if result.frames.is_empty() {
        result.recovery_status = "not_found";
    } else if result.frames[0].recovery_method == "direct_call_scan" {
        result.recovery_status = "partial";
    } else if diagnostic.is_some() {
        result.recovery_status = "partial";
    } else {
        result.recovery_status = "found";
    }
    result.diagnostic = diagnostic;
    result
}

fn scan_direct_call_returns(
    image: &MemoryImage,
    root: u64,
    pointer_width: usize,
    stack_pointer: u64,
    stack: &LinuxMapEntry,
    mappings: &[&LinuxMapEntry],
    known_mapping: (u64, u64),
) -> Vec<LinuxStackFrame> {
    let Some(scan_end) = stack_pointer
        .checked_add(MAX_STACK_SCAN_BYTES)
        .map(|end| end.min(stack.end))
    else {
        return Vec::new();
    };
    if scan_end <= stack_pointer {
        return Vec::new();
    }
    let alignment = pointer_width as u64;
    let mut cursor = stack_pointer
        .checked_add((alignment - stack_pointer % alignment) % alignment)
        .unwrap_or(scan_end);
    let mut output = Vec::new();
    while cursor < scan_end && output.len() < MAX_FRAMES {
        let page_end = cursor
            .checked_add(STACK_SCAN_PAGE_BYTES as u64)
            .unwrap_or(scan_end)
            .min(scan_end);
        let Some(bytes) = read_user_range(
            image,
            root,
            pointer_width,
            cursor,
            page_end,
            STACK_SCAN_PAGE_BYTES,
            Some(known_mapping),
        ) else {
            cursor = page_end;
            continue;
        };
        let mut offset = 0usize;
        while offset
            .checked_add(pointer_width)
            .is_some_and(|end| end <= bytes.len())
            && output.len() < MAX_FRAMES
        {
            let Some(return_address) = read_pointer(&bytes, offset, pointer_width) else {
                break;
            };
            let executable_mapping = mappings.iter().find(|mapping| {
                mapping.permissions.contains('x')
                    && mapping.start <= return_address
                    && return_address < mapping.end
            });
            if let Some(mapping) = executable_mapping
                && direct_call_target_is_executable(
                    image,
                    root,
                    pointer_width,
                    return_address,
                    mappings,
                    known_mapping,
                )
            {
                output.push(LinuxStackFrame {
                    stack_slot: cursor + offset as u64,
                    frame_pointer: None,
                    return_address,
                    executable_mapping: mapping.path.clone(),
                    recovery_method: "direct_call_scan",
                });
            }
            offset += pointer_width;
        }
        cursor = page_end;
    }
    output
}

fn direct_call_target_is_executable(
    image: &MemoryImage,
    root: u64,
    pointer_width: usize,
    return_address: u64,
    mappings: &[&LinuxMapEntry],
    known_mapping: (u64, u64),
) -> bool {
    let Some(callsite) = return_address.checked_sub(5) else {
        return false;
    };
    let Some(instruction) = read_user_range(
        image,
        root,
        pointer_width,
        callsite,
        return_address,
        5,
        Some(known_mapping),
    ) else {
        return false;
    };
    if instruction.first() != Some(&0xe8) {
        return false;
    }
    let Some(displacement) = instruction
        .get(1..5)
        .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
        .map(i32::from_le_bytes)
    else {
        return false;
    };
    let target = return_address as i128 + displacement as i128;
    u64::try_from(target).is_ok_and(|target| {
        mappings.iter().any(|mapping| {
            mapping.permissions.contains('x') && mapping.start <= target && target < mapping.end
        })
    })
}

fn register<'a>(row: &'a LinuxThreadRegisters, primary: &str, alternate: &str) -> Option<&'a u64> {
    row.registers
        .iter()
        .find(|(name, _)| name == primary || name == alternate)
        .map(|(_, value)| value)
}

fn empty(
    tasks: &LinuxProcessResult,
    pid_filter: Option<u32>,
    result_limit: usize,
    diagnostic: &str,
) -> LinuxProcessStackResult {
    LinuxProcessStackResult {
        extractor: "linux_process_stack",
        status: "incomplete",
        kernel_release: tasks.kernel_release.clone(),
        profile_source: tasks.profile_source.clone(),
        pid_filter,
        task_count: 0,
        frame_count: 0,
        result_limit,
        truncated: false,
        tasks: Vec::new(),
        completed_checks: Vec::new(),
        limitations: vec![diagnostic.into()],
    }
}
