use anyhow::Result;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::linux_banner::extract_linux_banners;
use crate::linux_dmesg::{read_kernel_virtual_range, resolve_kernel_symbol_runtime};
use crate::linux_process_memory::{
    dwarf_member_offset, infer_direct_map_base, isf_member_offset, read_pointer,
};
use crate::linux_processes::{
    LinuxProcessResult, LinuxProfile, LinuxTask, isf_pointer_width, linux_symbol_address,
    parse_task_layout_from_profile, scan_linux_processes, visit_linux_profiles_with,
};

const MAX_TASKS: usize = 100_000;
const REGISTER_NAMES: [&str; 21] = [
    "r15", "r14", "r13", "r12", "rbp", "rbx", "r11", "r10", "r9", "r8", "rax", "rcx", "rdx", "rsi",
    "rdi", "unknown", "rip", "cs", "eflags", "rsp", "ss",
];

#[derive(Clone, Debug, Serialize)]
pub struct LinuxThreadRegisters {
    pub pid: u32,
    pub tgid: u32,
    pub comm: String,
    pub task_kernel_virtual_address: Option<u64>,
    pub active_list_member: Option<bool>,
    pub stack_pointer: Option<u64>,
    pub registers: Vec<(String, u64)>,
    pub status: &'static str,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxInfoRegsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub register_source: &'static str,
    pub task_count: usize,
    pub recovered_task_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub tasks: Vec<LinuxThreadRegisters>,
    pub diagnostic: Option<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RegisterLayout {
    task_size: usize,
    sp0: usize,
}

pub fn scan_linux_info_regs(
    image: &MemoryImage,
    max_results: usize,
) -> Result<LinuxInfoRegsResult> {
    let tasks = scan_linux_processes(image, MAX_TASKS)?;
    scan_linux_info_regs_with_tasks(image, &tasks, max_results)
}

pub(crate) fn scan_linux_info_regs_with_tasks(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    max_results: usize,
) -> Result<LinuxInfoRegsResult> {
    let max_results = max_results.clamp(1, MAX_TASKS);
    let Some(release) = tasks.kernel_release.as_deref() else {
        return Ok(empty(
            tasks,
            max_results,
            "blocked",
            "Linux kernel release is unavailable",
        ));
    };
    let Some(banner) = extract_linux_banners(image, 100)?
        .banners
        .into_iter()
        .find(|banner| banner.banner.split_whitespace().nth(2) == Some(release))
    else {
        return Ok(empty(
            tasks,
            max_results,
            "blocked",
            "Linux banner is unavailable for exact-profile matching",
        ));
    };
    let Some(direct_map) = infer_direct_map_base(&tasks.tasks) else {
        return Ok(empty(
            tasks,
            max_results,
            "incomplete",
            "kernel direct-map base could not be inferred",
        ));
    };
    let mut selected = None;
    visit_linux_profiles_with(release, &banner.banner, parse_layout, |profile, layout| {
        if tasks.profile_source.as_deref() != Some(profile.source.as_str()) {
            return Ok(false);
        }
        let candidate = scan_profile(image, tasks, &profile, layout, direct_map, max_results);
        let retry = candidate.status == "unsupported";
        selected = Some(candidate);
        Ok(!retry)
    })?;
    Ok(selected.unwrap_or_else(|| {
        empty(
            tasks,
            max_results,
            "unsupported",
            "the exact profile does not describe x86_64 task_struct.thread.sp0",
        )
    }))
}

fn parse_layout(profile: &LinuxProfile) -> Option<RegisterLayout> {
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
    let sp0 = profile
        .isf
        .as_ref()
        .and_then(|isf| isf_member_offset(isf, "task_struct", "sp0"))
        .or_else(|| dwarf_member_offset(&profile.dwarf, "task_struct", "sp0"))?;
    (sp0.checked_add(8)? <= task.size).then_some(RegisterLayout {
        task_size: task.size,
        sp0,
    })
}

fn scan_profile(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    profile: &LinuxProfile,
    layout: RegisterLayout,
    direct_map: u64,
    result_limit: usize,
) -> LinuxInfoRegsResult {
    if linux_symbol_address(profile, "init_task").is_none() {
        return empty(
            tasks,
            result_limit,
            "unsupported",
            "profile init_task symbol is unavailable",
        );
    }
    let Some((root, _)) =
        resolve_kernel_symbol_runtime(image, profile, &tasks.tasks, Some(direct_map), "init_task")
    else {
        return empty(
            tasks,
            result_limit,
            "incomplete",
            "init_task and kernel page tables could not be validated",
        );
    };
    let candidates = tasks
        .tasks
        .iter()
        .filter(|task| task.pid != 0)
        .collect::<Vec<_>>();
    let truncated = candidates.len() > result_limit;
    let mut recovered = Vec::with_capacity(candidates.len().min(result_limit));
    for task in candidates.into_iter().take(result_limit) {
        recovered.push(read_registers(image, root, direct_map, task, layout));
    }
    let recovered_task_count = recovered
        .iter()
        .filter(|task| task.status == "found")
        .count();
    let status = if truncated || recovered_task_count < recovered.len() {
        "incomplete"
    } else {
        "complete"
    };
    LinuxInfoRegsResult {
        extractor: "linux_info_regs",
        status,
        kernel_release: tasks.kernel_release.clone(),
        profile_source: Some(profile.source.clone()),
        register_source: "saved_switch_registers_at_thread_sp0",
        task_count: tasks.tasks.len().saturating_sub(usize::from(tasks.tasks.iter().any(|task| task.pid == 0))),
        recovered_task_count,
        result_limit,
        truncated,
        tasks: recovered,
        diagnostic: None,
        completed_checks: vec![
            "matched the exact-release profile and validated init_task through kernel page tables".into(),
            "read saved x86_64 context-switch register slots below thread_struct.sp0".into(),
        ],
        limitations: vec![
            "Supports x86_64 only; Volatility 2 also defines a separate x86 register order.".into(),
            "These are saved context-switch registers, not a snapshot of currently executing CPU registers.".into(),
            "Recovered task candidates retain active-list membership and may include stale structures.".into(),
            "Image comparison with Volatility remains pending.".into(),
        ],
    }
}

fn read_registers(
    image: &MemoryImage,
    root: u64,
    direct_map: u64,
    task: &LinuxTask,
    layout: RegisterLayout,
) -> LinuxThreadRegisters {
    let mut row = LinuxThreadRegisters {
        pid: task.pid,
        tgid: task.tgid,
        comm: task.comm.clone(),
        task_kernel_virtual_address: task.kernel_virtual_address,
        active_list_member: task.active_list_member,
        stack_pointer: None,
        registers: Vec::new(),
        status: "incomplete",
        diagnostic: None,
    };
    let Some(task_physical) = task.physical_address else {
        row.diagnostic = Some("task physical address is unavailable".into());
        return row;
    };
    let Ok(task_bytes) = image.read_page_frame_range(task_physical, layout.task_size) else {
        row.diagnostic = Some("task_struct bytes are unavailable".into());
        return row;
    };
    let Some(sp0) = read_pointer(&task_bytes, layout.sp0, 8).filter(|address| *address != 0) else {
        row.diagnostic = Some("thread_struct.sp0 is null or unreadable".into());
        return row;
    };
    row.stack_pointer = Some(sp0);
    let Some(register_start) = sp0.checked_sub(REGISTER_NAMES.len() as u64 * 8) else {
        row.diagnostic = Some("thread kernel stack pointer is below the register frame".into());
        return row;
    };
    let Some(register_bytes) = read_kernel_virtual_range(
        image,
        root,
        Some(direct_map),
        register_start,
        REGISTER_NAMES.len() * 8,
    ) else {
        row.diagnostic =
            Some("saved register frame is unreadable through kernel page tables".into());
        return row;
    };
    for (index, name) in REGISTER_NAMES.iter().enumerate() {
        let Some(bytes) = register_bytes.get(index * 8..index * 8 + 8) else {
            row.diagnostic =
                Some("saved register frame is shorter than its expected layout".into());
            row.registers.clear();
            return row;
        };
        row.registers.push((
            (*name).to_string(),
            u64::from_le_bytes(bytes.try_into().unwrap_or_default()),
        ));
    }
    row.status = "found";
    row.diagnostic = None;
    row
}

fn empty(
    tasks: &LinuxProcessResult,
    result_limit: usize,
    status: &'static str,
    diagnostic: &str,
) -> LinuxInfoRegsResult {
    LinuxInfoRegsResult {
        extractor: "linux_info_regs",
        status,
        kernel_release: tasks.kernel_release.clone(),
        profile_source: tasks.profile_source.clone(),
        register_source: "saved_switch_registers_at_thread_sp0",
        task_count: 0,
        recovered_task_count: 0,
        result_limit,
        truncated: false,
        tasks: Vec::new(),
        diagnostic: Some(diagnostic.into()),
        completed_checks: Vec::new(),
        limitations: vec![diagnostic.into()],
    }
}
