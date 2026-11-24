use anyhow::Result;
use serde::Serialize;
use std::collections::HashSet;

use crate::image::MemoryImage;
use crate::linux_banner::extract_linux_banners;
use crate::linux_dmesg::{read_kernel_virtual_range, resolve_kernel_symbol_runtime};
use crate::linux_process_memory::{isf_member_offset, isf_structure_size, read_pointer};
use crate::linux_processes::{
    LinuxProcessResult, LinuxProfile, isf_pointer_width, scan_linux_processes,
    visit_linux_profiles_with,
};

const MAX_KTHREAD_NAME_BYTES: usize = 256;
const MAX_KTHREADS: usize = 100_000;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxKernelThread {
    pub tid: u32,
    pub name: String,
    pub active_list_member: Option<bool>,
    pub task_physical_address: Option<u64>,
    pub handler_address: Option<u64>,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxKthreadsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub active_list_status: &'static str,
    pub active_list_count: Option<usize>,
    pub threads: Vec<LinuxKernelThread>,
    pub total_thread_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct KthreadLayout {
    pointer_width: usize,
    task_size: usize,
    task_mm: usize,
    task_kthread_pointer: usize,
    task_kthread_pointer_member: &'static str,
    kthread_size: usize,
    kthread_threadfn: usize,
    kthread_full_name: Option<usize>,
}

/// Enumerate task candidates whose `task_struct.mm` is null and recover the
/// Volatility `linux.kthreads` handler address when the exact profile exposes
/// `struct kthread.threadfn`.
pub fn scan_linux_kthreads(image: &MemoryImage, max_results: usize) -> Result<LinuxKthreadsResult> {
    let process_scan = scan_linux_processes(image, MAX_KTHREADS)?;
    scan_linux_kthreads_with_tasks(image, &process_scan, max_results)
}

pub(crate) fn scan_linux_kthreads_with_tasks(
    image: &MemoryImage,
    process_scan: &LinuxProcessResult,
    max_results: usize,
) -> Result<LinuxKthreadsResult> {
    let max_results = max_results.clamp(1, MAX_KTHREADS);
    let Some(release) = process_scan.kernel_release.clone() else {
        return Ok(empty_result(
            process_scan.status,
            None,
            process_scan.profile_source.clone(),
            process_scan,
            max_results,
            "Linux kernel release is unavailable",
        ));
    };
    let banners = extract_linux_banners(image, 100)?;
    let Some(banner) = banners
        .banners
        .iter()
        .find(|banner| banner.banner.split_whitespace().nth(2) == Some(release.as_str()))
    else {
        return Ok(empty_result(
            "incomplete",
            Some(release),
            process_scan.profile_source.clone(),
            process_scan,
            max_results,
            "Linux kernel banner is unavailable for exact-profile matching",
        ));
    };
    let mut result = None;
    visit_linux_profiles_with(&release, &banner.banner, parse_layout, |profile, layout| {
        let candidate = scan_with_profile(
            image,
            process_scan,
            &profile,
            &layout,
            &release,
            max_results,
        );
        result = Some(candidate);
        Ok(false)
    })?;
    Ok(result.unwrap_or_else(|| {
        empty_result(
            "unsupported",
            Some(release),
            process_scan.profile_source.clone(),
            process_scan,
            max_results,
            "no exact-release ISF exposes task_struct.mm and kthread.threadfn layouts",
        )
    }))
}

fn parse_layout(profile: &LinuxProfile) -> Option<KthreadLayout> {
    let isf = profile.isf.as_ref()?;
    let pointer_width = isf_pointer_width(isf)?;
    if pointer_width != 8 {
        return None;
    }
    let task_size = isf_structure_size(isf, "task_struct")?;
    let task_mm = isf_member_offset(isf, "task_struct", "mm")?;
    let (task_kthread_pointer_member, task_kthread_pointer) =
        if let Some(offset) = isf_member_offset(isf, "task_struct", "worker_private") {
            ("worker_private", offset)
        } else {
            (
                "set_child_tid",
                isf_member_offset(isf, "task_struct", "set_child_tid")?,
            )
        };
    let kthread_size = isf_structure_size(isf, "kthread")?;
    let kthread_threadfn = isf_member_offset(isf, "kthread", "threadfn")?;
    let kthread_full_name = isf_member_offset(isf, "kthread", "full_name");
    if task_mm.checked_add(pointer_width)? > task_size
        || task_kthread_pointer.checked_add(pointer_width)? > task_size
        || kthread_threadfn.checked_add(pointer_width)? > kthread_size
        || kthread_full_name.is_some_and(|offset| {
            offset
                .checked_add(pointer_width)
                .is_none_or(|end| end > kthread_size)
        })
    {
        return None;
    }
    Some(KthreadLayout {
        pointer_width,
        task_size,
        task_mm,
        task_kthread_pointer,
        task_kthread_pointer_member,
        kthread_size,
        kthread_threadfn,
        kthread_full_name,
    })
}

fn scan_with_profile(
    image: &MemoryImage,
    process_scan: &LinuxProcessResult,
    profile: &LinuxProfile,
    layout: &KthreadLayout,
    release: &str,
    max_results: usize,
) -> LinuxKthreadsResult {
    let direct_map = process_scan.tasks.iter().find_map(|task| {
        task.kernel_virtual_address?
            .checked_sub(task.physical_address?)
    });
    let Some((root, _)) =
        resolve_kernel_symbol_runtime(image, profile, &process_scan.tasks, direct_map, "init_task")
    else {
        return empty_result(
            "incomplete",
            Some(release.to_string()),
            Some(profile.source.clone()),
            process_scan,
            max_results,
            "kernel page-table and relocation validation failed",
        );
    };
    let mut threads = Vec::new();
    let mut seen = HashSet::new();
    let mut unreadable = 0usize;
    let mut non_active_candidates = 0usize;
    let mut truncated = false;
    for task in &process_scan.tasks {
        let Some(physical_address) = task.physical_address else {
            continue;
        };
        let Ok(task_bytes) = image.read_page_frame_range(physical_address, layout.task_size) else {
            unreadable += 1;
            continue;
        };
        let Some(mm) = read_pointer(&task_bytes, layout.task_mm, layout.pointer_width) else {
            unreadable += 1;
            continue;
        };
        if mm != 0 || !seen.insert((task.pid, physical_address)) {
            continue;
        }
        if task.active_list_member != Some(true) {
            non_active_candidates += 1;
        }
        if threads.len() == max_results {
            truncated = true;
            break;
        }
        let mut thread = LinuxKernelThread {
            tid: task.pid,
            name: task.comm.clone(),
            active_list_member: task.active_list_member,
            task_physical_address: Some(physical_address),
            handler_address: None,
            diagnostic: None,
        };
        let Some(kthread_pointer) = read_pointer(
            &task_bytes,
            layout.task_kthread_pointer,
            layout.pointer_width,
        )
        .filter(|pointer| *pointer != 0) else {
            thread.diagnostic = Some(format!(
                "task_struct.{} is null or unreadable",
                layout.task_kthread_pointer_member
            ));
            unreadable += 1;
            threads.push(thread);
            continue;
        };
        let Some(kthread_bytes) = read_kernel_virtual_range(
            image,
            root,
            direct_map,
            kthread_pointer,
            layout.kthread_size,
        ) else {
            thread.diagnostic =
                Some("kthread object is not readable through captured kernel page tables".into());
            unreadable += 1;
            threads.push(thread);
            continue;
        };
        thread.handler_address = read_pointer(
            &kthread_bytes,
            layout.kthread_threadfn,
            layout.pointer_width,
        )
        .filter(|address| *address != 0);
        if thread.handler_address.is_none() {
            thread.diagnostic = Some("kthread.threadfn is null or unreadable".into());
            unreadable += 1;
        }
        if let Some(name_offset) = layout.kthread_full_name
            && let Some(name_pointer) =
                read_pointer(&kthread_bytes, name_offset, layout.pointer_width)
            && name_pointer != 0
            && let Some(name) = read_kernel_virtual_range(
                image,
                root,
                direct_map,
                name_pointer,
                MAX_KTHREAD_NAME_BYTES,
            )
            .and_then(|bytes| {
                let end = bytes
                    .iter()
                    .position(|byte| *byte == 0)
                    .unwrap_or(bytes.len());
                std::str::from_utf8(&bytes[..end]).ok().map(str::to_string)
            })
            .filter(|name| !name.is_empty())
        {
            thread.name = name;
        }
        threads.push(thread);
    }
    let mut limitations = vec![
        "Module and symbol names for handler addresses are not resolved.".to_string(),
        "The x86_64 exact-profile path has not yet been image-compared with Volatility."
            .to_string(),
    ];
    if process_scan.active_list_status != "complete" {
        limitations.push("Active-list membership is incomplete; rows include candidates outside the validated active task list.".into());
    }
    if non_active_candidates > 0 {
        limitations.push(format!(
            "{non_active_candidates} kernel-thread candidates were not confirmed as active-list members."
        ));
    }
    if process_scan.truncated {
        limitations.push(
            "The task scan was truncated; additional kernel-thread candidates may be absent."
                .into(),
        );
    }
    if unreadable > 0 {
        limitations.push(format!(
            "{unreadable} kernel-thread candidate records had unreadable task or kthread data."
        ));
    }
    if truncated {
        limitations.push("Kernel-thread results reached the configured output bound.".into());
    }
    let status = if unreadable > 0
        || truncated
        || non_active_candidates > 0
        || process_scan.truncated
        || process_scan.active_list_status != "complete"
    {
        "partial"
    } else {
        "complete"
    };
    let total_thread_count = threads.len();
    LinuxKthreadsResult {
        extractor: "linux_kthreads",
        status,
        kernel_release: Some(release.into()),
        profile_source: Some(profile.source.clone()),
        active_list_status: process_scan.active_list_status,
        active_list_count: process_scan.active_list_count,
        threads,
        total_thread_count,
        result_limit: max_results,
        truncated,
        completed_checks: vec![
            "task_struct.mm was checked using the exact-release ISF".into(),
            "kthread.threadfn was read through the captured kernel page tables when available"
                .into(),
        ],
        limitations,
    }
}

fn empty_result(
    status: &'static str,
    release: Option<String>,
    source: Option<String>,
    process_scan: &LinuxProcessResult,
    result_limit: usize,
    diagnostic: &str,
) -> LinuxKthreadsResult {
    LinuxKthreadsResult {
        extractor: "linux_kthreads",
        status,
        kernel_release: release,
        profile_source: source,
        active_list_status: process_scan.active_list_status,
        active_list_count: process_scan.active_list_count,
        threads: Vec::new(),
        total_thread_count: 0,
        result_limit,
        truncated: false,
        completed_checks: Vec::new(),
        limitations: vec![diagnostic.to_string()],
    }
}
