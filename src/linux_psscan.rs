use anyhow::Result;
use serde::Serialize;
use std::collections::{HashMap, HashSet};

use crate::image::MemoryImage;
use crate::linux_banner::extract_linux_banners;
use crate::linux_process_memory::{dwarf_member_offset, infer_direct_map_base, isf_member_offset};
use crate::linux_processes::{
    LinuxProcessResult, LinuxProfile, LinuxTask, linux_symbol_address,
    linux_symbol_runtime_matches, parse_task_candidate, parse_task_layout_from_profile,
    scan_linux_processes, visit_linux_profiles_with,
};

const EXIT_STATES: [u32; 4] = [0x00, 0x10, 0x20, 0x30];
const MAX_SCAN_CANDIDATES: usize = 100_000;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxPsScanEntry {
    pub offset: Option<u64>,
    pub file_offset: u64,
    pub pid: u32,
    pub tid: u32,
    pub ppid: Option<u32>,
    pub comm: String,
    pub exit_state: String,
    pub exit_state_value: u32,
    pub active_list_member: Option<bool>,
    pub thread_group_member: Option<bool>,
    pub validation: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxPsScanResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub candidate_source: &'static str,
    pub scheduler_signature_count: usize,
    pub candidate_scan_status: &'static str,
    pub pid_filter: Vec<u32>,
    pub candidate_count: usize,
    pub task_count: usize,
    pub tasks: Vec<LinuxPsScanEntry>,
    pub active_list_status: &'static str,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

/// Present physically scanned Linux task candidates in Volatility PsScan form.
pub fn scan_linux_psscan(
    image: &MemoryImage,
    pids: &[u32],
    max_results: usize,
) -> Result<LinuxPsScanResult> {
    let source = scan_linux_processes(image, 100_000)?;
    scan_linux_psscan_with_tasks(image, &source, pids, max_results)
}

pub(crate) fn scan_linux_psscan_with_tasks(
    image: &MemoryImage,
    source: &LinuxProcessResult,
    pids: &[u32],
    max_results: usize,
) -> Result<LinuxPsScanResult> {
    if let Some(scan) = scan_scheduler_pointer_candidates(image, source)? {
        return Ok(psscan_from_candidates(
            source,
            &scan.tasks,
            pids,
            max_results,
            "sched_class_pointer_signatures",
            scan.signature_count,
            scan.status,
            scan.truncated,
            scan.diagnostics,
        ));
    }
    let mut fallback = psscan_from_candidates(
        source,
        &source.tasks,
        pids,
        max_results,
        "aligned_profile_task_scan_fallback",
        0,
        "unsupported",
        source.truncated,
        Vec::new(),
    );
    fallback.limitations.push(
        "Volatility's scheduler-class pointer signatures were unavailable; rows use MAE's aligned task_struct candidate scan instead.".into(),
    );
    Ok(fallback)
}

struct SchedulerPointerScan {
    tasks: Vec<LinuxTask>,
    signature_count: usize,
    status: &'static str,
    truncated: bool,
    diagnostics: Vec<String>,
}

fn scan_scheduler_pointer_candidates(
    image: &MemoryImage,
    source: &LinuxProcessResult,
) -> Result<Option<SchedulerPointerScan>> {
    let (Some(release), Some(profile_source)) = (
        source.kernel_release.as_deref(),
        source.profile_source.as_deref(),
    ) else {
        return Ok(None);
    };
    let banner_result = extract_linux_banners(image, 100)?;
    let Some(banner) = banner_result.banners.first() else {
        return Ok(None);
    };
    let mut result = None;
    visit_linux_profiles_with(
        release,
        &banner.banner,
        |profile| {
            let layout = parse_task_layout_from_profile(profile)?;
            let sched_class = profile
                .isf
                .as_ref()
                .and_then(|isf| isf_member_offset(isf, "task_struct", "sched_class"))
                .or_else(|| dwarf_member_offset(&profile.dwarf, "task_struct", "sched_class"))?;
            Some((profile.source.clone(), layout, sched_class))
        },
        |profile, (selected_source, layout, sched_class_offset)| {
            if selected_source != profile_source {
                return Ok(false);
            }
            result =
                scan_scheduler_signatures(image, source, &profile, &layout, sched_class_offset);
            Ok(true)
        },
    )?;
    Ok(result)
}

fn scan_scheduler_signatures(
    image: &MemoryImage,
    source: &LinuxProcessResult,
    profile: &LinuxProfile,
    layout: &crate::linux_processes::TaskLayout,
    sched_class_offset: usize,
) -> Option<SchedulerPointerScan> {
    let width = layout.pointer_width;
    if !matches!(width, 4 | 8)
        || sched_class_offset.checked_add(width)? > layout.size
        || layout.size > 1024 * 1024
    {
        return None;
    }
    let init_task_symbol = linux_symbol_address(profile, "init_task")?;
    let root = source
        .tasks
        .iter()
        .find(|task| task.pid == 0 && task.tgid == 0 && task.comm.starts_with("swapper"))?;
    let slide = if width == 8 {
        if !linux_symbol_runtime_matches(init_task_symbol, root.real_parent_pointer) {
            return None;
        }
        root.real_parent_pointer.checked_sub(init_task_symbol)?
    } else if root.real_parent_pointer == init_task_symbol {
        0
    } else {
        return None;
    };
    let mut names = HashSet::new();
    if let Some(system_map) = &profile.system_map {
        for line in system_map.lines() {
            let Some(name) = line.split_whitespace().nth(2) else {
                continue;
            };
            if name.contains("_sched_class") {
                names.insert(name.to_string());
            }
        }
    }
    if let Some(symbols) = profile
        .isf
        .as_ref()
        .and_then(|isf| isf.get("symbols"))
        .and_then(serde_json::Value::as_object)
    {
        names.extend(
            symbols
                .keys()
                .filter(|name| name.contains("_sched_class"))
                .cloned(),
        );
    }
    let signatures = names
        .iter()
        .filter_map(|name| linux_symbol_address(profile, name))
        .map(|address| address.wrapping_add(slide))
        .filter(|address| *address != 0)
        .collect::<HashSet<_>>();
    if signatures.is_empty() {
        return None;
    }

    let direct_map = infer_direct_map_base(&source.tasks);
    let active_by_physical = source
        .tasks
        .iter()
        .filter_map(|task| task.physical_address.map(|physical| (physical, task)))
        .collect::<HashMap<_, _>>();
    let parent_map = candidate_virtual_pids(&source.tasks);
    let mut tasks = Vec::new();
    let mut seen = HashSet::new();
    let mut diagnostics = Vec::new();
    let mut truncated = false;
    let mut scan_error = None;
    let scan_result = image.scan_image_chunks_while(
        layout.size,
        |physical_start, file_start, _owned_len, bytes| {
            if bytes.len() < width {
                return Ok(true);
            }
            for pointer_offset in 0..=bytes.len() - width {
                let value = if width == 8 {
                    u64::from_le_bytes(
                        bytes[pointer_offset..pointer_offset + 8]
                            .try_into()
                            .unwrap(),
                    )
                } else {
                    u64::from(u32::from_le_bytes(
                        bytes[pointer_offset..pointer_offset + 4]
                            .try_into()
                            .unwrap(),
                    ))
                };
                if !signatures.contains(&value) {
                    continue;
                }
                let Some(task_offset) = pointer_offset.checked_sub(sched_class_offset) else {
                    continue;
                };
                let Some(task_end) = task_offset.checked_add(layout.size) else {
                    continue;
                };
                let Some(task_bytes) = bytes.get(task_offset..task_end) else {
                    continue;
                };
                let Some(file_offset) = file_start.checked_add(task_offset as u64) else {
                    continue;
                };
                if !seen.insert(file_offset) {
                    continue;
                }
                if tasks.len() == MAX_SCAN_CANDIDATES {
                    truncated = true;
                    break;
                }
                let physical_address = physical_start
                    .and_then(|start| start.checked_add(task_offset as u64))
                    .or_else(|| Some(file_offset));
                let Some(mut task) =
                    parse_task_candidate(task_bytes, 0, file_offset, physical_address, layout)
                else {
                    continue;
                };
                if task.pid == 0 || task.pid >= 66_000 {
                    continue;
                }
                task.kernel_virtual_address = direct_map
                    .zip(physical_address)
                    .and_then(|(base, physical)| base.checked_add(physical));
                task.parent_pid = parent_map.get(&task.real_parent_pointer).copied();
                if let Some(active) =
                    physical_address.and_then(|physical| active_by_physical.get(&physical))
                {
                    task.active_list_member = active.active_list_member;
                    task.thread_group_member = active.thread_group_member;
                } else if source.active_list_status == "complete" {
                    task.active_list_member = Some(false);
                    task.thread_group_member = Some(false);
                }
                tasks.push(task);
            }
            if truncated { Ok(false) } else { Ok(true) }
        },
    );
    if let Err(error) = scan_result {
        scan_error = Some(error.to_string());
    }
    if let Some(error) = scan_error {
        diagnostics.push(format!("scheduler signature scan failed: {error}"));
    }
    tasks.sort_unstable_by_key(|task| (task.tgid, task.pid, task.file_offset));
    let status = if truncated || !diagnostics.is_empty() {
        "incomplete"
    } else if tasks.is_empty() {
        "not_found"
    } else {
        "found"
    };
    Some(SchedulerPointerScan {
        tasks,
        signature_count: signatures.len(),
        status,
        truncated,
        diagnostics,
    })
}

fn psscan_from_candidates(
    source: &LinuxProcessResult,
    candidates: &[LinuxTask],
    pids: &[u32],
    max_results: usize,
    candidate_source: &'static str,
    scheduler_signature_count: usize,
    candidate_scan_status: &'static str,
    scan_truncated: bool,
    diagnostics: Vec<String>,
) -> LinuxPsScanResult {
    let max_results = max_results.clamp(1, 100_000);
    let has_exit_state = source.tasks.iter().any(|task| task.exit_state.is_some());
    let parent_map = candidate_virtual_pids(candidates);
    let mut filtered_candidates = candidates
        .iter()
        .filter_map(|task| {
            let exit_state = task
                .exit_state
                .filter(|state| EXIT_STATES.contains(state))?;
            (task.pid > 0 && task.pid < 66_000).then_some((task, exit_state))
        })
        .filter(|(task, _)| {
            pids.is_empty() || pids.contains(&task.pid) || pids.contains(&task.tgid)
        })
        .collect::<Vec<_>>();
    filtered_candidates.sort_unstable_by_key(|(task, _)| (task.tgid, task.pid, task.file_offset));
    let candidate_count = filtered_candidates.len();
    let truncated = scan_truncated || candidate_count > max_results;
    let tasks = filtered_candidates
        .into_iter()
        .take(max_results)
        .map(|(task, exit_state)| LinuxPsScanEntry {
            offset: task.physical_address,
            file_offset: task.file_offset,
            pid: task.tgid,
            tid: task.pid,
            ppid: task
                .parent_pid
                .or_else(|| parent_map.get(&task.real_parent_pointer).copied()),
            comm: task.comm.clone(),
            exit_state: exit_state_name(exit_state).into(),
            exit_state_value: exit_state,
            active_list_member: task.active_list_member,
            thread_group_member: task.thread_group_member,
            validation: task.validation,
        })
        .collect::<Vec<_>>();
    let mut limitations = source
        .limitations
        .iter()
        .map(|message| (*message).to_string())
        .collect::<Vec<_>>();
    if !has_exit_state {
        limitations.push(
            "The exact profile did not expose task_struct.exit_state; Volatility-compatible exit-state filtering is unavailable.".into(),
        );
    }
    if source.active_list_status != "complete" {
        limitations.push(format!(
            "active-list comparison status is {}; scanned candidates are retained with unknown membership where appropriate",
            source.active_list_status
        ));
    }
    if truncated {
        limitations.push(
            "The scheduler-signature scan or returned rows reached a configured result bound."
                .into(),
        );
    }
    limitations.extend(diagnostics.iter().cloned());
    if candidate_scan_status != "found" && candidate_scan_status != "not_found" {
        limitations.push(format!(
            "scheduler signature scan status is {candidate_scan_status}"
        ));
    }
    let status = if !has_exit_state || candidate_scan_status == "unsupported" {
        "unsupported"
    } else if truncated {
        "incomplete"
    } else if candidate_source == "sched_class_pointer_signatures" {
        if candidate_count == 0 {
            "not_found"
        } else {
            "found"
        }
    } else {
        "partial"
    };
    LinuxPsScanResult {
        extractor: "linux_psscan",
        status,
        kernel_release: source.kernel_release.clone(),
        profile_source: source.profile_source.clone(),
        candidate_source,
        scheduler_signature_count,
        candidate_scan_status,
        pid_filter: pids.to_vec(),
        candidate_count,
        task_count: tasks.len(),
        tasks,
        active_list_status: source.active_list_status,
        result_limit: max_results,
        truncated,
        completed_checks: vec![
            if candidate_source == "sched_class_pointer_signatures" {
                format!("scanned physical memory for {} profile-resolved scheduler-class pointers", scheduler_signature_count)
            } else {
                "used the aligned physical task_struct candidate scan as a fallback".into()
            },
            "retained only PIDs in Volatility PsScan's 1..65999 range and exit_state values 0, 16, 32, or 48".into(),
            "reported each candidate's independent active-list evidence when available".into(),
        ],
        limitations,
    }
}

fn candidate_virtual_pids(tasks: &[LinuxTask]) -> HashMap<u64, u32> {
    let direct_map = infer_direct_map_base(tasks);
    let mut candidates = HashMap::<u64, Option<u32>>::new();
    for task in tasks {
        let address = task
            .kernel_virtual_address
            .or_else(|| direct_map?.checked_add(task.physical_address?));
        let Some(address) = address else {
            continue;
        };
        candidates
            .entry(address)
            .and_modify(|pid| {
                if *pid != Some(task.tgid) {
                    *pid = None;
                }
            })
            .or_insert(Some(task.tgid));
    }
    candidates
        .into_iter()
        .filter_map(|(address, pid)| pid.map(|pid| (address, pid)))
        .collect()
}

fn exit_state_name(value: u32) -> &'static str {
    match value {
        0x00 => "TASK_RUNNING",
        0x10 => "EXIT_DEAD",
        0x20 => "EXIT_ZOMBIE",
        0x30 => "EXIT_TRACE",
        _ => "UNKNOWN",
    }
}
