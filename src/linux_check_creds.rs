use anyhow::Result;
use serde::Serialize;
use std::collections::BTreeMap;

use crate::image::MemoryImage;
use crate::linux_banner::extract_linux_banners;
use crate::linux_process_memory::{
    dwarf_member_offset, dwarf_structure_size, infer_direct_map_base, isf_member_offset,
    isf_structure_size, read_pointer,
};
use crate::linux_processes::{
    LinuxProcessResult, LinuxProfile, is_kernel_pointer, parse_task_layout_from_profile,
    visit_linux_profiles_with,
};

#[derive(Clone, Debug, Serialize)]
pub struct LinuxSharedCredentialTask {
    pub pid: u32,
    pub tgid: u32,
    pub comm: String,
    pub active_list_member: Option<bool>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxSharedCredentialGroup {
    pub credential_address: u64,
    pub tasks: Vec<LinuxSharedCredentialTask>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxCheckCredentialsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub active_list_status: &'static str,
    pub active_list_count: Option<usize>,
    pub shared_credential_groups: Vec<LinuxSharedCredentialGroup>,
    pub shared_credential_count: usize,
    pub tasks_checked: usize,
    pub unreadable_task_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CredentialPointerLayout {
    pointer_width: usize,
    task_size: usize,
    task_cred: usize,
    cred_size: usize,
}

pub fn scan_linux_check_credentials(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    max_results: usize,
) -> Result<LinuxCheckCredentialsResult> {
    let max_results = max_results.clamp(1, 100_000);
    let Some(release) = tasks.kernel_release.as_deref() else {
        return Ok(blocked(
            tasks,
            max_results,
            "Linux kernel release is unavailable",
        ));
    };
    let Some(source) = tasks.profile_source.as_deref() else {
        return Ok(blocked(
            tasks,
            max_results,
            "Linux process scan did not resolve a compatible profile",
        ));
    };
    let banners = extract_linux_banners(image, 100)?;
    let Some(banner) = banners.banners.first() else {
        return Ok(blocked(
            tasks,
            max_results,
            "Linux kernel banner is unavailable",
        ));
    };
    let mut result = None;
    visit_linux_profiles_with(
        release,
        &banner.banner,
        parse_credential_pointer_layout,
        |profile, layout| {
            if profile.source != source {
                return Ok(false);
            }
            result = Some(scan_with_layout(
                image,
                tasks,
                &profile,
                layout,
                max_results,
            ));
            Ok(true)
        },
    )?;
    Ok(result.unwrap_or_else(|| {
        blocked(
            tasks,
            max_results,
            "the selected profile does not expose readable task_struct.cred and cred layouts",
        )
    }))
}

fn blocked(
    source: &LinuxProcessResult,
    result_limit: usize,
    diagnostic: &'static str,
) -> LinuxCheckCredentialsResult {
    LinuxCheckCredentialsResult {
        extractor: "linux_check_creds",
        status: "blocked",
        kernel_release: source.kernel_release.clone(),
        profile_source: source.profile_source.clone(),
        active_list_status: source.active_list_status,
        active_list_count: source.active_list_count,
        shared_credential_groups: Vec::new(),
        shared_credential_count: 0,
        tasks_checked: 0,
        unreadable_task_count: 0,
        result_limit,
        truncated: false,
        completed_checks: vec![diagnostic.into()],
        limitations: vec!["Credential sharing is not assessed when profile or active-task metadata is unavailable.".into()],
    }
}

fn scan_with_layout(
    image: &MemoryImage,
    source: &LinuxProcessResult,
    profile: &LinuxProfile,
    layout: CredentialPointerLayout,
    result_limit: usize,
) -> LinuxCheckCredentialsResult {
    let Some(direct_map_base) = infer_direct_map_base(&source.tasks) else {
        return blocked(
            source,
            result_limit,
            "kernel direct-map translation could not be inferred from a verified task",
        );
    };
    let active = source
        .tasks
        .iter()
        .filter(|task| task.active_list_member == Some(true))
        .collect::<Vec<_>>();
    let mut groups = BTreeMap::<u64, Vec<LinuxSharedCredentialTask>>::new();
    let mut unreadable_task_count = 0usize;
    for task in &active {
        let Some(task_bytes) = image
            .read_file_range(task.file_offset, layout.task_size)
            .ok()
        else {
            unreadable_task_count += 1;
            continue;
        };
        let Some(credential_address) =
            read_pointer(task_bytes, layout.task_cred, layout.pointer_width)
        else {
            unreadable_task_count += 1;
            continue;
        };
        if !is_kernel_pointer(credential_address, layout.pointer_width) {
            unreadable_task_count += 1;
            continue;
        }
        let Some(physical) = credential_address.checked_sub(direct_map_base) else {
            unreadable_task_count += 1;
            continue;
        };
        if image
            .read_page_frame_range(physical, layout.cred_size)
            .is_err()
        {
            unreadable_task_count += 1;
            continue;
        }
        groups
            .entry(credential_address)
            .or_default()
            .push(LinuxSharedCredentialTask {
                pid: task.pid,
                tgid: task.tgid,
                comm: task.comm.clone(),
                active_list_member: task.active_list_member,
            });
    }
    let shared = groups
        .into_iter()
        .filter(|(_, members)| members.len() > 1)
        .collect::<Vec<_>>();
    let total_shared = shared.len();
    let truncated = total_shared > result_limit;
    let shared_credential_groups = shared
        .into_iter()
        .take(result_limit)
        .map(|(credential_address, tasks)| LinuxSharedCredentialGroup {
            credential_address,
            tasks,
        })
        .collect::<Vec<_>>();
    let incomplete = source.active_list_status != "complete"
        || source.truncated
        || active.is_empty()
        || unreadable_task_count > 0
        || truncated;
    let status = if truncated {
        "partial"
    } else if incomplete {
        "incomplete"
    } else if total_shared == 0 {
        "not_found"
    } else {
        "found"
    };
    let mut limitations = vec![
        "Shared credential pointers can be normal for threads or processes created with shared credentials; sharing alone is not evidence of compromise.".into(),
        "Only active tasks in the verified task list are considered; stale or hidden tasks are outside this view.".into(),
        "Image comparison with Volatility is pending.".into(),
    ];
    if source.active_list_status != "complete" || source.truncated {
        limitations.push(
            "The source task list is incomplete, so credential-sharing coverage may be incomplete."
                .into(),
        );
    }
    if active.is_empty() {
        limitations.push("No active tasks were available to check, so absence of shared credentials cannot be established.".into());
    }
    if unreadable_task_count > 0 {
        limitations.push(format!("Credential pointers or credential structures were unreadable for {unreadable_task_count} active tasks."));
    }
    if truncated {
        limitations.push(format!(
            "The shared-credential group result limit {result_limit} was reached."
        ));
    }
    LinuxCheckCredentialsResult {
        extractor: "linux_check_creds",
        status,
        kernel_release: source.kernel_release.clone(),
        profile_source: Some(profile.source.clone()),
        active_list_status: source.active_list_status,
        active_list_count: source.active_list_count,
        shared_credential_groups,
        shared_credential_count: total_shared,
        tasks_checked: active.len(),
        unreadable_task_count,
        result_limit,
        truncated,
        completed_checks: vec![
            "read task_struct.cred from each recovered active task".into(),
            "validated credential pointers and grouped tasks by shared cred object address".into(),
        ],
        limitations,
    }
}

fn parse_credential_pointer_layout(profile: &LinuxProfile) -> Option<CredentialPointerLayout> {
    let task = parse_task_layout_from_profile(profile)?;
    let task_cred = profile
        .isf
        .as_ref()
        .and_then(|isf| isf_member_offset(isf, "task_struct", "cred"))
        .or_else(|| dwarf_member_offset(&profile.dwarf, "task_struct", "cred"))?;
    let cred_size = profile
        .isf
        .as_ref()
        .and_then(|isf| isf_structure_size(isf, "cred"))
        .or_else(|| dwarf_structure_size(&profile.dwarf, "cred"))?;
    (matches!(task.pointer_width, 4 | 8)
        && task_cred
            .checked_add(task.pointer_width)
            .is_some_and(|end| end <= task.size)
        && (8..=64 * 1024).contains(&cred_size))
    .then_some(CredentialPointerLayout {
        pointer_width: task.pointer_width,
        task_size: task.size,
        task_cred,
        cred_size,
    })
}
