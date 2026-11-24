use anyhow::Result;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::linux_modules::{LinuxModule, LinuxModuleResult, scan_linux_modules};

#[derive(Clone, Debug, Serialize)]
pub struct LinuxHiddenModuleCandidate {
    pub name: String,
    pub file_offset: u64,
    pub physical_address: Option<u64>,
    pub core_base: Option<u64>,
    pub core_size: Option<u64>,
    pub active_list_member: Option<bool>,
    pub validation: &'static str,
    pub section_status: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxHiddenModulesResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub active_list_status: &'static str,
    pub active_list_count: Option<usize>,
    pub candidates: Vec<LinuxHiddenModuleCandidate>,
    pub candidate_count: usize,
    pub unknown_membership_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

pub fn scan_linux_hidden_modules(
    image: &MemoryImage,
    max_results: usize,
) -> Result<LinuxHiddenModulesResult> {
    let modules = scan_linux_modules(image, 100_000)?;
    Ok(scan_linux_hidden_modules_from_modules(
        &modules,
        max_results,
    ))
}

pub fn scan_linux_hidden_modules_from_modules(
    modules: &LinuxModuleResult,
    max_results: usize,
) -> LinuxHiddenModulesResult {
    let max_results = max_results.clamp(1, 100_000);
    let unlisted = modules
        .modules
        .iter()
        .filter(|module| module.active_list_member == Some(false))
        .collect::<Vec<_>>();
    let unknown_membership_count = modules
        .modules
        .iter()
        .filter(|module| module.active_list_member.is_none())
        .count();
    let candidate_count = unlisted.len();
    let truncated = candidate_count > max_results;
    let candidates = unlisted
        .into_iter()
        .take(max_results)
        .map(as_candidate)
        .collect::<Vec<_>>();
    let incomplete = modules.active_list_status != "complete"
        || modules.truncated
        || modules.status == "incomplete"
        || unknown_membership_count > 0;
    let status = if truncated {
        "partial"
    } else if incomplete {
        "incomplete"
    } else if candidate_count == 0 {
        "not_found"
    } else {
        "partial"
    };
    let mut limitations = vec![
        "An unlisted module structure is a candidate, not proof that a module is currently executing; stale or freed structures can remain in captured memory.".into(),
        "This extractor reuses MAE's profile-validated module candidate scan and complete-list cross-check. It does not yet apply Volatility's module-allocation address bounds and cache-line alignment filter.".into(),
        "Image comparison with Volatility is pending.".into(),
    ];
    if incomplete {
        limitations.push(format!(
            "Active module membership is incomplete; {} candidates have unknown membership.",
            unknown_membership_count
        ));
    }
    if truncated {
        limitations.push(format!(
            "The candidate result limit {max_results} was reached."
        ));
    }
    LinuxHiddenModulesResult {
        extractor: "linux_hidden_modules",
        status,
        kernel_release: modules.kernel_release.clone(),
        profile_source: modules.profile_source.clone(),
        active_list_status: modules.active_list_status,
        active_list_count: modules.active_list_count,
        candidates,
        candidate_count,
        unknown_membership_count,
        result_limit: max_results,
        truncated,
        completed_checks: vec![
            "enumerated validated Linux module structure candidates".into(),
            "compared each candidate address against the profile-described active modules list"
                .into(),
        ],
        limitations,
    }
}

fn as_candidate(module: &LinuxModule) -> LinuxHiddenModuleCandidate {
    LinuxHiddenModuleCandidate {
        name: module.name.clone(),
        file_offset: module.file_offset,
        physical_address: module.physical_address,
        core_base: module.core_base,
        core_size: module.core_size,
        active_list_member: module.active_list_member,
        validation: module.validation,
        section_status: module.section_status,
    }
}
