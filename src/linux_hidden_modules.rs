use anyhow::Result;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::linux_modules::{LinuxModule, LinuxModuleResult, scan_linux_modules};

#[derive(Clone, Debug, Serialize)]
pub struct LinuxHiddenModuleCandidate {
    pub name: String,
    pub file_offset: u64,
    pub physical_address: Option<u64>,
    pub kernel_virtual_address: Option<u64>,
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
    pub allocation_range_start: Option<u64>,
    pub allocation_range_end: Option<u64>,
    pub allocation_alignment: Option<usize>,
    pub scanned_unlisted_candidate_count: usize,
    pub allocation_filtered_candidate_count: usize,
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
    let all_unlisted = modules
        .modules
        .iter()
        .filter(|module| module.active_list_member == Some(false))
        .collect::<Vec<_>>();
    let allocation_range = modules
        .module_address_min
        .zip(modules.module_address_max)
        .filter(|(minimum, maximum)| minimum < maximum);
    let allocation_alignment = modules.module_address_alignment;
    let unlisted = all_unlisted
        .iter()
        .copied()
        .filter(|module| {
            let Some((minimum, maximum)) = allocation_range else {
                return true;
            };
            let Some(address) = module.kernel_virtual_address else {
                return false;
            };
            let alignment = allocation_alignment.unwrap_or(1).max(1) as u64;
            address >= minimum && address < maximum && address.is_multiple_of(alignment)
        })
        .collect::<Vec<_>>();
    let allocation_filtered_candidate_count = all_unlisted.len().saturating_sub(unlisted.len());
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
        "Image comparison with Volatility is pending.".into(),
    ];
    if allocation_range.is_some() {
        limitations.push(
            "Candidate addresses were filtered by the profile-described module allocation range and pointer-width alignment.".into(),
        );
    } else {
        limitations.push(
            "The matched profile or image did not provide readable module allocation bounds; Volatility's range filter was unavailable.".into(),
        );
    }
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
        allocation_range_start: allocation_range.map(|(minimum, _)| minimum),
        allocation_range_end: allocation_range.map(|(_, maximum)| maximum),
        allocation_alignment,
        scanned_unlisted_candidate_count: all_unlisted.len(),
        allocation_filtered_candidate_count,
        candidates,
        candidate_count,
        unknown_membership_count,
        result_limit: max_results,
        truncated,
        completed_checks: vec![
            "enumerated profile-derived Linux module structure candidates".into(),
            "compared each candidate address against the profile-described active modules list"
                .into(),
            if let Some((minimum, maximum)) = allocation_range {
                format!(
                    "filtered candidates to profile module allocation range {minimum:#x}..{maximum:#x} with alignment {}",
                    allocation_alignment.unwrap_or(1)
                )
            } else {
                "module allocation range filtering was unavailable".into()
            },
        ],
        limitations,
    }
}

fn as_candidate(module: &LinuxModule) -> LinuxHiddenModuleCandidate {
    LinuxHiddenModuleCandidate {
        name: module.name.clone(),
        file_offset: module.file_offset,
        physical_address: module.physical_address,
        kernel_virtual_address: module.kernel_virtual_address,
        core_base: module.core_base,
        core_size: module.core_size,
        active_list_member: module.active_list_member,
        validation: module.validation,
        section_status: module.section_status,
    }
}
