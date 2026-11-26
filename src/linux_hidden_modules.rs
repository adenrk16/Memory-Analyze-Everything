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
    pub self_reference_rejected_candidate_count: usize,
    pub unverified_candidate_count: usize,
    pub allocation_filtered_candidate_count: usize,
    pub candidates: Vec<LinuxHiddenModuleCandidate>,
    pub unverified_candidates: Vec<LinuxHiddenModuleCandidate>,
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
    let self_reference_validated = all_unlisted
        .iter()
        .copied()
        .filter(|module| module.self_reference_valid == Some(true))
        .collect::<Vec<_>>();
    let self_reference_rejected_candidate_count = all_unlisted
        .iter()
        .filter(|module| module.self_reference_valid == Some(false))
        .count();
    let self_reference_unverified = all_unlisted
        .iter()
        .copied()
        .filter(|module| module.self_reference_valid.is_none())
        .collect::<Vec<_>>();
    let allocation_range = modules
        .module_address_min
        .zip(modules.module_address_max)
        .filter(|(minimum, maximum)| minimum < maximum);
    let allocation_alignment = modules.module_address_alignment;
    let in_allocation_range = |module: &&LinuxModule| {
        let Some((minimum, maximum)) = allocation_range else {
            return true;
        };
        let Some(address) = module.kernel_virtual_address else {
            return false;
        };
        let alignment = allocation_alignment.unwrap_or(1).max(1) as u64;
        address >= minimum && address < maximum && address.is_multiple_of(alignment)
    };
    let unlisted = self_reference_validated
        .iter()
        .copied()
        .filter(in_allocation_range)
        .collect::<Vec<_>>();
    let unverified = self_reference_unverified
        .iter()
        .copied()
        .filter(in_allocation_range)
        .collect::<Vec<_>>();
    let allocation_filtered_candidate_count = self_reference_validated
        .len()
        .saturating_sub(unlisted.len());
    let allocation_filtered_candidate_count = allocation_filtered_candidate_count.saturating_add(
        self_reference_unverified
            .len()
            .saturating_sub(unverified.len()),
    );
    let unknown_membership_count = modules
        .modules
        .iter()
        .filter(|module| module.active_list_member.is_none())
        .count();
    let candidate_count = unlisted.len();
    let unverified_candidate_count = unverified.len();
    let truncated = candidate_count > max_results || unverified_candidate_count > max_results;
    let candidates = unlisted
        .into_iter()
        .take(max_results)
        .map(as_candidate)
        .collect::<Vec<_>>();
    let unverified_candidates = unverified
        .into_iter()
        .take(max_results)
        .map(as_candidate)
        .collect::<Vec<_>>();
    let incomplete = modules.active_list_status != "complete"
        || modules.truncated
        || unknown_membership_count > 0
        || unverified_candidate_count > 0;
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
    if self_reference_rejected_candidate_count > 0 {
        limitations.push(format!(
            "{self_reference_rejected_candidate_count} unlisted structures had a module_kobject.mod self-reference mismatch and were rejected."
        ));
    }
    if unverified_candidate_count > 0 {
        limitations.push(format!(
            "{unverified_candidate_count} structures passed the other available checks but their module_kobject.mod self-reference could not be verified; they are listed separately as unverified leads."
        ));
    }
    if modules.active_list_status != "complete" || unknown_membership_count > 0 {
        limitations.push(format!(
            "Active module membership is incomplete; {} candidates have unknown membership.",
            unknown_membership_count
        ));
    }
    if modules.status == "incomplete" && modules.active_list_status == "complete" {
        limitations.push(
            "Some structures in the broad module metadata scan had partial validation; hidden-candidate completeness is based on the closed active list, candidate membership, exact self-references, allocation bounds, and truncation state.".into(),
        );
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
        self_reference_rejected_candidate_count,
        unverified_candidate_count,
        allocation_filtered_candidate_count,
        candidates,
        unverified_candidates,
        candidate_count,
        unknown_membership_count,
        result_limit: max_results,
        truncated,
        completed_checks: vec![
            "enumerated profile-derived Linux module structure candidates".into(),
            "compared each candidate address against the profile-described active modules list"
                .into(),
            format!(
                "checked module_kobject.mod self-references against candidate kernel virtual addresses; rejected {self_reference_rejected_candidate_count} mismatches and retained {unverified_candidate_count} unverified leads separately"
            ),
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
