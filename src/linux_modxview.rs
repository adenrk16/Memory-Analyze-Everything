use std::collections::BTreeMap;

use anyhow::Result;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::linux_check_modules::{LinuxCheckModulesResult, scan_linux_check_modules_with_context};
use crate::linux_modules::{LinuxModuleResult, scan_linux_modules};
use crate::linux_processes::scan_linux_processes;

const MAX_MODULES: usize = 100_000;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxModxviewRow {
    pub name: String,
    pub memory_scan_candidate: bool,
    pub memory_candidate_count: usize,
    pub active_list_member: Option<bool>,
    pub sysfs_member: Option<bool>,
    pub core_base: Option<u64>,
    pub core_size: Option<u64>,
    pub taint_mask: Option<u64>,
    pub taint_string: Option<String>,
    pub taint_labels: Option<Vec<String>>,
    pub validation: Option<&'static str>,
    pub view_state: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxModxviewResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub memory_scan_status: &'static str,
    pub active_list_status: &'static str,
    pub active_list_count: Option<usize>,
    pub sysfs_list_status: &'static str,
    pub memory_scan_candidate_count: usize,
    pub sysfs_module_count: usize,
    pub discrepancy_count: usize,
    pub rows: Vec<LinuxModxviewRow>,
    pub row_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Default)]
struct ModuleViews {
    memory_candidate_count: usize,
    active_list_member: Option<bool>,
    sysfs_member: Option<bool>,
    core_base: Option<u64>,
    core_size: Option<u64>,
    taint_mask: Option<u64>,
    taint_string: Option<String>,
    taint_labels: Option<Vec<String>>,
    validation: Option<&'static str>,
}

/// Compare Linux module candidates across the memory scan, active module list, and sysfs.
pub fn scan_linux_modxview(image: &MemoryImage, max_results: usize) -> Result<LinuxModxviewResult> {
    let max_results = max_results.clamp(1, MAX_MODULES);
    let processes = scan_linux_processes(image, MAX_MODULES)?;
    let modules = scan_linux_modules(image, MAX_MODULES)?;
    let sysfs = scan_linux_check_modules_with_context(image, &processes, &modules, MAX_MODULES)?;
    Ok(compare_module_views(&modules, &sysfs, max_results))
}

fn compare_module_views(
    modules: &LinuxModuleResult,
    sysfs: &LinuxCheckModulesResult,
    max_results: usize,
) -> LinuxModxviewResult {
    let active_list_complete = modules.active_list_status == "complete" && !modules.truncated;
    let sysfs_list_complete = sysfs.sysfs_list_status == "complete" && !sysfs.truncated;
    let mut by_name = BTreeMap::<String, ModuleViews>::new();
    for module in &modules.modules {
        let row = by_name.entry(module.name.clone()).or_default();
        let first_candidate = row.memory_candidate_count == 0;
        row.memory_candidate_count += 1;
        if first_candidate {
            row.active_list_member = module.active_list_member;
        } else {
            row.active_list_member = match (row.active_list_member, module.active_list_member) {
                (Some(true), _) | (_, Some(true)) => Some(true),
                (Some(false), Some(false)) => Some(false),
                _ => None,
            };
        }
        if first_candidate {
            row.core_base = module.core_base;
            row.core_size = module.core_size;
            row.taint_mask = module.taints;
            row.taint_string = module.taint_string.clone();
            row.taint_labels = module.taint_labels.clone();
            row.validation = Some(module.validation);
        } else {
            if row.core_base != module.core_base {
                row.core_base = None;
            }
            if row.core_size != module.core_size {
                row.core_size = None;
            }
            if row.taint_mask != module.taints {
                row.taint_mask = None;
            }
            if row.taint_string != module.taint_string {
                row.taint_string = None;
            }
            if row.taint_labels != module.taint_labels {
                row.taint_labels = None;
            }
            if row.validation != Some(module.validation) {
                row.validation = None;
            }
        }
    }
    for name in &sysfs.sysfs_module_names {
        by_name.entry(name.clone()).or_default().sysfs_member = Some(true);
    }
    for row in by_name.values_mut() {
        if row.sysfs_member.is_none() && sysfs_list_complete {
            row.sysfs_member = Some(false);
        }
        if row.active_list_member.is_none()
            && row.memory_candidate_count == 0
            && active_list_complete
        {
            row.active_list_member = Some(false);
        }
    }
    let discrepancy_count = by_name
        .values()
        .filter(|row| {
            (row.memory_candidate_count > 0
                && row.active_list_member == Some(false)
                && row.sysfs_member == Some(false))
                || matches!(
                    (row.active_list_member, row.sysfs_member),
                    (Some(active), Some(in_sysfs)) if active != in_sysfs
                )
        })
        .count();
    let row_count = by_name.len();
    let truncated = modules.truncated || sysfs.truncated || row_count > max_results;
    let rows = by_name
        .into_iter()
        .take(max_results)
        .map(|(name, row)| {
            let view_state = match (row.active_list_member, row.sysfs_member) {
                (Some(true), Some(true)) => "active_and_sysfs",
                (Some(true), Some(false)) => "active_not_sysfs",
                (Some(false), Some(true)) => "sysfs_not_active",
                (Some(false), Some(false)) => "memory_scan_only",
                (Some(true), None) => "active_sysfs_unknown",
                (Some(false), None) => "not_active_sysfs_unknown",
                (None, Some(true)) => "sysfs_active_unknown",
                (None, Some(false)) => "sysfs_absent_active_unknown",
                (None, None) => "membership_unknown",
            };
            LinuxModxviewRow {
                name,
                memory_scan_candidate: row.memory_candidate_count > 0,
                memory_candidate_count: row.memory_candidate_count,
                active_list_member: row.active_list_member,
                sysfs_member: row.sysfs_member,
                core_base: row.core_base,
                core_size: row.core_size,
                taint_mask: row.taint_mask,
                taint_string: row.taint_string,
                taint_labels: row.taint_labels,
                validation: row.validation,
                view_state,
            }
        })
        .collect::<Vec<_>>();
    let complete = modules.status == "found"
        && active_list_complete
        && sysfs_list_complete
        && !modules.truncated
        && !sysfs.truncated
        && !truncated;
    let status = if !complete {
        if modules.status == "blocked" || modules.status == "unsupported" {
            "blocked"
        } else {
            "incomplete"
        }
    } else if discrepancy_count > 0 {
        "found"
    } else {
        "complete"
    };
    let mut diagnostics = Vec::new();
    if modules.status != "found" {
        diagnostics.push(format!("memory module scan status is {}", modules.status));
        diagnostics.extend(
            modules
                .limitations
                .iter()
                .map(|limitation| (*limitation).into()),
        );
    }
    if modules.active_list_status != "complete" {
        if let Some(diagnostic) = &modules.active_list_diagnostic {
            diagnostics.push(diagnostic.clone());
        }
        diagnostics.push(format!(
            "active module list status is {}",
            modules.active_list_status
        ));
    }
    if sysfs.sysfs_list_status != "complete" {
        if let Some(diagnostic) = &sysfs.diagnostic {
            diagnostics.push(diagnostic.clone());
        }
        diagnostics.push(format!(
            "sysfs module list status is {}",
            sysfs.sysfs_list_status
        ));
    }
    if truncated {
        diagnostics.push(format!(
            "combined module rows exceeded the result limit {max_results} or a source was truncated"
        ));
    }
    LinuxModxviewResult {
        extractor: "linux_modxview",
        status,
        kernel_release: modules.kernel_release.clone(),
        profile_source: modules.profile_source.clone(),
        memory_scan_status: modules.status,
        active_list_status: modules.active_list_status,
        active_list_count: modules.active_list_count,
        sysfs_list_status: sysfs.sysfs_list_status,
        memory_scan_candidate_count: modules.modules.len(),
        sysfs_module_count: sysfs.sysfs_module_count,
        discrepancy_count,
        rows,
        row_count,
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks: vec![
            "combined memory-scanned module candidates with active-list membership and sysfs module names".into(),
            "matched views by module name; duplicate memory candidates are counted and membership disagreement is retained".into(),
            "reported each view's completion status so missing entries from incomplete scans remain unknown".into(),
        ],
        limitations: vec![
            "Cross-view correlation uses module names because the sysfs traversal currently returns names rather than module object addresses.",
            "The raw module taint mask is reported when profile metadata exposes it. Character decoding requires the matched ISF's runtime taint_flags table; static fallback decoding and image comparison remain pending.",
            "A scan candidate or view disagreement is a review lead, not proof of a hidden or malicious module; stale or freed module structures may remain.",
        ],
    }
}
