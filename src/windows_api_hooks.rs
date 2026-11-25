use anyhow::Result;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::windows_iat::{WindowsIatEntry, extract_windows_iat};
use crate::windows_modules::{WindowsModule, extract_windows_modules};
use crate::windows_processes::scan_windows_processes;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsApiHookFinding {
    pub pid: u64,
    pub process_name: String,
    pub library: String,
    pub function: String,
    pub iat_slot_address: u64,
    pub resolved_address: Option<u64>,
    pub resolved_module: Option<String>,
    /// `false` is an investigation lead, not proof: PE forwarded exports may
    /// legitimately resolve to a different loaded module.
    pub target_within_expected_module: Option<bool>,
    pub classification: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsApiHooksResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub selected_pid: Option<u64>,
    pub iat_scan_status: &'static str,
    pub module_scan_status: &'static str,
    pub imports_checked: usize,
    pub review_leads: usize,
    pub truncated: bool,
    pub findings: Vec<WindowsApiHookFinding>,
    pub limitations: Vec<&'static str>,
}

/// Compare main-image IAT targets with recovered user-mode module ranges.
/// Outside-library targets are reported as leads because forwarded exports
/// and incomplete module lists can explain a range mismatch.
pub fn scan_windows_api_hooks(
    image: &MemoryImage,
    pid_filter: Option<u64>,
    max_results: usize,
) -> Result<WindowsApiHooksResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    let iat = extract_windows_iat(image, &processes, pid_filter, max_results);
    let modules = extract_windows_modules(image, &processes, pid_filter, 100_000);
    let iat = iat?;
    let modules = modules?;
    let mut findings = Vec::new();
    for entry in &iat.entries {
        if findings.len() >= max_results.max(1) {
            break;
        }
        findings.push(classify_target(entry, &modules.modules));
    }
    let review_leads = findings
        .iter()
        .filter(|finding| finding.classification == "outside_expected_module_review")
        .count();
    let unresolved = findings.iter().any(|finding| {
        matches!(
            finding.classification,
            "expected_module_not_found" | "unresolved_target"
        )
    });
    let truncated = findings.len() < iat.entries.len() || iat.truncated;
    let status = if iat.status == "blocked" || modules.status == "blocked" {
        "blocked"
    } else if iat.status == "incomplete" || modules.status == "incomplete" || truncated {
        "incomplete"
    } else if iat.status == "not_found" || findings.is_empty() {
        "not_found"
    } else if review_leads > 0 {
        "found"
    } else if unresolved {
        "incomplete"
    } else {
        "clean"
    };
    Ok(WindowsApiHooksResult {
        extractor: "windows_api_hooks",
        status,
        selected_layout: iat.selected_layout,
        selected_pid: pid_filter,
        iat_scan_status: iat.status,
        module_scan_status: modules.status,
        imports_checked: findings.len(),
        review_leads,
        truncated,
        findings,
        limitations: vec![
            "Checks only IAT entries in process main executable images; DLL IATs, export tables, inline hooks, Winsock hooks, kernel hooks, and image comparison are not implemented.",
            "A target outside the expected import library is an investigation lead, not proof of hooking. Forwarded exports can legitimately resolve in another module.",
            "Target attribution depends on supported PEB loader lists and does not account for every manually mapped or unlinked image.",
        ],
    })
}

fn classify_target(entry: &WindowsIatEntry, modules: &[WindowsModule]) -> WindowsApiHookFinding {
    let process_modules: Vec<_> = modules
        .iter()
        .filter(|module| module.pid == entry.pid)
        .collect();
    let resolved_module = entry.resolved_address.and_then(|address| {
        process_modules
            .iter()
            .find(|module| {
                let end = module.dll_base.checked_add(u64::from(module.size_of_image));
                end.is_some_and(|end| address >= module.dll_base && address < end)
            })
            .map(|module| module.base_name.clone())
    });
    let target_within_expected_module = entry.resolved_address.and_then(|address| {
        process_modules
            .iter()
            .find(|module| same_module_name(&module.base_name, &entry.library))
            .map(|module| {
                module
                    .dll_base
                    .checked_add(u64::from(module.size_of_image))
                    .is_some_and(|end| address >= module.dll_base && address < end)
            })
    });
    let classification = match target_within_expected_module {
        Some(true) => "within_expected_module",
        Some(false) => "outside_expected_module_review",
        None if !process_modules
            .iter()
            .any(|module| same_module_name(&module.base_name, &entry.library)) =>
        {
            "expected_module_not_found"
        }
        None => "unresolved_target",
    };
    WindowsApiHookFinding {
        pid: entry.pid,
        process_name: entry.process_name.clone(),
        library: entry.library.clone(),
        function: entry.function.clone(),
        iat_slot_address: entry.address,
        resolved_address: entry.resolved_address,
        resolved_module,
        target_within_expected_module,
        classification,
    }
}

fn same_module_name(module: &str, library: &str) -> bool {
    let module = module.rsplit(['\\', '/']).next().unwrap_or(module);
    let library = library.rsplit(['\\', '/']).next().unwrap_or(library);
    module.eq_ignore_ascii_case(library)
}
