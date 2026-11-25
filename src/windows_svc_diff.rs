use anyhow::Result;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::windows_processes::WindowsProcessResult;
use crate::windows_registry_hives::WindowsRegistryHiveResult;
use crate::windows_services::{
    WindowsService, WindowsServiceConfiguration, WindowsServiceResult,
    extract_windows_services_with_hives, scan_windows_services,
};

const MAX_SERVICE_ROWS: usize = 100_000;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsServiceMismatch {
    pub service_name: String,
    pub memory_service: WindowsService,
    pub registry_configuration: WindowsServiceConfiguration,
    pub differing_fields: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsSvcDiffResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub service_scan_status: &'static str,
    pub registry_scan_status: &'static str,
    pub active_control_set: Option<String>,
    pub matched_service_count: usize,
    pub difference_count: usize,
    pub memory_only: Vec<WindowsService>,
    pub registry_only: Vec<WindowsServiceConfiguration>,
    pub mismatches: Vec<WindowsServiceMismatch>,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

/// Compare in-memory SCM records with service configurations in the active SYSTEM hive.
pub fn scan_windows_svc_diff(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsSvcDiffResult> {
    let services = scan_windows_services(image, max_results.clamp(1, MAX_SERVICE_ROWS))?;
    Ok(diff_windows_services(&services))
}

pub fn extract_windows_svc_diff(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    hives: &WindowsRegistryHiveResult,
    max_results: usize,
) -> Result<WindowsSvcDiffResult> {
    let services = extract_windows_services_with_hives(
        image,
        processes,
        hives,
        max_results.clamp(1, MAX_SERVICE_ROWS),
    )?;
    Ok(diff_windows_services(&services))
}

pub fn diff_windows_services(services: &WindowsServiceResult) -> WindowsSvcDiffResult {
    let mut matched_service_count = 0usize;
    let mut memory_only = Vec::new();
    let mut mismatches = Vec::new();
    let mut seen_registry_names = std::collections::HashSet::new();
    let mut truncated = services.truncated;
    let result_limit = services.result_limit;

    for memory_service in &services.services {
        let configuration = services.registry_services.iter().find(|configuration| {
            configuration
                .service_name
                .eq_ignore_ascii_case(&memory_service.service_name)
        });
        let Some(configuration) = configuration else {
            if memory_only.len() + mismatches.len() >= result_limit {
                truncated = true;
                break;
            }
            memory_only.push(memory_service.clone());
            continue;
        };
        seen_registry_names.insert(configuration.service_name.to_ascii_lowercase());
        matched_service_count += 1;
        let mut differing_fields = Vec::new();
        if let (Some(memory_path), Some(registry_path)) = (
            memory_service.binary_path.as_deref(),
            configuration.image_path.as_deref(),
        ) && normalize_path(memory_path) != normalize_path(registry_path)
        {
            differing_fields.push("binary_path".to_string());
        }
        if let Some(registry_display_name) = configuration.display_name.as_deref()
            && normalize_text(&memory_service.display_name) != normalize_text(registry_display_name)
        {
            differing_fields.push("display_name".to_string());
        }
        if let Some(registry_type) = configuration.service_type
            && memory_service.service_type != registry_type
        {
            differing_fields.push("service_type".to_string());
        }
        if let Some(registry_start) = configuration.start_type
            && memory_service.start_type != registry_start
        {
            differing_fields.push("start_type".to_string());
        }
        if !differing_fields.is_empty() {
            if memory_only.len() + mismatches.len() >= result_limit {
                truncated = true;
                break;
            }
            mismatches.push(WindowsServiceMismatch {
                service_name: memory_service.service_name.clone(),
                memory_service: memory_service.clone(),
                registry_configuration: configuration.clone(),
                differing_fields,
            });
        }
    }

    let mut registry_only = Vec::new();
    for configuration in &services.registry_services {
        if seen_registry_names.contains(&configuration.service_name.to_ascii_lowercase())
            || services.services.iter().any(|service| {
                service
                    .service_name
                    .eq_ignore_ascii_case(&configuration.service_name)
            })
        {
            continue;
        }
        if memory_only.len() + mismatches.len() + registry_only.len() >= result_limit {
            truncated = true;
            break;
        }
        registry_only.push(configuration.clone());
    }

    let status = if truncated
        || services.status == "incomplete"
        || services.registry_service_status != "found"
    {
        "incomplete"
    } else if memory_only.is_empty() && registry_only.is_empty() && mismatches.is_empty() {
        "consistent"
    } else {
        "differences_found"
    };
    let difference_count = memory_only.len() + registry_only.len() + mismatches.len();
    WindowsSvcDiffResult {
        extractor: "windows_svc_diff",
        status,
        service_scan_status: services.status,
        registry_scan_status: services.registry_service_status,
        active_control_set: services.active_control_set.clone(),
        matched_service_count,
        difference_count,
        memory_only,
        registry_only,
        mismatches,
        result_limit,
        truncated,
        completed_checks: vec![
            "compared recovered in-memory services.exe service records with the active SYSTEM Services registry keys".into(),
            "compared names case-insensitively and compared available image path, service type, and start type values".into(),
        ],
        limitations: vec![
            "This compares in-memory service records with registry configuration; it does not reproduce Volatility's pool-scan versus active-list comparison.".into(),
            "Path comparison normalizes case, slash direction, and surrounding quotes but does not expand environment variables or resolve device paths.".into(),
            "A difference is a lead for review, not proof of a hidden service or malicious activity.".into(),
        ],
    }
}

fn normalize_path(value: &str) -> String {
    value
        .trim()
        .trim_matches('"')
        .replace('/', "\\")
        .to_ascii_lowercase()
}

fn normalize_text(value: &str) -> String {
    value.trim().to_ascii_lowercase()
}
