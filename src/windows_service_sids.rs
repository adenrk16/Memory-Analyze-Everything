use anyhow::Result;
use serde::Serialize;
use sha1::{Digest, Sha1};
use std::collections::HashSet;

use crate::image::MemoryImage;
use crate::windows_processes::{WindowsProcessResult, scan_windows_processes};
use crate::windows_services::{WindowsServiceResult, extract_windows_services};

const MAX_SERVICE_SIDS: usize = 100_000;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsServiceSid {
    pub service_name: String,
    pub sid: String,
    pub registry_path: String,
    pub display_name: Option<String>,
    pub image_path: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsServiceSidsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub active_control_set: Option<String>,
    pub registry_service_status: &'static str,
    pub service_sids: Vec<WindowsServiceSid>,
    pub services_considered: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

/// Derive the NT SERVICE SID for each service recovered from the active SYSTEM control set.
pub fn scan_windows_service_sids(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsServiceSidsResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    extract_windows_service_sids(image, &processes, max_results)
}

pub fn extract_windows_service_sids(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    max_results: usize,
) -> Result<WindowsServiceSidsResult> {
    let max_results = max_results.clamp(1, MAX_SERVICE_SIDS);
    let services = extract_windows_services(image, processes, MAX_SERVICE_SIDS)?;
    extract_windows_service_sids_from_services(&services, max_results)
}

pub fn extract_windows_service_sids_from_services(
    services: &WindowsServiceResult,
    max_results: usize,
) -> Result<WindowsServiceSidsResult> {
    let max_results = max_results.clamp(1, MAX_SERVICE_SIDS);
    let mut service_sids = Vec::new();
    let mut seen = HashSet::new();
    let mut truncated = false;
    for service in &services.registry_services {
        if !seen.insert(service.service_name.to_ascii_lowercase()) {
            continue;
        }
        if service_sids.len() >= max_results {
            truncated = true;
            break;
        }
        service_sids.push(WindowsServiceSid {
            service_name: service.service_name.clone(),
            sid: service_sid(&service.service_name),
            registry_path: service.registry_path.clone(),
            display_name: service.display_name.clone(),
            image_path: service.image_path.clone(),
        });
    }
    let mut diagnostics = services.registry_service_checks.clone();
    if services.registry_service_status != "found" {
        diagnostics.push(format!(
            "service registry enumeration status is {}; service SID coverage may be partial",
            services.registry_service_status
        ));
    }
    if truncated {
        diagnostics.push(format!(
            "service SID output reached the {max_results}-row result limit"
        ));
    }
    let status = if services.registry_service_status != "found" || truncated {
        "incomplete"
    } else if service_sids.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "complete"
    };
    Ok(WindowsServiceSidsResult {
        extractor: "windows_service_sids",
        status,
        selected_layout: services.selected_layout,
        active_control_set: services.active_control_set.clone(),
        registry_service_status: services.registry_service_status,
        service_sids,
        services_considered: services.registry_services.len(),
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks: vec![
            "enumerated service names from the active SYSTEM control set using MAE's validated Windows service registry traversal".into(),
            "derived each NT SERVICE SID as S-1-5-80 plus the five little-endian DWORDs of SHA-1 using Volatility's null-interleaved service-name encoding".into(),
        ],
        limitations: vec![
            "This reports derived service-name SIDs for all recovered service keys; unlike Volatility, it does not filter names present in Volatility's bundled known-service SID database.".into(),
            "Coverage inherits the supported layouts and completeness of the active SYSTEM control-set traversal; image comparison with Volatility is pending.".into(),
        ],
    })
}

fn service_sid(name: &str) -> String {
    // Match Volatility's createservicesid implementation: interleave NUL
    // characters before uppercasing and UTF-8 encoding. For ASCII service
    // names, this is the expected UTF-16LE byte sequence.
    let nul_interleaved = name
        .chars()
        .flat_map(|character| [character, '\0'])
        .collect::<String>();
    let digest = Sha1::digest(nul_interleaved.to_uppercase().as_bytes());
    let subauthorities = digest
        .chunks_exact(4)
        .take(5)
        .map(|chunk| u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]).to_string())
        .collect::<Vec<_>>();
    format!("S-1-5-80-{}", subauthorities.join("-"))
}
