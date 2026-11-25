use anyhow::Result;
use serde::Serialize;
use serde_json::{Value, json};

use crate::image::MemoryImage;
use crate::windows_driver_objects::scan_windows_driver_objects;
use crate::windows_files::scan_windows_files;
use crate::windows_kernel_modules::scan_windows_kernel_modules;
use crate::windows_processes::scan_windows_processes;
use crate::windows_services::scan_windows_services;
use crate::windows_symlinkscan::scan_windows_symlinks;
use crate::windows_truecrypt::scan_windows_truecrypt_passphrases;

const MAX_EVIDENCE: usize = 100_000;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsTrueCryptEvidence {
    pub evidence_type: &'static str,
    pub source_plugin: &'static str,
    pub summary: String,
    pub pid: Option<u64>,
    pub address: Option<u64>,
    pub file_offset: Option<u64>,
    pub details: Value,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsTrueCryptSource {
    pub source_plugin: &'static str,
    pub status: &'static str,
    pub evidence_count: usize,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsTrueCryptSummaryResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub sources: Vec<WindowsTrueCryptSource>,
    pub evidence: Vec<WindowsTrueCryptEvidence>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Aggregate MAE's existing Windows extractors into Volatility 2-style
/// cross-source TrueCrypt indicators.
pub fn scan_windows_truecrypt_summary(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsTrueCryptSummaryResult> {
    let max_results = max_results.clamp(1, MAX_EVIDENCE);
    let process_scan = scan_windows_processes(image, 100_000)?;
    let selected_layout = process_scan.selected_layout;
    let mut evidence = Vec::new();
    let mut sources = Vec::new();
    let mut diagnostics = Vec::new();
    let mut truncated = false;

    let truecrypt_processes = process_scan
        .processes
        .iter()
        .filter(|process| process.image_name.eq_ignore_ascii_case("truecrypt.exe"))
        .collect::<Vec<_>>();
    record_source(
        &mut sources,
        &mut diagnostics,
        "processes",
        process_scan.status,
        process_scan.truncated,
        None,
        truecrypt_processes.len(),
    );
    for process in truecrypt_processes {
        push_evidence(
            &mut evidence,
            max_results,
            &mut truncated,
            WindowsTrueCryptEvidence {
                evidence_type: "process",
                source_plugin: "pslist",
                summary: format!("{} process (PID {})", process.image_name, process.pid),
                pid: Some(process.pid),
                address: process.kernel_virtual_address,
                file_offset: Some(process.file_offset),
                details: json!({"process": process}),
            },
        );
    }

    match scan_windows_kernel_modules(image, 100_000) {
        Ok(report) => {
            let matched = report
                .modules
                .iter()
                .filter(|module| {
                    module.base_name.as_deref().is_some_and(|name| {
                        name.eq_ignore_ascii_case("truecrypt.sys")
                            || name.to_ascii_lowercase().contains("truecrypt")
                    })
                })
                .collect::<Vec<_>>();
            record_source(
                &mut sources,
                &mut diagnostics,
                "modules",
                report.list_status,
                report.truncated || report.kdbg_scan_truncated,
                None,
                matched.len(),
            );
            for module in matched {
                push_evidence(
                    &mut evidence,
                    max_results,
                    &mut truncated,
                    WindowsTrueCryptEvidence {
                        evidence_type: "kernel_module",
                        source_plugin: "modules",
                        summary: format!(
                            "{} loaded at 0x{:x}",
                            module.base_name.as_deref().unwrap_or("truecrypt.sys"),
                            module.dll_base
                        ),
                        pid: None,
                        address: Some(module.dll_base),
                        file_offset: module.file_offset,
                        details: json!({"module": module}),
                    },
                );
            }
        }
        Err(error) => record_source(
            &mut sources,
            &mut diagnostics,
            "modules",
            "incomplete",
            false,
            Some(format!("{error:#}")),
            0,
        ),
    }

    match scan_windows_services(image, 100_000) {
        Ok(report) => {
            let matches = report
                .services
                .iter()
                .filter(|service| service.service_name.eq_ignore_ascii_case("truecrypt"))
                .collect::<Vec<_>>();
            record_source(
                &mut sources,
                &mut diagnostics,
                "services",
                report.status,
                report.truncated,
                None,
                matches.len(),
            );
            for service in matches {
                push_evidence(
                    &mut evidence,
                    max_results,
                    &mut truncated,
                    WindowsTrueCryptEvidence {
                        evidence_type: "service",
                        source_plugin: "svcscan",
                        summary: format!(
                            "service {} ({})",
                            service.service_name, service.state_name
                        ),
                        pid: service.process_id.map(u64::from),
                        address: Some(service.virtual_address),
                        file_offset: service.file_offset,
                        details: json!({"service": service}),
                    },
                );
            }
            let registry_matches = report
                .registry_services
                .iter()
                .filter(|service| service.service_name.eq_ignore_ascii_case("truecrypt"))
                .collect::<Vec<_>>();
            record_source(
                &mut sources,
                &mut diagnostics,
                "registry.services",
                report.registry_service_status,
                report.truncated,
                report.registry_service_checks.first().cloned(),
                registry_matches.len(),
            );
            for service in registry_matches {
                push_evidence(
                    &mut evidence,
                    max_results,
                    &mut truncated,
                    WindowsTrueCryptEvidence {
                        evidence_type: "service_configuration",
                        source_plugin: "registry.services",
                        summary: format!("registered service {}", service.service_name),
                        pid: None,
                        address: None,
                        file_offset: None,
                        details: json!({"service": service}),
                    },
                );
            }
        }
        Err(error) => record_source(
            &mut sources,
            &mut diagnostics,
            "services",
            "incomplete",
            false,
            Some(format!("{error:#}")),
            0,
        ),
    }

    match scan_windows_symlinks(image, 100_000) {
        Ok(report) => {
            let matched = report
                .symlinks
                .iter()
                .filter(|link| link.target.to_ascii_lowercase().contains("truecryptvolume"))
                .collect::<Vec<_>>();
            record_source(
                &mut sources,
                &mut diagnostics,
                "symlinks",
                report.status,
                report.truncated,
                None,
                matched.len(),
            );
            for link in matched {
                push_evidence(
                    &mut evidence,
                    max_results,
                    &mut truncated,
                    WindowsTrueCryptEvidence {
                        evidence_type: "symbolic_link",
                        source_plugin: "filescan.SymLinkScan",
                        summary: format!(
                            "{} -> {}",
                            link.name.as_deref().unwrap_or("<unnamed>"),
                            link.target
                        ),
                        pid: None,
                        address: link.kernel_virtual_address,
                        file_offset: Some(link.file_offset),
                        details: json!({"symlink": link}),
                    },
                );
            }
        }
        Err(error) => record_source(
            &mut sources,
            &mut diagnostics,
            "symlinks",
            "incomplete",
            false,
            Some(format!("{error:#}")),
            0,
        ),
    }

    match scan_windows_files(image, 100_000) {
        Ok(report) => {
            let matched = report
                .files
                .iter()
                .filter(|file| {
                    file.file_name
                        .as_deref()
                        .is_some_and(|name| name.to_ascii_lowercase().contains("truecryptvolume"))
                })
                .collect::<Vec<_>>();
            record_source(
                &mut sources,
                &mut diagnostics,
                "files",
                report.status,
                report.truncated,
                report
                    .limitations
                    .first()
                    .map(|detail| (*detail).to_string()),
                matched.len(),
            );
            for file in matched {
                push_evidence(
                    &mut evidence,
                    max_results,
                    &mut truncated,
                    WindowsTrueCryptEvidence {
                        evidence_type: "file_object",
                        source_plugin: "filescan.FileScan",
                        summary: format!(
                            "file object {}",
                            file.file_name.as_deref().unwrap_or("<unnamed>")
                        ),
                        pid: None,
                        address: file.kernel_virtual_address,
                        file_offset: Some(file.file_offset),
                        details: json!({"file_object": file}),
                    },
                );
            }
        }
        Err(error) => record_source(
            &mut sources,
            &mut diagnostics,
            "files",
            "incomplete",
            false,
            Some(format!("{error:#}")),
            0,
        ),
    }

    match scan_windows_driver_objects(image, 100_000) {
        Ok(report) => {
            let matched = report
                .drivers
                .iter()
                .filter(|driver| {
                    driver
                        .driver_name
                        .as_deref()
                        .is_some_and(|name| name.to_ascii_lowercase().contains("truecrypt"))
                        || driver
                            .service_key_name
                            .as_deref()
                            .is_some_and(|name| name.to_ascii_lowercase().contains("truecrypt"))
                })
                .collect::<Vec<_>>();
            record_source(
                &mut sources,
                &mut diagnostics,
                "drivers",
                report.status,
                report.truncated,
                None,
                matched.len(),
            );
            for driver in matched {
                push_evidence(
                    &mut evidence,
                    max_results,
                    &mut truncated,
                    WindowsTrueCryptEvidence {
                        evidence_type: "driver_object",
                        source_plugin: "filescan.DriverScan",
                        summary: format!(
                            "driver {} at 0x{:x}",
                            driver.driver_name.as_deref().unwrap_or("<unnamed>"),
                            driver.driver_start
                        ),
                        pid: None,
                        address: driver.kernel_virtual_address,
                        file_offset: Some(driver.file_offset),
                        details: json!({"driver": driver}),
                    },
                );
            }
        }
        Err(error) => record_source(
            &mut sources,
            &mut diagnostics,
            "drivers",
            "incomplete",
            false,
            Some(format!("{error:#}")),
            0,
        ),
    }

    match scan_windows_truecrypt_passphrases(image, 5, 10_000) {
        Ok(report) => {
            record_source(
                &mut sources,
                &mut diagnostics,
                "passphrases",
                report.status,
                report.truncated,
                None,
                report.passphrases.len(),
            );
            for passphrase in &report.passphrases {
                push_evidence(
                    &mut evidence,
                    max_results,
                    &mut truncated,
                    WindowsTrueCryptEvidence {
                        evidence_type: "cached_passphrase",
                        source_plugin: "tcaudit.TrueCryptPassphrase",
                        summary: format!(
                            "cached TrueCrypt passphrase candidate at 0x{:x}",
                            passphrase.passphrase_address
                        ),
                        pid: None,
                        address: Some(passphrase.passphrase_address),
                        file_offset: None,
                        details: json!({"passphrase": passphrase}),
                    },
                );
            }
        }
        Err(error) => record_source(
            &mut sources,
            &mut diagnostics,
            "passphrases",
            "incomplete",
            false,
            Some(format!("{error:#}")),
            0,
        ),
    }

    let incomplete = truncated || sources.iter().any(|source| source.status != "complete");
    Ok(WindowsTrueCryptSummaryResult {
        extractor: "windows_truecrypt_summary",
        status: if incomplete {
            if evidence.is_empty() { "incomplete" } else { "partial" }
        } else if evidence.is_empty() {
            "not_found"
        } else {
            "found"
        },
        selected_layout,
        sources,
        evidence,
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks: vec![
            "correlated process, service, kernel-module, symbolic-link, file-object, driver-object, and passphrase extractors for TrueCrypt indicators".into(),
        ],
        limitations: vec![
            "This is a cross-source evidence summary; it does not validate that TrueCrypt was successfully installed, running, or used to mount a volume.",
            "TrueCrypt 7.0a/7.1a device-extension and master-key recovery from Driver objects are not implemented here.",
            "Source extractor layout, page availability, and pool-scan limitations carry through to each evidence row.",
            "The Volatility 2 SOFTWARE uninstall-version lookup and container-path/device-extension details are pending.",
        ],
    })
}

fn push_evidence(
    evidence: &mut Vec<WindowsTrueCryptEvidence>,
    limit: usize,
    truncated: &mut bool,
    row: WindowsTrueCryptEvidence,
) {
    if evidence.len() >= limit {
        *truncated = true;
    } else {
        evidence.push(row);
    }
}

fn record_source(
    sources: &mut Vec<WindowsTrueCryptSource>,
    diagnostics: &mut Vec<String>,
    source_plugin: &'static str,
    source_status: &'static str,
    truncated: bool,
    diagnostic: Option<String>,
    evidence_count: usize,
) {
    let status = if truncated
        || !matches!(
            source_status,
            "found" | "complete" | "not_found" | "not_found_after_completed_checks"
        ) {
        "incomplete"
    } else {
        "complete"
    };
    if let Some(detail) = &diagnostic {
        diagnostics.push(format!("{source_plugin}: {detail}"));
    }
    sources.push(WindowsTrueCryptSource {
        source_plugin,
        status,
        evidence_count,
        diagnostic,
    });
}
