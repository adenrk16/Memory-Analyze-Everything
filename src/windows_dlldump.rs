use anyhow::{Context, Result, bail};
use regex::RegexBuilder;
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};

use crate::image::MemoryImage;
use crate::windows_modules::{WindowsModule, extract_windows_modules};
use crate::windows_pedump::{WindowsPeDump, extract_windows_pe_dump};
use crate::windows_processes::{WindowsProcessResult, scan_windows_processes};

const MAX_DUMPS: usize = 10_000;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsDllDumpEntry {
    pub pid: u64,
    pub process_name: String,
    pub module_name: String,
    pub module_path: Option<String>,
    pub module_base: u64,
    pub module_size: u32,
    pub status: &'static str,
    pub dump: Option<WindowsPeDump>,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsDllDumpResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub output_directory: PathBuf,
    pub requested_pid: Option<u64>,
    pub requested_base: Option<u64>,
    pub requested_regex: Option<String>,
    pub modules_discovered: usize,
    pub modules_selected: usize,
    pub dumped_count: usize,
    pub entries: Vec<WindowsDllDumpEntry>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Discover loader-listed modules and reconstruct each module from its process
/// address space using the existing bounded in-memory PE dumper.
pub fn scan_windows_dlldump(
    image: &MemoryImage,
    pid_filter: Option<u64>,
    base_filter: Option<u64>,
    regex_filter: Option<&str>,
    ignore_case: bool,
    output_directory: impl AsRef<Path>,
    max_results: usize,
) -> Result<WindowsDllDumpResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    extract_windows_dlldump(
        image,
        &processes,
        pid_filter,
        base_filter,
        regex_filter,
        ignore_case,
        output_directory,
        max_results,
    )
}

pub fn extract_windows_dlldump(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    pid_filter: Option<u64>,
    base_filter: Option<u64>,
    regex_filter: Option<&str>,
    ignore_case: bool,
    output_directory: impl AsRef<Path>,
    max_results: usize,
) -> Result<WindowsDllDumpResult> {
    let max_results = max_results.clamp(1, MAX_DUMPS);
    let output_directory = output_directory.as_ref().to_path_buf();
    if output_directory.exists() {
        bail!(
            "DLL dump output directory already exists: {}",
            output_directory.display()
        );
    }
    let matcher = regex_filter
        .map(|pattern| {
            RegexBuilder::new(pattern)
                .case_insensitive(ignore_case)
                .build()
                .with_context(|| format!("invalid DLL name regular expression {pattern:?}"))
        })
        .transpose()?;
    let modules = extract_windows_modules(image, processes, pid_filter, 100_000)?;
    if modules.status == "blocked" {
        return Ok(empty_result(
            processes.selected_layout,
            output_directory,
            pid_filter,
            base_filter,
            regex_filter,
            max_results,
            "blocked",
            modules
                .processes
                .iter()
                .filter_map(|process| process.detail.clone())
                .collect(),
        ));
    }
    let matches = modules
        .modules
        .iter()
        .filter(|module| base_filter.is_none_or(|base| module.dll_base == base))
        .filter(|module| {
            matcher.as_ref().is_none_or(|matcher| {
                matcher.is_match(&module.base_name)
                    || module
                        .full_name
                        .as_deref()
                        .is_some_and(|path| matcher.is_match(path))
            })
        })
        .cloned()
        .collect::<Vec<_>>();
    let modules_discovered = modules.modules.len();
    let modules_selected = matches.len();
    let truncated = modules.truncated || matches.len() > max_results;
    let selected = matches.into_iter().take(max_results).collect::<Vec<_>>();
    let mut diagnostics = modules
        .processes
        .iter()
        .filter(|process| process.status != "complete")
        .map(|process| {
            format!(
                "PID {} module list is {}{}",
                process.pid,
                process.status,
                process
                    .detail
                    .as_deref()
                    .map_or_else(String::new, |detail| format!(": {detail}"))
            )
        })
        .collect::<Vec<_>>();
    if modules.truncated {
        diagnostics.push("process-module enumeration reached its result bound".into());
    }
    if modules_selected > max_results {
        diagnostics.push(format!(
            "DLL dump selection was limited to {max_results} modules"
        ));
    }
    if selected.is_empty() {
        let status = if modules.status == "incomplete" || !diagnostics.is_empty() {
            "incomplete"
        } else {
            "not_found"
        };
        return Ok(WindowsDllDumpResult {
            extractor: "windows_dlldump",
            status,
            selected_layout: processes.selected_layout,
            output_directory,
            requested_pid: pid_filter,
            requested_base: base_filter,
            requested_regex: regex_filter.map(str::to_string),
            modules_discovered,
            modules_selected,
            dumped_count: 0,
            entries: Vec::new(),
            result_limit: max_results,
            truncated,
            diagnostics,
            completed_checks: vec![
                "walked supported process PEB loader lists and applied requested DLL filters"
                    .into(),
            ],
            limitations: limitations(),
        });
    }
    fs::create_dir(&output_directory)
        .with_context(|| format!("creating DLL dump directory {}", output_directory.display()))?;
    let mut entries = Vec::new();
    for module in selected {
        entries.push(dump_module(image, processes, &module, &output_directory)?);
    }
    let dumped_count = entries.iter().filter(|entry| entry.dump.is_some()).count();
    diagnostics.extend(entries.iter().filter_map(|entry| entry.diagnostic.clone()));
    let status =
        if truncated || !diagnostics.is_empty() || entries.iter().any(|e| e.status != "dumped") {
            "incomplete"
        } else if dumped_count == 0 {
            "not_found"
        } else {
            "found"
        };
    Ok(WindowsDllDumpResult {
        extractor: "windows_dlldump",
        status,
        selected_layout: processes.selected_layout,
        output_directory,
        requested_pid: pid_filter,
        requested_base: base_filter,
        requested_regex: regex_filter.map(str::to_string),
        modules_discovered,
        modules_selected,
        dumped_count,
        entries,
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks: vec![
            "walked supported process PEB loader lists and applied PID/base/regex filters".into(),
            "reconstructed each selected module as an in-memory PE with a missing-page manifest"
                .into(),
        ],
        limitations: limitations(),
    })
}

fn dump_module(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    module: &WindowsModule,
    output_directory: &Path,
) -> Result<WindowsDllDumpEntry> {
    let report = extract_windows_pe_dump(
        image,
        processes,
        module.dll_base,
        Some(module.pid),
        output_directory,
        1,
    )?;
    let dump = report.dumps.into_iter().next();
    let status = if let Some(dump) = &dump {
        if dump.status == "complete" {
            "dumped"
        } else {
            "incomplete"
        }
    } else if report.status == "blocked" {
        "blocked"
    } else {
        "not_dumped"
    };
    let diagnostic = if dump.is_some() {
        None
    } else {
        report
            .diagnostics
            .first()
            .cloned()
            .or_else(|| Some("module base did not contain a fully readable PE header".into()))
    };
    Ok(WindowsDllDumpEntry {
        pid: module.pid,
        process_name: module.process_image_name.clone(),
        module_name: module.base_name.clone(),
        module_path: module.full_name.clone(),
        module_base: module.dll_base,
        module_size: module.size_of_image,
        status,
        dump,
        diagnostic,
    })
}

fn limitations() -> Vec<&'static str> {
    vec![
        "Supports the AMD64 process layouts accepted by windows-pedump; x86 DLL reconstruction is pending.",
        "Only modules present in recovered PEB loader lists are discovered; manually mapped or unlinked DLLs are not included.",
        "Output is an in-memory reconstruction with zero-filled missing pages and adjacent manifests, not a byte-identical copy of the original DLL on disk.",
        "The output directory must not already exist; extraction is bounded to 10,000 modules.",
    ]
}

#[allow(clippy::too_many_arguments)]
fn empty_result(
    selected_layout: Option<&'static str>,
    output_directory: PathBuf,
    pid_filter: Option<u64>,
    base_filter: Option<u64>,
    regex_filter: Option<&str>,
    result_limit: usize,
    status: &'static str,
    diagnostics: Vec<String>,
) -> WindowsDllDumpResult {
    WindowsDllDumpResult {
        extractor: "windows_dlldump",
        status,
        selected_layout,
        output_directory,
        requested_pid: pid_filter,
        requested_base: base_filter,
        requested_regex: regex_filter.map(str::to_string),
        modules_discovered: 0,
        modules_selected: 0,
        dumped_count: 0,
        entries: Vec::new(),
        result_limit,
        truncated: false,
        diagnostics,
        completed_checks: Vec::new(),
        limitations: limitations(),
    }
}
