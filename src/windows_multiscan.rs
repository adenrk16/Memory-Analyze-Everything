use anyhow::Result;
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;

use crate::image::MemoryImage;
use crate::windows_atoms::scan_windows_atoms;

const MAX_RESULTS: usize = 10_000;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsMultiScanResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub scanners_run: usize,
    pub complete_scanners: Vec<String>,
    pub incomplete_scanners: Vec<String>,
    pub scans: BTreeMap<String, Value>,
    pub result_limit_per_scanner: usize,
    pub limitations: Vec<&'static str>,
}

/// Run the available Windows pool/object scanners as one bounded collection.
/// Scanner implementations share the image's cached process/profile discovery.
pub fn scan_windows_multiscan(
    image: &MemoryImage,
    max_results_per_scanner: usize,
) -> Result<WindowsMultiScanResult> {
    let max_results_per_scanner = max_results_per_scanner.clamp(1, MAX_RESULTS);
    let processes = crate::windows_processes::scan_windows_processes(image, 100_000)?;
    let mut scans = BTreeMap::new();
    let mut complete_scanners = Vec::new();
    let mut incomplete_scanners = Vec::new();

    macro_rules! capture {
        ($name:literal, $result:expr) => {{
            match $result {
                Ok(report) => {
                    let value = serde_json::to_value(report)?;
                    let status = value
                        .get("status")
                        .and_then(Value::as_str)
                        .unwrap_or("incomplete");
                    if matches!(status, "complete" | "found" | "not_found") {
                        complete_scanners.push($name.to_string());
                    } else {
                        incomplete_scanners.push($name.to_string());
                    }
                    scans.insert($name.to_string(), value);
                }
                Err(error) => {
                    incomplete_scanners.push($name.to_string());
                    scans.insert(
                        $name.to_string(),
                        serde_json::json!({
                            "status": "error",
                            "diagnostics": [format!("{error:#}")]
                        }),
                    );
                }
            }
        }};
    }

    capture!(
        "files",
        crate::windows_files::extract_windows_files(image, &processes, max_results_per_scanner)
    );
    capture!(
        "mutants",
        crate::windows_mutants::extract_windows_mutants(image, &processes, max_results_per_scanner)
    );
    capture!(
        "symbolic_links",
        crate::windows_symlinkscan::extract_windows_symlinks(
            image,
            &processes,
            max_results_per_scanner
        )
    );
    capture!(
        "kernel_modules",
        crate::windows_kernel_modules::extract_windows_kernel_modules(
            image,
            &processes,
            max_results_per_scanner
        )
    );
    capture!(
        "threads",
        crate::windows_threads::extract_windows_threads(image, &processes, max_results_per_scanner)
    );
    capture!("atoms", scan_windows_atoms(image, max_results_per_scanner));
    capture!(
        "window_stations",
        crate::windows_windowstations::extract_windows_windowstations(
            image,
            &processes,
            max_results_per_scanner
        )
    );
    capture!(
        "network",
        crate::windows_network::extract_windows_network(
            image,
            &processes,
            None,
            max_results_per_scanner
        )
    );
    capture!(
        "callbacks",
        crate::windows_callbacks::extract_windows_callbacks(
            image,
            &processes,
            max_results_per_scanner
        )
    );

    let status = if incomplete_scanners.is_empty() {
        "complete"
    } else if complete_scanners.is_empty() {
        "incomplete"
    } else {
        "partial"
    };
    Ok(WindowsMultiScanResult {
        extractor: "windows_multiscan",
        status,
        selected_layout: processes.selected_layout,
        scanners_run: scans.len(),
        complete_scanners,
        incomplete_scanners,
        scans,
        result_limit_per_scanner: max_results_per_scanner,
        limitations: vec![
            "Aggregates MAE's file, mutant, symbolic-link, module, thread, atom, window-station, network, and callback scanners. This is not the full Volatility 2 MultiScan scanner set; driver-object, GUI hook, socket/connection, and image-comparison parity remain pending.",
            "Individual scanner layouts and validation limits still apply. A scanner may return blocked or partial results while other scans complete.",
        ],
    })
}
