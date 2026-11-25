use anyhow::Result;
use serde::Serialize;
use std::collections::{BTreeMap, HashSet};

use crate::image::MemoryImage;
use crate::windows_processes::scan_windows_processes;
use crate::windows_windowstations::{
    WindowsDesktopsResult, WindowsWindowStationsResult, extract_windows_desktops_with_stations,
    extract_windows_windowstations,
};

const MAX_RESULTS: usize = 100_000;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsGuiSessionProcess {
    pub pid: u64,
    pub process_name: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsGuiSession {
    pub session_id: u32,
    pub window_stations: Vec<String>,
    pub desktops: Vec<String>,
    pub processes: Vec<WindowsGuiSessionProcess>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsGuiSessionsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub gui_symbol_source: Option<String>,
    pub sessions: Vec<WindowsGuiSession>,
    pub window_station_status: &'static str,
    pub desktop_status: &'static str,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Default)]
struct SessionBuilder {
    window_stations: Vec<String>,
    desktops: Vec<String>,
    processes: Vec<WindowsGuiSessionProcess>,
    process_keys: HashSet<(u64, String)>,
}

pub fn scan_windows_gui_sessions(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsGuiSessionsResult> {
    let max_results = max_results.clamp(1, MAX_RESULTS);
    let processes = scan_windows_processes(image, MAX_RESULTS)?;
    let stations = extract_windows_windowstations(image, &processes, max_results)?;
    let desktops =
        extract_windows_desktops_with_stations(image, &processes, max_results, &stations)?;
    Ok(build_result(
        processes.selected_layout,
        max_results,
        stations,
        desktops,
    ))
}

fn build_result(
    selected_layout: Option<&'static str>,
    max_results: usize,
    stations: WindowsWindowStationsResult,
    desktops: WindowsDesktopsResult,
) -> WindowsGuiSessionsResult {
    let mut by_id = BTreeMap::<u32, SessionBuilder>::new();
    for station in &stations.stations {
        let session = by_id.entry(station.session_id).or_default();
        if !session.window_stations.contains(&station.name) {
            session.window_stations.push(station.name.clone());
        }
    }
    for desktop in &desktops.rows {
        let session = by_id.entry(desktop.session_id).or_default();
        if !session.desktops.contains(&desktop.desktop_name) {
            session.desktops.push(desktop.desktop_name.clone());
        }
        let process_key = (desktop.pid, desktop.process_name.clone());
        if session.process_keys.insert(process_key) {
            session.processes.push(WindowsGuiSessionProcess {
                pid: desktop.pid,
                process_name: desktop.process_name.clone(),
            });
        }
    }

    let mut sessions = by_id
        .into_iter()
        .map(|(session_id, mut session)| {
            session.window_stations.sort();
            session.desktops.sort();
            session.processes.sort_by(|left, right| {
                left.pid
                    .cmp(&right.pid)
                    .then_with(|| left.process_name.cmp(&right.process_name))
            });
            WindowsGuiSession {
                session_id,
                window_stations: session.window_stations,
                desktops: session.desktops,
                processes: session.processes,
            }
        })
        .collect::<Vec<_>>();
    let truncated = stations.truncated || desktops.truncated || sessions.len() > max_results;
    sessions.truncate(max_results);

    let mut diagnostics = stations.diagnostics.clone();
    diagnostics.extend(desktops.diagnostics.iter().cloned());
    if desktops.unattributed_threads > 0 {
        diagnostics.push(format!(
            "{} desktop thread(s) could not be attributed to a recovered process",
            desktops.unattributed_threads
        ));
    }
    if truncated {
        diagnostics.push("GUI session inventory reached the configured result bound".into());
    }
    let status = if stations.status == "blocked" || desktops.status == "blocked" {
        "blocked"
    } else if stations.status == "incomplete" || desktops.status == "incomplete" || truncated {
        "incomplete"
    } else if sessions.is_empty() {
        "not_found"
    } else {
        "found"
    };
    WindowsGuiSessionsResult {
        extractor: "windows-gui-sessions",
        status,
        selected_layout,
        gui_symbol_source: stations.gui_symbol_source,
        sessions,
        window_station_status: stations.status,
        desktop_status: desktops.status,
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks: vec![
            "window-station and desktop rows were grouped by their recovered session ID".into(),
            "desktop thread owners were deduplicated by PID and process name".into(),
        ],
        limitations: vec![
            "Supports the current Windows 7 SP1 x64 station/desktop layouts and PID 4 mappings only.",
            "This GUI inventory does not enumerate _MM_SESSION_SPACE fields, paged-pool ranges, or session images; those Volatility 2 Sessions fields remain pending.",
            "Processes are included when recovered as desktop-thread owners, not every process in the session.",
            "Pool candidates may be stale or freed, and image comparison with Volatility remains pending.",
        ],
    }
}
