use anyhow::Result;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::windows_amcache::extract_windows_amcache;
use crate::windows_mftscan::scan_windows_mft;
use crate::windows_network::extract_windows_network;
use crate::windows_processes::{scan_windows_active_processes, scan_windows_processes};
use crate::windows_registry_hives::extract_windows_registry_hives;
use crate::windows_scheduled_tasks::extract_windows_scheduled_tasks;
use crate::windows_sessions::extract_windows_sessions;
use crate::windows_shimcache::extract_windows_shimcache_from_hives;
use crate::windows_threads::extract_windows_threads;
use crate::windows_unloaded_modules::extract_windows_unloaded_modules;
use crate::windows_userassist::extract_windows_userassist_from_hives;

const MAX_EVENTS: usize = 100_000;
const MAX_SOURCE_ROWS: usize = 10_000;

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum TimelineEventType {
    Created,
    Modified,
    Accessed,
    Changed,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct TimelineEvent {
    pub timestamp_filetime: u64,
    pub timestamp_unix_microseconds: i64,
    pub timestamp_utc: String,
    pub event_type: TimelineEventType,
    pub source: &'static str,
    pub description: String,
    pub source_offset: Option<u64>,
    pub record_number: Option<u32>,
    pub record_file_offset: Option<u64>,
    pub attribute_file_offset: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct TimelineResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub source_count: usize,
    pub source_records: usize,
    pub event_count: usize,
    pub events_collected: usize,
    pub events: Vec<TimelineEvent>,
    pub result_limit: usize,
    pub truncated: bool,
    pub source_diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Aggregate available Windows timestamp extractors into one bounded timeline.
pub fn scan_windows_timeline(image: &MemoryImage, max_events: usize) -> Result<TimelineResult> {
    let max_events = max_events.clamp(1, MAX_EVENTS);
    let source_limit = max_events.min(MAX_SOURCE_ROWS).max(1);
    let mut events = Vec::new();
    let mut source_count = 0usize;
    let mut source_records = 0usize;
    let mut source_incomplete = false;
    let mut source_diagnostics = Vec::new();

    match scan_windows_mft(image, source_limit) {
        Ok(report) => {
            source_count += 1;
            source_records += report.valid_records;
            source_incomplete |= report.status == "incomplete" || report.truncated;
            note_source_status(&mut source_diagnostics, "windows.mftscan", report.status);
            let records_truncated = report.truncated;
            for row in report.rows {
                let description = format!(
                    "MFT record {} {}/{}{}",
                    row.record_number,
                    row.record_type,
                    row.attribute_type,
                    row.filename
                        .as_deref()
                        .map(|name| format!(" name={name:?}"))
                        .unwrap_or_default()
                );
                for (event_type, value) in [
                    (TimelineEventType::Created, row.created_filetime),
                    (TimelineEventType::Modified, row.modified_filetime),
                    (TimelineEventType::Changed, row.updated_filetime),
                    (TimelineEventType::Accessed, row.accessed_filetime),
                ] {
                    if let Some(filetime) = value {
                        push_event(
                            &mut events,
                            filetime,
                            event_type,
                            "windows.mftscan",
                            &description,
                            Some(row.attribute_file_offset),
                            Some(row.record_number),
                            Some(row.record_file_offset),
                            Some(row.attribute_file_offset),
                        );
                    }
                }
            }
            if records_truncated {
                source_diagnostics.push("windows.mftscan reached its source-row limit".into());
            }
        }
        Err(error) => {
            source_incomplete = true;
            source_diagnostics.push(format!("windows.mftscan failed: {error:#}"));
        }
    }

    // Reuse one process list and one hive walk across the registry-backed
    // timeline sources. Modern x64 crash dumps use the PDB-backed active list
    // when available, avoiding repeated full-image EPROCESS candidate scans.
    let processes = match scan_windows_active_processes(image, None, 100_000) {
        Ok(Some(processes)) if processes.status != "incomplete" => Ok(processes),
        Ok(_) | Err(_) => scan_windows_processes(image, 100_000),
    };
    let hives = match &processes {
        Ok(processes) => match extract_windows_registry_hives(image, processes, 100_000) {
            Ok(hives) => Some(hives),
            Err(error) => {
                source_incomplete = true;
                source_diagnostics.push(format!("windows.registry.hivelist failed: {error:#}"));
                None
            }
        },
        Err(error) => {
            source_incomplete = true;
            source_diagnostics.push(format!("Windows process context failed: {error:#}"));
            None
        }
    };

    let shimcache = match (&processes, &hives) {
        (Ok(processes), Some(hives)) => Some(extract_windows_shimcache_from_hives(
            image,
            processes,
            hives,
            source_limit,
        )),
        _ => None,
    };
    match shimcache {
        Some(Ok(report)) => {
            source_count += 1;
            source_records += report.entries.len();
            source_incomplete |= report.status == "incomplete" || report.truncated;
            note_source_status(
                &mut source_diagnostics,
                "windows.shimcachemem",
                report.status,
            );
            for entry in report.entries {
                let description = format!(
                    "Shimcache file {}",
                    entry.path.as_deref().unwrap_or("<unknown path>")
                );
                push_event(
                    &mut events,
                    entry.last_modified_filetime.unwrap_or(0),
                    TimelineEventType::Modified,
                    "windows.shimcachemem",
                    &description,
                    entry.source_virtual_address,
                    None,
                    None,
                    None,
                );
                push_event(
                    &mut events,
                    entry.last_update_filetime.unwrap_or(0),
                    TimelineEventType::Accessed,
                    "windows.shimcachemem",
                    &format!("{description} executed/updated"),
                    entry.source_virtual_address,
                    None,
                    None,
                    None,
                );
            }
        }
        Some(Err(error)) => {
            source_incomplete = true;
            source_diagnostics.push(format!("windows.shimcachemem failed: {error:#}"));
        }
        None => {
            source_incomplete = true;
            source_diagnostics.push(
                "windows.shimcachemem skipped without shared process and hive context".into(),
            );
        }
    }

    let userassist = match (&processes, &hives) {
        (Ok(processes), Some(hives)) => Some(extract_windows_userassist_from_hives(
            image,
            processes,
            hives,
            None,
            source_limit,
        )),
        _ => None,
    };
    match userassist {
        Some(Ok(report)) => {
            source_count += 1;
            source_records += report.entries.len();
            source_incomplete |=
                report.status == "incomplete" || report.status == "blocked" || report.truncated;
            note_source_status(
                &mut source_diagnostics,
                "windows.registry.userassist",
                report.status,
            );
            for entry in report.entries {
                let description = format!(
                    "UserAssist {} (registry cell {})",
                    entry.value_name, entry.registry_key_cell_index
                );
                push_event(
                    &mut events,
                    entry.last_updated_filetime.unwrap_or(0),
                    TimelineEventType::Modified,
                    "windows.registry.userassist",
                    &description,
                    Some(entry.hive_file_offset),
                    None,
                    Some(entry.hive_file_offset),
                    None,
                );
            }
            if report.status == "blocked" {
                source_diagnostics.push(
                    "windows.registry.userassist is unsupported for this image layout".into(),
                );
            }
        }
        Some(Err(error)) => {
            source_incomplete = true;
            source_diagnostics.push(format!("windows.registry.userassist failed: {error:#}"));
        }
        None => {
            source_incomplete = true;
            source_diagnostics.push(
                "windows.registry.userassist skipped without shared process and hive context"
                    .into(),
            );
        }
    }

    let scheduled_tasks = match (&processes, &hives) {
        (Ok(processes), Some(hives)) => Some(extract_windows_scheduled_tasks(
            image,
            processes,
            hives,
            source_limit,
        )),
        _ => None,
    };
    match scheduled_tasks {
        Some(Ok(report)) => {
            source_count += 1;
            source_records += report.tasks.len();
            source_incomplete |=
                report.status == "incomplete" || report.status == "blocked" || report.truncated;
            note_source_status(
                &mut source_diagnostics,
                "windows.registry.scheduled_tasks",
                report.status,
            );
            for task in report.tasks {
                let description = format!("Scheduled task {}", task.task_path);
                let offset = Some(task.task_key_file_offset);
                push_event(
                    &mut events,
                    task.creation_time_filetime.unwrap_or(0),
                    TimelineEventType::Created,
                    "windows.registry.scheduled_tasks",
                    &description,
                    offset,
                    None,
                    offset,
                    None,
                );
                push_event(
                    &mut events,
                    task.last_run_time_filetime.unwrap_or(0),
                    TimelineEventType::Accessed,
                    "windows.registry.scheduled_tasks",
                    &format!("{description} ran"),
                    offset,
                    None,
                    offset,
                    None,
                );
                push_event(
                    &mut events,
                    task.last_successful_run_time_filetime.unwrap_or(0),
                    TimelineEventType::Accessed,
                    "windows.registry.scheduled_tasks",
                    &format!("{description} ran successfully"),
                    offset,
                    None,
                    offset,
                    None,
                );
            }
            if report.status == "blocked" {
                source_diagnostics.push(
                    "windows.registry.scheduled_tasks is unsupported for this image layout".into(),
                );
            }
        }
        Some(Err(error)) => {
            source_incomplete = true;
            source_diagnostics.push(format!(
                "windows.registry.scheduled_tasks failed: {error:#}"
            ));
        }
        None => {
            source_incomplete = true;
            source_diagnostics.push(
                "windows.registry.scheduled_tasks skipped without shared process and hive context"
                    .into(),
            );
        }
    }

    let amcache = match (&processes, &hives) {
        (Ok(processes), Some(hives)) => Some(extract_windows_amcache(
            image,
            processes,
            hives,
            source_limit,
        )),
        _ => None,
    };
    match amcache {
        Some(Ok(report)) => {
            source_count += 1;
            source_records += report.entries.len();
            source_incomplete |=
                report.status == "incomplete" || report.status == "blocked" || report.truncated;
            note_source_status(
                &mut source_diagnostics,
                "windows.registry.amcache",
                report.status,
            );
            for entry in report.entries {
                let description = format!(
                    "Amcache {} {}",
                    entry.entry_type,
                    entry.path.as_deref().unwrap_or(&entry.key_path)
                );
                let offset = Some(entry.hive_file_offset);
                push_event(
                    &mut events,
                    entry.last_modify_filetime.unwrap_or(0),
                    TimelineEventType::Modified,
                    "windows.registry.amcache",
                    &format!("{description} modified"),
                    offset,
                    None,
                    offset,
                    None,
                );
                push_event(
                    &mut events,
                    entry.create_time_filetime.unwrap_or(0),
                    TimelineEventType::Created,
                    "windows.registry.amcache",
                    &format!("{description} created"),
                    offset,
                    None,
                    offset,
                    None,
                );
            }
            if report.status == "blocked" {
                source_diagnostics
                    .push("windows.registry.amcache is unsupported for this image layout".into());
            }
        }
        Some(Err(error)) => {
            source_incomplete = true;
            source_diagnostics.push(format!("windows.registry.amcache failed: {error:#}"));
        }
        None => {
            source_incomplete = true;
            source_diagnostics.push(
                "windows.registry.amcache skipped without shared process and hive context".into(),
            );
        }
    }

    let threads = match &processes {
        Ok(processes) => Some(extract_windows_threads(image, processes, source_limit)),
        Err(_) => None,
    };
    match threads {
        Some(Ok(report)) => {
            source_count += 1;
            source_records += report.threads.len();
            source_incomplete |= report.status == "incomplete" || report.truncated;
            note_source_status(&mut source_diagnostics, "windows.thrdscan", report.status);
            for thread in report.threads {
                let description = format!(
                    "Thread TID {} in PID {} (offset {:#x})",
                    thread.thread_id, thread.process_id, thread.file_offset
                );
                push_event(
                    &mut events,
                    thread.create_time_filetime,
                    TimelineEventType::Created,
                    "windows.thrdscan",
                    &description,
                    Some(thread.file_offset),
                    None,
                    Some(thread.file_offset),
                    None,
                );
                push_event(
                    &mut events,
                    thread.exit_time_filetime,
                    TimelineEventType::Modified,
                    "windows.thrdscan",
                    &description,
                    Some(thread.file_offset),
                    None,
                    Some(thread.file_offset),
                    None,
                );
            }
        }
        Some(Err(error)) => {
            source_incomplete = true;
            source_diagnostics.push(format!("windows.thrdscan failed: {error:#}"));
        }
        None => {
            source_incomplete = true;
            source_diagnostics.push("windows.thrdscan skipped without process context".into());
        }
    }

    let unloaded_modules = match &processes {
        Ok(processes) => Some(extract_windows_unloaded_modules(image, processes, 1024)),
        Err(_) => None,
    };
    match unloaded_modules {
        Some(Ok(report)) => {
            source_count += 1;
            source_records += report.modules.len();
            source_incomplete |=
                report.status == "incomplete" || report.status == "blocked" || report.truncated;
            note_source_status(
                &mut source_diagnostics,
                "windows.unloadedmodules",
                report.status,
            );
            for module in report.modules {
                push_event(
                    &mut events,
                    module.current_time_filetime,
                    TimelineEventType::Changed,
                    "windows.unloadedmodules",
                    &format!(
                        "Unloaded module {} (array index {})",
                        module.name, module.array_index
                    ),
                    None,
                    None,
                    None,
                    None,
                );
            }
            if report.status == "blocked" {
                source_diagnostics.push(
                    "windows.unloadedmodules requires a supported image-matched AMD64 PDB".into(),
                );
                source_diagnostics.extend(
                    report
                        .diagnostics
                        .iter()
                        .map(|diagnostic| format!("windows.unloadedmodules: {diagnostic}")),
                );
            }
        }
        Some(Err(error)) => {
            source_incomplete = true;
            source_diagnostics.push(format!("windows.unloadedmodules failed: {error:#}"));
        }
        None => {
            source_incomplete = true;
            source_diagnostics
                .push("windows.unloadedmodules skipped without process context".into());
        }
    }

    let network = match &processes {
        Ok(processes) => Some(extract_windows_network(
            image,
            processes,
            None,
            source_limit,
        )),
        Err(_) => None,
    };
    match network {
        Some(Ok(report)) => {
            source_count += 1;
            source_records += report.endpoints.len();
            source_incomplete |=
                report.status == "incomplete" || report.status == "blocked" || report.truncated;
            note_source_status(&mut source_diagnostics, "windows.netscan", report.status);
            for endpoint in report.endpoints {
                let description = format!(
                    "Network connection: PID {:?} {} {}:{} -> {}:{} ({:?}, {})",
                    endpoint.pid,
                    endpoint
                        .process_name
                        .as_deref()
                        .unwrap_or("<unknown process>"),
                    endpoint.local_address,
                    endpoint.local_port,
                    endpoint.foreign_address,
                    endpoint.foreign_port,
                    endpoint.state,
                    endpoint.protocol,
                );
                push_event(
                    &mut events,
                    endpoint.created_time_filetime.unwrap_or(0),
                    TimelineEventType::Created,
                    "windows.netscan",
                    &description,
                    Some(endpoint.object_file_offset),
                    None,
                    Some(endpoint.object_file_offset),
                    None,
                );
            }
            if report.status == "blocked" {
                if let Some(detail) = report.active_tcp_table_detail.as_deref() {
                    source_diagnostics.push(format!("windows.netscan: {detail}"));
                }
                if let Some(detail) = report.active_socket_table_detail.as_deref() {
                    source_diagnostics.push(format!("windows.netscan: {detail}"));
                }
            }
        }
        Some(Err(error)) => {
            source_incomplete = true;
            source_diagnostics.push(format!("windows.netscan failed: {error:#}"));
        }
        None => {
            source_incomplete = true;
            source_diagnostics.push("windows.netscan skipped without process context".into());
        }
    }

    let sessions = match &processes {
        Ok(processes) => Some(extract_windows_sessions(
            image,
            processes,
            None,
            source_limit,
        )),
        Err(_) => None,
    };
    match sessions {
        Some(Ok(report)) => {
            source_count += 1;
            source_records += report.rows.len();
            source_incomplete |= report.status == "incomplete" || report.truncated;
            note_source_status(&mut source_diagnostics, "windows.sessions", report.status);
            for row in report.rows {
                let Some(username) = row.user_name.as_deref() else {
                    continue;
                };
                let description = format!(
                    "Process {} {} started by user {}",
                    row.pid, row.process_name, username
                );
                push_event(
                    &mut events,
                    row.process_start_filetime.unwrap_or(0),
                    TimelineEventType::Created,
                    "windows.sessions",
                    &description,
                    Some(row.process_object_file_offset),
                    None,
                    Some(row.process_object_file_offset),
                    None,
                );
            }
            source_diagnostics.extend(
                report
                    .diagnostics
                    .iter()
                    .map(|diagnostic| format!("windows.sessions: {diagnostic}")),
            );
        }
        Some(Err(error)) => {
            source_incomplete = true;
            source_diagnostics.push(format!("windows.sessions failed: {error:#}"));
        }
        None => {
            source_incomplete = true;
            source_diagnostics.push("windows.sessions skipped without process context".into());
        }
    }

    events.sort_unstable_by_key(|event| {
        (
            event.timestamp_filetime,
            event.event_type,
            event.source,
            event.source_offset,
        )
    });
    let events_collected = events.len();
    let truncated = events_collected > max_events;
    events.truncate(max_events);
    let event_count = events.len();
    let status = if truncated || source_incomplete {
        "incomplete"
    } else if events.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    Ok(TimelineResult {
        extractor: "timeliner",
        status,
        source_count,
        source_records,
        event_count,
        events_collected,
        events,
        result_limit: max_events,
        truncated,
        source_diagnostics,
        completed_checks: vec![
            "bounded Windows MFT, Shimcache, UserAssist, Scheduled Tasks, Amcache, thread, unloaded-module, network, and session sources were queried".into(),
            "a shared process context and registry-hive walk were reused across related sources".into(),
            "valid Windows FILETIMEs were converted and available events were sorted chronologically".into(),
        ],
        limitations: vec![
            "Only Windows sources are currently included; Linux and macOS timeline sources remain pending. Process creation events are included through session-associated rows when user attribution is available.",
            "Each source has its own result cap. A partial or blocked source keeps the overall timeline incomplete and is listed in source_diagnostics.",
            "Carved MFT records, registry artifacts, threads, and unloaded-module rows can be stale or smeared; timeline rows are evidence candidates, not proof that an action succeeded.",
            "FILETIME display follows Volatility's whole-second UTC rendering; raw FILETIME and Unix microseconds retain stored subsecond values.",
        ],
    })
}

#[allow(clippy::too_many_arguments)]
fn push_event(
    events: &mut Vec<TimelineEvent>,
    filetime: u64,
    event_type: TimelineEventType,
    source: &'static str,
    description: &str,
    source_offset: Option<u64>,
    record_number: Option<u32>,
    record_file_offset: Option<u64>,
    attribute_file_offset: Option<u64>,
) {
    if filetime == 0 {
        return;
    }
    let Some(timestamp_unix_microseconds) = filetime_to_unix_microseconds(filetime) else {
        return;
    };
    events.push(TimelineEvent {
        timestamp_filetime: filetime,
        timestamp_unix_microseconds,
        timestamp_utc: crate::windows_threads::format_filetime(filetime),
        event_type,
        source,
        description: description.to_string(),
        source_offset,
        record_number,
        record_file_offset,
        attribute_file_offset,
    });
}

fn filetime_to_unix_microseconds(filetime: u64) -> Option<i64> {
    const WINDOWS_TO_UNIX_EPOCH_SECONDS: i128 = 11_644_473_600;
    const TICKS_PER_SECOND: i128 = 10_000_000;
    const MIN_VALID_FILETIME: u64 = 116_444_736_000_000_000;
    const MAX_VALID_FILETIME: u64 = 2_650_467_743_999_999_990;
    if !(MIN_VALID_FILETIME..=MAX_VALID_FILETIME).contains(&filetime) {
        return None;
    }
    let ticks = i128::from(filetime);
    let microseconds = (ticks - WINDOWS_TO_UNIX_EPOCH_SECONDS * TICKS_PER_SECOND).div_euclid(10);
    i64::try_from(microseconds).ok()
}

fn note_source_status(diagnostics: &mut Vec<String>, source: &str, status: &str) {
    if matches!(status, "incomplete" | "blocked") {
        diagnostics.push(format!("{source} returned {status}"));
    }
}
