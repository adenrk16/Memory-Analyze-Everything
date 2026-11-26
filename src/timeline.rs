use anyhow::Result;
use serde::Serialize;

use crate::image::{ImageFormat, MemoryImage};
use crate::linux_banner::extract_linux_banners;
use crate::linux_bash_history::scan_linux_bash_history_with_tasks;
use crate::linux_boottime::scan_linux_boottime_with_tasks;
use crate::linux_lsof::scan_linux_lsof_with_tasks;
use crate::linux_processes::scan_linux_processes_with_threads;
use crate::macos_bash::scan_macos_bash;
use crate::macos_version::scan_macos_version;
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
    pub timestamp_filetime: Option<u64>,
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

/// Detect the image OS and aggregate its available timestamp sources.
pub fn scan_timeline(image: &MemoryImage, max_events: usize) -> Result<TimelineResult> {
    if image.format() == ImageFormat::WindowsCrashDump {
        return scan_windows_timeline_sources(image, max_events);
    }
    if image.format() == ImageFormat::ElfCore {
        return scan_linux_timeline_sources(image, max_events);
    }
    if !extract_linux_banners(image, 1)?.banners.is_empty() {
        return scan_linux_timeline_sources(image, max_events);
    }
    if !scan_macos_version(image, 1)?.banners.is_empty() {
        return scan_macos_timeline_sources(image, max_events);
    }
    // Windows raw captures lack a universally reliable container signature;
    // retain the existing PDB/profile-driven Windows extraction fallback.
    scan_windows_timeline_sources(image, max_events)
}

fn scan_windows_timeline_sources(image: &MemoryImage, max_events: usize) -> Result<TimelineResult> {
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
            event.timestamp_unix_microseconds,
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
            "This Windows timeline omits process creation events when session user attribution is unavailable; Linux and macOS events are added by the platform-specific dispatch paths.",
            "Each source has its own result cap. A partial or blocked source keeps the overall timeline incomplete and is listed in source_diagnostics.",
            "Carved MFT records, registry artifacts, threads, and unloaded-module rows can be stale or smeared; timeline rows are evidence candidates, not proof that an action succeeded.",
            "FILETIME display follows Volatility's whole-second UTC rendering; raw FILETIME and Unix microseconds retain stored subsecond values.",
        ],
    })
}

fn scan_linux_timeline_sources(image: &MemoryImage, max_events: usize) -> Result<TimelineResult> {
    let max_events = max_events.clamp(1, MAX_EVENTS);
    let source_limit = max_events.min(MAX_SOURCE_ROWS).max(1);
    let mut events = Vec::new();
    let mut source_count = 0usize;
    let mut source_records = 0usize;
    let mut source_incomplete = false;
    let mut source_diagnostics = Vec::new();
    let tasks = match scan_linux_processes_with_threads(image, 100_000) {
        Ok(tasks) => tasks,
        Err(error) => {
            source_incomplete = true;
            source_diagnostics.push(format!("linux.pslist process context failed: {error:#}"));
            return finish_timeline(
                events,
                source_count,
                source_records,
                source_incomplete,
                source_diagnostics,
                max_events,
                vec!["No Linux timeline source could run without process context."],
            );
        }
    };

    match scan_linux_bash_history_with_tasks(image, &tasks, None, source_limit) {
        Ok(report) => {
            source_count += 1;
            source_records += report.total_entry_count;
            source_incomplete |= source_status_is_incomplete(report.status) || report.truncated;
            note_source_status(&mut source_diagnostics, "linux.bash", report.status);
            for process in report.processes {
                if let Some(diagnostic) = process.diagnostic {
                    source_diagnostics
                        .push(format!("linux.bash PID {}: {diagnostic}", process.pid));
                }
                for entry in process.entries {
                    push_unix_seconds_event(
                        &mut events,
                        entry.timestamp_unix_seconds,
                        TimelineEventType::Created,
                        "linux.bash",
                        &format!("{} ({}): {}", entry.process_name, entry.pid, entry.command),
                        Some(entry.entry_virtual_address),
                        None,
                        None,
                        None,
                    );
                }
            }
        }
        Err(error) => {
            source_incomplete = true;
            source_diagnostics.push(format!("linux.bash failed: {error:#}"));
        }
    }

    match scan_linux_boottime_with_tasks(image, &tasks) {
        Ok(report) => {
            source_count += 1;
            source_records += report.boot_times.len();
            source_incomplete |= report.status != "complete";
            note_source_status(&mut source_diagnostics, "linux.boottime", report.status);
            if report.boot_times.is_empty() {
                if let Some(timestamp) = report.boot_time_unix_nanoseconds {
                    push_unix_nanoseconds_event(
                        &mut events,
                        timestamp,
                        TimelineEventType::Created,
                        "linux.boottime",
                        "System boot time",
                        None,
                    );
                }
            } else {
                for boot_time in report.boot_times {
                    push_unix_nanoseconds_event(
                        &mut events,
                        boot_time.boot_time_unix_nanoseconds,
                        TimelineEventType::Created,
                        "linux.boottime",
                        &format!(
                            "System boot time for time namespace {:?} (representative PID {:?})",
                            boot_time.time_namespace_id, boot_time.representative_pid
                        ),
                        None,
                    );
                }
            }
            if report.status == "partial" || report.status == "incomplete" {
                source_diagnostics.extend(
                    report
                        .limitations
                        .iter()
                        .map(|item| format!("linux.boottime: {item}")),
                );
            }
            source_count += 1;
            let process_creation_times = tasks
                .tasks
                .iter()
                .filter(|task| {
                    task.active_list_member == Some(true) && task.start_time_ns.is_some()
                })
                .count();
            let active_tasks = tasks
                .tasks
                .iter()
                .filter(|task| task.active_list_member == Some(true))
                .count();
            source_records += process_creation_times;
            if process_creation_times < active_tasks {
                source_incomplete = true;
                source_diagnostics.push(format!(
                    "linux.pslist recovered start timestamps for {process_creation_times} of {active_tasks} active tasks"
                ));
            }
            if tasks.active_list_status != "complete" {
                source_incomplete = true;
                source_diagnostics.push(format!(
                    "linux.pslist active task traversal is {}",
                    tasks.active_list_status
                ));
            }
            if let Some(boot_time) = report.boot_time_unix_nanoseconds {
                let boot_time = boot_time.div_euclid(1_000_000_000) * 1_000_000_000;
                for task in tasks.tasks.iter().filter(|task| {
                    task.active_list_member == Some(true) && task.start_time_ns.is_some()
                }) {
                    let Some(timestamp) = task
                        .start_time_ns
                        .and_then(|start| i64::try_from(start).ok())
                        .and_then(|start| boot_time.checked_add(start))
                    else {
                        continue;
                    };
                    push_unix_nanoseconds_event(
                        &mut events,
                        timestamp,
                        TimelineEventType::Created,
                        "linux.pslist",
                        &format!(
                            "Process {}/{} {} ({:#x})",
                            task.tgid,
                            task.pid,
                            task.comm,
                            task.kernel_virtual_address.unwrap_or(task.file_offset)
                        ),
                        task.kernel_virtual_address,
                    );
                }
            } else if process_creation_times > 0 {
                source_incomplete = true;
                source_diagnostics.push(
                    "linux.pslist task start times were recovered, but the root boot time was unavailable".into(),
                );
            }
        }
        Err(error) => {
            source_incomplete = true;
            source_diagnostics.push(format!("linux.boottime failed: {error:#}"));
        }
    }

    match scan_linux_lsof_with_tasks(image, &tasks, None, false, source_limit) {
        Ok(report) => {
            source_count += 1;
            source_records += report.descriptor_count;
            source_incomplete |= report.status == "incomplete" || report.truncated;
            note_source_status(&mut source_diagnostics, "linux.lsof", report.status);
            for file in report.files {
                if let Some(diagnostic) = file.diagnostic {
                    source_diagnostics.push(format!(
                        "linux.lsof PID/TID {}/{} FD {}: {diagnostic}",
                        file.tgid, file.pid, file.fd
                    ));
                }
                let description = format!(
                    "Process {} ({}/{}) opened {} (FD {})",
                    file.process,
                    file.tgid,
                    file.pid,
                    file.path.as_deref().unwrap_or("<unknown path>"),
                    file.fd
                );
                for (event_type, seconds, nanoseconds) in [
                    (
                        TimelineEventType::Changed,
                        file.changed_unix_seconds,
                        file.changed_nanoseconds,
                    ),
                    (
                        TimelineEventType::Modified,
                        file.modified_unix_seconds,
                        file.modified_nanoseconds,
                    ),
                    (
                        TimelineEventType::Accessed,
                        file.accessed_unix_seconds,
                        file.accessed_nanoseconds,
                    ),
                ] {
                    if let (Some(seconds), Some(nanoseconds)) = (seconds, nanoseconds) {
                        push_unix_seconds_nanos_event(
                            &mut events,
                            seconds,
                            nanoseconds,
                            event_type,
                            "linux.lsof",
                            &description,
                            file.inode_address,
                        );
                    }
                }
            }
            if report.truncated {
                source_diagnostics.push("linux.lsof reached its source-row limit".into());
            }
        }
        Err(error) => {
            source_incomplete = true;
            source_diagnostics.push(format!("linux.lsof failed: {error:#}"));
        }
    }

    finish_timeline(
        events,
        source_count,
        source_records,
        source_incomplete,
        source_diagnostics,
        max_events,
        vec![
            "Linux Bash history, inode timestamps, timekeeper-derived boot times, and process creation times were queried using a shared process inventory.",
            "Inode access/change/modification events use profile-described timestamps; active-task creation events combine nanosecond start fields and root timekeeper boot time.",
        ],
    )
}

fn scan_macos_timeline_sources(image: &MemoryImage, max_events: usize) -> Result<TimelineResult> {
    let max_events = max_events.clamp(1, MAX_EVENTS);
    let source_limit = max_events.min(MAX_SOURCE_ROWS).max(1);
    let mut events = Vec::new();
    let mut source_count = 0usize;
    let mut source_records = 0usize;
    let mut source_incomplete = false;
    let mut source_diagnostics = Vec::new();
    match scan_macos_bash(image, None, source_limit, None) {
        Ok(report) => {
            source_count += 1;
            source_records += report.total_entry_count;
            source_incomplete |= source_status_is_incomplete(report.status) || report.truncated;
            note_source_status(&mut source_diagnostics, "mac.bash", report.status);
            for process in report.processes {
                if let Some(diagnostic) = process.diagnostic {
                    source_diagnostics.push(format!("mac.bash PID {}: {diagnostic}", process.pid));
                }
                for entry in process.entries {
                    push_unix_seconds_event(
                        &mut events,
                        entry.timestamp_unix_seconds,
                        TimelineEventType::Created,
                        "mac.bash",
                        &format!("{} ({}): {}", entry.process_name, entry.pid, entry.command),
                        Some(entry.entry_virtual_address),
                        None,
                        None,
                        None,
                    );
                }
            }
        }
        Err(error) => {
            source_incomplete = true;
            source_diagnostics.push(format!("mac.bash failed: {error:#}"));
        }
    }
    finish_timeline(
        events,
        source_count,
        source_records,
        source_incomplete,
        source_diagnostics,
        max_events,
        vec![
            "macOS Bash history timestamps from recovered shell history entries were queried.",
            "Volatility macOS process creation-time events and other macOS timeline sources remain pending.",
        ],
    )
}

fn finish_timeline(
    mut events: Vec<TimelineEvent>,
    source_count: usize,
    source_records: usize,
    source_incomplete: bool,
    source_diagnostics: Vec<String>,
    max_events: usize,
    completed_checks: Vec<&'static str>,
) -> Result<TimelineResult> {
    events.sort_unstable_by_key(|event| {
        (
            event.timestamp_unix_microseconds,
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
        completed_checks: completed_checks.into_iter().map(str::to_string).collect(),
        limitations: vec![
            "Each source has its own result cap. A partial or blocked source keeps the aggregate incomplete and is listed in source_diagnostics.",
            "Recovered shell history and boot metadata are evidence candidates; they do not prove a command completed successfully or explain how the system booted.",
            "Windows FILETIME values retain their raw FILETIME alongside Unix microseconds; Linux and macOS events have no FILETIME value.",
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
        timestamp_filetime: Some(filetime),
        timestamp_unix_microseconds,
        timestamp_utc: format_unix_microseconds(
            timestamp_unix_microseconds.div_euclid(1_000_000) * 1_000_000,
        ),
        event_type,
        source,
        description: description.to_string(),
        source_offset,
        record_number,
        record_file_offset,
        attribute_file_offset,
    });
}

#[allow(clippy::too_many_arguments)]
fn push_unix_seconds_event(
    events: &mut Vec<TimelineEvent>,
    seconds: u64,
    event_type: TimelineEventType,
    source: &'static str,
    description: &str,
    source_offset: Option<u64>,
    record_number: Option<u32>,
    record_file_offset: Option<u64>,
    attribute_file_offset: Option<u64>,
) {
    let Some(microseconds) = i128::from(seconds)
        .checked_mul(1_000_000)
        .and_then(|value| i64::try_from(value).ok())
    else {
        return;
    };
    push_unix_microseconds_event(
        events,
        microseconds,
        event_type,
        source,
        description,
        source_offset,
        record_number,
        record_file_offset,
        attribute_file_offset,
    );
}

#[allow(clippy::too_many_arguments)]
fn push_unix_seconds_nanos_event(
    events: &mut Vec<TimelineEvent>,
    seconds: i64,
    nanoseconds: u32,
    event_type: TimelineEventType,
    source: &'static str,
    description: &str,
    source_offset: Option<u64>,
) {
    let Ok(microseconds) =
        i64::try_from(i128::from(seconds) * 1_000_000 + i128::from(nanoseconds) / 1_000)
    else {
        return;
    };
    push_unix_microseconds_event(
        events,
        microseconds,
        event_type,
        source,
        description,
        source_offset,
        None,
        None,
        None,
    );
}

fn push_unix_nanoseconds_event(
    events: &mut Vec<TimelineEvent>,
    nanoseconds: i64,
    event_type: TimelineEventType,
    source: &'static str,
    description: &str,
    source_offset: Option<u64>,
) {
    let microseconds = nanoseconds.div_euclid(1_000);
    push_unix_microseconds_event(
        events,
        microseconds,
        event_type,
        source,
        description,
        source_offset,
        None,
        None,
        None,
    );
}

#[allow(clippy::too_many_arguments)]
fn push_unix_microseconds_event(
    events: &mut Vec<TimelineEvent>,
    microseconds: i64,
    event_type: TimelineEventType,
    source: &'static str,
    description: &str,
    source_offset: Option<u64>,
    record_number: Option<u32>,
    record_file_offset: Option<u64>,
    attribute_file_offset: Option<u64>,
) {
    events.push(TimelineEvent {
        timestamp_filetime: None,
        timestamp_unix_microseconds: microseconds,
        timestamp_utc: format_unix_microseconds(microseconds),
        event_type,
        source,
        description: description.to_string(),
        source_offset,
        record_number,
        record_file_offset,
        attribute_file_offset,
    });
}

pub(crate) fn format_unix_microseconds(timestamp: i64) -> String {
    let seconds = timestamp.div_euclid(1_000_000);
    let micros = timestamp.rem_euclid(1_000_000);
    let days = seconds.div_euclid(86_400);
    let seconds_of_day = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = seconds_of_day / 3600;
    let minute = seconds_of_day % 3600 / 60;
    let second = seconds_of_day % 60;
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}.{micros:06} UTC")
}

fn civil_from_days(days_since_unix_epoch: i64) -> (i64, i64, i64) {
    let z = days_since_unix_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    };
    if month <= 2 {
        year += 1;
    }
    (year, month, day)
}

fn filetime_to_unix_microseconds(filetime: u64) -> Option<i64> {
    const WINDOWS_TO_UNIX_EPOCH_SECONDS: i128 = 11_644_473_600;
    const TICKS_PER_SECOND: i128 = 10_000_000;
    const MAX_VALID_FILETIME: u64 = 2_650_467_743_999_999_990;
    if filetime > MAX_VALID_FILETIME {
        return None;
    }
    let ticks = i128::from(filetime);
    let microseconds = (ticks - WINDOWS_TO_UNIX_EPOCH_SECONDS * TICKS_PER_SECOND).div_euclid(10);
    i64::try_from(microseconds).ok()
}

fn note_source_status(diagnostics: &mut Vec<String>, source: &str, status: &str) {
    if source_status_is_incomplete(status) {
        diagnostics.push(format!("{source} returned {status}"));
    }
}

fn source_status_is_incomplete(status: &str) -> bool {
    matches!(status, "incomplete" | "blocked" | "partial")
}
