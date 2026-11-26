use anyhow::Result;
use serde::Serialize;
use std::collections::HashMap;
use std::path::Path;

use crate::image::MemoryImage;
use crate::windows_envars::{WindowsEnvironmentVariable, extract_windows_envars};
use crate::windows_processes::{WindowsProcess, WindowsProcessResult, scan_windows_processes};
use crate::windows_symbols::{read_windows_pdb_type_layouts, resolve_windows_kernel_pdb};
use crate::x86_paging::read_virtual_range_windows_x86_64;

const MAX_ROWS: usize = 100_000;
const WIN7_CREATE_TIME_OFFSET: usize = 0x168;
const XP_CREATE_TIME_OFFSET: usize = 0x70;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsSessionProcess {
    pub session_id: Option<u32>,
    pub session_id_status: &'static str,
    pub session_type: Option<String>,
    pub pid: u64,
    pub process_name: String,
    pub user_name: Option<String>,
    pub user_domain: Option<String>,
    pub process_start_filetime: Option<u64>,
    pub process_start_time: Option<String>,
    pub process_object_file_offset: u64,
    pub active_list_member: Option<bool>,
    pub environment_status: &'static str,
    pub diagnostics: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsSessionsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub session_id_source: &'static str,
    pub active_list_status: &'static str,
    pub environment_status: &'static str,
    pub rows: Vec<WindowsSessionProcess>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

pub fn scan_windows_sessions(
    image: &MemoryImage,
    pid_filter: Option<u64>,
    max_results: usize,
) -> Result<WindowsSessionsResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    extract_windows_sessions(image, &processes, pid_filter, max_results)
}

pub fn extract_windows_sessions(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    pid_filter: Option<u64>,
    max_results: usize,
) -> Result<WindowsSessionsResult> {
    let max_results = max_results.clamp(1, MAX_ROWS);
    let process_rows = processes
        .processes
        .iter()
        .filter(|process| pid_filter.is_none_or(|pid| process.pid == pid))
        .filter(|process| {
            processes.active_list_status != "complete" || process.active_list_member == Some(true)
        })
        .collect::<Vec<_>>();
    let environment = extract_windows_envars(image, processes, pid_filter, MAX_ROWS)?;
    let environment_map = map_environment(&environment.variables);
    let mut diagnostics = Vec::new();
    if processes.active_list_status != "complete" {
        diagnostics.push(format!(
            "active process list status is {}; session rows may include stale or unlinked EPROCESS candidates",
            processes.active_list_status
        ));
    }

    let offsets = resolve_session_offsets(image, processes);
    diagnostics.extend(offsets.diagnostics.iter().cloned());
    let system_dtb = processes
        .processes
        .iter()
        .find(|process| process.pid == 4)
        .map(|process| process.directory_table_base)
        .filter(|dtb| *dtb != 0);
    if system_dtb.is_none() {
        diagnostics.push("PID 4 System page tables are unavailable for session-space reads".into());
    }
    let mut rows = Vec::new();
    let mut truncated = processes.truncated || environment.truncated;
    let mut incomplete_rows = 0usize;
    for process in process_rows {
        if rows.len() >= max_results {
            truncated = true;
            break;
        }
        let env_status = environment
            .processes
            .iter()
            .find(|row| row.process_object_file_offset == process.file_offset)
            .map(|row| row.status)
            .unwrap_or("unavailable");
        let mut row_diagnostics = Vec::new();
        let (session_id, session_id_status) = match (
            offsets.eprocess_session,
            offsets.session_id,
            offsets.process_size,
            offsets.session_size,
            system_dtb,
        ) {
            (
                Some(session_offset),
                Some(session_id_offset),
                Some(process_size),
                Some(session_size),
                Some(dtb),
            ) if session_offset
                .checked_add(8)
                .is_some_and(|end| end <= process_size)
                && session_id_offset
                    .checked_add(4)
                    .is_some_and(|end| end <= session_size) =>
            {
                read_session_id(image, process, dtb, session_offset, session_id_offset)
            }
            _ => (None, "unavailable"),
        };
        if session_id_status == "unavailable" {
            row_diagnostics
                .push("session ID is unavailable or failed bounds/value validation".into());
        }
        let create_time_offset = offsets
            .create_time
            .or_else(|| fixed_create_time_offset(processes.selected_layout));
        let process_start_filetime = create_time_offset
            .filter(|offset| {
                offsets
                    .process_size
                    .is_none_or(|size| offset.checked_add(8).is_some_and(|end| end <= size))
            })
            .and_then(|offset| read_process_u64(image, process, offset))
            .filter(|value| *value != 0 && *value != u64::MAX);
        let process_start_time = process_start_filetime
            .map(crate::windows_threads::format_filetime)
            .filter(|value| !value.is_empty());
        if process_start_filetime.is_none() {
            row_diagnostics.push("process creation FILETIME is unavailable".into());
        }

        let variables = environment_map.get(&process.file_offset);
        let user_name = variables.and_then(|values| values.get("username")).cloned();
        let user_domain = variables
            .and_then(|values| values.get("userdomain"))
            .cloned();
        let session_type = variables
            .and_then(|values| values.get("sessionname"))
            .cloned();
        if env_status != "found" && process.peb_address.is_some() {
            row_diagnostics.push(format!("environment variables are {env_status}"));
        }
        if !row_diagnostics.is_empty() {
            incomplete_rows += 1;
        }
        rows.push(WindowsSessionProcess {
            session_id,
            session_id_status,
            session_type,
            pid: process.pid,
            process_name: process.image_name.clone(),
            user_name,
            user_domain,
            process_start_filetime,
            process_start_time,
            process_object_file_offset: process.file_offset,
            active_list_member: process.active_list_member,
            environment_status: env_status,
            diagnostics: row_diagnostics,
        });
    }
    if incomplete_rows > 0 {
        diagnostics.push(format!(
            "{incomplete_rows} process row(s) have missing session, time, or environment fields"
        ));
    }
    let status = if processes.status == "blocked" || environment.status == "blocked" {
        "blocked"
    } else if processes.status != "found"
        || environment.status == "incomplete"
        || truncated
        || incomplete_rows > 0
    {
        "incomplete"
    } else if rows.is_empty() {
        "not_found"
    } else {
        "found"
    };
    Ok(WindowsSessionsResult {
        extractor: "windows-sessions",
        status,
        selected_layout: processes.selected_layout,
        session_id_source: if offsets.session_id_fallback && offsets.eprocess_session.is_some() {
            "identity-matched _EPROCESS.Session pointer and Windows 11 24H2 offset-8 session ID fallback"
        } else if offsets.eprocess_session.is_some() && offsets.session_id.is_some() {
            "identity-matched _EPROCESS.Session pointer and _MM_SESSION_SPACE.SessionId PDB members"
        } else {
            "unavailable: matching PDB session-space members were not recovered"
        },
        active_list_status: processes.active_list_status,
        environment_status: environment.status,
        rows,
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks: vec![
            "process candidates were filtered by a validated active process list when available".into(),
            "USERNAME, USERDOMAIN, and SESSIONNAME were read from the process environment block when available".into(),
            "session IDs were read through _EPROCESS.Session into _MM_SESSION_SPACE, or the validated Windows 11 24H2 offset-8 fallback".into(),
            "CreateTime fields were read only when PDB member offsets passed structure bounds".into(),
        ],
        limitations: vec![
            "Session IDs use matching PDB layouts or pinned Windows 7 SP1 x64 offsets; fixed XP session-space reads remain unsupported.",
            "Windows process environments are currently supported on Windows 7 SP1 x64, XP SP2/SP3 x86, and builds with a matching PDB environment layout.",
            "This reports per-process session context like Volatility 3; it does not enumerate GUI _MM_SESSION_SPACE pools, window stations, or desktops.",
            "Image comparison with Volatility is pending.",
        ],
    })
}

struct SessionOffsets {
    eprocess_session: Option<usize>,
    session_id: Option<usize>,
    create_time: Option<usize>,
    process_size: Option<usize>,
    session_size: Option<usize>,
    session_id_fallback: bool,
    diagnostics: Vec<String>,
}

fn resolve_session_offsets(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
) -> SessionOffsets {
    if processes.selected_layout == Some("Windows 6.1.7601 x64") {
        return SessionOffsets {
            eprocess_session: Some(0x2d8),
            session_id: Some(0x8),
            create_time: Some(WIN7_CREATE_TIME_OFFSET),
            process_size: Some(0x340),
            session_size: Some(0x1f80),
            session_id_fallback: false,
            diagnostics: vec![
                "using the pinned Windows 7 SP1 x64 EPROCESS.Session and MM_SESSION_SPACE.SessionId offsets".into(),
            ],
        };
    }
    let mut diagnostics = Vec::new();
    let pdb_path = processes
        .symbol_source
        .as_deref()
        .map(Path::new)
        .map(Path::to_path_buf)
        .or_else(|| resolve_windows_kernel_pdb(image).ok().flatten());
    let Some(path) = pdb_path else {
        diagnostics.push("no matching kernel PDB is available for session-ID recovery".into());
        return SessionOffsets {
            eprocess_session: None,
            session_id: None,
            create_time: None,
            process_size: None,
            session_size: None,
            session_id_fallback: false,
            diagnostics,
        };
    };
    let layouts = match read_windows_pdb_type_layouts(&path, &["_EPROCESS", "_MM_SESSION_SPACE"]) {
        Ok(layouts) => layouts,
        Err(error) => {
            diagnostics.push(format!(
                "could not read session layouts from verified PDB: {error:#}"
            ));
            return SessionOffsets {
                eprocess_session: None,
                session_id: None,
                create_time: None,
                process_size: None,
                session_size: None,
                session_id_fallback: false,
                diagnostics,
            };
        }
    };
    let Some(layout) = layouts.get("_EPROCESS") else {
        diagnostics.push("matching PDB does not contain a complete _EPROCESS layout".into());
        return SessionOffsets {
            eprocess_session: None,
            session_id: None,
            create_time: None,
            process_size: None,
            session_size: None,
            session_id_fallback: false,
            diagnostics,
        };
    };
    let member = |name: &str| {
        layout
            .members
            .get(name)
            .and_then(|offset| usize::try_from(*offset).ok())
    };
    let create_time = member("CreateTime");
    let eprocess_session = member("Session");
    let process_size = usize::try_from(layout.size).ok();
    if eprocess_session.is_none() {
        diagnostics.push("matching _EPROCESS type lacks a Session pointer member".into());
    }
    let session_layout = layouts.get("_MM_SESSION_SPACE");
    let session_member = session_layout.and_then(|layout| {
        layout
            .members
            .get("SessionId")
            .and_then(|offset| usize::try_from(*offset).ok())
            .zip(usize::try_from(layout.size).ok())
    });
    let (session_id, session_size, session_id_fallback) = if let Some((offset, size)) =
        session_member
    {
        (Some(offset), Some(size), false)
    } else if image
        .windows_crash_dump_info()
        .is_some_and(|dump| dump.architecture == "x64" && dump.minor_version == 26100)
    {
        diagnostics.push(
            "_MM_SESSION_SPACE is absent from the matching Windows 11 24H2 PDB; using Volatility's documented SessionId offset 8 fallback".into(),
        );
        (Some(8), Some(12), true)
    } else {
        diagnostics.push("matching PDB does not describe _MM_SESSION_SPACE.SessionId".into());
        (None, None, false)
    };
    SessionOffsets {
        eprocess_session,
        session_id,
        create_time,
        process_size,
        session_size,
        session_id_fallback,
        diagnostics,
    }
}

/// Recover per-process session IDs without scanning environment blocks.
pub(crate) fn recover_windows_session_ids(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
) -> (HashMap<u64, u32>, Vec<String>) {
    recover_windows_session_ids_inner(image, processes, true)
}

pub(crate) fn recover_windows_session_ids_for_candidates(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
) -> (HashMap<u64, u32>, Vec<String>) {
    recover_windows_session_ids_inner(image, processes, false)
}

fn recover_windows_session_ids_inner(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    active_only: bool,
) -> (HashMap<u64, u32>, Vec<String>) {
    let offsets = resolve_session_offsets(image, processes);
    let mut diagnostics = offsets.diagnostics.clone();
    let mut session_ids = HashMap::new();
    let system_dtb = processes
        .processes
        .iter()
        .find(|process| process.pid == 4)
        .map(|process| process.directory_table_base)
        .filter(|dtb| *dtb != 0);
    let Some(system_dtb) = system_dtb else {
        diagnostics.push("PID 4 System page tables are unavailable for session-space reads".into());
        return (session_ids, diagnostics);
    };
    let (Some(session_offset), Some(session_id_offset), Some(process_size), Some(session_size)) = (
        offsets.eprocess_session,
        offsets.session_id,
        offsets.process_size,
        offsets.session_size,
    ) else {
        diagnostics.push("session ID offsets are unavailable for this Windows layout".into());
        return (session_ids, diagnostics);
    };
    if session_offset
        .checked_add(8)
        .is_none_or(|end| end > process_size)
        || session_id_offset
            .checked_add(4)
            .is_none_or(|end| end > session_size)
    {
        diagnostics.push("session ID offsets are outside their declared structure bounds".into());
        return (session_ids, diagnostics);
    }
    let mut unreadable = 0usize;
    for process in processes
        .processes
        .iter()
        .filter(|process| !active_only || process.active_list_member == Some(true))
    {
        let (session_id, status) = read_session_id(
            image,
            process,
            system_dtb,
            session_offset,
            session_id_offset,
        );
        if let Some(session_id) = session_id {
            session_ids.insert(process.pid, session_id);
        } else if status == "unavailable" {
            unreadable += 1;
        }
    }
    if unreadable > 0 {
        diagnostics.push(format!(
            "Session IDs could not be read or validated for {unreadable} process candidate(s)"
        ));
    }
    (session_ids, diagnostics)
}

fn read_session_id(
    image: &MemoryImage,
    process: &WindowsProcess,
    system_dtb: u64,
    eprocess_session_offset: usize,
    session_id_offset: usize,
) -> (Option<u32>, &'static str) {
    let Some(session_address) = read_process_u64(image, process, eprocess_session_offset) else {
        return (None, "unavailable");
    };
    if session_address == 0 {
        return (None, "not_applicable");
    }
    if session_address < 0xffff_8000_0000_0000 || session_address & 7 != 0 {
        return (None, "unavailable");
    }
    let Some(address) = session_address.checked_add(session_id_offset as u64) else {
        return (None, "unavailable");
    };
    let Ok(bytes) = read_virtual_range_windows_x86_64(image, system_dtb, address, 4) else {
        return (None, "unavailable");
    };
    let Ok(value_bytes) = <[u8; 4]>::try_from(bytes.as_slice()) else {
        return (None, "unavailable");
    };
    let value = u32::from_le_bytes(value_bytes);
    if value > 1_000_000 {
        (None, "unavailable")
    } else {
        (Some(value), "found")
    }
}

fn fixed_create_time_offset(layout: Option<&str>) -> Option<usize> {
    match layout? {
        "Windows 6.1.7601 x64" => Some(WIN7_CREATE_TIME_OFFSET),
        "Windows XP SP2 x86" | "Windows XP SP3 x86" => Some(XP_CREATE_TIME_OFFSET),
        _ => None,
    }
}

fn read_process_u64(image: &MemoryImage, process: &WindowsProcess, offset: usize) -> Option<u64> {
    let file_offset = process.file_offset.checked_add(offset as u64)?;
    let bytes = image.read_file_range(file_offset, 8).ok()?;
    Some(u64::from_le_bytes(bytes.try_into().ok()?))
}

fn map_environment(
    variables: &[WindowsEnvironmentVariable],
) -> HashMap<u64, HashMap<String, String>> {
    let mut output = HashMap::<u64, HashMap<String, String>>::new();
    for variable in variables {
        output
            .entry(variable.process_object_file_offset)
            .or_default()
            .insert(variable.name.to_ascii_lowercase(), variable.value.clone());
    }
    output
}
