use anyhow::Result;
use serde::Serialize;
use std::collections::HashSet;
use std::path::Path;

use crate::image::MemoryImage;
use crate::windows_processes::{
    WindowsProcess, WindowsProcessResult, scan_windows_processes, scan_windows_processes_with_pdb,
};
use crate::windows_symbols::{read_windows_pdb_type_layouts, resolve_windows_kernel_pdb};
use crate::x86_paging::read_virtual_range_windows_x86_64;

const MAX_ROWS: usize = 100_000;
const MAX_JOB_MEMBERS: usize = 16_384;
const MAX_STRUCTURE_SIZE: usize = 0x10000;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsJobLinkRow {
    pub depth: usize,
    pub row_type: &'static str,
    pub process_address: Option<u64>,
    pub process_file_offset: Option<u64>,
    pub image_name: String,
    pub pid: u64,
    pub parent_pid: u64,
    pub process_session_id: Option<u32>,
    pub job_address: u64,
    pub job_session_id: Option<u32>,
    pub wow64: Option<bool>,
    pub total_processes: Option<u32>,
    pub active_processes: Option<u32>,
    pub total_terminated_processes: Option<u32>,
    pub process_image_path: Option<String>,
    pub list_status: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsJobLinksResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub page_frame_source: &'static str,
    pub active_list_status: &'static str,
    pub system_directory_table_base: Option<u64>,
    pub jobs_found: usize,
    pub rows: Vec<WindowsJobLinkRow>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Copy)]
struct ProcessFields {
    size: usize,
    pid: usize,
    parent_pid: usize,
    image_name: usize,
    job: usize,
    job_links: usize,
    wow64_process: Option<usize>,
}

#[derive(Clone, Copy)]
struct JobFields {
    session_id: usize,
    process_list_head: usize,
    total_processes: usize,
    active_processes: usize,
    total_terminated_processes: usize,
}

struct MemberList {
    members: Vec<JobLinkRowData>,
    status: &'static str,
    diagnostic: Option<String>,
}

struct JobLinkRowData {
    address: u64,
    image_name: String,
    pid: u64,
    parent_pid: u64,
    wow64: Option<bool>,
}

pub fn scan_windows_joblinks(
    image: &MemoryImage,
    pid_filter: Option<u64>,
    max_results: usize,
) -> Result<WindowsJobLinksResult> {
    scan_windows_joblinks_with_pdb(image, pid_filter, max_results, None)
}

pub fn scan_windows_joblinks_with_pdb(
    image: &MemoryImage,
    pid_filter: Option<u64>,
    max_results: usize,
    pdb_path: Option<&Path>,
) -> Result<WindowsJobLinksResult> {
    let processes = if let Some(path) = pdb_path {
        scan_windows_processes_with_pdb(image, 100_000, path)?
    } else {
        scan_windows_processes(image, 100_000)?
    };
    extract_windows_joblinks(image, &processes, pid_filter, max_results)
}

pub fn extract_windows_joblinks(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    pid_filter: Option<u64>,
    max_results: usize,
) -> Result<WindowsJobLinksResult> {
    let max_results = max_results.clamp(1, MAX_ROWS);
    let mut diagnostics = Vec::new();
    let Some(pdb_path) = processes
        .symbol_source
        .as_deref()
        .map(Path::new)
        .map(Path::to_path_buf)
        .or_else(|| resolve_windows_kernel_pdb(image).ok().flatten())
    else {
        return Ok(blocked(
            image,
            processes,
            max_results,
            "job-link traversal requires an identity-matched AMD64 kernel PDB",
        ));
    };
    let types = match read_windows_pdb_type_layouts(&pdb_path, &["_EPROCESS", "_EJOB"]) {
        Ok(types) => types,
        Err(error) => {
            return Ok(blocked(
                image,
                processes,
                max_results,
                &format!("could not read _EPROCESS/_EJOB from the matched PDB: {error:#}"),
            ));
        }
    };
    let Some(process_fields) = types.get("_EPROCESS").and_then(process_fields) else {
        return Ok(blocked(
            image,
            processes,
            max_results,
            "matching PDB does not provide bounded _EPROCESS Job, JobLinks, PID, PPID, and ImageFileName members",
        ));
    };
    let Some(job_fields) = types.get("_EJOB").and_then(job_fields) else {
        return Ok(blocked(
            image,
            processes,
            max_results,
            "matching PDB does not provide bounded _EJOB list, session, and process-count members",
        ));
    };
    let system_dtb = processes
        .processes
        .iter()
        .find(|process| process.pid == 4)
        .map(|process| process.directory_table_base)
        .filter(|dtb| *dtb != 0);
    let Some(system_dtb) = system_dtb else {
        return Ok(blocked(
            image,
            processes,
            max_results,
            "PID 4 System page tables are unavailable for reading job objects",
        ));
    };
    let process_rows = processes
        .processes
        .iter()
        .filter(|process| pid_filter.is_none_or(|pid| pid == process.pid))
        .filter(|process| {
            processes.active_list_status != "complete" || process.active_list_member == Some(true)
        })
        .collect::<Vec<_>>();
    let mut rows = Vec::new();
    let mut jobs = HashSet::new();
    let mut truncated = processes.truncated;
    for process in process_rows {
        if rows.len() >= max_results {
            truncated = true;
            break;
        }
        let Some(job_address) = read_process_pointer(image, process, process_fields.job) else {
            diagnostics.push(format!(
                "PID {} at file offset 0x{:x} has an unreadable _EPROCESS.Job field",
                process.pid, process.file_offset
            ));
            continue;
        };
        if job_address == 0 {
            continue;
        }
        if !is_kernel_pointer(job_address) {
            diagnostics.push(format!(
                "PID {} has noncanonical Job pointer 0x{job_address:x}",
                process.pid
            ));
            continue;
        }
        jobs.insert(job_address);
        let (job_session_id, total_processes, active_processes, total_terminated) =
            read_job_fields(image, system_dtb, job_address, job_fields);
        let list = read_job_members(image, system_dtb, job_address, process_fields, job_fields);
        if let Some(diagnostic) = &list.diagnostic {
            diagnostics.push(format!("Job 0x{job_address:x}: {diagnostic}"));
        }
        rows.push(WindowsJobLinkRow {
            depth: 0,
            row_type: "original_process",
            process_address: process.kernel_virtual_address,
            process_file_offset: Some(process.file_offset),
            image_name: process.image_name.clone(),
            pid: process.pid,
            parent_pid: process.parent_pid,
            process_session_id: None,
            job_address,
            job_session_id,
            wow64: read_process_wow64(image, process, process_fields.wow64_process),
            total_processes,
            active_processes,
            total_terminated_processes: total_terminated,
            process_image_path: None,
            list_status: list.status,
        });
        for member in list.members {
            if rows.len() >= max_results {
                truncated = true;
                break;
            }
            rows.push(WindowsJobLinkRow {
                depth: 1,
                row_type: "job_member",
                process_address: Some(member.address),
                process_file_offset: None,
                image_name: member.image_name,
                pid: member.pid,
                parent_pid: member.parent_pid,
                process_session_id: None,
                job_address,
                job_session_id,
                wow64: member.wow64,
                total_processes,
                active_processes,
                total_terminated_processes: total_terminated,
                process_image_path: None,
                list_status: list.status,
            });
        }
    }
    if processes.active_list_status != "complete" {
        diagnostics.push(format!(
            "active process list status is {}; origin rows may include stale EPROCESS candidates",
            processes.active_list_status
        ));
    }
    let list_incomplete = rows.iter().any(|row| row.list_status != "complete");
    let status = if processes.status == "blocked" {
        "blocked"
    } else if processes.status != "found" || truncated || list_incomplete {
        "incomplete"
    } else if rows.is_empty() {
        "not_found"
    } else {
        "found"
    };
    Ok(WindowsJobLinksResult {
        extractor: "windows-joblinks",
        status,
        selected_layout: processes.selected_layout,
        page_frame_source: image.page_frame_source(),
        active_list_status: processes.active_list_status,
        system_directory_table_base: Some(system_dtb),
        jobs_found: jobs.len(),
        rows,
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks: vec![
            "PDB-derived EPROCESS Job pointers and EJOB counts were bounds-checked".into(),
            "EJOB ProcessListHead was traversed with reciprocal-link, owner-job, pointer, cycle, and count bounds".into(),
            "active EPROCESS membership was used to exclude candidate-only processes when complete".into(),
        ],
        limitations: vec![
            "Requires an identity-matched AMD64 kernel PDB with complete _EPROCESS and _EJOB layouts.",
            "Process session IDs and image paths are not included; WOW64 flags are read when their PDB field resolves. Member rows have kernel virtual addresses but no file offsets because virtual-to-file translation is not available for these recovered list entries.",
            "A truncated or malformed ProcessListHead remains incomplete; job membership does not establish process behavior.",
        ],
    })
}

fn process_fields(
    layout: &crate::windows_symbols::WindowsPdbNamedTypeLayout,
) -> Option<ProcessFields> {
    let size = usize::try_from(layout.size).ok()?;
    if size == 0 || size > MAX_STRUCTURE_SIZE {
        return None;
    }
    let member = |name: &str, width: usize| -> Option<usize> {
        let offset = usize::try_from(*layout.members.get(name)?).ok()?;
        (offset.checked_add(width)? <= size).then_some(offset)
    };
    Some(ProcessFields {
        size,
        pid: member("UniqueProcessId", 8)?,
        parent_pid: member("InheritedFromUniqueProcessId", 8)?,
        image_name: member("ImageFileName", 15)?,
        job: member("Job", 8)?,
        job_links: member("JobLinks", 16)?,
        wow64_process: member("Wow64Process", 8).or_else(|| member("WoW64Process", 8)),
    })
}

fn job_fields(layout: &crate::windows_symbols::WindowsPdbNamedTypeLayout) -> Option<JobFields> {
    let size = usize::try_from(layout.size).ok()?;
    if size == 0 || size > MAX_STRUCTURE_SIZE {
        return None;
    }
    let member = |name: &str, width: usize| -> Option<usize> {
        let offset = usize::try_from(*layout.members.get(name)?).ok()?;
        (offset.checked_add(width)? <= size).then_some(offset)
    };
    Some(JobFields {
        session_id: member("SessionId", 4)?,
        process_list_head: member("ProcessListHead", 16)?,
        total_processes: member("TotalProcesses", 4)?,
        active_processes: member("ActiveProcesses", 4)?,
        total_terminated_processes: member("TotalTerminatedProcesses", 4)?,
    })
}

fn read_job_fields(
    image: &MemoryImage,
    dtb: u64,
    job: u64,
    fields: JobFields,
) -> (Option<u32>, Option<u32>, Option<u32>, Option<u32>) {
    let read = |offset: usize| -> Option<u32> {
        let address = job.checked_add(offset as u64)?;
        let bytes = read_virtual_range_windows_x86_64(image, dtb, address, 4).ok()?;
        Some(u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?))
    };
    (
        read(fields.session_id),
        read(fields.total_processes),
        read(fields.active_processes),
        read(fields.total_terminated_processes),
    )
}

fn read_job_members(
    image: &MemoryImage,
    dtb: u64,
    job_address: u64,
    process: ProcessFields,
    job: JobFields,
) -> MemberList {
    let Some(head) = job_address.checked_add(job.process_list_head as u64) else {
        return incomplete_members("EJOB ProcessListHead address overflow".into());
    };
    let Some(head_bytes) = read_virtual(image, dtb, head, 16) else {
        return incomplete_members("EJOB ProcessListHead is unreadable".into());
    };
    let mut next = read_u64(&head_bytes, 0).unwrap_or_default();
    let tail = read_u64(&head_bytes, 8).unwrap_or_default();
    let mut previous = head;
    let mut visited = HashSet::new();
    let mut members = Vec::new();
    while next != head {
        if members.len() >= MAX_JOB_MEMBERS {
            return MemberList {
                members,
                status: "incomplete",
                diagnostic: Some("EJOB member list reached the 16,384-member bound".into()),
            };
        }
        if !is_kernel_pointer(next) || !visited.insert(next) {
            return MemberList {
                members,
                status: "incomplete",
                diagnostic: Some(format!("invalid or repeated EJOB list entry 0x{next:x}")),
            };
        }
        let Some(link_bytes) = read_virtual(image, dtb, next, 16) else {
            return MemberList {
                members,
                status: "incomplete",
                diagnostic: Some(format!("EJOB list entry 0x{next:x} is unreadable")),
            };
        };
        let Some(flink) = read_u64(&link_bytes, 0) else {
            return incomplete_members("EJOB list forward link is truncated".into());
        };
        let Some(blink) = read_u64(&link_bytes, 8) else {
            return incomplete_members("EJOB list backward link is truncated".into());
        };
        if blink != previous || !is_kernel_pointer(flink) && flink != head {
            return MemberList {
                members,
                status: "incomplete",
                diagnostic: Some(format!("EJOB list links are inconsistent at 0x{next:x}")),
            };
        }
        let Some(process_address) = next.checked_sub(process.job_links as u64) else {
            return MemberList {
                members,
                status: "incomplete",
                diagnostic: Some("EJOB entry underflows _EPROCESS.JobLinks".into()),
            };
        };
        let Some(member_bytes) = read_virtual(image, dtb, process_address, process.size) else {
            return MemberList {
                members,
                status: "incomplete",
                diagnostic: Some(format!(
                    "member EPROCESS 0x{process_address:x} is unreadable"
                )),
            };
        };
        let member_job = read_u64(&member_bytes, process.job).unwrap_or_default();
        let pid = read_u64(&member_bytes, process.pid).unwrap_or_default();
        let parent_pid = read_u64(&member_bytes, process.parent_pid).unwrap_or_default();
        let image_name = read_ascii_name(&member_bytes, process.image_name);
        if member_job != job_address || pid == 0 || pid > 1_000_000 || image_name.is_empty() {
            return MemberList {
                members,
                status: "incomplete",
                diagnostic: Some(format!(
                    "member EPROCESS 0x{process_address:x} failed job/PID/name validation"
                )),
            };
        }
        let wow64 = process
            .wow64_process
            .and_then(|offset| read_u64(&member_bytes, offset))
            .map(|pointer| pointer != 0);
        members.push(JobLinkRowData {
            address: process_address,
            image_name,
            pid,
            parent_pid,
            wow64,
        });
        previous = next;
        next = flink;
    }
    if tail != previous {
        return MemberList {
            members,
            status: "incomplete",
            diagnostic: Some("EJOB head backward link does not match the final member".into()),
        };
    }
    MemberList {
        members,
        status: "complete",
        diagnostic: None,
    }
}

fn read_process_pointer(
    image: &MemoryImage,
    process: &WindowsProcess,
    offset: usize,
) -> Option<u64> {
    let file_offset = process.file_offset.checked_add(offset as u64)?;
    let bytes = image.read_file_range(file_offset, 8).ok()?;
    read_u64(bytes, 0)
}

fn read_process_wow64(
    image: &MemoryImage,
    process: &WindowsProcess,
    offset: Option<usize>,
) -> Option<bool> {
    offset
        .and_then(|offset| read_process_pointer(image, process, offset))
        .map(|pointer| pointer != 0)
}

fn read_virtual(image: &MemoryImage, dtb: u64, address: u64, length: usize) -> Option<Vec<u8>> {
    read_virtual_range_windows_x86_64(image, dtb, address, length).ok()
}

fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset + 8)?.try_into().ok()?,
    ))
}

fn read_ascii_name(bytes: &[u8], offset: usize) -> String {
    let Some(field) = bytes.get(offset..offset.saturating_add(15)) else {
        return String::new();
    };
    let end = field
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(field.len());
    if end == 0 || !field[..end].iter().all(|byte| (b' '..=b'~').contains(byte)) {
        return String::new();
    }
    String::from_utf8_lossy(&field[..end]).into_owned()
}

fn is_kernel_pointer(pointer: u64) -> bool {
    pointer >= 0xffff_8000_0000_0000 && pointer & 7 == 0
}

fn incomplete_members(diagnostic: String) -> MemberList {
    MemberList {
        members: Vec::new(),
        status: "incomplete",
        diagnostic: Some(diagnostic),
    }
}

fn blocked(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    max_results: usize,
    diagnostic: &str,
) -> WindowsJobLinksResult {
    WindowsJobLinksResult {
        extractor: "windows-joblinks",
        status: "blocked",
        selected_layout: processes.selected_layout,
        page_frame_source: image.page_frame_source(),
        active_list_status: processes.active_list_status,
        system_directory_table_base: None,
        jobs_found: 0,
        rows: Vec::new(),
        result_limit: max_results,
        truncated: false,
        diagnostics: vec![diagnostic.to_string()],
        completed_checks: vec!["Windows process scan completed".into()],
        limitations: vec![
            "Requires an identity-matched AMD64 kernel PDB with complete _EPROCESS and _EJOB layouts.",
        ],
    }
}
