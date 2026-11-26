use anyhow::{Context, Result};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::path::Path;

use crate::image::MemoryImage;
use crate::windows_handles::extract_windows_handles;
use crate::windows_kernel_modules::discover_pdb_kernel_base;
use crate::windows_processes::{WindowsProcess, WindowsProcessResult, scan_windows_processes};
use crate::windows_symbols::read_windows_pdb_symbol_rva;
use crate::windows_threads::extract_windows_threads;
use crate::x86_paging::read_virtual_range_windows_x86_64;

const MAX_RESULTS: usize = 100_000;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsPsxviewRow {
    pub pid: u64,
    pub parent_pid: u64,
    pub image_name: String,
    pub process_object_file_offset: u64,
    pub process_virtual_address: Option<u64>,
    pub physical_candidate_scan: Option<bool>,
    pub active_process_list: Option<bool>,
    pub psp_cid_table: Option<bool>,
    pub csrss_process_handle: Option<bool>,
    pub thread_owner_pid: Option<bool>,
    pub assessment: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsPsxviewResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub rows: Vec<WindowsPsxviewRow>,
    pub physical_candidate_scan_status: &'static str,
    pub active_process_list_status: &'static str,
    pub active_process_list_count: Option<usize>,
    pub psp_cid_table_status: &'static str,
    pub csrss_process_handle_status: &'static str,
    pub thread_owner_status: &'static str,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

pub fn scan_windows_psxview(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsPsxviewResult> {
    let processes = scan_windows_processes(image, MAX_RESULTS)?;
    let cid_view = scan_psp_cid_table(image, &processes)?;
    let csrss_view = scan_csrss_process_handles(image, &processes)?;
    let thread_view = scan_thread_owners(image, &processes)?;
    extract_windows_psxview_with_views(&processes, max_results, cid_view, csrss_view, thread_view)
}

pub fn extract_windows_psxview(
    processes: &WindowsProcessResult,
    max_results: usize,
) -> Result<WindowsPsxviewResult> {
    extract_windows_psxview_with_views(
        processes,
        max_results,
        PspCidView::unavailable("not_scanned", "image access was not supplied"),
        CsrssView::unavailable("not_scanned", "image access was not supplied"),
        ThreadOwnerView::unavailable("not_scanned", "image access was not supplied"),
    )
}

fn extract_windows_psxview_with_views(
    processes: &WindowsProcessResult,
    max_results: usize,
    cid_view: PspCidView,
    csrss_view: CsrssView,
    thread_view: ThreadOwnerView,
) -> Result<WindowsPsxviewResult> {
    let max_results = max_results.clamp(1, MAX_RESULTS);
    let mut rows = processes
        .processes
        .iter()
        .map(|process| {
            process_row(
                process,
                cid_view.membership.get(&process.file_offset).copied(),
                csrss_view.membership.get(&process.file_offset).copied(),
                thread_view.membership.get(&process.file_offset).copied(),
            )
        })
        .collect::<Vec<_>>();
    rows.sort_unstable_by_key(|row| (row.pid, row.process_object_file_offset));
    let truncated = processes.truncated || rows.len() > max_results;
    rows.truncate(max_results);
    let mut diagnostics = processes
        .active_list_diagnostic
        .iter()
        .cloned()
        .collect::<Vec<_>>();
    if let Some(diagnostic) = cid_view.diagnostic.as_ref() {
        diagnostics.push(diagnostic.clone());
    }
    if let Some(diagnostic) = csrss_view.diagnostic.as_ref() {
        diagnostics.push(diagnostic.clone());
    }
    if let Some(diagnostic) = thread_view.diagnostic.as_ref() {
        diagnostics.push(diagnostic.clone());
    }
    let status = if processes.status != "found"
        || processes.active_list_status != "complete"
        || cid_view.status != "complete"
        || csrss_view.status != "complete"
        || thread_view.status != "complete"
        || truncated
    {
        "incomplete"
    } else if rows.is_empty() {
        "not_found"
    } else {
        "found"
    };
    Ok(WindowsPsxviewResult {
        extractor: "windows-psxview",
        status,
        selected_layout: processes.selected_layout,
        rows,
        physical_candidate_scan_status: if processes.truncated || processes.status == "incomplete" {
            "incomplete"
        } else if processes.status == "blocked" {
            "blocked"
        } else {
            "complete"
        },
        active_process_list_status: processes.active_list_status,
        active_process_list_count: processes.active_list_count,
        psp_cid_table_status: cid_view.status,
        csrss_process_handle_status: csrss_view.status,
        thread_owner_status: thread_view.status,
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks: vec![
            "validated physical EPROCESS candidate scan results were compared with active process-list membership".into(),
            "active-list membership is true/false only after a complete list walk; otherwise it remains unknown".into(),
            "PspCidTable membership was compared with candidate EPROCESS virtual addresses when the matching PDB and table layout were available".into(),
            "process objects referenced by recovered CSRSS handle tables were compared with candidate EPROCESS virtual addresses".into(),
            "pool-scanned ETHREAD owner PIDs were compared with candidate process IDs on supported fixed layouts".into(),
            "row assessments summarize every known view, including CSRSS handles and thread-owner PIDs; unavailable views remain unknown".into(),
        ],
        limitations: vec![
            "The physical view is MAE's validated EPROCESS candidate scan, not Volatility's pool-tag PsScan implementation.",
            "PspCidTable and CSRSS checks identify membership among candidate EPROCESS objects only; neither view independently recovers process objects. The thread-owner view is PID-based and available only for fixed Windows 7/XP pool scans; session and desktop views are not included.",
            "PspCidTable validation currently requires an identity-matched AMD64 kernel PDB with public PspCidTable and HANDLE_TABLE fields.",
            "An active-list-only or candidate-only process can result from capture smear, termination, corruption, or a hidden process and requires corroboration.",
            "Image-backed parity with Volatility 3 PsXView is pending.",
        ],
    })
}

fn process_row(
    process: &WindowsProcess,
    psp_cid_table: Option<bool>,
    csrss_process_handle: Option<bool>,
    thread_owner_pid: Option<bool>,
) -> WindowsPsxviewRow {
    let physical_candidate_scan = process.physical_candidate_scan_member;
    let active_process_list = process.active_list_member;
    let memberships = [
        physical_candidate_scan,
        active_process_list,
        psp_cid_table,
        csrss_process_handle,
        thread_owner_pid,
    ];
    let known_present = memberships
        .iter()
        .any(|membership| *membership == Some(true));
    let known_absent = memberships
        .iter()
        .any(|membership| *membership == Some(false));
    let has_unknown = memberships.iter().any(Option::is_none);
    let assessment = match (known_present, known_absent, has_unknown) {
        (true, true, _) => "view_disagreement",
        (true, false, false) => "all_available_views",
        (true, false, true) => "present_in_available_views",
        (false, true, false) => "no_view",
        (false, true, true) => "absent_from_available_views",
        (false, false, _) => "membership_unknown",
    };
    WindowsPsxviewRow {
        pid: process.pid,
        parent_pid: process.parent_pid,
        image_name: process.image_name.clone(),
        process_object_file_offset: process.file_offset,
        process_virtual_address: process.kernel_virtual_address,
        physical_candidate_scan,
        active_process_list,
        psp_cid_table,
        csrss_process_handle,
        thread_owner_pid,
        assessment,
    }
}

struct PspCidView {
    status: &'static str,
    membership: HashMap<u64, bool>,
    diagnostic: Option<String>,
}

struct CsrssView {
    status: &'static str,
    membership: HashMap<u64, bool>,
    diagnostic: Option<String>,
}

struct ThreadOwnerView {
    status: &'static str,
    membership: HashMap<u64, bool>,
    diagnostic: Option<String>,
}

impl ThreadOwnerView {
    fn unavailable(status: &'static str, diagnostic: &str) -> Self {
        Self {
            status,
            membership: HashMap::new(),
            diagnostic: Some(diagnostic.to_string()),
        }
    }
}

impl CsrssView {
    fn unavailable(status: &'static str, diagnostic: &str) -> Self {
        Self {
            status,
            membership: HashMap::new(),
            diagnostic: Some(diagnostic.to_string()),
        }
    }
}

impl PspCidView {
    fn unavailable(status: &'static str, diagnostic: &str) -> Self {
        Self {
            status,
            membership: HashMap::new(),
            diagnostic: Some(diagnostic.to_string()),
        }
    }
}

fn scan_csrss_process_handles(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
) -> Result<CsrssView> {
    const MAX_CSRSS_HANDLES: usize = 100_000;
    let csrss_processes = processes
        .processes
        .iter()
        .filter(|process| process.image_name.eq_ignore_ascii_case("csrss.exe"))
        .collect::<Vec<_>>();
    if csrss_processes.is_empty() {
        return Ok(CsrssView::unavailable(
            "blocked",
            "no candidate CSRSS process was recovered",
        ));
    }

    let process_offsets_by_va = processes
        .processes
        .iter()
        .filter_map(|process| {
            process
                .kernel_virtual_address
                .map(|address| (address, process.file_offset))
        })
        .collect::<HashMap<_, _>>();
    let mut confirmed = HashSet::new();
    let mut complete = true;
    let mut diagnostic = None;
    for csrss in csrss_processes {
        let handles =
            extract_windows_handles(image, processes, Some(csrss.pid), MAX_CSRSS_HANDLES)?;
        if handles.truncated
            || handles.processes.len() != 1
            || handles.processes[0].status != "complete"
        {
            complete = false;
            diagnostic.get_or_insert_with(|| {
                handles
                    .processes
                    .first()
                    .and_then(|scan| scan.diagnostic.clone())
                    .unwrap_or_else(|| {
                        format!(
                            "CSRSS PID {} handle table did not close completely",
                            csrss.pid
                        )
                    })
            });
        }
        for handle in handles
            .handles
            .iter()
            .filter(|handle| handle.object_type == "Process")
        {
            if let Some(file_offset) =
                process_offsets_by_va.get(&handle.object_body_virtual_address)
            {
                confirmed.insert(*file_offset);
            }
        }
    }

    let mut membership = HashMap::new();
    for process in &processes.processes {
        if process.kernel_virtual_address.is_some() {
            let is_member = confirmed.contains(&process.file_offset);
            if is_member || complete {
                membership.insert(process.file_offset, is_member);
            }
        }
    }
    Ok(CsrssView {
        status: if complete { "complete" } else { "incomplete" },
        membership,
        diagnostic,
    })
}

fn scan_thread_owners(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
) -> Result<ThreadOwnerView> {
    const WIN7: &str = "Windows 6.1.7601 x64";
    const XP: &str = "Windows XP SP3 x86";
    if !matches!(processes.selected_layout, Some(WIN7 | XP)) {
        return Ok(ThreadOwnerView::unavailable(
            "blocked",
            "pool-based ETHREAD owner view supports only fixed Windows 7/XP layouts",
        ));
    }
    let threads = extract_windows_threads(image, processes, MAX_RESULTS)?;
    let complete = !threads.truncated
        && matches!(threads.status, "found" | "not_found_after_completed_checks");
    let owners = threads
        .threads
        .iter()
        .filter(|thread| thread.thread_id != 0)
        .map(|thread| thread.process_id)
        .collect::<HashSet<_>>();
    let mut membership = HashMap::new();
    for process in &processes.processes {
        let is_member = owners.contains(&process.pid);
        if is_member || complete {
            membership.insert(process.file_offset, is_member);
        }
    }
    Ok(ThreadOwnerView {
        status: if complete { "complete" } else { "incomplete" },
        membership,
        diagnostic: (!complete).then(|| {
            format!(
                "pool ETHREAD scan did not complete fully (status={}, truncated={})",
                threads.status, threads.truncated
            )
        }),
    })
}

fn scan_psp_cid_table(image: &MemoryImage, processes: &WindowsProcessResult) -> Result<PspCidView> {
    const MAX_CID_SLOTS: u64 = 1_048_576;
    let Some(layout) = processes.handle_layout.as_ref() else {
        return Ok(PspCidView::unavailable(
            "blocked",
            "matching PDB does not provide a bounded HANDLE_TABLE layout",
        ));
    };
    let Some(pdb_path) = processes.symbol_source.as_deref().map(Path::new) else {
        return Ok(PspCidView::unavailable(
            "blocked",
            "identity-matched kernel PDB is unavailable",
        ));
    };
    let (Some(table_code_offset), Some(next_handle_offset), Some(body_offset)) = (
        layout.table_code,
        layout.next_handle_needing_pool,
        layout.body,
    ) else {
        return Ok(PspCidView::unavailable(
            "blocked",
            "PDB HANDLE_TABLE or OBJECT_HEADER fields are incomplete",
        ));
    };
    if layout.handle_entry_size != 0x10 || layout.object_pointer_bit >= 64 {
        return Ok(PspCidView::unavailable(
            "blocked",
            "PDB handle-entry shape is outside the supported AMD64 layout",
        ));
    }
    let Some(system_dtb) = processes
        .processes
        .iter()
        .find(|process| process.pid == 4)
        .map(|process| process.directory_table_base)
        .filter(|dtb| *dtb != 0)
    else {
        return Ok(PspCidView::unavailable(
            "blocked",
            "System process page-table root is unavailable",
        ));
    };
    let Some(symbol_rva) = read_windows_pdb_symbol_rva(pdb_path, "PspCidTable")? else {
        return Ok(PspCidView::unavailable(
            "blocked",
            "matching kernel PDB does not expose PspCidTable",
        ));
    };
    let Some(kernel_base) = discover_pdb_kernel_base(image, processes, system_dtb)? else {
        return Ok(PspCidView::unavailable(
            "blocked",
            "kernel image base could not be validated against the selected PDB",
        ));
    };
    let symbol_address = kernel_base
        .checked_add(u64::from(symbol_rva))
        .context("PspCidTable symbol address overflows")?;
    let table_address = read_pointer(image, system_dtb, symbol_address)?;
    if !is_kernel_pointer(table_address) || table_address & 7 != 0 {
        return Ok(PspCidView::unavailable(
            "incomplete",
            "PspCidTable is null or not a valid kernel pointer",
        ));
    }
    let table = match read_virtual_range_windows_x86_64(
        image,
        system_dtb,
        table_address,
        usize::try_from(layout.handle_table_size).unwrap_or(0),
    ) {
        Ok(bytes) => bytes,
        Err(error) => {
            return Ok(PspCidView::unavailable(
                "incomplete",
                &format!("PspCidTable header is unreadable: {error:#}"),
            ));
        }
    };
    let table_code = read_u64(&table, table_code_offset as usize).unwrap_or(0);
    let next_handle = read_u32(&table, next_handle_offset as usize).unwrap_or(0);
    let level = (table_code & 7) as u8;
    let root = table_code & !7;
    if level > 2 || !is_kernel_pointer(root) || (level != 0 && root & 0xfff != 0) {
        return Ok(PspCidView::unavailable(
            "incomplete",
            "PspCidTable TableCode has an invalid level or root pointer",
        ));
    }
    let slot_count = u64::from(next_handle).div_ceil(4);
    let scan_count = slot_count.min(MAX_CID_SLOTS);
    let mut membership = HashMap::new();
    let mut diagnostic = None;
    for process in &processes.processes {
        let Some(process_address) = process.kernel_virtual_address else {
            diagnostic.get_or_insert_with(|| {
                format!(
                    "kernel virtual address for PID {} is unavailable",
                    process.pid
                )
            });
            continue;
        };
        if process.pid % 4 != 0 {
            diagnostic.get_or_insert_with(|| {
                format!("PID {} is not aligned to a CID table slot", process.pid)
            });
            continue;
        }
        let slot = process.pid / 4;
        if slot >= scan_count {
            diagnostic.get_or_insert_with(|| {
                format!(
                    "PID {} is outside the inspected PspCidTable extent",
                    process.pid
                )
            });
            continue;
        }
        let leaf_index = slot / 256;
        let leaf = match handle_leaf_page(image, system_dtb, root, level, leaf_index) {
            Ok(Some(leaf)) => leaf,
            Ok(None) => {
                diagnostic.get_or_insert_with(|| {
                    format!("PspCidTable entry page for PID {} is absent", process.pid)
                });
                continue;
            }
            Err(error) => {
                diagnostic.get_or_insert_with(|| {
                    format!(
                        "PspCidTable entry page for PID {} is unreadable: {error:#}",
                        process.pid
                    )
                });
                continue;
            }
        };
        let entry_address = leaf
            .checked_add((slot % 256) * layout.handle_entry_size)
            .context("PspCidTable entry address overflows")?;
        let entry = match read_virtual_range_windows_x86_64(
            image,
            system_dtb,
            entry_address,
            layout.handle_entry_size as usize,
        ) {
            Ok(bytes) => bytes,
            Err(error) => {
                diagnostic.get_or_insert_with(|| {
                    format!(
                        "PspCidTable entry for PID {} is unreadable: {error:#}",
                        process.pid
                    )
                });
                continue;
            }
        };
        let encoded = read_u64(&entry, 0).unwrap_or(0);
        let object_header =
            ((((encoded >> layout.object_pointer_bit) << 4) as i64) << 16 >> 16) as u64;
        let object_body = object_header.checked_add(body_offset);
        membership.insert(process.file_offset, object_body == Some(process_address));
    }
    if slot_count > MAX_CID_SLOTS {
        diagnostic.get_or_insert_with(|| {
            format!("PspCidTable extent reached the {MAX_CID_SLOTS}-slot inspection bound")
        });
    }
    Ok(PspCidView {
        status: if diagnostic.is_some() {
            "incomplete"
        } else {
            "complete"
        },
        membership,
        diagnostic,
    })
}

fn handle_leaf_page(
    image: &MemoryImage,
    dtb: u64,
    root: u64,
    level: u8,
    leaf_index: u64,
) -> Result<Option<u64>> {
    let page = match level {
        0 if leaf_index == 0 => root,
        0 => return Ok(None),
        1 => read_pointer(image, dtb, root + leaf_index * 8)?,
        2 => {
            let directory = read_pointer(image, dtb, root + (leaf_index / 512) * 8)?;
            if directory == 0 {
                return Ok(None);
            }
            read_pointer(image, dtb, directory + (leaf_index % 512) * 8)?
        }
        _ => return Ok(None),
    };
    if page == 0 || !is_kernel_pointer(page) || (level != 0 && page & 0xfff != 0) {
        return Ok(None);
    }
    Ok(Some(page))
}

fn read_pointer(image: &MemoryImage, dtb: u64, address: u64) -> Result<u64> {
    let bytes = read_virtual_range_windows_x86_64(image, dtb, address, 8)?;
    Ok(read_u64(&bytes, 0).unwrap_or(0))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?,
    ))
}

fn is_kernel_pointer(address: u64) -> bool {
    address >= 0xffff_8000_0000_0000
}
