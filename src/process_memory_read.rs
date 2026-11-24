use anyhow::{Result, anyhow};
use serde::Serialize;

use crate::image::MemoryImage;
use crate::linux_banner::extract_linux_banners;
use crate::linux_process_memory::{
    infer_direct_map_base, parse_process_memory_layout, read_pointer, read_pointer_at_file,
};
use crate::linux_processes::{
    LinuxTask, parse_task_candidate, parse_task_layout_from_profile, scan_linux_processes,
    visit_linux_profiles_with,
};
use crate::linux_vmcoreinfo::read_linux_virtual_range_x86_64_with_kernel_mapping;
use crate::windows_processes::scan_windows_processes;
use crate::windows_x86_paging::{WindowsX86PagingMode, read_xp_range};
use crate::x86_paging::{read_virtual_range_x86_64, read_virtual_range_x86_auto};

pub const MAX_PROCESS_MEMORY_READ: usize = 4096;

#[derive(Clone, Debug, Serialize)]
pub struct ProcessMemoryReadResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub os_family: Option<&'static str>,
    pub pid: u64,
    pub process_name: Option<String>,
    pub active_list_member: Option<bool>,
    pub virtual_address: u64,
    pub requested_bytes: usize,
    pub bytes_read: usize,
    pub data_hex: Option<String>,
    pub printable_ascii: Option<String>,
    pub profile_source: Option<String>,
    pub page_frame_source: &'static str,
    pub completed_checks: Vec<String>,
    pub diagnostic: Option<String>,
    pub limitations: Vec<&'static str>,
}

/// Read a bounded process virtual-address range using the detected OS's
/// supported process and page-table layouts.
pub fn read_process_memory(
    image: &MemoryImage,
    pid: u64,
    virtual_address: u64,
    length: usize,
) -> Result<ProcessMemoryReadResult> {
    if length == 0 || length > MAX_PROCESS_MEMORY_READ {
        return Err(anyhow!(
            "process-memory read length must be between 1 and {MAX_PROCESS_MEMORY_READ} bytes"
        ));
    }
    if virtual_address.checked_add(length as u64).is_none() {
        return Err(anyhow!("virtual address range overflows"));
    }

    let banners = extract_linux_banners(image, 20)?;
    if let Some(banner) = banners.banners.first() {
        return read_linux_process_memory(image, pid, virtual_address, length, &banner.banner);
    }
    read_windows_process_memory(image, pid, virtual_address, length)
}

fn read_linux_process_memory(
    image: &MemoryImage,
    pid: u64,
    virtual_address: u64,
    length: usize,
    banner: &str,
) -> Result<ProcessMemoryReadResult> {
    let tasks = scan_linux_processes(image, 100_000)?;
    let release = tasks.kernel_release.clone();
    let task = tasks.tasks.iter().find(|task| u64::from(task.pid) == pid);
    let Some(task) = task else {
        return Ok(incomplete(
            image,
            Some("linux"),
            pid,
            None,
            None,
            virtual_address,
            length,
            tasks.profile_source.clone(),
            vec!["Linux banner and task scan completed".into()],
            format!("PID {pid} was not recovered as a task; process absence is not established"),
        ));
    };
    let initial_task = task.clone();
    let process_name = initial_task.comm.clone();
    let active_list_member = initial_task.active_list_member;
    let initial_profile_source = tasks.profile_source.clone();
    let Some(release) = release else {
        return Ok(incomplete(
            image,
            Some("linux"),
            pid,
            Some(process_name),
            active_list_member,
            virtual_address,
            length,
            initial_profile_source,
            vec!["Linux task candidate recovered".into()],
            "kernel release is unavailable".into(),
        ));
    };
    let direct_map_base = infer_direct_map_base(&tasks.tasks);
    let mut result = None;
    let mut attempts = Vec::new();
    visit_linux_profiles_with(
        &release,
        banner,
        parse_process_memory_layout,
        |profile, layout| {
            let task_matches_profile = initial_profile_source
                .as_deref()
                .is_some_and(|source| source == profile.source);
            let profile_task = if task_matches_profile {
                Some(initial_task.clone())
            } else {
                find_task_for_profile(image, &profile, pid, &process_name)?
            };
            let Some(mut profile_task) = profile_task else {
                attempts.push(format!(
                    "profile source={} did not recover a unique task_struct for PID {pid}",
                    profile.source
                ));
                return Ok(false);
            };
            if !task_matches_profile
                && profile_task.file_offset == initial_task.file_offset
                && profile_task.physical_address == initial_task.physical_address
            {
                profile_task.kernel_virtual_address = initial_task
                    .kernel_virtual_address
                    .or(profile_task.kernel_virtual_address);
            }
            let bytes = direct_map_base.and_then(|direct_map_base| {
                let mm_pointer = read_pointer_at_file(
                    image,
                    profile_task
                        .file_offset
                        .checked_add(layout.task_mm as u64)?,
                    layout.pointer_width,
                )?;
                if mm_pointer == 0 {
                    return None;
                }
                let mm_physical = mm_pointer.checked_sub(direct_map_base)?;
                let mm = image
                    .read_page_frame_range(mm_physical, layout.mm_size)
                    .ok()?;
                let root_virtual = read_pointer(&mm, layout.pgd, layout.pointer_width)?;
                let root = root_virtual.checked_sub(direct_map_base)?;
                read_process_range(
                    image,
                    root,
                    layout.pointer_width,
                    virtual_address,
                    length,
                    profile_task
                        .kernel_virtual_address
                        .zip(profile_task.physical_address),
                )
            });
            if let Some(bytes) = bytes {
                attempts.push(format!(
                    "profile source={} translated the requested process virtual range successfully",
                    profile.source
                ));
                result = Some(found(
                    image,
                    "linux",
                    pid,
                    process_name.clone(),
                    if task_matches_profile {
                        profile_task.active_list_member
                    } else {
                        None
                    },
                    virtual_address,
                    length,
                    Some(profile.source),
                    bytes,
                    attempts.clone(),
                ));
                Ok(true)
            } else {
                attempts.push(format!(
                    "profile source={} matched PID {pid} at file offset 0x{:x} but could not translate the requested process virtual range",
                    profile.source,
                    profile_task.file_offset
                ));
                Ok(false)
            }
        },
    )?;

    Ok(result.unwrap_or_else(|| {
        let diagnostic = if attempts.is_empty() {
            "no compatible profile exposed the fields needed for process page-table translation".to_string()
        } else {
            format!(
                "virtual range 0x{virtual_address:x}-0x{:x} was not fully readable through the attempted process page tables",
                virtual_address.saturating_add(length as u64)
            )
        };
        incomplete(
            image,
            Some("linux"),
            pid,
            Some(process_name),
            active_list_member,
            virtual_address,
            length,
            None,
            attempts,
            diagnostic,
        )
    }))
}

fn read_process_range(
    image: &MemoryImage,
    root: u64,
    pointer_width: usize,
    virtual_address: u64,
    length: usize,
    known_kernel_mapping: Option<(u64, u64)>,
) -> Option<Vec<u8>> {
    if pointer_width == 8 {
        read_linux_virtual_range_x86_64_with_kernel_mapping(
            image,
            root,
            virtual_address,
            length,
            known_kernel_mapping,
        )
        .ok()
    } else if pointer_width == 4 {
        read_virtual_range_x86_auto(image, root, virtual_address, length).ok()
    } else {
        None
    }
}

fn find_task_for_profile(
    image: &MemoryImage,
    profile: &crate::linux_processes::LinuxProfile,
    pid: u64,
    process_name: &str,
) -> Result<Option<LinuxTask>> {
    let Some(layout) = parse_task_layout_from_profile(profile) else {
        return Ok(None);
    };
    let mut matches = Vec::new();
    image.scan_image_chunks_while(
        layout.size,
        |physical_start, file_start, owned_len, bytes| {
            let alignment_base = physical_start.unwrap_or(file_start);
            let mut relative = (layout.alignment as u64 - alignment_base % layout.alignment as u64)
                % layout.alignment as u64;
            while relative < owned_len as u64 {
                let local = relative as usize;
                if let Some(task) = parse_task_candidate(
                    bytes,
                    local,
                    file_start + relative,
                    physical_start.map(|start| start + relative),
                    &layout,
                ) && u64::from(task.pid) == pid
                    && task.comm == process_name
                {
                    matches.push(task);
                    if matches.len() > 1 {
                        return Ok(false);
                    }
                }
                relative += layout.alignment as u64;
            }
            Ok(true)
        },
    )?;
    if matches.len() == 1 {
        Ok(matches.pop())
    } else {
        Ok(None)
    }
}

fn read_windows_process_memory(
    image: &MemoryImage,
    pid: u64,
    virtual_address: u64,
    length: usize,
) -> Result<ProcessMemoryReadResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    let Some(layout) = processes.selected_layout else {
        return Ok(incomplete(
            image,
            None,
            pid,
            None,
            None,
            virtual_address,
            length,
            None,
            vec!["Windows process-layout detection completed".into()],
            "no supported Windows process layout was detected".into(),
        ));
    };
    let Some(process) = processes
        .processes
        .iter()
        .find(|process| process.pid == pid)
    else {
        return Ok(incomplete(
            image,
            Some("windows"),
            pid,
            None,
            None,
            virtual_address,
            length,
            None,
            vec![format!(
                "Windows EPROCESS candidate scan selected layout {layout}"
            )],
            format!(
                "PID {pid} was not recovered as an EPROCESS candidate; process absence is not established"
            ),
        ));
    };
    let x64 = matches!(
        layout,
        "Windows 6.1.7601 x64" | "PDB-derived AMD64 EPROCESS"
    );
    if !x64 && !matches!(layout, "Windows XP SP2 x86" | "Windows XP SP3 x86") {
        return Ok(incomplete(
            image,
            Some("windows"),
            pid,
            Some(process.image_name.clone()),
            process.active_list_member,
            virtual_address,
            length,
            processes.symbol_source.clone(),
            vec![format!(
                "Windows EPROCESS candidate matched PID {pid} using {layout}"
            )],
            "process virtual reads require a supported x86 or AMD64 process page-table layout"
                .into(),
        ));
    }
    let read = if x64 {
        read_virtual_range_x86_64(image, process.directory_table_base, virtual_address, length)
    } else {
        let Some(mode) = processes.selected_paging_mode else {
            return Ok(incomplete(
                image,
                Some("windows"),
                pid,
                Some(process.image_name.clone()),
                process.active_list_member,
                virtual_address,
                length,
                processes.symbol_source.clone(),
                vec![format!(
                    "Windows EPROCESS candidate matched PID {pid} using {layout}"
                )],
                "XP process memory read requires a uniquely KPCR-validated PAE or non-PAE mode"
                    .into(),
            ));
        };
        let paging_mode = match mode {
            "PAE" => WindowsX86PagingMode::Pae,
            "non-PAE" => WindowsX86PagingMode::NonPae,
            _ => unreachable!("Windows process scan returns only validated XP modes"),
        };
        read_xp_range(
            image,
            process.directory_table_base,
            paging_mode,
            virtual_address,
            length,
        )
    };
    match read {
        Ok(bytes) => Ok(found(
            image,
            "windows",
            pid,
            process.image_name.clone(),
            process.active_list_member,
            virtual_address,
            length,
            processes.symbol_source.clone(),
            bytes,
            vec![
                format!("Windows EPROCESS candidate matched PID {pid} using {layout}"),
                if x64 {
                    "used the Windows AMD64 page-table walker".into()
                } else {
                    format!(
                        "used the uniquely KPCR-validated XP {} page-table mode",
                        processes.selected_paging_mode.unwrap_or("unknown")
                    )
                },
                "translated the requested virtual range through the process directory table".into(),
            ],
        )),
        Err(error) => Ok(incomplete(
            image,
            Some("windows"),
            pid,
            Some(process.image_name.clone()),
            process.active_list_member,
            virtual_address,
            length,
            processes.symbol_source.clone(),
            vec![format!(
                "Windows EPROCESS candidate matched PID {pid} using {layout}"
            )],
            format!("requested virtual range could not be read completely: {error:#}"),
        )),
    }
}

#[allow(clippy::too_many_arguments)]
fn found(
    image: &MemoryImage,
    os_family: &'static str,
    pid: u64,
    process_name: String,
    active_list_member: Option<bool>,
    virtual_address: u64,
    requested_bytes: usize,
    profile_source: Option<String>,
    bytes: Vec<u8>,
    completed_checks: Vec<String>,
) -> ProcessMemoryReadResult {
    let data_hex = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    let printable_ascii = bytes
        .iter()
        .map(|byte| match byte {
            0x20..=0x7e => char::from(*byte),
            _ => '.',
        })
        .collect();
    ProcessMemoryReadResult {
        extractor: "process_memory_read",
        status: "found",
        os_family: Some(os_family),
        pid,
        process_name: Some(process_name),
        active_list_member,
        virtual_address,
        requested_bytes,
        bytes_read: bytes.len(),
        data_hex: Some(data_hex),
        printable_ascii: Some(printable_ascii),
        profile_source,
        page_frame_source: image.page_frame_source(),
        completed_checks,
        diagnostic: None,
        limitations: vec![
            "Only the requested bounded virtual range is read; this does not dump the entire process address space.",
            "The selected process directory table is used for translation; shared kernel mappings may be readable when present, but translation alone does not establish semantic meaning.",
            "Linux reads require a supported x86/x86_64 profile and paging mode; Windows reads support Windows 7 SP1 x64, XP SP2/SP3 x86, and verified AMD64 PDB-derived process layouts.",
        ],
    }
}

#[allow(clippy::too_many_arguments)]
fn incomplete(
    image: &MemoryImage,
    os_family: Option<&'static str>,
    pid: u64,
    process_name: Option<String>,
    active_list_member: Option<bool>,
    virtual_address: u64,
    requested_bytes: usize,
    profile_source: Option<String>,
    completed_checks: Vec<String>,
    diagnostic: String,
) -> ProcessMemoryReadResult {
    ProcessMemoryReadResult {
        extractor: "process_memory_read",
        status: "incomplete",
        os_family,
        pid,
        process_name,
        active_list_member,
        virtual_address,
        requested_bytes,
        bytes_read: 0,
        data_hex: None,
        printable_ascii: None,
        profile_source,
        page_frame_source: image.page_frame_source(),
        completed_checks,
        diagnostic: Some(diagnostic),
        limitations: vec![
            "A missing PID, unsupported paging layout, or unmapped page is incomplete evidence and does not prove the process or bytes were absent.",
        ],
    }
}
