use anyhow::{Result, anyhow};
use memchr::memmem;
use serde::Serialize;
use std::path::Path;

use crate::image::MemoryImage;
use crate::windows_symbols::{
    inspect_windows_crash_dump_kernel_symbols, inspect_windows_symbols, resolve_windows_kernel_pdb,
};
use crate::windows_x86_paging::{
    WindowsX86PagingMode, detect_xp_paging_mode, read_xp_range, translate_xp_address,
};
use crate::x86_paging::{
    map_kernel_physical_addresses_x86_64, map_kernel_physical_addresses_x86_non_pae,
    map_kernel_physical_addresses_x86_pae, read_virtual_range_windows_x86_64,
    read_virtual_range_x86_64, translate_windows_x86_64,
};

const MAX_PID: u64 = 1_000_000;
const WINDOWS_XP_SP3_BUILD_MARKER: &[u8] = b"2600.xpsp.080413-2111";
const WINDOWS_XP_SP2_BUILD_MARKER: &[u8] = b"2600.xpsp_sp2_gdr.050301-1519";
const WINDOWS_7_VERSION_UTF16LE: &[u8] = &[
    b'6', 0, b'.', 0, b'1', 0, b'.', 0, b'7', 0, b'6', 0, b'0', 0, b'1', 0,
];

#[derive(Clone, Copy)]
struct EprocessLayout {
    name: &'static str,
    object_size: usize,
    alignment: u64,
    pointer_width: usize,
    pid: usize,
    parent_pid: usize,
    create_time: usize,
    exit_time: Option<usize>,
    active_threads: Option<usize>,
    wow64_process: Option<usize>,
    active_links: usize,
    directory_table_base: usize,
    peb: usize,
    image_name: usize,
    image_name_len: usize,
    priority: Option<usize>,
}

const WINDOWS_7_X64: EprocessLayout = EprocessLayout {
    name: "Windows 6.1.7601 x64",
    object_size: 0x340,
    alignment: 16,
    pointer_width: 8,
    pid: 0x180,
    parent_pid: 0x290,
    create_time: 0x168,
    exit_time: Some(0x170),
    active_threads: Some(0x328),
    wow64_process: Some(0x320),
    active_links: 0x188,
    directory_table_base: 0x28,
    peb: 0x338,
    image_name: 0x2e0,
    image_name_len: 15,
    priority: Some(0x2ef),
};

// Windows XP SP3 x86 _EPROCESS offsets from its Microsoft-symbol-derived
// layout. The candidate scanner still validates every field before reporting.
const WINDOWS_XP_SP3_X86: EprocessLayout = EprocessLayout {
    name: "Windows XP SP3 x86",
    object_size: 0x260,
    alignment: 8,
    pointer_width: 4,
    pid: 0x84,
    parent_pid: 0x14c,
    create_time: 0x70,
    exit_time: Some(0x78),
    active_threads: Some(0x1a0),
    wow64_process: None,
    active_links: 0x88,
    directory_table_base: 0x18,
    peb: 0x1b0,
    image_name: 0x174,
    image_name_len: 16,
    priority: None,
};

// XP SP2's symbol-derived EPROCESS fields match the SP3 layout for the fields
// used by this candidate scan, but build detection stays version-specific.
const WINDOWS_XP_SP2_X86: EprocessLayout = EprocessLayout {
    name: "Windows XP SP2 x86",
    ..WINDOWS_XP_SP3_X86
};

pub(crate) fn is_windows_xp_x86_layout(layout: &str) -> bool {
    matches!(layout, "Windows XP SP2 x86" | "Windows XP SP3 x86")
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct WindowsProcess {
    pub file_offset: u64,
    pub physical_address: u64,
    pub pid: u64,
    pub parent_pid: u64,
    pub create_time_filetime: Option<u64>,
    pub exit_time_filetime: Option<u64>,
    pub active_threads: Option<u32>,
    pub wow64: Option<bool>,
    pub image_name: String,
    pub active_links: [u64; 2],
    pub directory_table_base: u64,
    pub peb_address: Option<u64>,
    pub kernel_virtual_address: Option<u64>,
    /// Whether the EPROCESS came from a physical candidate scan rather than only a list walk.
    pub physical_candidate_scan_member: Option<bool>,
    pub active_list_member: Option<bool>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsProcessResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub strategy: &'static str,
    pub selected_layout: Option<&'static str>,
    pub selected_paging_mode: Option<&'static str>,
    pub symbol_source: Option<String>,
    pub peb_layout: Option<crate::windows_symbols::WindowsPdbPebLayout>,
    pub vad_layout: Option<crate::windows_symbols::WindowsPdbVadLayout>,
    pub kernel_module_layout: Option<crate::windows_symbols::WindowsPdbKernelModuleLayout>,
    pub ps_loaded_module_list_rva: Option<u32>,
    pub thread_layout: Option<crate::windows_symbols::WindowsPdbThreadLayout>,
    pub handle_layout: Option<crate::windows_symbols::WindowsPdbHandleLayout>,
    pub registry_layout: Option<crate::windows_symbols::WindowsPdbRegistryLayout>,
    pub context_evidence: Vec<&'static str>,
    pub completed_checks: Vec<&'static str>,
    pub processes: Vec<WindowsProcess>,
    pub active_list_status: &'static str,
    pub active_list_count: Option<usize>,
    pub active_list_diagnostic: Option<String>,
    pub page_frame_source: &'static str,
    pub result_limit: usize,
    pub truncated: bool,
    pub limitations: Vec<&'static str>,
}

/// Scan supported Windows memory layouts for structurally plausible EPROCESS
/// records. This is a profile-specific fallback scan, not an active-list walk.
pub fn scan_windows_processes(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsProcessResult> {
    let max_results = max_results.clamp(1, 100_000);
    if max_results == 100_000 {
        return image
            .windows_process_result
            .get_or_init(|| {
                scan_windows_processes_uncached(image, 100_000)
                    .map_err(|error| format!("{error:#}"))
            })
            .clone()
            .map_err(|error| anyhow!("{error}"));
    }
    scan_windows_processes_uncached(image, max_results)
}

fn scan_windows_processes_uncached(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsProcessResult> {
    if let Some(dump) = image.windows_crash_dump_info()
        && dump.architecture == "x64"
        && (dump.major_version, dump.minor_version) != (6, 7601)
    {
        return match resolve_windows_kernel_pdb(image) {
            Ok(Some(pdb_path)) => scan_windows_processes_with_pdb(image, max_results, &pdb_path),
            Ok(None) => {
                let mut result = incomplete_pdb_result(
                    image,
                    None,
                    max_results,
                    "the unsupported AMD64 crash dump has no embedded kernel CodeView PDB identity",
                );
                result.status = "blocked";
                Ok(result)
            }
            Err(error) => Ok(incomplete_pdb_result(
                image,
                None,
                max_results,
                &format!("automatic kernel PDB resolution failed: {error:#}"),
            )),
        };
    }
    let mut has_kernel_name = false;
    let mut has_win7_marker = false;
    let mut has_xp_marker = false;
    let mut has_xp_sp2_marker = false;
    let mut win7_processes = Vec::new();
    let mut xp_processes = Vec::new();
    let mut truncated = false;

    image.scan_image_chunks_while(
        WINDOWS_7_X64
            .object_size
            .max(WINDOWS_XP_SP3_X86.object_size),
        |physical_start, file_start, owned_len, bytes| {
            for marker in [
                b"ntoskrnl.exe".as_slice(),
                b"n\0t\0o\0s\0k\0r\0n\0l\0.\0e\0x\0e\0",
            ] {
                if memmem::find(bytes, marker).is_some() {
                    has_kernel_name = true;
                }
            }
            for marker in [b"6.1.7601".as_slice(), WINDOWS_7_VERSION_UTF16LE] {
                if memmem::find(bytes, marker).is_some() {
                    has_win7_marker = true;
                }
            }
            if memmem::find(bytes, WINDOWS_XP_SP3_BUILD_MARKER).is_some() {
                has_xp_marker = true;
            }
            if memmem::find(bytes, WINDOWS_XP_SP2_BUILD_MARKER).is_some() {
                has_xp_sp2_marker = true;
            }

            for (layout, candidates) in [
                (WINDOWS_7_X64, &mut win7_processes),
                (WINDOWS_XP_SP3_X86, &mut xp_processes),
            ] {
                let mut relative = (layout.alignment
                    - physical_start.unwrap_or(file_start) % layout.alignment)
                    % layout.alignment;
                while relative < owned_len as u64 {
                    let local = relative as usize;
                    let Some(end) = local.checked_add(layout.object_size) else {
                        break;
                    };
                    if end > bytes.len() {
                        break;
                    }
                    let physical_address = physical_start.map(|start| start + relative);
                    let address = physical_address.unwrap_or(file_start + relative);
                    let file_offset = file_start + relative;
                    if let Some(process) = parse_eprocess_candidate_with_layout(
                        bytes,
                        local,
                        address,
                        file_offset,
                        &layout,
                    ) {
                        if candidates.len() == max_results {
                            truncated = true;
                            return Ok(false);
                        }
                        candidates.push(process);
                    }
                    relative += layout.alignment;
                }
            }
            Ok(true)
        },
    )?;

    let selected_layout = match (
        has_kernel_name,
        has_win7_marker,
        has_xp_marker,
        has_xp_sp2_marker,
    ) {
        (true, true, false, false) => Some(&WINDOWS_7_X64),
        (true, false, true, false) => Some(&WINDOWS_XP_SP3_X86),
        (true, false, false, true) => Some(&WINDOWS_XP_SP2_X86),
        _ => None,
    };
    let context_evidence = [
        (has_kernel_name, "ntoskrnl.exe string found"),
        (has_win7_marker, "Windows version 6.1.7601 string found"),
        (
            has_xp_marker,
            "Windows XP SP3 build marker 2600.xpsp.080413-2111 found",
        ),
        (has_xp_sp2_marker, "Windows XP SP2 build marker found"),
    ]
    .into_iter()
    .filter_map(|(found, evidence)| found.then_some(evidence))
    .collect::<Vec<_>>();
    let mut processes = match selected_layout {
        Some(layout) if layout.pointer_width == 8 => win7_processes,
        Some(_) => xp_processes,
        None => Vec::new(),
    };
    processes.sort_unstable_by_key(|process| process.pid);
    let (active_list_status, active_list_count, active_list_diagnostic) = match selected_layout {
        Some(layout) if layout.pointer_width == 8 => {
            validate_windows_active_process_list(image, &mut processes, layout)
        }
        Some(layout) if layout.pointer_width == 4 => validate_windows_xp_active_process_list(
            image,
            &mut processes,
            layout,
            max_results,
            &mut truncated,
        ),
        _ => (
            "unsupported",
            None,
            Some("active-list validation is not implemented for this layout".to_string()),
        ),
    };
    processes.sort_unstable_by_key(|process| process.pid);
    let context_supported = selected_layout.is_some();
    let selected_paging_mode = if selected_layout.is_some_and(|layout| layout.pointer_width == 4) {
        processes
            .iter()
            .find(|process| process.pid == 4)
            .map(|process| process.directory_table_base)
            .filter(|dtb| *dtb != 0)
            .and_then(|dtb| detect_xp_paging_mode(image, dtb).ok())
            .map(|mode| match mode {
                WindowsX86PagingMode::Pae => "PAE",
                WindowsX86PagingMode::NonPae => "non-PAE",
            })
    } else {
        None
    };
    let mut completed_checks = if context_supported {
        vec![
            if truncated {
                "raw-file scan stopped at the EPROCESS result limit"
            } else {
                "complete raw-file scan for the selected EPROCESS layout"
            },
            "candidate field and pointer validation",
        ]
    } else {
        vec![
            if truncated {
                "raw-file scan stopped at the candidate result limit before build detection completed"
            } else {
                "complete raw-file scan for Windows build and kernel markers"
            },
            "candidate structures were checked but no supported layout was selected",
        ]
    };
    if active_list_status == "complete" {
        completed_checks.push("complete reciprocal ActiveProcessLinks traversal");
    } else if active_list_count.is_some() {
        completed_checks.push("validated active-list prefix; remaining membership is unknown");
    }
    let status = if !context_supported {
        "blocked"
    } else if truncated {
        "incomplete"
    } else if processes.is_empty() {
        // An empty scan cannot distinguish an incompatible layout from a
        // genuine absence of process objects, so it is not a negative result.
        "incomplete"
    } else {
        "found"
    };

    let mut result = WindowsProcessResult {
        extractor: "windows_processes",
        status,
        strategy: "architecture-aligned EPROCESS candidate scans with PID, parent PID, creation-time, image-name, and kernel-list-pointer validation",
        selected_layout: selected_layout.map(|layout| layout.name),
        selected_paging_mode,
        symbol_source: None,
        peb_layout: None,
        vad_layout: None,
        kernel_module_layout: None,
        ps_loaded_module_list_rva: None,
        thread_layout: None,
        handle_layout: None,
        registry_layout: None,
        context_evidence,
        completed_checks,
        processes,
        active_list_status,
        active_list_count,
        active_list_diagnostic,
        page_frame_source: image.page_frame_source(),
        result_limit: max_results,
        truncated,
        limitations: vec![
            "Supported EPROCESS layouts are Windows 6.1.7601 x64 and Windows XP SP2/SP3 x86; other builds remain blocked.",
            "Kernel and build strings are heuristic context indicators and may also occur in embedded software.",
            "Windows 7 x64 and XP x86 active-list membership is cross-checked only when kernel mappings and reciprocal links validate; otherwise membership remains unknown.",
            "Windows 7 x64 kernel addresses are reported only when uniquely mapped and validated through a process CR3.",
            "A structurally incompatible image returns incomplete or blocked, never a completed no-process finding.",
        ],
    };
    if (!context_supported || result.processes.is_empty())
        && (has_kernel_name
            || image
                .windows_crash_dump_info()
                .is_some_and(|info| info.architecture == "x64"))
    {
        match resolve_windows_kernel_pdb(image) {
            Ok(Some(pdb_path)) => {
                if let Ok(pdb_result) =
                    scan_windows_processes_with_pdb(image, max_results, &pdb_path)
                    && !pdb_result.processes.is_empty()
                {
                    return Ok(pdb_result);
                }
                result.limitations.push(
                    "The exact kernel PDB was cached, but its process layout could not be used.",
                );
            }
            Ok(None) => result.limitations.push(
                "No kernel CodeView PDB identity was found for automatic Windows symbol resolution.",
            ),
            Err(_) => result.limitations.push(
                "Automatic Windows symbol lookup or exact PDB verification failed; the image remains unsupported by fixed layouts.",
            ),
        }
    }
    Ok(result)
}

/// Scan EPROCESS candidates using offsets from a PDB that matches an image's
/// embedded CodeView identity.
pub fn scan_windows_processes_with_pdb(
    image: &MemoryImage,
    max_results: usize,
    pdb_path: &Path,
) -> Result<WindowsProcessResult> {
    let symbols = inspect_windows_symbols(image, Some(pdb_path))?;
    let Some(verification) = symbols
        .verification
        .filter(|verification| verification.matches_image)
    else {
        return Ok(incomplete_pdb_result(
            image,
            Some(pdb_path),
            max_results,
            "the supplied PDB did not match an embedded Windows CodeView identity",
        ));
    };
    if verification.machine_type != "Amd64" {
        return Ok(incomplete_pdb_result(
            image,
            Some(pdb_path),
            max_results,
            "PDB-derived process scanning currently requires AMD64 symbols",
        ));
    }
    let active_process_head_rva = verification.ps_active_process_head_rva;
    let peb_layout = verification.peb_layout.clone();
    let vad_layout = verification.vad_layout.clone();
    let kernel_module_layout = verification.kernel_module_layout.clone();
    let ps_loaded_module_list_rva = verification.ps_loaded_module_list_rva;
    let thread_layout = verification.thread_layout.clone();
    let handle_layout = verification.handle_layout.clone();
    let Some(profile) = verification.eprocess_layout else {
        return Ok(incomplete_pdb_result(
            image,
            Some(pdb_path),
            max_results,
            "the verified PDB does not contain a complete _EPROCESS type with required fields",
        ));
    };
    let Some(layout) = make_pdb_eprocess_layout(&profile) else {
        return Ok(incomplete_pdb_result(
            image,
            Some(pdb_path),
            max_results,
            "the PDB-derived _EPROCESS fields are missing or outside the declared type size",
        ));
    };
    let max_results = max_results.clamp(1, 100_000);
    let dump_dtb = image
        .windows_crash_dump_info()
        .map(|info| info.directory_table_base & !0xfff);
    let mut system_dtb_matches_dump = false;
    let mut processes = Vec::new();
    let mut truncated = false;
    image.scan_image_chunks_while(
        layout.object_size,
        |physical_start, file_start, owned_len, bytes| {
            let origin = physical_start.unwrap_or(file_start);
            let mut relative = (layout.alignment - origin % layout.alignment) % layout.alignment;
            while relative < owned_len as u64 {
                let local = relative as usize;
                let Some(end) = local.checked_add(layout.object_size) else {
                    break;
                };
                if end > bytes.len() {
                    break;
                }
                let file_offset = file_start + relative;
                let address = physical_start
                    .map(|start| start + relative)
                    .unwrap_or(file_offset);
                if let Some(process) = parse_eprocess_candidate_with_layout(
                    bytes,
                    local,
                    address,
                    file_offset,
                    &layout,
                ) {
                    if process.pid == 4
                        && dump_dtb.is_some_and(|dtb| process.directory_table_base & !0xfff != dtb)
                    {
                        relative += layout.alignment;
                        continue;
                    }
                    if process.pid == 4 && dump_dtb.is_some() {
                        system_dtb_matches_dump = true;
                    }
                    if processes.len() == max_results {
                        truncated = true;
                        return Ok(false);
                    }
                    processes.push(process);
                }
                relative += layout.alignment;
            }
            Ok(true)
        },
    )?;
    processes.sort_unstable_by_key(|process| process.pid);
    let (active_list_status, active_list_count, active_list_diagnostic) =
        if let Some(rva) = active_process_head_rva {
            validate_pdb_active_process_list(
                image,
                &mut processes,
                &layout,
                rva,
                &pdb_path.display().to_string(),
            )
        } else {
            (
                "unsupported",
                None,
                Some("the matching PDB has no unique PsActiveProcessHead symbol".to_string()),
            )
        };
    processes.sort_unstable_by_key(|process| process.pid);
    let status = if truncated || processes.is_empty() {
        "incomplete"
    } else {
        "found"
    };
    let mut completed_checks = vec![
        if truncated {
            "raw-file scan stopped at the EPROCESS result limit"
        } else {
            "complete raw-file scan for the PDB-derived EPROCESS layout"
        },
        "candidate field and pointer validation",
    ];
    if active_list_status == "complete" {
        completed_checks.push("complete reciprocal PsActiveProcessHead traversal");
    } else if active_list_count.is_some() {
        completed_checks
            .push("validated active process-list prefix; remaining membership is unknown");
    }
    let mut context_evidence =
        vec!["a matching PDB GUID and original age supplied the EPROCESS type layout"];
    if system_dtb_matches_dump {
        context_evidence.push("PID 4 directory table base matches the Windows crash dump header");
    } else if active_list_count.is_some() && image.windows_crash_dump_info().is_none() {
        context_evidence.push(
            "the PDB kernel base and PsActiveProcessHead were traversed through PID 4 page tables",
        );
    }
    Ok(WindowsProcessResult {
        extractor: "windows_processes",
        status,
        strategy: "verified PDB-derived _EPROCESS offsets with architecture-aligned candidate scanning",
        selected_layout: Some(layout.name),
        selected_paging_mode: None,
        symbol_source: Some(pdb_path.display().to_string()),
        peb_layout,
        vad_layout,
        kernel_module_layout,
        ps_loaded_module_list_rva,
        thread_layout,
        handle_layout,
        registry_layout: verification.registry_layout.clone(),
        context_evidence,
        completed_checks,
        processes,
        active_list_status,
        active_list_count,
        active_list_diagnostic,
        page_frame_source: image.page_frame_source(),
        result_limit: max_results,
        truncated,
        limitations: vec![
            "Active-list membership is reported only if the PDB symbol, validated kernel base, System page tables, and complete reciprocal list walk validate.",
            "This layout path currently supports AMD64 PDB metadata with the required _EPROCESS fields.",
            "PDB-derived PEB fields are used only when the matching symbols contain bounded type layouts.",
            "Candidate rows need corroboration from independent structures and known-good ground truth.",
            "MAE can retrieve missing kernel PDBs from Microsoft's public symbol server and caches verified files in the user cache.",
        ],
    })
}

/// Enumerate Windows crash-dump processes through the PDB-described active
/// process list. This matches `PsList` semantics and avoids a full-image
/// candidate scan for VAD plugins that only need live processes.
pub fn scan_windows_active_processes(
    image: &MemoryImage,
    pid_filter: Option<u64>,
    max_results: usize,
) -> Result<Option<WindowsProcessResult>> {
    let Some(dump) = image
        .windows_crash_dump_info()
        .filter(|dump| dump.architecture == "x64")
    else {
        return Ok(None);
    };
    let Ok(Some(pdb_path)) = resolve_windows_kernel_pdb(image) else {
        return Ok(None);
    };
    let symbols = match inspect_windows_crash_dump_kernel_symbols(image, Some(&pdb_path))? {
        Some(symbols) => symbols,
        None => inspect_windows_symbols(image, Some(&pdb_path))?,
    };
    let Some(verification) = symbols
        .verification
        .filter(|verification| verification.matches_image && verification.machine_type == "Amd64")
    else {
        return Ok(None);
    };
    let Some(profile) = verification.eprocess_layout.as_ref() else {
        return Ok(None);
    };
    let Some(layout) = make_pdb_eprocess_layout(profile) else {
        return Ok(None);
    };
    let Some(list_head_rva) = verification.ps_active_process_head_rva else {
        return Ok(None);
    };
    let max_results = max_results.clamp(1, 100_000);
    let directory_table_base = dump.directory_table_base & !0xfff;
    let (kernel_base, kdbg_diagnostic) = crash_dump_kernel_base(image, &dump);
    let (processes, active_list_status, active_list_count, active_list_diagnostic, truncated) =
        if let Some(kernel_base) = kernel_base {
            walk_crash_dump_active_processes(
                image,
                directory_table_base,
                kernel_base,
                list_head_rva,
                &layout,
                pid_filter,
                max_results,
            )
        } else {
            (Vec::new(), "incomplete", None, kdbg_diagnostic, false)
        };
    let filtered_process_found =
        pid_filter.is_none_or(|pid| processes.iter().any(|process| process.pid == pid));
    let status = if active_list_status == "incomplete" || truncated {
        "incomplete"
    } else if processes.is_empty() || !filtered_process_found {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    let mut completed_checks = vec![
        "a matching kernel PDB supplied the _EPROCESS layout",
        "the dump-header DTB and KDBG kernel base were validated",
        if active_list_status == "complete" {
            "complete reciprocal PsActiveProcessHead traversal"
        } else if active_list_status == "filtered" {
            "reciprocal PsActiveProcessHead traversal reached the requested PID"
        } else {
            "PsActiveProcessHead traversal was incomplete"
        },
        "active EPROCESS candidates were read through virtual page tables and field-validated",
    ];
    if active_list_status == "filtered" {
        completed_checks.push("process enumeration stopped after the requested PID was found");
    }
    let mut context_evidence = vec![
        "a matching PDB GUID and original age supplied the EPROCESS type layout",
        "PID 4 directory table base and KDBG kernel base came from the Windows crash dump header",
    ];
    if active_list_status == "filtered" {
        context_evidence.push("the requested process was linked from PsActiveProcessHead");
    }
    let mut limitations = vec![
        "This path enumerates active processes like Volatility PsList; terminated or unlinked EPROCESS candidates require the full physical scan.",
        "The direct active-list path currently requires an AMD64 Windows crash dump, a matching kernel PDB, KDBG, and PsActiveProcessHead.",
        "PID-filtered scans stop after the requested active process is found and do not validate the remainder of the active list.",
        "A process list is not a complete inventory of stale, terminated, or deliberately unlinked processes.",
    ];
    if truncated {
        limitations.push("The active process result limit was reached.");
    }
    Ok(Some(WindowsProcessResult {
        extractor: "windows_processes",
        status,
        strategy: "verified PDB-described PsActiveProcessHead traversal through the crash dump DTB",
        selected_layout: Some(layout.name),
        selected_paging_mode: None,
        symbol_source: Some(pdb_path.display().to_string()),
        peb_layout: verification.peb_layout.clone(),
        vad_layout: verification.vad_layout.clone(),
        kernel_module_layout: verification.kernel_module_layout.clone(),
        ps_loaded_module_list_rva: verification.ps_loaded_module_list_rva,
        thread_layout: verification.thread_layout.clone(),
        handle_layout: verification.handle_layout.clone(),
        registry_layout: verification.registry_layout.clone(),
        context_evidence,
        completed_checks,
        processes,
        active_list_status,
        active_list_count,
        active_list_diagnostic,
        page_frame_source: image.page_frame_source(),
        result_limit: max_results,
        truncated,
        limitations,
    }))
}

fn crash_dump_kernel_base(
    image: &MemoryImage,
    dump: &crate::image::WindowsCrashDumpInfo,
) -> (Option<u64>, Option<String>) {
    let dtb = dump.directory_table_base & !0xfff;
    let kdbg_address = dump.debugger_data_block;
    let kdbg = match read_virtual_range_windows_x86_64(image, dtb, kdbg_address, 0x340) {
        Ok(bytes) => bytes,
        Err(error) => {
            return (
                None,
                Some(format!("crash dump KDBG is unreadable: {error:#}")),
            );
        }
    };
    let kdbg_size = read_u32(&kdbg, 0x14).unwrap_or(0);
    let Some(kernel_base) = read_u64(&kdbg, 0x18) else {
        return (None, Some("KDBG has no kernel base field".into()));
    };
    if read_u32(&kdbg, 0x10) != Some(u32::from_le_bytes(*b"KDBG"))
        || !(0x340..=0x1000).contains(&kdbg_size)
        || !is_kernel_pointer(kernel_base, 8)
    {
        return (
            None,
            Some("KDBG owner tag, size, or kernel base failed validation".into()),
        );
    }
    (Some(kernel_base), None)
}

#[allow(clippy::too_many_arguments)]
fn walk_crash_dump_active_processes(
    image: &MemoryImage,
    dtb: u64,
    kernel_base: u64,
    list_head_rva: u32,
    layout: &EprocessLayout,
    pid_filter: Option<u64>,
    max_results: usize,
) -> (
    Vec<WindowsProcess>,
    &'static str,
    Option<usize>,
    Option<String>,
    bool,
) {
    let Some(head) = kernel_base.checked_add(u64::from(list_head_rva)) else {
        return (
            Vec::new(),
            "incomplete",
            None,
            Some("PsActiveProcessHead address overflows".into()),
            false,
        );
    };
    let head_bytes = match read_virtual_range_windows_x86_64(image, dtb, head, 16) {
        Ok(bytes) => bytes,
        Err(error) => {
            return (
                Vec::new(),
                "incomplete",
                None,
                Some(format!("PsActiveProcessHead is unreadable: {error:#}")),
                false,
            );
        }
    };
    let Some(mut current) = read_u64(&head_bytes, 0) else {
        return (
            Vec::new(),
            "incomplete",
            None,
            Some("PsActiveProcessHead has no forward link".into()),
            false,
        );
    };
    let Some(head_blink) = read_u64(&head_bytes, 8) else {
        return (
            Vec::new(),
            "incomplete",
            None,
            Some("PsActiveProcessHead has no backward link".into()),
            false,
        );
    };
    if !is_kernel_pointer(current, 8) || !is_kernel_pointer(head_blink, 8) {
        return (
            Vec::new(),
            "incomplete",
            None,
            Some("PsActiveProcessHead links are not valid kernel pointers".into()),
            false,
        );
    }
    let mut previous = head;
    let mut visited = std::collections::HashSet::new();
    let mut processes = Vec::new();
    let mut truncated = false;
    while current != head {
        if !is_kernel_pointer(current, 8) || !visited.insert(current) || visited.len() > 100_000 {
            return (
                processes,
                "incomplete",
                Some(visited.len()),
                Some("active process list contains an invalid pointer or cycle".into()),
                truncated,
            );
        }
        let entry = match read_virtual_range_windows_x86_64(image, dtb, current, 16) {
            Ok(bytes) => bytes,
            Err(error) => {
                return (
                    processes,
                    "incomplete",
                    Some(visited.len()),
                    Some(format!(
                        "active process list entry is unreadable: {error:#}"
                    )),
                    truncated,
                );
            }
        };
        let Some(next) = read_u64(&entry, 0) else {
            return (
                processes,
                "incomplete",
                Some(visited.len()),
                Some("active process list entry has no forward link".into()),
                truncated,
            );
        };
        let Some(backlink) = read_u64(&entry, 8) else {
            return (
                processes,
                "incomplete",
                Some(visited.len()),
                Some("active process list entry has no backward link".into()),
                truncated,
            );
        };
        if backlink != previous || !is_kernel_pointer(next, 8) {
            return (
                processes,
                "incomplete",
                Some(visited.len()),
                Some("active process list has a broken reciprocal link".into()),
                truncated,
            );
        }
        let Some(process_address) = current.checked_sub(layout.active_links as u64) else {
            return (
                processes,
                "incomplete",
                Some(visited.len()),
                Some("active process link underflows its EPROCESS address".into()),
                truncated,
            );
        };
        let pid_address = match process_address.checked_add(layout.pid as u64) {
            Some(address) => address,
            None => {
                return (
                    processes,
                    "incomplete",
                    Some(visited.len()),
                    Some("EPROCESS PID address overflows".into()),
                    truncated,
                );
            }
        };
        let pid_bytes = match read_virtual_range_windows_x86_64(image, dtb, pid_address, 8) {
            Ok(bytes) => bytes,
            Err(error) => {
                return (
                    processes,
                    "incomplete",
                    Some(visited.len()),
                    Some(format!("EPROCESS PID is unreadable: {error:#}")),
                    truncated,
                );
            }
        };
        let pid = read_u64(&pid_bytes, 0).unwrap_or(0);
        let include_process = pid_filter.is_none_or(|filter| filter == pid || pid == 4);
        if include_process {
            let physical_address = match translate_windows_x86_64(image, dtb, process_address) {
                Ok(Some(address)) => address,
                Ok(None) => {
                    return (
                        processes,
                        "incomplete",
                        Some(visited.len()),
                        Some(format!(
                            "EPROCESS at 0x{process_address:x} has no physical mapping"
                        )),
                        truncated,
                    );
                }
                Err(error) => {
                    return (
                        processes,
                        "incomplete",
                        Some(visited.len()),
                        Some(format!("EPROCESS physical translation failed: {error:#}")),
                        truncated,
                    );
                }
            };
            let Some(file_offset) = image
                .physical_to_file_offset(physical_address)
                .or_else(|| image.page_frame_to_file_offset(physical_address))
            else {
                return (
                    processes,
                    "incomplete",
                    Some(visited.len()),
                    Some(format!(
                        "EPROCESS physical address 0x{physical_address:x} is unmapped"
                    )),
                    truncated,
                );
            };
            let process_bytes = match read_virtual_range_windows_x86_64(
                image,
                dtb,
                process_address,
                layout.object_size,
            ) {
                Ok(bytes) => bytes,
                Err(error) => {
                    return (
                        processes,
                        "incomplete",
                        Some(visited.len()),
                        Some(format!(
                            "EPROCESS at 0x{process_address:x} is unreadable: {error:#}"
                        )),
                        truncated,
                    );
                }
            };
            let Some(mut process) = parse_eprocess_candidate_with_layout(
                &process_bytes,
                0,
                physical_address,
                file_offset,
                layout,
            ) else {
                return (
                    processes,
                    "incomplete",
                    Some(visited.len()),
                    Some(format!(
                        "active list entry at 0x{process_address:x} failed EPROCESS validation"
                    )),
                    truncated,
                );
            };
            if process.pid != pid
                || process.active_links != [next, backlink]
                || process_address + layout.active_links as u64 != current
            {
                return (
                    processes,
                    "incomplete",
                    Some(visited.len()),
                    Some(format!(
                        "EPROCESS at 0x{process_address:x} disagrees with its active-list entry"
                    )),
                    truncated,
                );
            }
            process.kernel_virtual_address = Some(process_address);
            process.physical_candidate_scan_member = Some(false);
            process.active_list_member = Some(true);
            if processes.len() >= max_results {
                truncated = true;
                return (
                    processes,
                    "incomplete",
                    Some(visited.len()),
                    Some("active process result limit was reached".into()),
                    truncated,
                );
            }
            processes.push(process);
            if let Some(filter) = pid_filter {
                let has_target = processes.iter().any(|process| process.pid == filter);
                let has_system = processes.iter().any(|process| process.pid == 4);
                if has_target && has_system {
                    return (processes, "filtered", Some(visited.len()), None, false);
                }
            }
        }
        previous = current;
        current = next;
    }
    if head_blink != previous {
        return (
            processes,
            "incomplete",
            Some(visited.len()),
            Some(
                "forward traversal reached the head, but its backward tail link is inconsistent"
                    .into(),
            ),
            truncated,
        );
    }
    (processes, "complete", Some(visited.len()), None, truncated)
}

fn validate_pdb_active_process_list(
    image: &MemoryImage,
    candidates: &mut Vec<WindowsProcess>,
    layout: &EprocessLayout,
    list_head_rva: u32,
    symbol_source: &str,
) -> (&'static str, Option<usize>, Option<String>) {
    let (dtb, kernel_base) = if let Some(dump) = image.windows_crash_dump_info() {
        let dtb = dump.directory_table_base;
        let Ok(kdbg) =
            read_virtual_range_windows_x86_64(image, dtb, dump.debugger_data_block, 0x340)
        else {
            return (
                "incomplete",
                None,
                Some("the crash dump KDBG pointer is unreadable through the header DTB".into()),
            );
        };
        let kdbg_size = read_u32(&kdbg, 0x14).unwrap_or(0);
        let Some(kernel_base) = read_u64(&kdbg, 0x18) else {
            return (
                "incomplete",
                None,
                Some("the KDBG does not contain a kernel base pointer".into()),
            );
        };
        if read_u32(&kdbg, 0x10) != Some(u32::from_le_bytes(*b"KDBG"))
            || !(0x340..=0x1000).contains(&kdbg_size)
            || !is_kernel_pointer(kernel_base, 8)
        {
            return (
                "incomplete",
                None,
                Some("KDBG owner tag, size, or kernel base failed validation".into()),
            );
        }
        (dtb, kernel_base)
    } else {
        let Some(system) = candidates.iter().find(|process| process.pid == 4) else {
            return (
                "incomplete",
                None,
                Some("PID 4 System candidate is unavailable for raw-image symbol traversal".into()),
            );
        };
        let dtb = system.directory_table_base;
        if dtb == 0 {
            return (
                "incomplete",
                None,
                Some("PID 4 System candidate has no usable directory-table base".into()),
            );
        }
        let kernel_base = match crate::windows_kernel_modules::discover_pdb_kernel_base_for_symbol(
            image,
            symbol_source,
            dtb,
        ) {
            Ok(Some(base)) => base,
            Ok(None) => {
                return (
                    "incomplete",
                    None,
                    Some("the matching PDB kernel base could not be uniquely validated in raw memory".into()),
                );
            }
            Err(error) => {
                return (
                    "incomplete",
                    None,
                    Some(format!(
                        "raw-image PDB kernel-base discovery failed: {error:#}"
                    )),
                );
            }
        };
        (dtb, kernel_base)
    };
    let Ok(dos_header) = read_virtual_range_windows_x86_64(image, dtb, kernel_base, 0x40) else {
        return (
            "incomplete",
            None,
            Some("the KDBG kernel base does not map to readable kernel image headers".into()),
        );
    };
    if !dos_header.starts_with(b"MZ") {
        return (
            "incomplete",
            None,
            Some("the KDBG kernel base does not point to an MZ image".into()),
        );
    }
    let Some(pe_offset) = read_u32(&dos_header, 0x3c).map(|value| value as usize) else {
        return (
            "incomplete",
            None,
            Some("the kernel image header has no PE offset".into()),
        );
    };
    let Some(pe_address) = kernel_base.checked_add(pe_offset as u64) else {
        return (
            "incomplete",
            None,
            Some("the kernel PE header address overflows".into()),
        );
    };
    let Ok(pe_header) = read_virtual_range_windows_x86_64(image, dtb, pe_address, 24) else {
        return (
            "incomplete",
            None,
            Some("the kernel PE file header is unreadable".into()),
        );
    };
    if pe_header.get(..4) != Some(b"PE\0\0")
        || u16::from_le_bytes(pe_header[4..6].try_into().unwrap()) != 0x8664
    {
        return (
            "incomplete",
            None,
            Some("the KDBG kernel base failed AMD64 PE signature/machine validation".into()),
        );
    }
    let Some(list_head) = kernel_base.checked_add(u64::from(list_head_rva)) else {
        return (
            "incomplete",
            None,
            Some("PsActiveProcessHead address overflows the kernel base".into()),
        );
    };
    if !is_kernel_pointer(list_head, 8) {
        return (
            "incomplete",
            None,
            Some("PDB PsActiveProcessHead address is not a canonical kernel pointer".into()),
        );
    }
    let Ok(head_bytes) = read_virtual_range_windows_x86_64(image, dtb, list_head, 16) else {
        return (
            "incomplete",
            None,
            Some("PDB PsActiveProcessHead is unreadable through the crash dump DTB".into()),
        );
    };
    let Some(first) = read_u64(&head_bytes, 0) else {
        return (
            "incomplete",
            None,
            Some("PDB process-list head has truncated links".into()),
        );
    };
    let Some(last) = read_u64(&head_bytes, 8) else {
        return (
            "incomplete",
            None,
            Some("PDB process-list head has truncated links".into()),
        );
    };
    if !is_kernel_pointer(first, 8) || !is_kernel_pointer(last, 8) {
        return (
            "incomplete",
            None,
            Some("PDB process-list head contains invalid pointers".into()),
        );
    }

    let mut visited = std::collections::HashSet::new();
    let mut active = Vec::new();
    let mut previous = list_head;
    let mut current = first;
    let mut list_diagnostic = None;
    while current != list_head {
        if active.len() >= 100_000 || !is_kernel_pointer(current, 8) || !visited.insert(current) {
            return (
                "incomplete",
                Some(active.len()),
                Some("PsActiveProcessHead walk exceeded its bound or encountered a cycle/invalid pointer".into()),
            );
        }
        let Ok(link_bytes) = read_virtual_range_windows_x86_64(image, dtb, current, 16) else {
            return (
                "incomplete",
                Some(active.len()),
                Some(format!("active process link 0x{current:x} is unreadable")),
            );
        };
        let Some(next) = read_u64(&link_bytes, 0) else {
            return (
                "incomplete",
                Some(active.len()),
                Some("active process link is truncated".into()),
            );
        };
        let Some(backlink) = read_u64(&link_bytes, 8) else {
            return (
                "incomplete",
                Some(active.len()),
                Some("active process link is truncated".into()),
            );
        };
        if !is_kernel_pointer(next, 8) {
            list_diagnostic.get_or_insert_with(|| {
                format!(
                    "active process link 0x{current:x} has an invalid forward pointer 0x{next:x}"
                )
            });
        }
        if backlink != previous {
            list_diagnostic.get_or_insert_with(|| {
                format!(
                    "active process link 0x{current:x} has backward pointer 0x{backlink:x}, expected 0x{previous:x}"
                )
            });
        }
        let Ok(previous_flink_bytes) = read_virtual_range_windows_x86_64(image, dtb, previous, 8)
        else {
            return (
                "incomplete",
                Some(active.len()),
                Some("previous active process link is unreadable".into()),
            );
        };
        if read_u64(&previous_flink_bytes, 0) != Some(current) {
            list_diagnostic
                .get_or_insert_with(|| "active process list forward/back links disagree".into());
        }
        let Some(eprocess_address) = current.checked_sub(layout.active_links as u64) else {
            return (
                "incomplete",
                Some(active.len()),
                Some("active-list entry precedes its EPROCESS object".into()),
            );
        };
        let Ok(eprocess_bytes) =
            read_virtual_range_windows_x86_64(image, dtb, eprocess_address, layout.object_size)
        else {
            return (
                "incomplete",
                Some(active.len()),
                Some(format!("EPROCESS at 0x{eprocess_address:x} is unreadable")),
            );
        };
        let Ok(Some(physical_address)) = translate_windows_x86_64(image, dtb, eprocess_address)
        else {
            return (
                "incomplete",
                Some(active.len()),
                Some(format!(
                    "EPROCESS at 0x{eprocess_address:x} has no physical translation"
                )),
            );
        };
        let Some(file_offset) = image.physical_to_file_offset(physical_address) else {
            return (
                "incomplete",
                Some(active.len()),
                Some(format!(
                    "EPROCESS at 0x{eprocess_address:x} is outside mapped image ranges"
                )),
            );
        };
        let Some(mut process) = parse_eprocess_active_list_candidate(
            &eprocess_bytes,
            0,
            physical_address,
            file_offset,
            layout,
        ) else {
            return (
                "incomplete",
                Some(active.len()),
                Some(format!(
                    "EPROCESS at 0x{eprocess_address:x} failed field validation"
                )),
            );
        };
        if process.active_links != [next, backlink] {
            return (
                "incomplete",
                Some(active.len()),
                Some("active EPROCESS links disagree with its list entry".into()),
            );
        }
        process.kernel_virtual_address = Some(eprocess_address);
        process.active_list_member = Some(true);
        process.physical_candidate_scan_member = Some(false);
        if active
            .iter()
            .any(|row: &WindowsProcess| row.pid == process.pid)
        {
            return (
                "incomplete",
                Some(active.len()),
                Some(format!(
                    "PsActiveProcessHead contains duplicate PID {}",
                    process.pid
                )),
            );
        }
        if let Some(candidate) = candidates.iter_mut().find(|candidate| {
            candidate.physical_address == process.physical_address && candidate.pid == process.pid
        }) {
            candidate.kernel_virtual_address = Some(eprocess_address);
            candidate.physical_candidate_scan_member = Some(true);
            candidate.active_list_member = Some(true);
        } else {
            candidates.push(process.clone());
        }
        active.push(process);
        if !is_kernel_pointer(next, 8) {
            return ("incomplete", Some(active.len()), list_diagnostic);
        }
        previous = current;
        current = next;
    }
    if previous != last {
        list_diagnostic.get_or_insert_with(|| {
            "PsActiveProcessHead backward link does not match the final list entry".into()
        });
    }
    if let Some(diagnostic) = list_diagnostic {
        return ("incomplete", Some(active.len()), Some(diagnostic));
    }
    for candidate in candidates.iter_mut() {
        if candidate.active_list_member != Some(true) {
            candidate.active_list_member = Some(false);
        }
    }
    candidates.sort_unstable_by_key(|process| process.pid);
    ("complete", Some(visited.len()), None)
}

fn make_pdb_eprocess_layout(
    profile: &crate::windows_symbols::WindowsEprocessLayout,
) -> Option<EprocessLayout> {
    let offsets = [
        profile.pid?,
        profile.parent_pid?,
        profile.create_time?,
        profile.active_links?,
        profile.directory_table_base?,
        profile.peb?,
        profile.image_name?,
    ];
    let object_size = usize::try_from(profile.structure_size).ok()?;
    if object_size == 0 || object_size > 0x10000 {
        return None;
    }
    let pointer_width = 8usize;
    let fields = [
        (offsets[0], pointer_width),
        (offsets[1], pointer_width),
        (offsets[2], 8),
        (offsets[3], pointer_width * 2),
        (offsets[4], pointer_width),
        (offsets[5], pointer_width),
        (offsets[6], 15),
    ];
    if fields.iter().any(|(offset, width)| {
        usize::try_from(*offset)
            .ok()
            .and_then(|offset| offset.checked_add(*width))
            .is_none_or(|end| end > object_size)
    }) {
        return None;
    }
    let optional_fields = [
        (profile.exit_time, 8usize),
        (profile.active_threads, 4usize),
        (profile.wow64_process, pointer_width),
    ];
    if optional_fields.iter().any(|(offset, width)| {
        offset.is_some_and(|offset| {
            usize::try_from(offset)
                .ok()
                .and_then(|offset| offset.checked_add(*width))
                .is_none_or(|end| end > object_size)
        })
    }) {
        return None;
    }
    Some(EprocessLayout {
        name: "PDB-derived AMD64 EPROCESS",
        object_size,
        alignment: 16,
        pointer_width,
        pid: offsets[0] as usize,
        parent_pid: offsets[1] as usize,
        create_time: offsets[2] as usize,
        exit_time: profile
            .exit_time
            .and_then(|offset| usize::try_from(offset).ok()),
        active_threads: profile
            .active_threads
            .and_then(|offset| usize::try_from(offset).ok()),
        wow64_process: profile
            .wow64_process
            .and_then(|offset| usize::try_from(offset).ok()),
        active_links: offsets[3] as usize,
        directory_table_base: offsets[4] as usize,
        peb: offsets[5] as usize,
        image_name: offsets[6] as usize,
        image_name_len: 15,
        priority: None,
    })
}

fn incomplete_pdb_result(
    image: &MemoryImage,
    pdb_path: Option<&Path>,
    max_results: usize,
    diagnostic: &str,
) -> WindowsProcessResult {
    WindowsProcessResult {
        extractor: "windows_processes",
        status: "incomplete",
        strategy: "verified PDB-derived _EPROCESS candidate scan",
        selected_layout: None,
        selected_paging_mode: None,
        symbol_source: pdb_path.map(|path| path.display().to_string()),
        peb_layout: None,
        vad_layout: None,
        kernel_module_layout: None,
        ps_loaded_module_list_rva: None,
        thread_layout: None,
        handle_layout: None,
        registry_layout: None,
        context_evidence: Vec::new(),
        completed_checks: Vec::new(),
        processes: Vec::new(),
        active_list_status: "unsupported",
        active_list_count: None,
        active_list_diagnostic: Some(diagnostic.to_string()),
        page_frame_source: image.page_frame_source(),
        result_limit: max_results.clamp(1, 100_000),
        truncated: false,
        limitations: vec![
            "The PDB was not used unless its CodeView GUID and age metadata matched the image.",
            "A missing or rejected layout does not establish that the image contains no processes.",
        ],
    }
}

fn parse_eprocess_candidate_with_layout(
    bytes: &[u8],
    base: usize,
    physical_address: u64,
    file_offset: u64,
    layout: &EprocessLayout,
) -> Option<WindowsProcess> {
    parse_eprocess_candidate_with_policy(
        bytes,
        base,
        physical_address,
        file_offset,
        layout,
        false,
        false,
    )
}

fn parse_eprocess_active_list_candidate(
    bytes: &[u8],
    base: usize,
    physical_address: u64,
    file_offset: u64,
    layout: &EprocessLayout,
) -> Option<WindowsProcess> {
    // Reachability from PsActiveProcessHead establishes list membership. Keep
    // rows with an empty image name or a corrupt link so their other validated
    // fields remain available while the overall walk is marked incomplete.
    let mut process = parse_eprocess_candidate_with_policy(
        bytes,
        base,
        physical_address,
        file_offset,
        layout,
        true,
        true,
    )?;
    process.physical_candidate_scan_member = Some(false);
    Some(process)
}

fn parse_eprocess_candidate_with_policy(
    bytes: &[u8],
    base: usize,
    physical_address: u64,
    file_offset: u64,
    layout: &EprocessLayout,
    allow_empty_name: bool,
    allow_invalid_links: bool,
) -> Option<WindowsProcess> {
    let pid = read_uint(bytes, base + layout.pid, layout.pointer_width)?;
    let parent_pid = read_uint(bytes, base + layout.parent_pid, layout.pointer_width)?;
    if pid == 0 || pid > MAX_PID || parent_pid > MAX_PID || pid == parent_pid {
        return None;
    }

    let create_time = read_u64(bytes, base + layout.create_time)?;
    let valid_create_time = (0x0100_0000_0000_0000..0x0300_0000_0000_0000).contains(&create_time);
    let is_xp_system_without_create_time =
        layout.pointer_width == 4 && pid == 4 && create_time == 0;
    if !valid_create_time && !is_xp_system_without_create_time {
        return None;
    }

    let name_bytes =
        bytes.get(base + layout.image_name..base + layout.image_name + layout.image_name_len)?;
    let name_len = name_bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(name_bytes.len());
    if (!allow_empty_name && name_len < 4) || (name_len > 0 && name_len < 4) {
        return None;
    }
    let name = &name_bytes[..name_len];
    if !name.iter().all(|byte| (b' '..=b'~').contains(byte))
        || name.first() == Some(&b' ')
        || name.last() == Some(&b' ')
    {
        return None;
    }

    let flink = read_uint(bytes, base + layout.active_links, layout.pointer_width)?;
    let blink = read_uint(
        bytes,
        base + layout.active_links + layout.pointer_width,
        layout.pointer_width,
    )?;
    let directory_table_base = read_uint(
        bytes,
        base + layout.directory_table_base,
        layout.pointer_width,
    )?;
    let peb_address = read_uint(bytes, base + layout.peb, layout.pointer_width)?;
    if !allow_invalid_links
        && (!is_kernel_pointer(flink, layout.pointer_width)
            || !is_kernel_pointer(blink, layout.pointer_width))
    {
        return None;
    }
    if layout.priority.is_some_and(|offset| {
        bytes
            .get(base + offset)
            .is_none_or(|priority| *priority > 5)
    }) {
        return None;
    }

    Some(WindowsProcess {
        file_offset,
        physical_address,
        pid,
        parent_pid,
        create_time_filetime: (create_time != 0).then_some(create_time),
        exit_time_filetime: layout
            .exit_time
            .and_then(|offset| read_u64(bytes, base + offset))
            .filter(|value| *value != 0),
        active_threads: layout
            .active_threads
            .and_then(|offset| read_u32(bytes, base + offset)),
        wow64: layout.wow64_process.and_then(|offset| {
            read_uint(bytes, base + offset, layout.pointer_width).map(|pointer| pointer != 0)
        }),
        image_name: String::from_utf8_lossy(name).into_owned(),
        active_links: [flink, blink],
        directory_table_base,
        peb_address: (peb_address != 0).then_some(peb_address),
        kernel_virtual_address: None,
        physical_candidate_scan_member: Some(!allow_invalid_links),
        active_list_member: None,
    })
}

fn validate_windows_active_process_list(
    image: &MemoryImage,
    processes: &mut [WindowsProcess],
    layout: &EprocessLayout,
) -> (&'static str, Option<usize>, Option<String>) {
    let Some(system_index) = processes.iter().position(|process| process.pid == 4) else {
        return (
            "incomplete",
            None,
            Some("PID 4 System candidate is unavailable".to_string()),
        );
    };
    let directory_table_base = processes[system_index].directory_table_base;
    if directory_table_base == 0 {
        return (
            "incomplete",
            None,
            Some("PID 4 has no usable directory-table base".to_string()),
        );
    }
    let mappings = match map_kernel_physical_addresses_x86_64(
        image,
        directory_table_base,
        &processes
            .iter()
            .map(|process| process.physical_address)
            .collect::<Vec<_>>(),
    ) {
        Ok(mappings) => mappings,
        Err(error) => {
            return (
                "incomplete",
                None,
                Some(format!("kernel page-table walk failed: {error:#}")),
            );
        }
    };

    for process in processes.iter_mut() {
        let mut matches = Vec::new();
        for virtual_address in mappings
            .get(&process.physical_address)
            .into_iter()
            .flatten()
        {
            let Ok(bytes) = read_virtual_range_x86_64(
                image,
                directory_table_base,
                *virtual_address,
                layout.object_size,
            ) else {
                continue;
            };
            let Some(mapped) = parse_eprocess_candidate_with_layout(
                &bytes,
                0,
                process.physical_address,
                process.file_offset,
                layout,
            ) else {
                continue;
            };
            if mapped.pid == process.pid
                && mapped.parent_pid == process.parent_pid
                && mapped.image_name == process.image_name
                && mapped.active_links == process.active_links
            {
                matches.push(*virtual_address);
            }
        }
        matches.sort_unstable();
        matches.dedup();
        if matches.len() == 1 {
            process.kernel_virtual_address = Some(matches[0]);
        }
    }

    let Some(system_address) = processes[system_index].kernel_virtual_address else {
        return (
            "incomplete",
            None,
            Some(
                "PID 4 physical object has no unique validated kernel virtual mapping".to_string(),
            ),
        );
    };
    let system_link = system_address + layout.active_links as u64;
    let Some(head) = processes[system_index].active_links.get(1).copied() else {
        return (
            "incomplete",
            None,
            Some("PID 4 active links are unavailable".to_string()),
        );
    };
    if !is_kernel_pointer(head, layout.pointer_width) || head == system_link {
        return (
            "incomplete",
            None,
            Some("PID 4 backward link is not a valid list head".to_string()),
        );
    }
    let head_bytes = match read_virtual_range_x86_64(image, directory_table_base, head, 16) {
        Ok(bytes) => bytes,
        Err(error) => {
            return (
                "incomplete",
                None,
                Some(format!("process-list head is unreadable: {error:#}")),
            );
        }
    };
    let head_flink = u64::from_le_bytes(head_bytes[0..8].try_into().unwrap());
    let head_blink = u64::from_le_bytes(head_bytes[8..16].try_into().unwrap());
    if head_flink != system_link || !is_kernel_pointer(head_blink, layout.pointer_width) {
        return (
            "incomplete",
            None,
            Some("derived list head does not point back to the System process".to_string()),
        );
    }

    let mut by_link = std::collections::HashMap::new();
    for (index, process) in processes.iter().enumerate() {
        if let Some(address) = process.kernel_virtual_address {
            by_link.insert(address + layout.active_links as u64, index);
        }
    }
    let mut visited = std::collections::HashSet::new();
    let mut members = Vec::new();
    let mut previous = head;
    let mut current = head_flink;
    while current != head {
        if !is_kernel_pointer(current, layout.pointer_width)
            || !visited.insert(current)
            || visited.len() > 100_000
        {
            return (
                "incomplete",
                Some(members.len()),
                Some("active process list contains an invalid pointer or cycle".to_string()),
            );
        }
        let entry = match read_virtual_range_x86_64(image, directory_table_base, current, 16) {
            Ok(entry) => entry,
            Err(error) => {
                return (
                    "incomplete",
                    Some(members.len()),
                    Some(format!(
                        "active process list entry is unreadable: {error:#}"
                    )),
                );
            }
        };
        let next = u64::from_le_bytes(entry[0..8].try_into().unwrap());
        let backlink = u64::from_le_bytes(entry[8..16].try_into().unwrap());
        if backlink != previous || !is_kernel_pointer(next, layout.pointer_width) {
            return (
                "incomplete",
                Some(members.len()),
                Some("active process list has a broken reciprocal link".to_string()),
            );
        }
        let previous_entry =
            match read_virtual_range_x86_64(image, directory_table_base, previous, 8) {
                Ok(entry) => u64::from_le_bytes(entry.try_into().unwrap()),
                Err(error) => {
                    return (
                        "incomplete",
                        Some(members.len()),
                        Some(format!(
                            "previous active-list entry is unreadable: {error:#}"
                        )),
                    );
                }
            };
        if previous_entry != current {
            return (
                "incomplete",
                Some(members.len()),
                Some("active process list forward/back links disagree".to_string()),
            );
        }
        if let Some(index) = by_link.get(&current).copied() {
            members.push(index);
            processes[index].active_list_member = Some(true);
        } else {
            return (
                "incomplete",
                Some(members.len()),
                Some(
                    "active list contains an EPROCESS absent from the complete physical scan"
                        .to_string(),
                ),
            );
        }
        previous = current;
        current = next;
    }
    if head_blink != previous {
        return (
            "incomplete",
            Some(members.len()),
            Some(
                "forward traversal reached the head, but its backward tail link is inconsistent"
                    .to_string(),
            ),
        );
    }
    for (index, process) in processes.iter_mut().enumerate() {
        process.active_list_member = Some(members.contains(&index));
    }
    ("complete", Some(members.len()), None)
}

fn validate_windows_xp_active_process_list(
    image: &MemoryImage,
    processes: &mut Vec<WindowsProcess>,
    layout: &EprocessLayout,
    result_limit: usize,
    truncated: &mut bool,
) -> (&'static str, Option<usize>, Option<String>) {
    let Some(directory_table_base) = processes
        .iter()
        .find(|process| process.pid == 4)
        .map(|process| process.directory_table_base)
        .filter(|directory_table_base| *directory_table_base != 0)
    else {
        return (
            "incomplete",
            None,
            Some("no candidate has a usable XP directory-table base".to_string()),
        );
    };
    let paging_mode = match detect_xp_paging_mode(image, directory_table_base) {
        Ok(mode) => mode,
        Err(error) => {
            return (
                "incomplete",
                None,
                Some(format!("XP KPCR paging-mode validation failed: {error:#}")),
            );
        }
    };
    let physical_addresses = processes
        .iter()
        .map(|process| process.physical_address)
        .collect::<Vec<_>>();
    let mappings_result = match paging_mode {
        WindowsX86PagingMode::Pae => {
            map_kernel_physical_addresses_x86_pae(image, directory_table_base, &physical_addresses)
        }
        WindowsX86PagingMode::NonPae => map_kernel_physical_addresses_x86_non_pae(
            image,
            directory_table_base,
            &physical_addresses,
        ),
    };
    let mappings = match mappings_result {
        Ok(mappings) => mappings,
        Err(error) => {
            return (
                "incomplete",
                None,
                Some(format!("XP kernel page-table walk failed: {error:#}")),
            );
        }
    };
    for process in processes.iter_mut() {
        let mut matches = Vec::new();
        for virtual_address in mappings
            .get(&process.physical_address)
            .into_iter()
            .flatten()
        {
            let Ok(bytes) = read_xp_range(
                image,
                directory_table_base,
                paging_mode,
                *virtual_address,
                layout.object_size,
            ) else {
                continue;
            };
            let Some(mapped) = parse_eprocess_candidate_with_layout(
                &bytes,
                0,
                process.physical_address,
                process.file_offset,
                layout,
            ) else {
                continue;
            };
            if mapped.pid == process.pid
                && mapped.parent_pid == process.parent_pid
                && mapped.image_name == process.image_name
                && mapped.active_links == process.active_links
            {
                matches.push(*virtual_address);
            }
        }
        matches.sort_unstable();
        matches.dedup();
        if matches.len() == 1 {
            process.kernel_virtual_address = Some(matches[0]);
        }
    }
    let Some(start_link) = processes.iter().find_map(|process| {
        process
            .kernel_virtual_address
            .map(|address| address + layout.active_links as u64)
    }) else {
        return (
            "incomplete",
            None,
            Some(format!(
                "no XP process candidate has a unique kernel virtual mapping ({} physical candidates mapped)",
                mappings.len()
            )),
        );
    };

    // Find the sentinel by following the list until subtracting the embedded
    // LIST_ENTRY offset no longer yields a validated EPROCESS. The sentinel is
    // then checked as the root of a full reciprocal cycle below.
    let mut discovery_seen = std::collections::HashSet::new();
    let mut current = start_link;
    let head = loop {
        if !is_kernel_pointer(current, layout.pointer_width)
            || !discovery_seen.insert(current)
            || discovery_seen.len() > 100_000
        {
            return (
                "incomplete",
                None,
                Some("XP active-list head discovery hit an invalid pointer or cycle".to_string()),
            );
        }
        let entry = match read_xp_range(image, directory_table_base, paging_mode, current, 8) {
            Ok(entry) => entry,
            Err(error) => {
                return (
                    "incomplete",
                    None,
                    Some(format!(
                        "XP active-list discovery entry is unreadable: {error:#}"
                    )),
                );
            }
        };
        let next = u32::from_le_bytes(entry[0..4].try_into().unwrap()) as u64;
        if !is_kernel_pointer(next, layout.pointer_width) {
            return (
                "incomplete",
                None,
                Some("XP active-list discovery found an invalid forward link".to_string()),
            );
        }
        if read_xp_process_at_link(image, directory_table_base, next, layout, paging_mode).is_none()
        {
            break next;
        }
        current = next;
    };
    let head_bytes = match read_xp_range(image, directory_table_base, paging_mode, head, 8) {
        Ok(bytes) => bytes,
        Err(error) => {
            return (
                "incomplete",
                None,
                Some(format!("XP active-list head is unreadable: {error:#}")),
            );
        }
    };
    let head_flink = u32::from_le_bytes(head_bytes[0..4].try_into().unwrap()) as u64;
    let head_blink = u32::from_le_bytes(head_bytes[4..8].try_into().unwrap()) as u64;
    if !is_kernel_pointer(head_flink, layout.pointer_width)
        || !is_kernel_pointer(head_blink, layout.pointer_width)
    {
        return (
            "incomplete",
            None,
            Some("XP active-list sentinel does not contain valid links".to_string()),
        );
    }

    let mut visited = std::collections::HashSet::new();
    let mut active_links = std::collections::HashSet::new();
    let mut previous = head;
    let mut current = head_flink;
    while current != head {
        if !is_kernel_pointer(current, layout.pointer_width)
            || !visited.insert(current)
            || visited.len() > 100_000
        {
            return (
                "incomplete",
                Some(active_links.len()),
                Some("XP active process list contains an invalid pointer or cycle".to_string()),
            );
        }
        let entry = match read_xp_range(image, directory_table_base, paging_mode, current, 8) {
            Ok(entry) => entry,
            Err(error) => {
                return (
                    "incomplete",
                    Some(active_links.len()),
                    Some(format!(
                        "XP active process list entry is unreadable: {error:#}"
                    )),
                );
            }
        };
        let next = u32::from_le_bytes(entry[0..4].try_into().unwrap()) as u64;
        let backlink = u32::from_le_bytes(entry[4..8].try_into().unwrap()) as u64;
        if backlink != previous || !is_kernel_pointer(next, layout.pointer_width) {
            return (
                "incomplete",
                Some(active_links.len()),
                Some("XP active process list has a broken reciprocal link".to_string()),
            );
        }
        let previous_flink =
            match read_xp_range(image, directory_table_base, paging_mode, previous, 4) {
                Ok(entry) => u32::from_le_bytes(entry.try_into().unwrap()) as u64,
                Err(error) => {
                    return (
                        "incomplete",
                        Some(active_links.len()),
                        Some(format!("XP previous list entry is unreadable: {error:#}")),
                    );
                }
            };
        if previous_flink != current {
            return (
                "incomplete",
                Some(active_links.len()),
                Some("XP active process list forward/back links disagree".to_string()),
            );
        }
        let Some(mut process) =
            read_xp_process_at_link(image, directory_table_base, current, layout, paging_mode)
        else {
            return (
                "incomplete",
                Some(active_links.len()),
                Some("XP active-list entry does not contain a valid EPROCESS".to_string()),
            );
        };
        if process.active_links != [next, backlink] {
            return (
                "incomplete",
                Some(active_links.len()),
                Some("XP EPROCESS links disagree with the traversed list entry".to_string()),
            );
        }
        process.active_list_member = Some(true);
        process.physical_candidate_scan_member = Some(false);
        active_links.insert(current);
        if let Some(existing) = processes.iter_mut().find(|candidate| {
            candidate.pid == process.pid
                && candidate.image_name == process.image_name
                && candidate.active_links == process.active_links
        }) {
            existing.kernel_virtual_address = process.kernel_virtual_address;
            existing.physical_candidate_scan_member = Some(true);
            existing.active_list_member = Some(true);
        } else {
            if processes.len() == result_limit {
                *truncated = true;
                return (
                    "incomplete",
                    Some(active_links.len()),
                    Some(
                        "XP active list contains entries beyond the process result limit"
                            .to_string(),
                    ),
                );
            }
            processes.push(process);
        }
        previous = current;
        current = next;
    }
    if head_blink != previous {
        return (
            "incomplete",
            Some(active_links.len()),
            Some("XP active process list tail does not match its sentinel".to_string()),
        );
    }
    for process in processes.iter_mut() {
        if let Some(kernel_address) = process.kernel_virtual_address {
            let link_address = kernel_address + layout.active_links as u64;
            process.active_list_member = Some(active_links.contains(&link_address));
        }
    }
    ("complete", Some(active_links.len()), None)
}

fn read_xp_process_at_link(
    image: &MemoryImage,
    directory_table_base: u64,
    link_address: u64,
    layout: &EprocessLayout,
    paging_mode: WindowsX86PagingMode,
) -> Option<WindowsProcess> {
    let process_address = link_address.checked_sub(layout.active_links as u64)?;
    let bytes = read_xp_range(
        image,
        directory_table_base,
        paging_mode,
        process_address,
        layout.object_size,
    )
    .ok()?;
    let physical_address =
        translate_xp_address(image, directory_table_base, paging_mode, process_address).ok()??;
    let file_offset = image
        .page_frame_to_file_offset(physical_address)
        .unwrap_or(physical_address);
    let mut process =
        parse_eprocess_candidate_with_layout(&bytes, 0, physical_address, file_offset, layout)?;
    process.kernel_virtual_address = Some(process_address);
    Some(process)
}

fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset + 8)?.try_into().ok()?,
    ))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn read_uint(bytes: &[u8], offset: usize, width: usize) -> Option<u64> {
    match width {
        4 => Some(u32::from_le_bytes(bytes.get(offset..offset + 4)?.try_into().ok()?) as u64),
        8 => read_u64(bytes, offset),
        _ => None,
    }
}

fn is_kernel_pointer(pointer: u64, width: usize) -> bool {
    match width {
        4 => pointer >= 0x8000_0000 && pointer <= u32::MAX as u64 && pointer & 3 == 0,
        8 => pointer >= 0xffff_8000_0000_0000 && pointer & 7 == 0,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    const IMAGE_NAME_OFFSET: usize = WINDOWS_7_X64.image_name;
    const UNIQUE_PID_OFFSET: usize = WINDOWS_7_X64.pid;
    const ACTIVE_LINKS_OFFSET: usize = WINDOWS_7_X64.active_links;
    const CREATE_TIME_OFFSET: usize = WINDOWS_7_X64.create_time;
    const PARENT_PID_OFFSET: usize = WINDOWS_7_X64.parent_pid;
    const PRIORITY_OFFSET: usize = WINDOWS_7_X64.priority.unwrap();

    #[test]
    fn accepts_a_bounds_checked_pdb_derived_amd64_layout() {
        let profile = crate::windows_symbols::WindowsEprocessLayout {
            structure_size: 0x840,
            pid: Some(0x1d0),
            parent_pid: Some(0x2d0),
            create_time: Some(0x1f8),
            exit_time: None,
            active_threads: Some(0x4a0),
            wow64_process: Some(0x4b0),
            active_links: Some(0x1d8),
            thread_list_head: Some(0x370),
            object_table: Some(0x570),
            directory_table_base: Some(0x28),
            directory_table_base_source: Some("Pcb.DirectoryTableBase".into()),
            peb: Some(0x2e0),
            image_name: Some(0x338),
        };
        let layout = make_pdb_eprocess_layout(&profile).unwrap();
        assert_eq!(layout.object_size, 0x840);
        assert_eq!(layout.pid, 0x1d0);
        assert_eq!(layout.directory_table_base, 0x28);
        assert_eq!(layout.image_name, 0x338);
    }

    #[test]
    fn rejects_a_pdb_derived_layout_with_an_out_of_bounds_field() {
        let profile = crate::windows_symbols::WindowsEprocessLayout {
            structure_size: 0x840,
            pid: Some(0x1d0),
            parent_pid: Some(0x2d0),
            create_time: Some(0x1f8),
            exit_time: None,
            active_threads: Some(0x4a0),
            wow64_process: Some(0x4b0),
            active_links: Some(0x1d8),
            thread_list_head: Some(0x370),
            object_table: Some(0x570),
            directory_table_base: Some(0x28),
            directory_table_base_source: Some("Pcb.DirectoryTableBase".into()),
            peb: Some(0x2e0),
            image_name: Some(0x840),
        };
        assert!(make_pdb_eprocess_layout(&profile).is_none());
    }

    #[test]
    fn recovers_valid_windows_7_x64_process_records() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("win7.raw");
        let mut bytes = vec![0; 0x5000];
        bytes[0x100..0x100 + 12].copy_from_slice(b"ntoskrnl.exe");
        bytes[0x200..0x200 + WINDOWS_7_VERSION_UTF16LE.len()]
            .copy_from_slice(WINDOWS_7_VERSION_UTF16LE);
        let base = 0x1000;
        bytes[base + UNIQUE_PID_OFFSET..base + UNIQUE_PID_OFFSET + 8]
            .copy_from_slice(&1234u64.to_le_bytes());
        bytes[base + PARENT_PID_OFFSET..base + PARENT_PID_OFFSET + 8]
            .copy_from_slice(&480u64.to_le_bytes());
        bytes[base + CREATE_TIME_OFFSET..base + CREATE_TIME_OFFSET + 8]
            .copy_from_slice(&0x01d5_569c_2314_96bau64.to_le_bytes());
        bytes[base + WINDOWS_7_X64.directory_table_base
            ..base + WINDOWS_7_X64.directory_table_base + 8]
            .copy_from_slice(&0x1000u64.to_le_bytes());
        bytes[base + WINDOWS_7_X64.peb..base + WINDOWS_7_X64.peb + 8]
            .copy_from_slice(&0x400000u64.to_le_bytes());
        bytes[base + ACTIVE_LINKS_OFFSET..base + ACTIVE_LINKS_OFFSET + 8]
            .copy_from_slice(&0xffff_fa80_0012_3450u64.to_le_bytes());
        bytes[base + ACTIVE_LINKS_OFFSET + 8..base + ACTIVE_LINKS_OFFSET + 16]
            .copy_from_slice(&0xffff_fa80_0012_3460u64.to_le_bytes());
        bytes[base + IMAGE_NAME_OFFSET..base + IMAGE_NAME_OFFSET + 14]
            .copy_from_slice(b"sample app.exe");
        bytes[base + PRIORITY_OFFSET] = 2;
        std::fs::File::create(&path)
            .unwrap()
            .write_all(&bytes)
            .unwrap();

        let image = MemoryImage::open(path).unwrap();
        let result = scan_windows_processes(&image, 100).unwrap();
        assert_eq!(result.status, "found");
        assert_eq!(result.processes.len(), 1);
        assert_eq!(result.processes[0].file_offset, base as u64);
        assert_eq!(result.processes[0].physical_address, base as u64);
        assert_eq!(result.processes[0].pid, 1234);
        assert_eq!(result.processes[0].parent_pid, 480);
        assert_eq!(result.processes[0].image_name, "sample app.exe");
        assert_eq!(result.processes[0].directory_table_base, 0x1000);
        assert_eq!(result.processes[0].peb_address, Some(0x400000));

        let mut padded_name = bytes;
        padded_name[base + IMAGE_NAME_OFFSET..base + IMAGE_NAME_OFFSET + 15].fill(0);
        padded_name[base + IMAGE_NAME_OFFSET..base + IMAGE_NAME_OFFSET + 5]
            .copy_from_slice(b"Band ");
        assert!(
            parse_eprocess_candidate_with_layout(
                &padded_name,
                base,
                base as u64,
                base as u64,
                &WINDOWS_7_X64,
            )
            .is_none()
        );
    }

    #[test]
    fn active_list_rows_keep_valid_fields_when_name_and_forward_link_are_corrupt() {
        let mut bytes = vec![0; WINDOWS_7_X64.object_size];
        let base = 0;
        bytes[base + UNIQUE_PID_OFFSET..base + UNIQUE_PID_OFFSET + 8]
            .copy_from_slice(&2416u64.to_le_bytes());
        bytes[base + PARENT_PID_OFFSET..base + PARENT_PID_OFFSET + 8]
            .copy_from_slice(&4096u64.to_le_bytes());
        bytes[base + CREATE_TIME_OFFSET..base + CREATE_TIME_OFFSET + 8]
            .copy_from_slice(&0x01d5_569c_2314_96bau64.to_le_bytes());
        bytes[base + ACTIVE_LINKS_OFFSET..base + ACTIVE_LINKS_OFFSET + 8]
            .copy_from_slice(&0x4be6_2000u64.to_le_bytes());
        bytes[base + ACTIVE_LINKS_OFFSET + 8..base + ACTIVE_LINKS_OFFSET + 16]
            .copy_from_slice(&0xffff_fa80_0012_3460u64.to_le_bytes());
        bytes[base + WINDOWS_7_X64.directory_table_base
            ..base + WINDOWS_7_X64.directory_table_base + 8]
            .copy_from_slice(&0x1000u64.to_le_bytes());
        bytes[base + PRIORITY_OFFSET] = 2;

        assert!(
            parse_eprocess_candidate_with_layout(&bytes, 0, 0x2000, 0x2000, &WINDOWS_7_X64)
                .is_none()
        );
        let process =
            parse_eprocess_active_list_candidate(&bytes, 0, 0x2000, 0x2000, &WINDOWS_7_X64)
                .unwrap();
        assert_eq!(process.pid, 2416);
        assert_eq!(process.parent_pid, 4096);
        assert!(process.image_name.is_empty());
        assert_eq!(process.active_links[0], 0x4be6_2000);
    }

    #[test]
    fn validates_windows_7_active_process_list_and_keeps_valid_prefix_on_bad_tail() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("win7-active-list.raw");
        let (mut bytes, head_physical) = synthetic_active_process_image();
        std::fs::write(&path, &bytes).unwrap();
        let image = MemoryImage::open(&path).unwrap();
        let result = scan_windows_processes(&image, 100_000).unwrap();
        assert_eq!(result.active_list_status, "complete");
        assert_eq!(result.active_list_count, Some(2));
        assert!(result.active_list_diagnostic.is_none());
        assert_eq!(result.processes.len(), 2);
        assert!(
            result
                .processes
                .iter()
                .all(|process| process.active_list_member == Some(true))
        );
        assert!(
            result
                .processes
                .iter()
                .all(|process| process.kernel_virtual_address.is_some())
        );
        assert!(image.windows_process_result.get().is_some());

        let cached = scan_windows_processes(&image, 100_000).unwrap();
        assert_eq!(cached.processes, result.processes);
        assert_eq!(cached.active_list_status, "complete");

        let limited = scan_windows_processes(&image, 1).unwrap();
        assert!(limited.truncated);
        assert!(
            limited
                .completed_checks
                .iter()
                .any(|check| check.contains("stopped at the EPROCESS result limit"))
        );
        assert_eq!(limited.active_list_status, "incomplete");
        assert!(
            limited
                .processes
                .iter()
                .all(|process| process.active_list_member != Some(false))
        );

        // The forward traversal still validates both process entries, but a
        // mismatched list-head tail must not prove nonmembers inactive.
        bytes[head_physical + 8..head_physical + 16]
            .copy_from_slice(&0xffff_fa80_0000_1188u64.to_le_bytes());
        std::fs::write(&path, bytes).unwrap();
        let image = MemoryImage::open(path).unwrap();
        let result = scan_windows_processes(&image, 100).unwrap();
        assert_eq!(result.active_list_status, "incomplete");
        assert_eq!(result.active_list_count, Some(2));
        assert!(
            result
                .processes
                .iter()
                .all(|process| process.active_list_member == Some(true))
        );
    }

    #[test]
    fn validates_xp_pae_active_process_list_and_recovers_list_only_system() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("xp-pae-active-list.raw");
        let (bytes, head_physical) = synthetic_xp_pae_active_process_image();
        std::fs::write(&path, &bytes).unwrap();
        let image = MemoryImage::open(&path).unwrap();
        let result = scan_windows_processes(&image, 100).unwrap();
        assert_eq!(result.selected_layout, Some("Windows XP SP3 x86"));
        assert_eq!(result.selected_paging_mode, Some("PAE"));
        assert_eq!(
            result.active_list_status, "complete",
            "{:?}",
            result.active_list_diagnostic
        );
        assert_eq!(result.active_list_count, Some(2));
        assert_eq!(result.processes.len(), 2);
        assert_eq!(result.processes[0].pid, 4);
        assert_eq!(result.processes[0].image_name, "System");
        assert!(
            result
                .processes
                .iter()
                .all(|process| process.active_list_member == Some(true))
        );

        let mut damaged = bytes;
        damaged[head_physical + 4..head_physical + 8]
            .copy_from_slice(&0x8100_2188u32.to_le_bytes());
        std::fs::write(&path, damaged).unwrap();
        let image = MemoryImage::open(path).unwrap();
        let result = scan_windows_processes(&image, 100).unwrap();
        assert_eq!(result.active_list_status, "incomplete");
        assert_eq!(result.active_list_count, Some(2));
        assert!(
            result
                .processes
                .iter()
                .all(|process| process.active_list_member == Some(true))
        );
    }

    fn synthetic_xp_pae_active_process_image() -> (Vec<u8>, usize) {
        let mut bytes = vec![0; 0x20_000];
        bytes[0x100..0x10c].copy_from_slice(b"ntoskrnl.exe");
        bytes[0x200..0x200 + WINDOWS_XP_SP3_BUILD_MARKER.len()]
            .copy_from_slice(WINDOWS_XP_SP3_BUILD_MARKER);
        let system_physical = 0x10_000usize;
        let application_physical = 0x11_000usize;
        let head_physical = 0x12_000usize;
        let kpcr_physical = 0x13_000usize;
        let system_virtual = 0x8100_1000u64;
        let application_virtual = 0x8100_2000u64;
        let head_virtual = 0x8050_1000u64;
        let system_link = system_virtual + WINDOWS_XP_SP3_X86.active_links as u64;
        let application_link = application_virtual + WINDOWS_XP_SP3_X86.active_links as u64;

        fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
            bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }
        fn map_page(
            bytes: &mut [u8],
            next_table: &mut usize,
            virtual_address: u64,
            physical_address: u64,
        ) {
            let pdpt_index = ((virtual_address >> 30) & 3) as usize;
            let directory_index = ((virtual_address >> 21) & 0x1ff) as usize;
            let table_index = ((virtual_address >> 12) & 0x1ff) as usize;
            let pdpt_entry = 0x1020 + pdpt_index * 8;
            let current = u64::from_le_bytes(bytes[pdpt_entry..pdpt_entry + 8].try_into().unwrap());
            let directory = if current & 1 == 0 {
                let allocated = *next_table;
                *next_table += 0x1000;
                put_u64(bytes, pdpt_entry, allocated as u64 | 1);
                allocated
            } else {
                (current & 0x000f_ffff_ffff_f000) as usize
            };
            let directory_entry = directory + directory_index * 8;
            let current = u64::from_le_bytes(
                bytes[directory_entry..directory_entry + 8]
                    .try_into()
                    .unwrap(),
            );
            let table = if current & 1 == 0 {
                let allocated = *next_table;
                *next_table += 0x1000;
                put_u64(bytes, directory_entry, allocated as u64 | 3);
                allocated
            } else {
                (current & 0x000f_ffff_ffff_f000) as usize
            };
            put_u64(bytes, table + table_index * 8, physical_address | 3);
        }
        fn make_process(
            bytes: &mut [u8],
            physical: usize,
            pid: u32,
            parent_pid: u32,
            name: &[u8],
            links: [u32; 2],
        ) {
            let layout = WINDOWS_XP_SP3_X86;
            put_u32(bytes, physical + layout.pid, pid);
            put_u32(bytes, physical + layout.parent_pid, parent_pid);
            put_u64(
                bytes,
                physical + layout.create_time,
                if pid == 4 { 0 } else { 0x01d5_569c_2314_96ba },
            );
            put_u32(bytes, physical + layout.directory_table_base, 0x1020);
            put_u32(bytes, physical + layout.active_links, links[0]);
            put_u32(bytes, physical + layout.active_links + 4, links[1]);
            bytes[physical + layout.image_name..physical + layout.image_name + name.len()]
                .copy_from_slice(name);
            assert_eq!(layout.object_size, 0x260);
        }

        let mut next_table = 0x3000;
        for (virtual_address, physical_address) in [
            (system_virtual, system_physical as u64),
            (application_virtual, application_physical as u64),
            (head_virtual, head_physical as u64),
            (
                crate::windows_x86_paging::XP_KPCR_ADDRESS,
                kpcr_physical as u64,
            ),
        ] {
            map_page(
                &mut bytes,
                &mut next_table,
                virtual_address,
                physical_address,
            );
        }
        put_u32(
            &mut bytes,
            kpcr_physical + 0x1c,
            crate::windows_x86_paging::XP_KPCR_ADDRESS as u32,
        );
        make_process(
            &mut bytes,
            system_physical,
            4,
            0,
            b"System",
            [application_link as u32, head_virtual as u32],
        );
        make_process(
            &mut bytes,
            application_physical,
            100,
            4,
            b"sample.exe",
            [head_virtual as u32, system_link as u32],
        );
        put_u32(&mut bytes, head_physical, system_link as u32);
        put_u32(&mut bytes, head_physical + 4, application_link as u32);
        (bytes, head_physical)
    }

    fn synthetic_active_process_image() -> (Vec<u8>, usize) {
        let mut bytes = vec![0; 0x20_000];
        bytes[0x100..0x10c].copy_from_slice(b"ntoskrnl.exe");
        bytes[0x200..0x210].copy_from_slice(WINDOWS_7_VERSION_UTF16LE);

        let system_physical = 0x10_000usize;
        let application_physical = 0x11_000usize;
        let head_physical = 0x12_000usize;
        let system_virtual = 0xffff_fa80_0001_0000u64;
        let application_virtual = 0xffff_fa80_0001_1000u64;
        let head_virtual = 0xffff_f800_0001_2000u64;
        let system_link = system_virtual + WINDOWS_7_X64.active_links as u64;
        let application_link = application_virtual + WINDOWS_7_X64.active_links as u64;

        fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
            bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }
        fn map_page(
            bytes: &mut [u8],
            next_table: &mut usize,
            root: usize,
            virtual_address: u64,
            physical_address: u64,
        ) {
            let indices = [
                ((virtual_address >> 39) & 0x1ff) as usize,
                ((virtual_address >> 30) & 0x1ff) as usize,
                ((virtual_address >> 21) & 0x1ff) as usize,
                ((virtual_address >> 12) & 0x1ff) as usize,
            ];
            let mut table = root;
            for index in indices[..3].iter().copied() {
                let entry_offset = table + index * 8;
                let entry =
                    u64::from_le_bytes(bytes[entry_offset..entry_offset + 8].try_into().unwrap());
                let next = if entry & 1 == 0 {
                    let allocated = *next_table;
                    *next_table += 0x1000;
                    put_u64(bytes, entry_offset, allocated as u64 | 3);
                    allocated
                } else {
                    (entry & 0x000f_ffff_ffff_f000) as usize
                };
                table = next;
            }
            put_u64(bytes, table + indices[3] * 8, physical_address | 3);
        }
        fn make_process(
            bytes: &mut [u8],
            location: (usize, u64),
            identity: (u64, u64),
            name: &[u8],
            links: [u64; 2],
        ) {
            let layout = WINDOWS_7_X64;
            let (physical, virtual_address) = location;
            let (pid, parent_pid) = identity;
            bytes[physical + layout.pid..physical + layout.pid + 8]
                .copy_from_slice(&pid.to_le_bytes());
            bytes[physical + layout.parent_pid..physical + layout.parent_pid + 8]
                .copy_from_slice(&parent_pid.to_le_bytes());
            bytes[physical + layout.create_time..physical + layout.create_time + 8]
                .copy_from_slice(&0x01d5_569c_2314_96bau64.to_le_bytes());
            bytes[physical + layout.directory_table_base
                ..physical + layout.directory_table_base + 8]
                .copy_from_slice(&0x1000u64.to_le_bytes());
            bytes[physical + layout.active_links..physical + layout.active_links + 8]
                .copy_from_slice(&links[0].to_le_bytes());
            bytes[physical + layout.active_links + 8..physical + layout.active_links + 16]
                .copy_from_slice(&links[1].to_le_bytes());
            bytes[physical + layout.image_name..physical + layout.image_name + name.len()]
                .copy_from_slice(name);
            bytes[physical + layout.priority.unwrap()] = 2;
            assert_eq!(virtual_address & 0xfff, 0);
        }

        let mut next_table = 0x3000;
        for (virtual_address, physical_address) in [
            (system_virtual, system_physical as u64),
            (application_virtual, application_physical as u64),
            (head_virtual, head_physical as u64),
        ] {
            map_page(
                &mut bytes,
                &mut next_table,
                0x1000,
                virtual_address,
                physical_address,
            );
        }
        make_process(
            &mut bytes,
            (system_physical, system_virtual),
            (4, 0),
            b"System",
            [application_link, head_virtual],
        );
        make_process(
            &mut bytes,
            (application_physical, application_virtual),
            (100, 4),
            b"sample.exe",
            [head_virtual, system_link],
        );
        put_u64(&mut bytes, head_physical, system_link);
        put_u64(&mut bytes, head_physical + 8, application_link);
        (bytes, head_physical)
    }

    #[test]
    fn recovers_valid_windows_xp_sp3_x86_process_records() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("winxp-sp3-x86.raw");
        let mut bytes = vec![0; 0x5000];
        bytes[0x100..0x10c].copy_from_slice(b"ntoskrnl.exe");
        bytes[0x200..0x200 + WINDOWS_XP_SP3_BUILD_MARKER.len()]
            .copy_from_slice(WINDOWS_XP_SP3_BUILD_MARKER);
        let base = 0x1000;
        bytes[base + WINDOWS_XP_SP3_X86.pid..base + WINDOWS_XP_SP3_X86.pid + 4]
            .copy_from_slice(&1640u32.to_le_bytes());
        bytes[base + WINDOWS_XP_SP3_X86.parent_pid..base + WINDOWS_XP_SP3_X86.parent_pid + 4]
            .copy_from_slice(&1484u32.to_le_bytes());
        bytes[base + WINDOWS_XP_SP3_X86.create_time..base + WINDOWS_XP_SP3_X86.create_time + 8]
            .copy_from_slice(&0x01d5_569c_2314_96bau64.to_le_bytes());
        bytes[base + WINDOWS_XP_SP3_X86.directory_table_base
            ..base + WINDOWS_XP_SP3_X86.directory_table_base + 4]
            .copy_from_slice(&0x1000u32.to_le_bytes());
        bytes[base + WINDOWS_XP_SP3_X86.peb..base + WINDOWS_XP_SP3_X86.peb + 4]
            .copy_from_slice(&0x400000u32.to_le_bytes());
        bytes[base + WINDOWS_XP_SP3_X86.active_links..base + WINDOWS_XP_SP3_X86.active_links + 4]
            .copy_from_slice(&0x8123_4560u32.to_le_bytes());
        bytes[base + WINDOWS_XP_SP3_X86.active_links + 4
            ..base + WINDOWS_XP_SP3_X86.active_links + 8]
            .copy_from_slice(&0x8123_4570u32.to_le_bytes());
        bytes[base + WINDOWS_XP_SP3_X86.image_name..base + WINDOWS_XP_SP3_X86.image_name + 13]
            .copy_from_slice(b"reader_sl.exe");
        std::fs::File::create(&path)
            .unwrap()
            .write_all(&bytes)
            .unwrap();

        let image = MemoryImage::open(path).unwrap();
        let result = scan_windows_processes(&image, 100).unwrap();
        assert_eq!(result.status, "found");
        assert_eq!(result.selected_layout, Some("Windows XP SP3 x86"));
        assert_eq!(result.processes.len(), 1);
        assert_eq!(result.processes[0].file_offset, base as u64);
        assert_eq!(result.processes[0].pid, 1640);
        assert_eq!(result.processes[0].parent_pid, 1484);
        assert_eq!(result.processes[0].image_name, "reader_sl.exe");
        assert_eq!(result.processes[0].directory_table_base, 0x1000);
        assert_eq!(result.processes[0].peb_address, Some(0x400000));
    }

    #[test]
    fn refuses_to_report_no_processes_for_unrecognized_windows_builds() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("other-windows.raw");
        std::fs::write(&path, b"ntoskrnl.exe Windows NT").unwrap();
        let image = MemoryImage::open(path).unwrap();

        let result = scan_windows_processes(&image, 100).unwrap();
        assert_eq!(result.status, "blocked");
        assert!(result.processes.is_empty());
    }

    #[test]
    fn finds_process_records_that_cross_scan_chunk_boundaries() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("win7-boundary.raw");
        let chunk_size = 64 * 1024 * 1024;
        let base = chunk_size - 0x100;
        let mut bytes = vec![0; chunk_size + 0x1000];
        bytes[0x100..0x100 + 12].copy_from_slice(b"ntoskrnl.exe");
        bytes[0x200..0x200 + 16].copy_from_slice(b"6.1.7601\0\0\0\0\0\0\0\0");
        bytes[base + UNIQUE_PID_OFFSET..base + UNIQUE_PID_OFFSET + 8]
            .copy_from_slice(&812u64.to_le_bytes());
        bytes[base + PARENT_PID_OFFSET..base + PARENT_PID_OFFSET + 8]
            .copy_from_slice(&480u64.to_le_bytes());
        bytes[base + CREATE_TIME_OFFSET..base + CREATE_TIME_OFFSET + 8]
            .copy_from_slice(&0x01d5_569c_2314_96bau64.to_le_bytes());
        bytes[base + ACTIVE_LINKS_OFFSET..base + ACTIVE_LINKS_OFFSET + 8]
            .copy_from_slice(&0xffff_fa80_0012_3450u64.to_le_bytes());
        bytes[base + ACTIVE_LINKS_OFFSET + 8..base + ACTIVE_LINKS_OFFSET + 16]
            .copy_from_slice(&0xffff_fa80_0012_3460u64.to_le_bytes());
        bytes[base + IMAGE_NAME_OFFSET..base + IMAGE_NAME_OFFSET + 12]
            .copy_from_slice(b"boundary.exe");
        bytes[base + PRIORITY_OFFSET] = 2;
        std::fs::File::create(&path)
            .unwrap()
            .write_all(&bytes)
            .unwrap();

        let image = MemoryImage::open(path).unwrap();
        let result = scan_windows_processes(&image, 100).unwrap();
        assert_eq!(result.status, "found");
        assert!(result.processes.iter().any(|process| {
            process.file_offset == base as u64
                && process.pid == 812
                && process.image_name == "boundary.exe"
        }));
    }
}
