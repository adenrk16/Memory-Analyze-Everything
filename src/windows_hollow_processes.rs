use anyhow::Result;
use serde::Serialize;
use std::path::Path;

use crate::image::MemoryImage;
use crate::windows_memory_regions::extract_windows_memory_regions;
use crate::windows_modules::extract_windows_modules;
use crate::windows_processes::{WindowsProcess, scan_windows_processes};
use crate::windows_symbols::read_windows_pdb_type_layouts;
use crate::x86_paging::read_virtual_range_windows_x86_64;

const WINDOWS_7_X64: &str = "Windows 6.1.7601 x64";
const PDB_AMD64: &str = "PDB-derived AMD64 EPROCESS";
const MAX_RESULTS: usize = 100_000;
const MAX_HOLLOW_ROWS: usize = 10_000;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsHollowProcessRow {
    pub pid: u64,
    pub process_image_name: String,
    pub process_object_file_offset: u64,
    pub peb_image_base: Option<u64>,
    pub section_base_address: Option<u64>,
    pub executable_vad_protection: Option<String>,
    pub executable_vad_path: Option<String>,
    pub notes: Vec<String>,
    pub status: &'static str,
    pub diagnostics: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsHollowProcessResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub rows: Vec<WindowsHollowProcessRow>,
    pub process_scan_status: &'static str,
    pub vad_scan_status: &'static str,
    pub module_scan_status: &'static str,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

pub fn scan_windows_hollow_processes(
    image: &MemoryImage,
    pid_filter: Option<u64>,
    max_results: usize,
) -> Result<WindowsHollowProcessResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    let layout = processes.selected_layout;
    let vads = extract_windows_memory_regions(image, &processes, pid_filter, MAX_RESULTS)?;
    let modules = extract_windows_modules(image, &processes, pid_filter, MAX_RESULTS)?;
    let max_results = max_results.clamp(1, MAX_HOLLOW_ROWS);
    let (peb_image_base_offset, section_base_offset) = resolve_layout_offsets(&processes);
    let mut rows = Vec::new();
    let mut truncated = processes.truncated || vads.truncated || modules.truncated;
    for process in processes
        .processes
        .iter()
        .filter(|process| pid_filter.is_none_or(|pid| process.pid == pid))
    {
        if rows.len() >= max_results {
            truncated = true;
            break;
        }
        let process_vads = vads.regions.iter().filter(|vad| vad.pid == process.pid);
        let process_modules = modules
            .modules
            .iter()
            .filter(|module| module.pid == process.pid);
        let process_vads = process_vads.collect::<Vec<_>>();
        let process_modules = process_modules.collect::<Vec<_>>();
        // Volatility suppresses processes with too little usable loader/VAD evidence.
        if process_modules.len() < 3 || process_vads.len() < 5 {
            continue;
        }
        rows.push(analyze_process(
            image,
            process,
            &process_vads,
            &process_modules,
            peb_image_base_offset,
            section_base_offset,
        ));
    }
    let incomplete = truncated
        || processes.status != "found"
        || vads.status != "found"
        || modules.status != "found"
        || rows.iter().any(|row| row.status == "incomplete");
    Ok(WindowsHollowProcessResult {
        extractor: "windows-hollow-processes",
        status: if incomplete {
            "incomplete"
        } else if rows.is_empty() {
            "not_found"
        } else {
            "found"
        },
        selected_layout: layout,
        rows,
        process_scan_status: processes.status,
        vad_scan_status: vads.status,
        module_scan_status: modules.status,
        result_limit: max_results,
        truncated,
        completed_checks: vec![
            "PEB ImageBaseAddress was compared with kernel EPROCESS SectionBaseAddress where layouts exposed both fields".into(),
            "the executable VAD at SectionBaseAddress was checked for PAGE_EXECUTE_WRITECOPY".into(),
            "VAD protections were checked at bases recovered from the PEB loader list".into(),
        ],
        limitations: vec![
            "The AMD64 path requires a matching PDB with _EPROCESS.SectionBaseAddress and _PEB.ImageBaseAddress; Windows 7 SP1 x64 uses validated fixed offsets.",
            "Volatility's minimum evidence filters are retained: at least three recovered loader entries and five VADs per process.",
            "Unreadable processes or VAD/module scans can suppress findings; inconclusive rows carry diagnostics.",
            "A mismatch is a hollowing indicator and can also result from capture smear or process teardown; it is not proof of malicious activity.",
            "XP x86, five-level paging, alternate executable protections, and image comparison remain unsupported.",
        ],
    })
}

fn resolve_layout_offsets(
    processes: &crate::windows_processes::WindowsProcessResult,
) -> (Option<u64>, Option<u64>) {
    let Some(layout) = processes.selected_layout else {
        return (None, None);
    };
    match layout {
        WINDOWS_7_X64 => (Some(0x10), Some(0x270)),
        PDB_AMD64 => {
            let Some(path) = processes.symbol_source.as_deref() else {
                return (None, None);
            };
            let Ok(types) = read_windows_pdb_type_layouts(Path::new(path), &["_PEB", "_EPROCESS"])
            else {
                return (None, None);
            };
            let peb = types
                .get("_PEB")
                .and_then(|ty| ty.members.get("ImageBaseAddress"))
                .copied();
            let section_base = types
                .get("_EPROCESS")
                .and_then(|ty| ty.members.get("SectionBaseAddress"))
                .copied();
            (peb, section_base)
        }
        _ => (None, None),
    }
}

fn analyze_process(
    image: &MemoryImage,
    process: &WindowsProcess,
    vads: &[&crate::windows_memory_regions::WindowsMemoryRegion],
    modules: &[&crate::windows_modules::WindowsModule],
    peb_image_base_offset: Option<u64>,
    section_base_offset: Option<u64>,
) -> WindowsHollowProcessRow {
    let mut diagnostics = Vec::new();
    let section_base_address = section_base_offset
        .and_then(|offset| read_process_field(image, process, offset, 8).ok())
        .and_then(|bytes| read_u64(&bytes, 0));
    if section_base_address.is_none() {
        diagnostics.push("EPROCESS SectionBaseAddress could not be recovered".into());
    }
    let peb_image_base = process
        .peb_address
        .zip(peb_image_base_offset)
        .and_then(|(peb, offset)| peb.checked_add(offset))
        .and_then(|address| {
            read_virtual_range_windows_x86_64(image, process.directory_table_base, address, 8).ok()
        })
        .and_then(|bytes| read_u64(&bytes, 0));
    if peb_image_base.is_none() {
        diagnostics.push("PEB ImageBaseAddress could not be recovered".into());
    }

    let mut notes = Vec::new();
    if let (Some(peb_base), Some(section_base)) = (peb_image_base, section_base_address)
        && peb_base != section_base
    {
        notes.push(format!(
            "PEB ImageBaseAddress ({peb_base:#x}) does not match EPROCESS SectionBaseAddress ({section_base:#x})"
        ));
    }

    let executable_vad = section_base_address
        .and_then(|base| vads.iter().copied().find(|vad| vad.start_address == base));
    match (section_base_address, executable_vad) {
        (Some(base), None) => notes.push(format!(
            "There is no VAD starting at the process executable base address ({base:#x})"
        )),
        (Some(base), Some(vad)) if vad.protection != "PAGE_EXECUTE_WRITECOPY" => {
            notes.push(format!(
                "Unexpected protection ({}) for executable VAD ({base:#x}) with path {}",
                vad.protection,
                vad.mapped_file_name
                    .as_deref()
                    .unwrap_or("<Non-File Backed Region>")
            ))
        }
        _ => {}
    }

    for module in modules {
        if let Some(vad) = vads.iter().find(|vad| vad.start_address == module.dll_base)
            && vad.protection != "PAGE_EXECUTE_WRITECOPY"
        {
            notes.push(format!(
                "Unexpected protection ({}) for loader-listed module at {:#x} with path {}",
                vad.protection,
                module.dll_base,
                module.full_name.as_deref().unwrap_or(&module.base_name)
            ));
        }
    }

    WindowsHollowProcessRow {
        pid: process.pid,
        process_image_name: process.image_name.clone(),
        process_object_file_offset: process.file_offset,
        peb_image_base,
        section_base_address,
        executable_vad_protection: executable_vad.map(|vad| vad.protection.clone()),
        executable_vad_path: executable_vad.and_then(|vad| vad.mapped_file_name.clone()),
        notes,
        status: if diagnostics.is_empty() {
            "complete"
        } else {
            "incomplete"
        },
        diagnostics,
    }
}

fn read_process_field(
    image: &MemoryImage,
    process: &WindowsProcess,
    offset: u64,
    width: usize,
) -> Result<Vec<u8>> {
    let file_offset = process
        .file_offset
        .checked_add(offset)
        .ok_or_else(|| anyhow::anyhow!("EPROCESS field offset overflows the memory image"))?;
    Ok(image.read_file_range(file_offset, width)?.to_vec())
}

fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?,
    ))
}
