use crate::image::MemoryImage;
use crate::windows_kernel_modules::extract_windows_kernel_modules;
use crate::windows_processes::{WindowsProcessResult, scan_windows_processes};
use crate::windows_symbols::{
    WindowsPdbNamedTypeLayout, read_windows_pdb_type_layouts, resolve_windows_pdb_named,
};
use crate::x86_paging::read_virtual_range_windows_x86_64;
use anyhow::{Context, Result};
use serde::Serialize;

const WINDOWS_7_X64: &str = "Windows 6.1.7601 x64";
const MAX_TYPES: usize = 22;
const MAX_RDATA_BYTES: usize = 64 * 1024 * 1024;
const SCAN_CHUNK_SIZE: usize = 1024 * 1024;

const HANDLE_TYPES: [&str; MAX_TYPES] = [
    "TYPE_FREE",
    "TYPE_WINDOW",
    "TYPE_MENU",
    "TYPE_CURSOR",
    "TYPE_SETWINDOWPOS",
    "TYPE_HOOK",
    "TYPE_CLIPDATA",
    "TYPE_CALLPROC",
    "TYPE_ACCELTABLE",
    "TYPE_DDEACCESS",
    "TYPE_DDECONV",
    "TYPE_DDEXACT",
    "TYPE_MONITOR",
    "TYPE_KBDLAYOUT",
    "TYPE_KBDFILE",
    "TYPE_WINEVENTHOOK",
    "TYPE_TIMER",
    "TYPE_INPUTCONTEXT",
    "TYPE_HIDDATA",
    "TYPE_DEVICEINFO",
    "TYPE_TOUCH",
    "TYPE_GESTURE",
];

#[derive(Clone, Debug, Serialize)]
pub struct WindowsGahtiEntry {
    pub type_index: usize,
    pub handle_type: &'static str,
    pub allocation_tag: u32,
    pub allocation_tag_text: String,
    pub destroy_routine: u64,
    pub object_create_flags: u8,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsGahtiResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub gui_symbol_source: Option<String>,
    pub table_virtual_address: Option<u64>,
    pub entries: Vec<WindowsGahtiEntry>,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

pub fn scan_windows_gahti(image: &MemoryImage) -> Result<WindowsGahtiResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    extract_windows_gahti(image, &processes)
}

pub fn extract_windows_gahti(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
) -> Result<WindowsGahtiResult> {
    if processes.selected_layout != Some(WINDOWS_7_X64) {
        return Ok(result(
            "blocked",
            processes.selected_layout,
            None,
            None,
            Vec::new(),
            vec!["The current GAHTI layout supports Windows 7 SP1 x64 only.".into()],
        ));
    }
    let Some(system_dtb) = processes
        .processes
        .iter()
        .find(|process| process.pid == 4)
        .map(|process| process.directory_table_base)
        .filter(|dtb| *dtb != 0)
    else {
        return Ok(result(
            "incomplete",
            processes.selected_layout,
            None,
            None,
            Vec::new(),
            vec!["The System process page-table root is unavailable.".into()],
        ));
    };
    let modules = extract_windows_kernel_modules(image, processes, 100_000)?;
    let Some(module) = modules.modules.iter().find(|module| {
        module.active_list_member
            && module
                .base_name
                .as_deref()
                .is_some_and(|name| name.eq_ignore_ascii_case("win32k.sys"))
    }) else {
        return Ok(result(
            "incomplete",
            processes.selected_layout,
            None,
            None,
            Vec::new(),
            vec!["The active module list has no win32k.sys entry.".into()],
        ));
    };
    let Some(pdb_path) = resolve_windows_pdb_named(image, "win32k.pdb")? else {
        return Ok(result(
            "incomplete",
            processes.selected_layout,
            None,
            None,
            Vec::new(),
            vec!["No identity-matched win32k PDB was available.".into()],
        ));
    };
    let source = pdb_path.display().to_string();
    let layouts = read_windows_pdb_type_layouts(&pdb_path, &["tagHANDLETYPEINFO"])?;
    let Some(layout) = layouts.get("tagHANDLETYPEINFO") else {
        return Ok(result(
            "incomplete",
            processes.selected_layout,
            Some(source),
            None,
            Vec::new(),
            vec!["The win32k PDB lacks tagHANDLETYPEINFO.".into()],
        ));
    };
    let Some((tag_offset, destroy_offset, flags_offset)) = handle_type_offsets(layout) else {
        return Ok(result(
            "incomplete",
            processes.selected_layout,
            Some(source),
            None,
            Vec::new(),
            vec!["tagHANDLETYPEINFO is missing a required field or has an invalid size.".into()],
        ));
    };
    let Some(table_size) = usize::try_from(layout.size)
        .ok()
        .and_then(|size| size.checked_mul(MAX_TYPES))
    else {
        return Ok(result(
            "incomplete",
            processes.selected_layout,
            Some(source),
            None,
            Vec::new(),
            vec!["The GAHTI table size is invalid.".into()],
        ));
    };
    let Some(rdata) = read_pe_rdata(
        image,
        system_dtb,
        module.dll_base,
        u64::from(module.size_of_image),
    )?
    else {
        return Ok(result(
            "incomplete",
            processes.selected_layout,
            Some(source),
            None,
            Vec::new(),
            vec!["The win32k PE headers or bounded .rdata section could not be recovered.".into()],
        ));
    };
    let mut candidates = Vec::new();
    let mut unreadable_chunks = 0usize;
    let step = SCAN_CHUNK_SIZE
        .saturating_sub(table_size.saturating_sub(1))
        .max(1);
    let mut offset = 0usize;
    while offset < rdata.size {
        let chunk_size = (rdata.size - offset).min(SCAN_CHUNK_SIZE);
        let address = rdata
            .address
            .checked_add(offset as u64)
            .context("win32k .rdata address overflow")?;
        let bytes = match read_virtual_range_windows_x86_64(image, system_dtb, address, chunk_size)
        {
            Ok(bytes) => bytes,
            Err(_) => {
                unreadable_chunks = unreadable_chunks.saturating_add(1);
                offset = offset.saturating_add(step);
                continue;
            }
        };
        let last = bytes.len().saturating_sub(table_size);
        let mut local = (4 - (address as usize & 3)) & 3;
        while local <= last {
            let type_window = local + layout.size as usize;
            let type_free_tag = local + tag_offset as usize;
            let type_free_flags = local + flags_offset as usize;
            let type_window_tag = type_window + tag_offset as usize;
            if bytes.get(type_free_tag..type_free_tag + 4) == Some(&[0, 0, 0, 0])
                && bytes.get(type_free_flags) == Some(&0)
                && bytes.get(type_window_tag..type_window_tag + 4) == Some(&b"Uswd"[..])
            {
                candidates.push(address + local as u64);
            }
            local += 4;
        }
        offset = offset.saturating_add(step);
    }
    candidates.sort_unstable();
    candidates.dedup();
    if candidates.is_empty() || candidates.len() > 1 {
        let mut diagnostics = if candidates.is_empty() {
            vec![
                "No .rdata candidate passed the TYPE_FREE and TYPE_WINDOW allocation-tag checks."
                    .into(),
            ]
        } else if candidates.len() > 1 {
            vec![format!(
                "{} .rdata candidates passed the GAHTI tag checks; the table address is ambiguous.",
                candidates.len()
            )]
        } else {
            Vec::new()
        };
        if unreadable_chunks > 0 {
            diagnostics.push(format!("{unreadable_chunks} .rdata chunk(s) could not be read, so candidate uniqueness is unverified."));
        }
        return Ok(result(
            if candidates.is_empty() && unreadable_chunks == 0 {
                "not_found"
            } else {
                "incomplete"
            },
            processes.selected_layout,
            Some(source),
            candidates.first().copied(),
            Vec::new(),
            diagnostics,
        ));
    }
    let table_address = candidates[0];
    let bytes =
        match read_virtual_range_windows_x86_64(image, system_dtb, table_address, table_size) {
            Ok(bytes) => bytes,
            Err(error) => {
                return Ok(result(
                    "incomplete",
                    processes.selected_layout,
                    Some(source),
                    Some(table_address),
                    Vec::new(),
                    vec![format!(
                        "The validated GAHTI table could not be read: {error:#}"
                    )],
                ));
            }
        };

    let mut entries = Vec::with_capacity(MAX_TYPES);
    for (index, handle_type) in HANDLE_TYPES.iter().enumerate() {
        let start = index * layout.size as usize;
        let row = &bytes[start..start + layout.size as usize];
        let allocation_tag =
            read_u32(row, tag_offset).context("GAHTI allocation tag is truncated")?;
        let destroy_routine =
            read_u64(row, destroy_offset).context("GAHTI destroy routine pointer is truncated")?;
        let object_create_flags = *row
            .get(flags_offset as usize)
            .context("GAHTI create flags are truncated")?;
        let allocation_tag_text = allocation_tag
            .to_le_bytes()
            .into_iter()
            .map(|byte| {
                if byte.is_ascii_graphic() {
                    char::from(byte)
                } else {
                    '.'
                }
            })
            .collect();
        entries.push(WindowsGahtiEntry {
            type_index: index,
            handle_type,
            allocation_tag,
            allocation_tag_text,
            destroy_routine,
            object_create_flags,
        });
    }

    let diagnostics = if unreadable_chunks > 0 {
        vec![format!(
            "{unreadable_chunks} .rdata chunk(s) could not be read; candidate uniqueness is unverified."
        )]
    } else {
        Vec::new()
    };
    Ok(WindowsGahtiResult {
        extractor: "windows-gahti",
        status: if diagnostics.is_empty() { "found" } else { "incomplete" },
        selected_layout: processes.selected_layout,
        gui_symbol_source: Some(source),
        table_virtual_address: Some(table_address),
        entries,
        diagnostics,
        completed_checks: vec![
            "The image-identity-matched win32k PDB supplied the tagHANDLETYPEINFO size and member offsets.".into(),
            "The .rdata candidate passed the TYPE_FREE and TYPE_WINDOW allocation-tag checks.".into(),
            "All 22 Windows 7 USER handle type entries were read from the validated table address.".into(),
        ],
        limitations: limitations(),
    })
}

fn handle_type_offsets(layout: &WindowsPdbNamedTypeLayout) -> Option<(u64, u64, u64)> {
    let tag = *layout.members.get("dwAllocTag")?;
    let destroy = *layout.members.get("fnDestroy")?;
    let flags = *layout.members.get("bObjectCreateFlags")?;
    (layout.size > 0
        && layout.size <= 0x100
        && tag.checked_add(4).is_some_and(|end| end <= layout.size)
        && destroy.checked_add(8).is_some_and(|end| end <= layout.size)
        && flags < layout.size)
        .then_some((tag, destroy, flags))
}

struct PeRdata {
    address: u64,
    size: usize,
}

fn read_pe_rdata(
    image: &MemoryImage,
    dtb: u64,
    module_base: u64,
    module_size: u64,
) -> Result<Option<PeRdata>> {
    let Ok(headers) = read_virtual_range_windows_x86_64(image, dtb, module_base, 0x1000) else {
        return Ok(None);
    };
    if headers.get(..2) != Some(b"MZ") {
        return Ok(None);
    }
    let Some(pe_offset) = read_u32(&headers, 0x3c).and_then(|value| usize::try_from(value).ok())
    else {
        return Ok(None);
    };
    let Some(coff_offset) = pe_offset.checked_add(4) else {
        return Ok(None);
    };
    if pe_offset > 0x800 || headers.get(pe_offset..coff_offset) != Some(b"PE\0\0") {
        return Ok(None);
    }
    if read_u16(&headers, coff_offset) != Some(0x8664) {
        return Ok(None);
    }
    let Some(section_count) = read_u16(&headers, coff_offset + 2)
        .map(usize::from)
        .filter(|count| (1..=96).contains(count))
    else {
        return Ok(None);
    };
    let Some(optional_size) = read_u16(&headers, coff_offset + 16)
        .map(usize::from)
        .filter(|size| *size >= 64 && *size <= 0x1000)
    else {
        return Ok(None);
    };
    let Some(optional_offset) = pe_offset.checked_add(24) else {
        return Ok(None);
    };
    if read_u16(&headers, optional_offset) != Some(0x20b) {
        return Ok(None);
    }
    let Some(image_size) = read_u32(&headers, (optional_offset + 56) as u64).map(u64::from) else {
        return Ok(None);
    };
    let Some(section_table_offset) = optional_offset.checked_add(optional_size) else {
        return Ok(None);
    };
    let Some(section_table_length) = section_count.checked_mul(40) else {
        return Ok(None);
    };
    let Some(section_table_address) = module_base.checked_add(section_table_offset as u64) else {
        return Ok(None);
    };
    let section_table = match read_virtual_range_windows_x86_64(
        image,
        dtb,
        section_table_address,
        section_table_length,
    ) {
        Ok(bytes) => bytes,
        Err(_) => return Ok(None),
    };
    for index in 0..section_count {
        let start = index * 40;
        let section = &section_table[start..start + 40];
        let name = section.get(..8).unwrap_or_default();
        if name != b".rdata\0\0" {
            continue;
        }
        let virtual_size = read_u32(section, 8).map(u64::from).unwrap_or(0);
        let virtual_address = read_u32(section, 12).map(u64::from).unwrap_or(0);
        let raw_size = read_u32(section, 16).map(u64::from).unwrap_or(0);
        let size = if virtual_size > 0 {
            virtual_size
        } else {
            raw_size
        };
        let Some(end) = virtual_address.checked_add(size) else {
            return Ok(None);
        };
        let Ok(size) = usize::try_from(size) else {
            return Ok(None);
        };
        let Some(section_table_end) =
            (section_table_offset as u64).checked_add(section_table_length as u64)
        else {
            return Ok(None);
        };
        if size == 0
            || size > MAX_RDATA_BYTES
            || end > image_size
            || image_size > module_size
            || section_table_end > image_size
        {
            return Ok(None);
        }
        let Some(address) = module_base.checked_add(virtual_address) else {
            return Ok(None);
        };
        return Ok(Some(PeRdata { address, size }));
    }
    Ok(None)
}

fn read_u32(bytes: &[u8], offset: u64) -> Option<u32> {
    let start = usize::try_from(offset).ok()?;
    Some(u32::from_le_bytes(
        bytes.get(start..start.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn read_u64(bytes: &[u8], offset: u64) -> Option<u64> {
    let start = usize::try_from(offset).ok()?;
    Some(u64::from_le_bytes(
        bytes.get(start..start.checked_add(8)?)?.try_into().ok()?,
    ))
}

fn result(
    status: &'static str,
    selected_layout: Option<&'static str>,
    gui_symbol_source: Option<String>,
    table_virtual_address: Option<u64>,
    entries: Vec<WindowsGahtiEntry>,
    diagnostics: Vec<String>,
) -> WindowsGahtiResult {
    WindowsGahtiResult {
        extractor: "windows-gahti",
        status,
        selected_layout,
        gui_symbol_source,
        table_virtual_address,
        entries,
        diagnostics,
        completed_checks: Vec::new(),
        limitations: limitations(),
    }
}

fn limitations() -> Vec<&'static str> {
    vec![
        "Currently supports Windows 7 SP1 x64 with an identity-matched win32k PDB exposing tagHANDLETYPEINFO.",
        "Only the current session-zero win32k mapping is read; other sessions and image comparison with Volatility remain pending.",
        "The table reports handle-type metadata and does not validate individual USER handles.",
    ]
}
