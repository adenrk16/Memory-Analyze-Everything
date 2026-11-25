use anyhow::Result;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::windows_kernel_modules::{WindowsKernelModule, scan_windows_kernel_modules};
use crate::windows_processes::scan_windows_processes;
use crate::windows_x86_paging::{
    XP_KPCR_ADDRESS, detect_xp_paging_mode, read_xp_range, read_xp_u32,
};

const XP_LAYOUT: &str = "Windows XP SP3 x86";
const KPCR_IDT_OFFSET: u64 = 0x38;
const KPCR_GDT_OFFSET: u64 = 0x3c;
const KPCR_NUMBER_OFFSET: u64 = 0x51;
const IDT_ENTRY_COUNT: usize = 256;
const GDT_ENTRY_COUNT: usize = 128;
const DESCRIPTOR_SIZE: usize = 8;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsIdtEntry {
    pub cpu_number: u8,
    pub index: u16,
    pub selector: u16,
    pub handler_address: u32,
    pub gate_type: u8,
    pub dpl: u8,
    pub present: bool,
    pub module_name: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsGdtEntry {
    pub cpu_number: u8,
    pub selector: u16,
    pub base: u32,
    pub limit: u32,
    pub descriptor_type: String,
    pub dpl: u8,
    pub granularity: &'static str,
    pub present: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsIdtGdtResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub cpu_number: Option<u8>,
    pub kpcr_address: Option<u64>,
    pub idt_base: Option<u64>,
    pub gdt_base: Option<u64>,
    pub idt_entries: Vec<WindowsIdtEntry>,
    pub gdt_entries: Vec<WindowsGdtEntry>,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Read XP SP3 x86 IDT and GDT tables through the System process page tables.
pub fn scan_windows_idt_gdt(image: &MemoryImage) -> Result<WindowsIdtGdtResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    if processes.selected_layout != Some(XP_LAYOUT) {
        return Ok(blocked(
            processes.selected_layout,
            "IDT/GDT decoding currently supports Windows XP SP3 x86 only",
        ));
    }
    let Some(system) = processes.processes.iter().find(|process| process.pid == 4) else {
        return Ok(blocked(
            Some(XP_LAYOUT),
            "the System process was not recovered",
        ));
    };
    if system.directory_table_base == 0 {
        return Ok(blocked(
            Some(XP_LAYOUT),
            "the System process directory-table base is unavailable",
        ));
    }
    let paging_mode = match detect_xp_paging_mode(image, system.directory_table_base) {
        Ok(mode) => mode,
        Err(error) => {
            return Ok(blocked(
                Some(XP_LAYOUT),
                &format!("XP KPCR self-pointer did not validate PAE/non-PAE mode: {error:#}"),
            ));
        }
    };
    let kpcr_self = read_xp_u32(
        image,
        system.directory_table_base,
        paging_mode,
        XP_KPCR_ADDRESS + 0x1c,
    )?;
    if u64::from(kpcr_self) != XP_KPCR_ADDRESS {
        return Ok(blocked(
            Some(XP_LAYOUT),
            "the fixed XP KPCR self pointer did not validate",
        ));
    }
    let kpcr_idt = u64::from(read_xp_u32(
        image,
        system.directory_table_base,
        paging_mode,
        XP_KPCR_ADDRESS + KPCR_IDT_OFFSET,
    )?);
    let kpcr_gdt = u64::from(read_xp_u32(
        image,
        system.directory_table_base,
        paging_mode,
        XP_KPCR_ADDRESS + KPCR_GDT_OFFSET,
    )?);
    let cpu_number = read_xp_range(
        image,
        system.directory_table_base,
        paging_mode,
        XP_KPCR_ADDRESS + KPCR_NUMBER_OFFSET,
        1,
    )?
    .first()
    .copied()
    .unwrap_or(0);
    if !is_x86_kernel_pointer(kpcr_idt) || kpcr_idt & 7 != 0 {
        return Ok(blocked(
            Some(XP_LAYOUT),
            "KPCR.IDT is not a valid aligned kernel address",
        ));
    }
    if !is_x86_kernel_pointer(kpcr_gdt) || kpcr_gdt & 7 != 0 {
        return Ok(blocked(
            Some(XP_LAYOUT),
            "KPCR.GDT is not a valid aligned kernel address",
        ));
    }
    let idt_bytes = match read_xp_range(
        image,
        system.directory_table_base,
        paging_mode,
        kpcr_idt,
        IDT_ENTRY_COUNT * DESCRIPTOR_SIZE,
    ) {
        Ok(bytes) => bytes,
        Err(error) => {
            return Ok(blocked(
                Some(XP_LAYOUT),
                &format!("the 256-entry IDT is not fully readable: {error:#}"),
            ));
        }
    };
    let gdt_bytes = match read_xp_range(
        image,
        system.directory_table_base,
        paging_mode,
        kpcr_gdt,
        GDT_ENTRY_COUNT * DESCRIPTOR_SIZE,
    ) {
        Ok(bytes) => bytes,
        Err(error) => {
            return Ok(blocked(
                Some(XP_LAYOUT),
                &format!("the 128-entry GDT is not fully readable: {error:#}"),
            ));
        }
    };
    let mut diagnostics = Vec::new();
    let module_report = match scan_windows_kernel_modules(image, 16_384) {
        Ok(report) if report.status == "found" || report.status == "incomplete" => {
            if report.status == "incomplete" {
                diagnostics.push(
                    "kernel module list is incomplete; IDT owner attribution may be partial".into(),
                );
            }
            Some(report)
        }
        Ok(report) => {
            diagnostics.push(format!("kernel module attribution is {}", report.status));
            None
        }
        Err(error) => {
            diagnostics.push(format!("kernel module attribution failed: {error:#}"));
            None
        }
    };
    let gdt_entries = (0..GDT_ENTRY_COUNT)
        .filter_map(|index| decode_gdt_entry(cpu_number, index, &gdt_bytes))
        .collect::<Vec<_>>();
    let idt_entries = (0..IDT_ENTRY_COUNT)
        .filter_map(|index| decode_idt_entry(cpu_number, index, &idt_bytes, &gdt_entries))
        .map(|mut entry| {
            if entry.handler_address != 0 {
                entry.module_name = module_report.as_ref().and_then(|report| {
                    report.modules.iter().find_map(|module| {
                        module_contains(module, entry.handler_address).then(|| {
                            module
                                .base_name
                                .clone()
                                .unwrap_or_else(|| "<unnamed>".into())
                        })
                    })
                });
            }
            entry
        })
        .collect::<Vec<_>>();
    let status = if diagnostics.is_empty() {
        "found"
    } else {
        "incomplete"
    };
    Ok(WindowsIdtGdtResult {
        extractor: "windows_idt_gdt",
        status,
        selected_layout: Some(XP_LAYOUT),
        cpu_number: Some(cpu_number),
        kpcr_address: Some(XP_KPCR_ADDRESS),
        idt_base: Some(kpcr_idt),
        gdt_base: Some(kpcr_gdt),
        idt_entries,
        gdt_entries,
        diagnostics,
        completed_checks: vec![
            format!("validated XP {paging_mode:?} paging through the KPCR self pointer"),
            "read 256 IDT entries and 128 GDT entries through PID 4 page tables".into(),
            "decoded x86 handler offsets, selectors, descriptor types, bases, limits, and flags"
                .into(),
        ],
        limitations: vec![
            "Supports only the XP SP3 x86 fixed KPCR layout and reports CPU 0's KPCR; other x86 Windows builds and per-CPU KPCR enumeration are pending.",
            "IDT module attribution uses linked kernel modules only; PE section attribution and image comparison are pending.",
            "Descriptor-table contents show captured configuration and do not by themselves establish that an entry was maliciously changed.",
        ],
    })
}

fn decode_idt_entry(
    cpu_number: u8,
    index: usize,
    bytes: &[u8],
    gdt_entries: &[WindowsGdtEntry],
) -> Option<WindowsIdtEntry> {
    let offset = index.checked_mul(DESCRIPTOR_SIZE)?;
    let entry = bytes.get(offset..offset.checked_add(DESCRIPTOR_SIZE)?)?;
    let offset_low = u16::from_le_bytes(entry.get(0..2)?.try_into().ok()?);
    let selector = u16::from_le_bytes(entry.get(2..4)?.try_into().ok()?);
    let attributes = *entry.get(5)?;
    let offset_high = u16::from_le_bytes(entry.get(6..8)?.try_into().ok()?);
    let raw_address = if offset_high == 0 {
        0
    } else {
        (u32::from(offset_high) << 16) | u32::from(offset_low)
    };
    let segment_base = gdt_entries
        .iter()
        .find(|descriptor| descriptor.selector == selector)
        .filter(|descriptor| descriptor.descriptor_type.starts_with("Code") && descriptor.present)
        .map(|descriptor| descriptor.base)
        .unwrap_or(0);
    Some(WindowsIdtEntry {
        cpu_number,
        index: u16::try_from(index).ok()?,
        selector,
        handler_address: raw_address.wrapping_add(segment_base),
        gate_type: attributes & 0x0f,
        dpl: (attributes >> 5) & 0x3,
        present: attributes & 0x80 != 0,
        module_name: None,
    })
}

fn decode_gdt_entry(cpu_number: u8, index: usize, bytes: &[u8]) -> Option<WindowsGdtEntry> {
    let offset = index.checked_mul(DESCRIPTOR_SIZE)?;
    let entry = bytes.get(offset..offset.checked_add(DESCRIPTOR_SIZE)?)?;
    let limit_low = u16::from_le_bytes(entry.get(0..2)?.try_into().ok()?);
    let base_low = u16::from_le_bytes(entry.get(2..4)?.try_into().ok()?);
    let base_middle = u32::from(*entry.get(4)?);
    let access = *entry.get(5)?;
    let flags = *entry.get(6)?;
    let base_high = u32::from(*entry.get(7)?);
    let table_index = index as u8;
    let s_bit = access & 0x10 != 0;
    let type_code = access & 0x0f;
    let descriptor_type = gdt_descriptor_type(s_bit, type_code);
    let mut base = u32::from(base_low) | (base_middle << 16) | (base_high << 24);
    let mut limit = u32::from(limit_low) | (u32::from(flags & 0x0f) << 16);
    let granularity = if flags & 0x80 != 0 { "page" } else { "byte" };
    if flags & 0x80 != 0 {
        limit = (limit + 1).checked_mul(0x1000)?.checked_sub(1)?;
    }
    if descriptor_type == "CallGate32" {
        base = (u32::from(u16::from_le_bytes(entry.get(6..8)?.try_into().ok()?)) << 16)
            | u32::from(limit_low);
        limit = 0;
    }
    let granularity = if descriptor_type == "CallGate32" {
        "-"
    } else {
        granularity
    };
    Some(WindowsGdtEntry {
        cpu_number,
        selector: u16::from(table_index) * 8,
        base,
        limit,
        descriptor_type,
        dpl: (access >> 5) & 0x3,
        granularity,
        present: access & 0x80 != 0,
    })
}

fn gdt_descriptor_type(s_bit: bool, type_code: u8) -> String {
    const SYSTEM_TYPES: [&str; 16] = [
        "<Reserved>",
        "TSS16 Avl",
        "LDT",
        "TSS16 Busy",
        "CallGate16",
        "TaskGate",
        "Int Gate16",
        "TrapGate16",
        "<Reserved>",
        "TSS32 Avl",
        "<Reserved>",
        "TSS32 Busy",
        "CallGate32",
        "<Reserved>",
        "Int Gate32",
        "TrapGate32",
    ];
    const CODE_DATA_TYPES: [&str; 16] = [
        "Data RO",
        "Data RO Ac",
        "Data RW",
        "Data RW Ac",
        "Data RO E",
        "Data RO EA",
        "Data RW E",
        "Data RW EA",
        "Code EO",
        "Code EO Ac",
        "Code RE",
        "Code RE Ac",
        "Code EO C",
        "Code EO CA",
        "Code RE C",
        "Code RE CA",
    ];
    let types = if s_bit {
        &CODE_DATA_TYPES
    } else {
        &SYSTEM_TYPES
    };
    types
        .get(usize::from(type_code))
        .copied()
        .unwrap_or("UNKNOWN")
        .to_string()
}

fn module_contains(module: &WindowsKernelModule, address: u32) -> bool {
    let end = module
        .dll_base
        .saturating_add(u64::from(module.size_of_image));
    u64::from(address) >= module.dll_base && u64::from(address) < end
}

fn is_x86_kernel_pointer(address: u64) -> bool {
    (0x8000_0000..=u32::MAX as u64).contains(&address)
}

fn blocked(selected_layout: Option<&'static str>, diagnostic: &str) -> WindowsIdtGdtResult {
    WindowsIdtGdtResult {
        extractor: "windows_idt_gdt",
        status: "blocked",
        selected_layout,
        cpu_number: None,
        kpcr_address: None,
        idt_base: None,
        gdt_base: None,
        idt_entries: Vec::new(),
        gdt_entries: Vec::new(),
        diagnostics: vec![diagnostic.into()],
        completed_checks: Vec::new(),
        limitations: vec![
            "Supports only the XP SP3 x86 fixed KPCR layout and reports CPU 0's KPCR; other x86 Windows builds and per-CPU KPCR enumeration are pending.",
            "IDT module attribution uses linked kernel modules only; PE section attribution and image comparison are pending.",
            "Descriptor-table contents show captured configuration and do not by themselves establish that an entry was maliciously changed.",
        ],
    }
}
