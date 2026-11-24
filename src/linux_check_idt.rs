use anyhow::Result;
use serde::Serialize;
use std::collections::HashMap;

use crate::image::MemoryImage;
use crate::linux_banner::extract_linux_banners;
use crate::linux_dmesg::{read_kernel_virtual_range, resolve_kernel_symbol_runtime};
use crate::linux_process_memory::{
    dwarf_member_offset, dwarf_structure_size, infer_direct_map_base, isf_member_offset,
    isf_structure_size,
};
use crate::linux_processes::{
    LinuxProcessResult, LinuxProfile, linux_symbol_address, parse_task_layout_from_profile,
    scan_linux_processes, visit_linux_profiles_with,
};

const IDT_ENTRY_COUNT: usize = 256;
const CHECKED_IDT_INDICES: [usize; 21] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 128,
];

#[derive(Clone, Debug, Serialize)]
pub struct LinuxIdtEntry {
    pub index: u16,
    pub handler_address: u64,
    pub selector: Option<u16>,
    pub attributes: Option<u16>,
    pub symbol_name: Option<String>,
    pub resolution: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxCheckIdtResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub architecture: Option<&'static str>,
    pub idt_runtime_address: Option<u64>,
    pub idt_type: Option<String>,
    pub entries: Vec<LinuxIdtEntry>,
    pub entry_count: usize,
    pub unresolved_handler_count: usize,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct IdtLayout {
    pointer_width: usize,
    entry_size: usize,
    offset_low: Option<usize>,
    offset_middle: Option<usize>,
    offset_high: Option<usize>,
    offset_a: Option<usize>,
    offset_b: Option<usize>,
    selector: Option<usize>,
    attribute_offset: usize,
    type_name: String,
}

pub fn scan_linux_check_idt(image: &MemoryImage) -> Result<LinuxCheckIdtResult> {
    let tasks = scan_linux_processes(image, 100_000)?;
    scan_linux_check_idt_with_tasks(image, &tasks)
}

pub(crate) fn scan_linux_check_idt_with_tasks(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
) -> Result<LinuxCheckIdtResult> {
    let Some(release) = tasks.kernel_release.as_deref() else {
        return Ok(blocked(tasks, "Linux kernel release is unavailable"));
    };
    let banners = extract_linux_banners(image, 100)?;
    let Some(banner) = banners
        .banners
        .iter()
        .find(|banner| banner.banner.split_whitespace().nth(2) == Some(release))
    else {
        return Ok(blocked(
            tasks,
            "Linux kernel banner is unavailable for exact-profile matching",
        ));
    };
    let mut result = None;
    visit_linux_profiles_with(
        release,
        &banner.banner,
        parse_idt_layout,
        |profile, layout| {
            if tasks
                .profile_source
                .as_deref()
                .is_some_and(|source| source != profile.source)
            {
                return Ok(false);
            }
            result = Some(scan_with_profile(image, tasks, &profile, &layout));
            Ok(true)
        },
    )?;
    Ok(result.unwrap_or_else(|| {
        blocked(
            tasks,
            "no exact-compatible profile exposes a supported IDT gate layout",
        )
    }))
}

fn blocked(tasks: &LinuxProcessResult, diagnostic: &'static str) -> LinuxCheckIdtResult {
    LinuxCheckIdtResult {
        extractor: "linux_check_idt",
        status: "blocked",
        kernel_release: tasks.kernel_release.clone(),
        profile_source: tasks.profile_source.clone(),
        architecture: None,
        idt_runtime_address: None,
        idt_type: None,
        entries: Vec::new(),
        entry_count: 0,
        unresolved_handler_count: 0,
        completed_checks: vec![diagnostic.into()],
        limitations: vec!["IDT handlers are not assessed when a compatible profile and runtime kernel mapping are unavailable.".into()],
    }
}

fn scan_with_profile(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    profile: &LinuxProfile,
    layout: &IdtLayout,
) -> LinuxCheckIdtResult {
    let Some(direct_map) = infer_direct_map_base(&tasks.tasks) else {
        return unsupported(
            tasks,
            profile,
            layout,
            "kernel direct-map base could not be inferred",
        );
    };
    if layout.pointer_width != 8 {
        return unsupported(
            tasks,
            profile,
            layout,
            "this IDT reader currently supports x86_64 runtime kernel page tables",
        );
    }
    let Some((root, runtime_address)) =
        resolve_kernel_symbol_runtime(image, profile, &tasks.tasks, Some(direct_map), "idt_table")
    else {
        return unsupported(
            tasks,
            profile,
            layout,
            "idt_table could not be relocated through validated x86_64 kernel page tables",
        );
    };
    let Some(table_bytes_len) = layout.entry_size.checked_mul(IDT_ENTRY_COUNT) else {
        return unsupported(tasks, profile, layout, "IDT table size overflowed");
    };
    let Some(table) = read_kernel_virtual_range(
        image,
        root,
        Some(direct_map),
        runtime_address,
        table_bytes_len,
    ) else {
        return unsupported(tasks, profile, layout, "IDT table bytes are unreadable");
    };
    let slide = linux_symbol_address(profile, "idt_table")
        .and_then(|symbol| runtime_address.checked_sub(symbol));
    let symbols = profile_symbols(profile, slide);
    let mut entries = Vec::with_capacity(CHECKED_IDT_INDICES.len());
    let mut unresolved_handler_count = 0usize;
    for index in CHECKED_IDT_INDICES {
        let Some(offset) = index.checked_mul(layout.entry_size) else {
            continue;
        };
        let Some(entry) = table.get(offset..offset + layout.entry_size) else {
            unresolved_handler_count += 1;
            continue;
        };
        let handler_address = decode_handler(entry, layout).unwrap_or_default();
        let selector = layout
            .selector
            .and_then(|selector_offset| read_u16(entry, selector_offset));
        let attributes = read_u16(entry, layout.attribute_offset);
        let symbol_name = symbols.get(&handler_address).cloned();
        let resolution = if handler_address == 0 {
            "unused"
        } else if symbol_name.is_some() {
            "kernel_symbol"
        } else {
            unresolved_handler_count += 1;
            "unresolved"
        };
        entries.push(LinuxIdtEntry {
            index: index as u16,
            handler_address,
            selector,
            attributes,
            symbol_name,
            resolution,
        });
    }
    LinuxCheckIdtResult {
        extractor: "linux_check_idt",
        status: if entries.len() == CHECKED_IDT_INDICES.len() {
            "partial"
        } else {
            "incomplete"
        },
        kernel_release: tasks.kernel_release.clone(),
        profile_source: Some(profile.source.clone()),
        architecture: Some("x86_64"),
        idt_runtime_address: Some(runtime_address),
        idt_type: Some(layout.type_name.clone()),
        entry_count: entries.len(),
        entries,
        unresolved_handler_count,
        completed_checks: vec![
            format!("relocated idt_table at 0x{runtime_address:x} through a validated kernel page-table root"),
            "decoded the first 20 hardware exception gates and the system-call gate at index 128".into(),
            "matched handler addresses against exact-profile core kernel symbol addresses".into(),
        ],
        limitations: vec![
            "This implementation currently supports x86_64; 32-bit IDT layout and relocation support are pending.".into(),
            "Only exact address matches to core kernel symbols are named. Module handlers and handlers inside the body of a kernel function may remain unresolved; unresolved does not by itself prove hooking.".into(),
            "The checked index set matches Volatility's first 20 gates plus vector 128; image comparison with Volatility is pending.".into(),
        ],
    }
}

fn unsupported(
    tasks: &LinuxProcessResult,
    profile: &LinuxProfile,
    layout: &IdtLayout,
    diagnostic: &'static str,
) -> LinuxCheckIdtResult {
    LinuxCheckIdtResult {
        extractor: "linux_check_idt",
        status: "unsupported",
        kernel_release: tasks.kernel_release.clone(),
        profile_source: Some(profile.source.clone()),
        architecture: Some(if layout.pointer_width == 8 { "x86_64" } else { "x86" }),
        idt_runtime_address: None,
        idt_type: Some(layout.type_name.clone()),
        entries: Vec::new(),
        entry_count: 0,
        unresolved_handler_count: 0,
        completed_checks: vec![diagnostic.into()],
        limitations: vec!["IDT entries are not considered checked unless the runtime table could be read through a validated kernel mapping.".into()],
    }
}

fn parse_idt_layout(profile: &LinuxProfile) -> Option<IdtLayout> {
    let pointer_width = parse_task_layout_from_profile(profile)?.pointer_width;
    let candidates: &[&str] = if pointer_width == 8 {
        &["gate_struct64", "gate_struct", "idt_desc", "gate_desc"]
    } else if pointer_width == 4 {
        &["gate_struct", "desc_struct", "gate_struct32", "gate_desc"]
    } else {
        return None;
    };
    for type_name in candidates {
        let Some(size) = profile
            .isf
            .as_ref()
            .and_then(|isf| isf_structure_size(isf, type_name))
            .or_else(|| dwarf_structure_size(&profile.dwarf, type_name))
        else {
            continue;
        };
        let get = |member| {
            profile
                .isf
                .as_ref()
                .and_then(|isf| isf_member_offset(isf, type_name, member))
                .or_else(|| dwarf_member_offset(&profile.dwarf, type_name, member))
        };
        let offset_a = get("a");
        let offset_b = get("b");
        let offset_low = get("offset_low");
        let offset_middle = get("offset_middle");
        let offset_high = get("offset_high");
        let attribute_offset = get("bits").unwrap_or(4);
        if offset_a.is_none() && offset_low.is_none() {
            continue;
        }
        if attribute_offset.checked_add(2).is_none_or(|end| end > size) {
            continue;
        }
        let expected_size = if pointer_width == 8 { 16 } else { 8 };
        if size != expected_size {
            continue;
        }
        let entry_size = size;
        let layout = IdtLayout {
            pointer_width,
            entry_size,
            offset_low,
            offset_middle,
            offset_high,
            offset_a,
            offset_b,
            selector: get("segment"),
            attribute_offset,
            type_name: (*type_name).to_string(),
        };
        if decode_layout_is_valid(&layout, size) {
            return Some(layout);
        }
    }
    None
}

fn decode_layout_is_valid(layout: &IdtLayout, size: usize) -> bool {
    let field_in_bounds = |offset: Option<usize>, width| {
        offset.is_some_and(|offset| offset.checked_add(width).is_some_and(|end| end <= size))
    };
    if layout.offset_a.is_some() && layout.offset_b.is_some() {
        return field_in_bounds(layout.offset_a, 4) && field_in_bounds(layout.offset_b, 4);
    }
    field_in_bounds(layout.offset_low, 2)
        && field_in_bounds(layout.offset_middle, 2)
        && (layout.entry_size == 8 || field_in_bounds(layout.offset_high, 4))
}

fn decode_handler(entry: &[u8], layout: &IdtLayout) -> Option<u64> {
    if let (Some(a), Some(b)) = (layout.offset_a, layout.offset_b) {
        let low = read_u32(entry, a)? & 0xffff;
        let high = read_u32(entry, b)? & 0xffff_0000;
        return Some(u64::from(high | low));
    }
    let low = u64::from(read_u16(entry, layout.offset_low?)?);
    let middle = u64::from(read_u16(entry, layout.offset_middle?)?);
    let high = layout
        .offset_high
        .and_then(|offset| read_u32(entry, offset))
        .map(u64::from)
        .unwrap_or_default();
    Some((high << 32) | (middle << 16) | low)
}

fn profile_symbols(profile: &LinuxProfile, slide: Option<u64>) -> HashMap<u64, String> {
    let mut symbols = HashMap::new();
    let Some(slide) = slide else {
        return symbols;
    };
    if let Some(system_map) = &profile.system_map {
        for line in system_map.lines() {
            let mut fields = line.split_whitespace();
            let (Some(address), Some(_kind), Some(name)) =
                (fields.next(), fields.next(), fields.next())
            else {
                continue;
            };
            if let Ok(address) = u64::from_str_radix(address, 16)
                && let Some(runtime) = address.checked_add(slide)
            {
                symbols.entry(runtime).or_insert_with(|| name.to_string());
            }
        }
    }
    if let Some(profile_symbols) = profile
        .isf
        .as_ref()
        .and_then(|isf| isf.get("symbols"))
        .and_then(serde_json::Value::as_object)
    {
        for (name, symbol) in profile_symbols {
            let Some(address) = symbol.get("address").and_then(serde_json::Value::as_u64) else {
                continue;
            };
            let Some(runtime) = address.checked_add(slide) else {
                continue;
            };
            symbols.entry(runtime).or_insert_with(|| name.clone());
        }
    }
    symbols
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}
