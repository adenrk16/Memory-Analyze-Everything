use anyhow::Result;
use serde::Serialize;
use std::collections::HashSet;

use crate::image::MemoryImage;
use crate::linux_banner::extract_linux_banners;
use crate::linux_dmesg::{
    read_kernel_virtual_range, resolve_kernel_symbol_runtime, resolve_kernel_symbol_runtime_x86,
};
use crate::linux_process_memory::{infer_direct_map_base, isf_member_offset, isf_structure_size};
use crate::linux_processes::{
    LinuxProcessResult, LinuxProfile, isf_pointer_width, linux_symbol_address,
    scan_linux_processes, visit_linux_profiles_with,
};
use crate::x86_paging::read_virtual_range_x86_auto;

const MAX_XARRAY_NODES: usize = 100_000;
const MAX_BPF_PROGRAMS: usize = 1_000_000;
const MAX_XARRAY_SLOTS: usize = 256;
const MAX_XA_NODE_SIZE: usize = 64 * 1024;
const MAX_BPF_PROG_SIZE: usize = 1024 * 1024;
const MAX_BPF_AUX_SIZE: usize = 1024 * 1024;
const MAX_NAME_SIZE: usize = 256;
const MAX_BPF_KALLSYMS: usize = 100_000;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxEbpfProgram {
    pub address: u64,
    pub name: Option<String>,
    pub tag: Option<String>,
    pub program_type: Option<String>,
    pub program_type_value: Option<u32>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxEbpfResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub architecture: Option<&'static str>,
    pub program_count: usize,
    pub xarray_node_count: usize,
    pub programs: Vec<LinuxEbpfProgram>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct EbpfLayout {
    pointer_width: usize,
    idr_size: usize,
    idr_rt: usize,
    xarray_head: usize,
    xa_node_size: usize,
    xa_node_shift: usize,
    xa_node_slots: usize,
    xa_slot_count: usize,
    prog_size: usize,
    prog_type: usize,
    prog_tag: usize,
    prog_tag_size: usize,
    prog_aux: Option<usize>,
    aux_size: Option<usize>,
    aux_name: Option<usize>,
    aux_name_size: usize,
}

#[derive(Clone, Debug)]
pub(crate) struct LinuxBpfKallsymsSymbol {
    pub address: u64,
    pub size: u64,
    pub name: Option<String>,
}

#[derive(Clone, Debug)]
pub(crate) struct LinuxBpfKallsymsScan {
    pub symbols: Vec<LinuxBpfKallsymsSymbol>,
    pub incomplete: bool,
    pub truncated: bool,
}

#[derive(Clone, Copy)]
struct BpfKallsymsLayout {
    pointer_width: usize,
    symbol_size: usize,
    list_head_size: usize,
    list_next: usize,
    list_prev: usize,
    symbol_list: usize,
    symbol_start: usize,
    symbol_end: usize,
    symbol_name: usize,
    symbol_name_size: usize,
}

/// Enumerate profile-described modern `bpf_ksym` or legacy `bpf_prog_aux`
/// entries linked from `bpf_kallsyms`.
pub(crate) fn enumerate_linux_bpf_kallsyms(
    image: &MemoryImage,
    root: u64,
    direct_map: u64,
    profile: &LinuxProfile,
    tasks: &[crate::linux_processes::LinuxTask],
    max_results: usize,
) -> Option<LinuxBpfKallsymsScan> {
    let has_modern_layout = profile
        .isf
        .as_ref()
        .and_then(|isf| isf.pointer("/user_types/bpf_ksym"))
        .is_some();
    if !has_modern_layout {
        return enumerate_legacy_bpf_kallsyms(image, root, direct_map, profile, tasks, max_results);
    }
    let layout = parse_bpf_kallsyms_layout(profile)?;
    let (resolved_root, head_address) = crate::linux_dmesg::resolve_kernel_symbol_runtime(
        image,
        profile,
        tasks,
        Some(direct_map),
        "bpf_kallsyms",
    )?;
    if resolved_root != root {
        return Some(LinuxBpfKallsymsScan {
            symbols: Vec::new(),
            incomplete: true,
            truncated: false,
        });
    }
    let head = read_kernel_virtual_range(
        image,
        root,
        Some(direct_map),
        head_address,
        layout.list_head_size,
    )?;
    let sentinel = head_address;
    let mut current = read_word(&head, layout.list_next, layout.pointer_width)?;
    let tail = read_word(&head, layout.list_prev, layout.pointer_width)?;
    if !is_kernel_pointer(current) || !is_kernel_pointer(tail) {
        return Some(LinuxBpfKallsymsScan {
            symbols: Vec::new(),
            incomplete: true,
            truncated: false,
        });
    }
    if current == sentinel && tail == sentinel {
        return Some(LinuxBpfKallsymsScan {
            symbols: Vec::new(),
            incomplete: false,
            truncated: false,
        });
    }
    let mut result = LinuxBpfKallsymsScan {
        symbols: Vec::new(),
        incomplete: false,
        truncated: false,
    };
    let mut visited = HashSet::new();
    let mut previous = sentinel;
    while current != sentinel {
        if result.symbols.len() >= max_results || visited.len() >= MAX_BPF_KALLSYMS {
            result.truncated = true;
            break;
        }
        if !is_kernel_pointer(current) || !visited.insert(current) {
            result.incomplete = true;
            break;
        }
        let node = match read_kernel_virtual_range(
            image,
            root,
            Some(direct_map),
            current,
            layout.list_head_size,
        ) {
            Some(bytes) => bytes,
            None => {
                result.incomplete = true;
                break;
            }
        };
        let Some(next) = read_word(&node, layout.list_next, layout.pointer_width) else {
            result.incomplete = true;
            break;
        };
        let Some(back) = read_word(&node, layout.list_prev, layout.pointer_width) else {
            result.incomplete = true;
            break;
        };
        if back != previous || !is_kernel_pointer(next) {
            result.incomplete = true;
            break;
        }
        let Some(next_node) =
            read_kernel_virtual_range(image, root, Some(direct_map), next, layout.list_head_size)
        else {
            result.incomplete = true;
            break;
        };
        if read_word(&next_node, layout.list_prev, layout.pointer_width) != Some(current) {
            result.incomplete = true;
            break;
        }
        let Some(symbol_address) = current.checked_sub(layout.symbol_list as u64) else {
            result.incomplete = true;
            break;
        };
        let Some(symbol) = read_kernel_virtual_range(
            image,
            root,
            Some(direct_map),
            symbol_address,
            layout.symbol_size,
        ) else {
            result.incomplete = true;
            break;
        };
        let Some(start) = read_word(&symbol, layout.symbol_start, layout.pointer_width) else {
            result.incomplete = true;
            break;
        };
        let Some(end) = read_word(&symbol, layout.symbol_end, layout.pointer_width) else {
            result.incomplete = true;
            break;
        };
        if !is_kernel_pointer(start) || end < start || end - start > 1024 * 1024 * 1024 {
            result.incomplete = true;
            previous = current;
            current = next;
            continue;
        }
        let name_address = symbol_address.checked_add(layout.symbol_name as u64)?;
        let Some(name) = read_fixed_kernel_name(
            image,
            root,
            direct_map,
            name_address,
            layout.symbol_name_size,
        ) else {
            result.incomplete = true;
            previous = current;
            current = next;
            continue;
        };
        result.symbols.push(LinuxBpfKallsymsSymbol {
            address: start,
            size: end - start,
            name: Some(name),
        });
        previous = current;
        current = next;
    }
    if current == sentinel && previous != tail {
        result.incomplete = true;
    }
    Some(result)
}

fn parse_bpf_kallsyms_layout(profile: &LinuxProfile) -> Option<BpfKallsymsLayout> {
    let isf = profile.isf.as_ref()?;
    let pointer_width = isf_pointer_width(isf)?;
    if pointer_width != 8 || linux_symbol_address(profile, "bpf_kallsyms").is_none() {
        return None;
    }
    let member = |ty: &str, field: &str| isf_member_offset(isf, ty, field);
    let size = |ty: &str| isf_structure_size(isf, ty);
    let symbol_size = size("bpf_ksym")?;
    let list_head_size = size("list_head")?;
    let symbol_name = member("bpf_ksym", "name")?;
    let symbol_name_size = isf
        .pointer("/user_types/bpf_ksym/fields/name/type/count")
        .and_then(serde_json::Value::as_u64)
        .and_then(|value| usize::try_from(value).ok())
        .or_else(|| symbol_size.checked_sub(symbol_name))?;
    let layout = BpfKallsymsLayout {
        pointer_width,
        symbol_size,
        list_head_size,
        list_next: member("list_head", "next")?,
        list_prev: member("list_head", "prev")?,
        symbol_list: member("bpf_ksym", "lnode")?,
        symbol_start: member("bpf_ksym", "start")?,
        symbol_end: member("bpf_ksym", "end")?,
        symbol_name,
        symbol_name_size,
    };
    if !(pointer_width..=MAX_BPF_AUX_SIZE).contains(&layout.symbol_size)
        || !(pointer_width..=4096).contains(&layout.list_head_size)
        || !(1..=MAX_NAME_SIZE).contains(&layout.symbol_name_size)
        || layout.list_next.checked_add(pointer_width)? > layout.list_head_size
        || layout.list_prev.checked_add(pointer_width)? > layout.list_head_size
        || layout.symbol_list.checked_add(layout.list_head_size)? > layout.symbol_size
        || layout.symbol_start.checked_add(pointer_width)? > layout.symbol_size
        || layout.symbol_end.checked_add(pointer_width)? > layout.symbol_size
        || layout.symbol_name.checked_add(layout.symbol_name_size)? > layout.symbol_size
    {
        return None;
    }
    Some(layout)
}

#[derive(Clone, Copy)]
struct LegacyBpfKallsymsLayout {
    pointer_width: usize,
    aux_size: usize,
    aux_list: usize,
    aux_program: usize,
    aux_name: Option<usize>,
    aux_name_size: usize,
    program_size: usize,
    program_function: usize,
    binary_pages: Option<usize>,
    list_head_size: usize,
    list_next: usize,
    list_prev: usize,
}

fn parse_legacy_bpf_kallsyms_layout(profile: &LinuxProfile) -> Option<LegacyBpfKallsymsLayout> {
    let isf = profile.isf.as_ref()?;
    let pointer_width = isf_pointer_width(isf)?;
    if pointer_width != 8 || linux_symbol_address(profile, "bpf_kallsyms").is_none() {
        return None;
    }
    let member = |ty: &str, field: &str| isf_member_offset(isf, ty, field);
    let size = |ty: &str| isf_structure_size(isf, ty);
    let aux_name = member("bpf_prog_aux", "name");
    let aux_name_size = aux_name
        .and_then(|_| {
            isf.pointer("/user_types/bpf_prog_aux/fields/name/type/count")
                .and_then(serde_json::Value::as_u64)
                .and_then(|value| usize::try_from(value).ok())
        })
        .unwrap_or(0);
    let binary_pages = member("bpf_binary_header", "pages");
    if let Some(offset) = binary_pages {
        let header_size = size("bpf_binary_header")?;
        if offset.checked_add(4).is_none_or(|end| end > header_size) || header_size > 4096 {
            return None;
        }
    }
    let layout = LegacyBpfKallsymsLayout {
        pointer_width,
        aux_size: size("bpf_prog_aux")?,
        aux_list: member("bpf_prog_aux", "ksym_lnode")?,
        aux_program: member("bpf_prog_aux", "prog")?,
        aux_name,
        aux_name_size,
        program_size: size("bpf_prog")?,
        program_function: member("bpf_prog", "bpf_func")?,
        binary_pages,
        list_head_size: size("list_head")?,
        list_next: member("list_head", "next")?,
        list_prev: member("list_head", "prev")?,
    };
    if !(pointer_width..=MAX_BPF_AUX_SIZE).contains(&layout.aux_size)
        || !(pointer_width..=MAX_BPF_PROG_SIZE).contains(&layout.program_size)
        || !(pointer_width..=4096).contains(&layout.list_head_size)
        || layout.aux_list.checked_add(layout.list_head_size)? > layout.aux_size
        || layout.aux_program.checked_add(pointer_width)? > layout.aux_size
        || layout.aux_name.is_some_and(|offset| {
            layout.aux_name_size == 0
                || layout.aux_name_size > MAX_NAME_SIZE
                || offset
                    .checked_add(layout.aux_name_size)
                    .is_none_or(|end| end > layout.aux_size)
        })
        || layout.program_function.checked_add(pointer_width)? > layout.program_size
        || layout.list_next.checked_add(pointer_width)? > layout.list_head_size
        || layout.list_prev.checked_add(pointer_width)? > layout.list_head_size
    {
        return None;
    }
    Some(layout)
}

fn enumerate_legacy_bpf_kallsyms(
    image: &MemoryImage,
    root: u64,
    direct_map: u64,
    profile: &LinuxProfile,
    tasks: &[crate::linux_processes::LinuxTask],
    max_results: usize,
) -> Option<LinuxBpfKallsymsScan> {
    let layout = parse_legacy_bpf_kallsyms_layout(profile)?;
    let (resolved_root, head_address) = crate::linux_dmesg::resolve_kernel_symbol_runtime(
        image,
        profile,
        tasks,
        Some(direct_map),
        "bpf_kallsyms",
    )?;
    if resolved_root != root {
        return Some(LinuxBpfKallsymsScan {
            symbols: Vec::new(),
            incomplete: true,
            truncated: false,
        });
    }
    let head = read_kernel_virtual_range(
        image,
        root,
        Some(direct_map),
        head_address,
        layout.list_head_size,
    )?;
    let mut current = read_word(&head, layout.list_next, layout.pointer_width)?;
    let tail = read_word(&head, layout.list_prev, layout.pointer_width)?;
    if !is_kernel_pointer(current) || !is_kernel_pointer(tail) {
        return Some(LinuxBpfKallsymsScan {
            symbols: Vec::new(),
            incomplete: true,
            truncated: false,
        });
    }
    if current == head_address && tail == head_address {
        return Some(LinuxBpfKallsymsScan {
            symbols: Vec::new(),
            incomplete: false,
            truncated: false,
        });
    }
    let mut result = LinuxBpfKallsymsScan {
        symbols: Vec::new(),
        incomplete: false,
        truncated: false,
    };
    let mut previous = head_address;
    let mut visited = HashSet::new();
    while current != head_address {
        if result.symbols.len() >= max_results || visited.len() >= MAX_BPF_KALLSYMS {
            result.truncated = true;
            break;
        }
        if !is_kernel_pointer(current) || !visited.insert(current) {
            result.incomplete = true;
            break;
        }
        let Some(node) = read_kernel_virtual_range(
            image,
            root,
            Some(direct_map),
            current,
            layout.list_head_size,
        ) else {
            result.incomplete = true;
            break;
        };
        let (Some(next), Some(back)) = (
            read_word(&node, layout.list_next, layout.pointer_width),
            read_word(&node, layout.list_prev, layout.pointer_width),
        ) else {
            result.incomplete = true;
            break;
        };
        if back != previous || !is_kernel_pointer(next) {
            result.incomplete = true;
            break;
        }
        let Some(next_node) =
            read_kernel_virtual_range(image, root, Some(direct_map), next, layout.list_head_size)
        else {
            result.incomplete = true;
            break;
        };
        if read_word(&next_node, layout.list_prev, layout.pointer_width) != Some(current) {
            result.incomplete = true;
            break;
        }
        let Some(aux_address) = current.checked_sub(layout.aux_list as u64) else {
            result.incomplete = true;
            break;
        };
        let Some(aux) =
            read_kernel_virtual_range(image, root, Some(direct_map), aux_address, layout.aux_size)
        else {
            result.incomplete = true;
            break;
        };
        let name = if let Some(offset) = layout.aux_name {
            match read_fixed_array_string(&aux, offset, layout.aux_name_size) {
                Some(name) => name,
                None => {
                    result.incomplete = true;
                    None
                }
            }
        } else {
            None
        };
        let Some(program_address) = read_word(&aux, layout.aux_program, layout.pointer_width)
            .filter(|address| is_kernel_pointer(*address))
        else {
            result.incomplete = true;
            previous = current;
            current = next;
            continue;
        };
        let Some(program) = read_kernel_virtual_range(
            image,
            root,
            Some(direct_map),
            program_address,
            layout.program_size,
        ) else {
            result.incomplete = true;
            previous = current;
            current = next;
            continue;
        };
        let Some(function_address) =
            read_word(&program, layout.program_function, layout.pointer_width)
                .filter(|address| is_kernel_pointer(*address))
        else {
            result.incomplete = true;
            previous = current;
            current = next;
            continue;
        };
        let start = function_address & !0xfff;
        let header_size = layout
            .binary_pages
            .and_then(|offset| offset.checked_add(4))
            .unwrap_or(4);
        let header = read_kernel_virtual_range(image, root, Some(direct_map), start, header_size);
        let pages = header.as_deref().and_then(|bytes| {
            if let Some(offset) = layout.binary_pages {
                read_u32(bytes, offset)
            } else {
                read_u32(bytes, 0)
            }
        });
        let Some(pages) = pages.filter(|pages| *pages > 0 && *pages <= 262_144) else {
            result.incomplete = true;
            previous = current;
            current = next;
            continue;
        };
        let Some(size) = u64::from(pages).checked_mul(4096) else {
            result.incomplete = true;
            previous = current;
            current = next;
            continue;
        };
        if start.checked_add(size).is_none() {
            result.incomplete = true;
            previous = current;
            current = next;
            continue;
        }
        result.symbols.push(LinuxBpfKallsymsSymbol {
            address: function_address,
            size,
            name,
        });
        previous = current;
        current = next;
    }
    if current == head_address && previous != tail {
        result.incomplete = true;
    }
    Some(result)
}

fn read_fixed_array_string(bytes: &[u8], offset: usize, length: usize) -> Option<Option<String>> {
    let field = bytes.get(offset..offset.checked_add(length)?)?;
    let end = field
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(field.len());
    let value = &field[..end];
    if value.is_empty() {
        Some(None)
    } else if value.iter().all(u8::is_ascii_graphic) {
        Some(Some(String::from_utf8_lossy(value).into_owned()))
    } else {
        None
    }
}

fn read_fixed_kernel_name(
    image: &MemoryImage,
    root: u64,
    direct_map: u64,
    address: u64,
    length: usize,
) -> Option<String> {
    let bytes = read_kernel_virtual_range(image, root, Some(direct_map), address, length)?;
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    let name = &bytes[..end];
    (!name.is_empty() && name.iter().all(u8::is_ascii_graphic))
        .then(|| String::from_utf8_lossy(name).into_owned())
}

/// Enumerate Linux eBPF programs stored in the kernel's prog_idr XArray.
pub fn scan_linux_ebpf(image: &MemoryImage, max_results: usize) -> Result<LinuxEbpfResult> {
    let tasks = scan_linux_processes(image, 100_000)?;
    scan_linux_ebpf_with_tasks(image, &tasks, max_results)
}

pub(crate) fn scan_linux_ebpf_with_tasks(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    max_results: usize,
) -> Result<LinuxEbpfResult> {
    let max_results = max_results.clamp(1, MAX_BPF_PROGRAMS);
    let Some(release) = tasks.kernel_release.as_deref() else {
        return Ok(empty(
            tasks,
            max_results,
            "blocked",
            "Linux kernel release is unavailable",
        ));
    };
    let Some(banner) = extract_linux_banners(image, 100)?
        .banners
        .into_iter()
        .find(|banner| banner.banner.split_whitespace().nth(2) == Some(release))
    else {
        return Ok(empty(
            tasks,
            max_results,
            "blocked",
            "Linux kernel banner is unavailable for exact-profile matching",
        ));
    };
    let mut selected = None;
    visit_linux_profiles_with(release, &banner.banner, parse_layout, |profile, layout| {
        if tasks
            .profile_source
            .as_deref()
            .is_some_and(|source| source != profile.source)
        {
            return Ok(false);
        }
        let result = scan_profile(image, tasks, &profile, layout, max_results);
        let retry = result.status == "unsupported";
        selected = Some(result);
        Ok(!retry)
    })?;
    Ok(selected.unwrap_or_else(|| {
        empty(
            tasks,
            max_results,
            "unsupported",
            "no exact-compatible x86 or x86_64 ISF describes XArray-backed prog_idr and bpf_prog",
        )
    }))
}

fn parse_layout(profile: &LinuxProfile) -> Option<EbpfLayout> {
    let isf = profile.isf.as_ref()?;
    let pointer_width = isf_pointer_width(isf)?;
    if !matches!(pointer_width, 4 | 8) || linux_symbol_address(profile, "prog_idr").is_none() {
        return None;
    }
    let member = |ty: &str, field: &str| isf_member_offset(isf, ty, field);
    let size = |ty: &str| isf_structure_size(isf, ty);
    let xa_slot_count = isf
        .pointer("/user_types/xa_node/fields/slots/type/count")
        .and_then(serde_json::Value::as_u64)
        .and_then(|value| usize::try_from(value).ok())?;
    let prog_tag_size = isf
        .pointer("/user_types/bpf_prog/fields/tag/type/count")
        .and_then(serde_json::Value::as_u64)
        .and_then(|value| usize::try_from(value).ok())?;
    let aux_name_size = isf
        .pointer("/user_types/bpf_prog_aux/fields/name/type/count")
        .and_then(serde_json::Value::as_u64)
        .and_then(|value| usize::try_from(value).ok())
        .unwrap_or(16);
    let layout = EbpfLayout {
        pointer_width,
        idr_size: size("idr")?,
        idr_rt: member("idr", "idr_rt")?,
        xarray_head: member("xarray", "xa_head")?,
        xa_node_size: size("xa_node")?,
        xa_node_shift: member("xa_node", "shift")?,
        xa_node_slots: member("xa_node", "slots")?,
        xa_slot_count,
        prog_size: size("bpf_prog")?,
        prog_type: member("bpf_prog", "type")?,
        prog_tag: member("bpf_prog", "tag")?,
        prog_tag_size,
        prog_aux: member("bpf_prog", "aux"),
        aux_size: size("bpf_prog_aux"),
        aux_name: member("bpf_prog_aux", "name"),
        aux_name_size,
    };
    if !(pointer_width..=4096).contains(&layout.idr_size)
        || !(pointer_width..=MAX_XA_NODE_SIZE).contains(&layout.xa_node_size)
        || !(pointer_width..=MAX_BPF_PROG_SIZE).contains(&layout.prog_size)
        || !(4..=32).contains(&layout.prog_tag_size)
        || !(1..=MAX_XARRAY_SLOTS).contains(&layout.xa_slot_count)
        || !(1..=MAX_NAME_SIZE).contains(&layout.aux_name_size)
        || layout.idr_rt.checked_add(layout.xarray_head)? > layout.idr_size
        || layout.xa_node_shift.checked_add(1)? > layout.xa_node_size
        || layout
            .xa_node_slots
            .checked_add(layout.xa_slot_count.checked_mul(pointer_width)?)?
            > layout.xa_node_size
        || layout.prog_type.checked_add(4)? > layout.prog_size
        || layout.prog_tag.checked_add(layout.prog_tag_size)? > layout.prog_size
        || layout.prog_aux.is_some_and(|offset| {
            offset
                .checked_add(pointer_width)
                .is_none_or(|end| end > layout.prog_size)
        })
        || layout.aux_size.is_some_and(|size| size > MAX_BPF_AUX_SIZE)
        || layout.aux_name.is_some_and(|offset| {
            offset
                .checked_add(layout.aux_name_size)
                .is_none_or(|end| end > layout.aux_size.unwrap_or(0))
        })
    {
        return None;
    }
    Some(layout)
}

fn scan_profile(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    profile: &LinuxProfile,
    layout: EbpfLayout,
    result_limit: usize,
) -> LinuxEbpfResult {
    let direct_map = infer_direct_map_base(&tasks.tasks);
    let resolved = if layout.pointer_width == 4 {
        resolve_kernel_symbol_runtime_x86(image, profile, &tasks.tasks, direct_map, "prog_idr")
    } else {
        resolve_kernel_symbol_runtime(image, profile, &tasks.tasks, direct_map, "prog_idr")
    };
    let Some((root, idr_address)) = resolved else {
        return unsupported(
            tasks,
            profile,
            layout.pointer_width,
            result_limit,
            "prog_idr could not be relocated through validated kernel mappings",
        );
    };
    let Some(idr) = read_kernel_range_for_arch(
        image,
        root,
        direct_map,
        layout.pointer_width,
        idr_address,
        layout.idr_size,
    ) else {
        return unsupported(
            tasks,
            profile,
            layout.pointer_width,
            result_limit,
            "prog_idr is unreadable",
        );
    };
    let Some(head_offset) = layout.idr_rt.checked_add(layout.xarray_head) else {
        return unsupported(
            tasks,
            profile,
            layout.pointer_width,
            result_limit,
            "prog_idr XArray head offset overflowed",
        );
    };
    let Some(head) = read_word(&idr, head_offset, layout.pointer_width) else {
        return unsupported(
            tasks,
            profile,
            layout.pointer_width,
            result_limit,
            "prog_idr XArray head is unreadable",
        );
    };
    let (program_addresses, mut diagnostics, node_count, xarray_truncated) =
        collect_program_addresses(image, root, direct_map, head, &layout);
    let mut programs = Vec::new();
    let mut seen = HashSet::new();
    let mut truncated = xarray_truncated || tasks.truncated;
    for address in program_addresses {
        if programs.len() >= result_limit {
            truncated = true;
            break;
        }
        if !seen.insert(address) {
            continue;
        }
        let Some(program) = read_kernel_range_for_arch(
            image,
            root,
            direct_map,
            layout.pointer_width,
            address,
            layout.prog_size,
        ) else {
            diagnostics.push(format!("bpf_prog 0x{address:x} is unreadable"));
            continue;
        };
        let Some(program_type_value) = read_u32(&program, layout.prog_type) else {
            diagnostics.push(format!("bpf_prog 0x{address:x} has an unreadable type"));
            continue;
        };
        let tag = program
            .get(layout.prog_tag..layout.prog_tag + layout.prog_tag_size)
            .map(|bytes| {
                bytes
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>()
            });
        let (program_name, aux_diagnostic) =
            read_program_name(image, root, direct_map, &program, layout);
        if let Some(diagnostic) = aux_diagnostic {
            diagnostics.push(format!("bpf_prog 0x{address:x}: {diagnostic}"));
        }
        programs.push(LinuxEbpfProgram {
            address,
            name: program_name,
            tag,
            program_type: enum_name(profile, program_type_value),
            program_type_value: Some(program_type_value),
        });
    }
    let status = if truncated || !diagnostics.is_empty() {
        "incomplete"
    } else if programs.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    LinuxEbpfResult {
        extractor: "linux_ebpf",
        status,
        kernel_release: tasks.kernel_release.clone(),
        profile_source: Some(profile.source.clone()),
        architecture: Some(if layout.pointer_width == 4 { "x86" } else { "x86_64" }),
        program_count: programs.len(),
        xarray_node_count: node_count,
        programs,
        result_limit,
        truncated,
        diagnostics,
        completed_checks: vec![
            format!("resolved {} prog_idr through the exact kernel profile and validated page tables", if layout.pointer_width == 4 { "x86" } else { "x86_64" }),
            "walked bounded XArray nodes and decoded resident bpf_prog objects".into(),
            "reported program names, BPF tags, and enum-resolved program types when available".into(),
        ],
        limitations: vec![
            "Supports x86 and x86_64 XArray-backed prog_idr profiles with profile-described bpf_prog layouts; legacy radix-tree IDR and other architectures are not implemented.".into(),
            "Only programs reachable from prog_idr are reported; detached, freed, or otherwise unindexed programs are outside this walk. Image comparison with Volatility is pending.".into(),
        ],
    }
}

fn collect_program_addresses(
    image: &MemoryImage,
    root: u64,
    direct_map: Option<u64>,
    head: u64,
    layout: &EbpfLayout,
) -> (Vec<u64>, Vec<String>, usize, bool) {
    let mut programs = Vec::new();
    let mut diagnostics = Vec::new();
    let mut pending = vec![head];
    let mut visited = HashSet::new();
    let mut truncated = false;
    while let Some(entry) = pending.pop() {
        if entry == 0 {
            continue;
        }
        if entry & 3 == 2 {
            let node_address = entry & !3;
            if !is_kernel_pointer_for_width(node_address, layout.pointer_width) {
                // XArray sibling, retry, and zero markers are internal entries
                // too; they are not child-node pointers and carry no program.
                if node_address > 4096 {
                    diagnostics.push(format!(
                        "XArray internal entry 0x{entry:x} is neither a node nor a known small marker"
                    ));
                }
                continue;
            }
            if !visited.insert(node_address) {
                diagnostics.push(format!("XArray revisited node 0x{node_address:x}"));
                continue;
            }
            if visited.len() > MAX_XARRAY_NODES {
                truncated = true;
                break;
            }
            let Some(node) = read_kernel_range_for_arch(
                image,
                root,
                direct_map,
                layout.pointer_width,
                node_address,
                layout.xa_node_size,
            ) else {
                diagnostics.push(format!("XArray node 0x{node_address:x} is unreadable"));
                continue;
            };
            let Some(shift) = node.get(layout.xa_node_shift).copied() else {
                diagnostics.push(format!(
                    "XArray node 0x{node_address:x} has no readable shift"
                ));
                continue;
            };
            if shift > 60 {
                diagnostics.push(format!(
                    "XArray node 0x{node_address:x} has implausible shift {shift}"
                ));
                continue;
            }
            let mut children = Vec::new();
            for index in 0..layout.xa_slot_count {
                let Some(offset) = layout
                    .xa_node_slots
                    .checked_add(index * layout.pointer_width)
                else {
                    truncated = true;
                    break;
                };
                let Some(value) = read_word(&node, offset, layout.pointer_width) else {
                    diagnostics.push(format!(
                        "XArray slot {index} in node 0x{node_address:x} is unreadable"
                    ));
                    continue;
                };
                match value & 3 {
                    2 => children.push(value),
                    0 if is_kernel_pointer_for_width(value, layout.pointer_width) => {
                        programs.push(value);
                        if programs.len() >= MAX_BPF_PROGRAMS {
                            truncated = true;
                            break;
                        }
                    }
                    _ => {} // Empty, value, retry, or exceptional XArray entries.
                }
            }
            pending.extend(children.into_iter().rev());
        } else if entry & 3 == 0 && is_kernel_pointer_for_width(entry, layout.pointer_width) {
            programs.push(entry);
        }
        if pending.len() > MAX_XARRAY_NODES || programs.len() > MAX_BPF_PROGRAMS {
            truncated = true;
            break;
        }
        if truncated {
            break;
        }
    }
    programs.sort_unstable();
    programs.dedup();
    (programs, diagnostics, visited.len(), truncated)
}

fn read_program_name(
    image: &MemoryImage,
    root: u64,
    direct_map: Option<u64>,
    program: &[u8],
    layout: EbpfLayout,
) -> (Option<String>, Option<String>) {
    let (Some(aux_offset), Some(aux_size), Some(name_offset)) =
        (layout.prog_aux, layout.aux_size, layout.aux_name)
    else {
        return (None, None);
    };
    let Some(aux_address) = read_word(program, aux_offset, layout.pointer_width)
        .filter(|value| is_kernel_pointer_for_width(*value, layout.pointer_width))
    else {
        return (
            None,
            Some("auxiliary metadata pointer is null or invalid".into()),
        );
    };
    let Some(aux) = read_kernel_range_for_arch(
        image,
        root,
        direct_map,
        layout.pointer_width,
        aux_address,
        aux_size,
    ) else {
        return (None, Some("bpf_prog_aux is unreadable".into()));
    };
    let name = fixed_string(&aux, name_offset, layout.aux_name_size);
    (name, None)
}

fn enum_name(profile: &LinuxProfile, value: u32) -> Option<String> {
    let constants = profile
        .isf
        .as_ref()?
        .pointer("/enums/bpf_prog_type/constants")?
        .as_object()?;
    constants
        .iter()
        .find_map(|(name, item)| (item.as_u64() == Some(u64::from(value))).then(|| name.clone()))
}

fn fixed_string(bytes: &[u8], offset: usize, length: usize) -> Option<String> {
    let field = bytes.get(offset..offset.checked_add(length)?)?;
    let end = field
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(field.len());
    (!field[..end].is_empty()).then(|| String::from_utf8_lossy(&field[..end]).into_owned())
}

fn read_word(bytes: &[u8], offset: usize, width: usize) -> Option<u64> {
    match width {
        4 => Some(u64::from(u32::from_le_bytes(
            bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
        ))),
        8 => Some(u64::from_le_bytes(
            bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?,
        )),
        _ => None,
    }
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn is_kernel_pointer(value: u64) -> bool {
    value >= 0xffff_8000_0000_0000
}

fn is_kernel_pointer_for_width(value: u64, pointer_width: usize) -> bool {
    match pointer_width {
        4 => (0x8000_0000..=u32::MAX as u64).contains(&value),
        8 => is_kernel_pointer(value),
        _ => false,
    }
}

fn read_kernel_range_for_arch(
    image: &MemoryImage,
    root: u64,
    direct_map: Option<u64>,
    pointer_width: usize,
    address: u64,
    length: usize,
) -> Option<Vec<u8>> {
    if pointer_width == 4 {
        read_virtual_range_x86_auto(image, root, address, length).ok()
    } else {
        read_kernel_virtual_range(image, root, direct_map, address, length)
    }
}

fn unsupported(
    tasks: &LinuxProcessResult,
    profile: &LinuxProfile,
    pointer_width: usize,
    limit: usize,
    diagnostic: &str,
) -> LinuxEbpfResult {
    LinuxEbpfResult {
        extractor: "linux_ebpf", status: "unsupported", kernel_release: tasks.kernel_release.clone(),
        profile_source: Some(profile.source.clone()), architecture: Some(if pointer_width == 4 { "x86" } else { "x86_64" }), program_count: 0,
        xarray_node_count: 0, programs: Vec::new(), result_limit: limit, truncated: false,
        diagnostics: vec![diagnostic.into()], completed_checks: Vec::new(),
        limitations: vec!["eBPF programs are not reported without exact profile layouts for prog_idr and bpf_prog.".into()],
    }
}

fn empty(
    tasks: &LinuxProcessResult,
    limit: usize,
    status: &'static str,
    diagnostic: &str,
) -> LinuxEbpfResult {
    LinuxEbpfResult {
        extractor: "linux_ebpf", status, kernel_release: tasks.kernel_release.clone(),
        profile_source: tasks.profile_source.clone(), architecture: None, program_count: 0,
        xarray_node_count: 0, programs: Vec::new(), result_limit: limit, truncated: false,
        diagnostics: vec![diagnostic.into()], completed_checks: Vec::new(),
        limitations: vec!["A missing profile or kernel mapping does not establish that no eBPF programs are present.".into()],
    }
}
