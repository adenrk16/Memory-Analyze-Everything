use anyhow::Result;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::linux_banner::extract_linux_banners;
use crate::linux_network::{
    dwarf_member_offset, dwarf_structure_size, isf_member_offset, isf_structure_size,
};
use crate::linux_process_memory::{infer_direct_map_base, read_pointer};
use crate::linux_processes::{
    LinuxProfile, LinuxTask, linux_symbol_address, linux_symbol_runtime_matches,
    parse_task_layout_from_profile, scan_linux_processes, visit_linux_profiles_with,
};
use crate::x86_paging::{
    map_kernel_physical_addresses_x86_64, map_kernel_physical_addresses_x86_64_la57,
    read_virtual_range_x86_64, read_virtual_range_x86_64_la57, read_virtual_range_x86_auto,
    translate_x86_64, translate_x86_64_la57,
};

const MAX_LOG_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxDmesgResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub format: Option<&'static str>,
    pub buffer_virtual_address: Option<u64>,
    pub buffer_physical_address: Option<u64>,
    pub buffer_length: Option<usize>,
    pub message_count: Option<usize>,
    pub text: Option<String>,
    pub records: Vec<LinuxKernelMessage>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// One decoded printk entry in the field layout returned by Volatility's
/// `linux.kmsg` plugin. A ring-buffer sequence is unavailable for legacy
/// formats that do not store one.
#[derive(Clone, Debug, Serialize)]
pub struct LinuxKernelMessage {
    pub sequence: Option<u64>,
    pub facility: String,
    pub level: String,
    pub timestamp: String,
    pub caller: Option<String>,
    pub line: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DmesgLayout {
    pointer_width: usize,
    modern_printk: bool,
    log_record: Option<LogRecordLayout>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct LogRecordLayout {
    size: usize,
    len: usize,
    text_len: usize,
    dict_len: Option<usize>,
    timestamp: usize,
    facility: usize,
    level: usize,
    caller_id: Option<usize>,
}

/// Recover the kernel printk buffer through an exact-release Linux profile.
/// Legacy character buffers, Linux 3.x `struct log` records, and modern
/// `printk_ringbuffer` profiles are supported when the exact profile exposes
/// their layouts.
pub fn scan_linux_dmesg(image: &MemoryImage) -> Result<LinuxDmesgResult> {
    let tasks = scan_linux_processes(image, 100_000)?;
    scan_linux_dmesg_with_tasks(image, &tasks)
}

pub(crate) fn scan_linux_dmesg_with_tasks(
    image: &MemoryImage,
    tasks: &crate::linux_processes::LinuxProcessResult,
) -> Result<LinuxDmesgResult> {
    let banner = extract_linux_banners(image, 100)?
        .banners
        .into_iter()
        .next();
    let Some(banner) = banner else {
        return Ok(blocked(
            None,
            None,
            "Linux kernel version banner was not recovered",
        ));
    };
    let release = banner
        .banner
        .split_whitespace()
        .nth(2)
        .unwrap_or_default()
        .to_string();
    if release.is_empty() {
        return Ok(blocked(
            None,
            None,
            "Linux banner did not include a parseable kernel release",
        ));
    }

    let direct_map = infer_direct_map_base(&tasks.tasks);
    let mut result = None;
    visit_linux_profiles_with(&release, &banner.banner, parse_layout, |profile, layout| {
        let candidate =
            extract_with_profile(image, &profile, &layout, &tasks.tasks, direct_map, &release);
        let try_another_profile = candidate.status == "unsupported";
        result = Some(candidate);
        Ok(!try_another_profile)
    })?;
    Ok(result.unwrap_or_else(|| {
        blocked(
            Some(release),
            tasks.profile_source.clone(),
            "no exact-release profile provided the required printk symbols and layouts",
        )
    }))
}

fn parse_layout(profile: &LinuxProfile) -> Option<DmesgLayout> {
    let pointer_width = profile
        .isf
        .as_ref()
        .and_then(crate::linux_processes::isf_pointer_width)
        .or_else(|| {
            let lines = profile.dwarf.lines().collect::<Vec<_>>();
            let type_id = lines.iter().find_map(|line| {
                (line.starts_with("<1>")
                    && line.contains("DW_TAG_base_type")
                    && crate::linux_processes::attribute_text(line, "DW_AT_name")
                        == Some("long unsigned int"))
                .then(|| crate::linux_processes::attribute_usize(line, "DW_AT_byte_size"))
                .flatten()
            })?;
            Some(type_id)
        })?;
    let modern_printk = linux_symbol_address(profile, "prb").is_some();
    let legacy_buffer = linux_symbol_address(profile, "log_buf").is_some()
        && linux_symbol_address(profile, "log_buf_len").is_some();
    if !matches!(pointer_width, 4 | 8) || (!modern_printk && !legacy_buffer) {
        return None;
    }

    let record_type = ["log", "printk_log"].into_iter().find(|name| {
        profile
            .isf
            .as_ref()
            .is_some_and(|isf| isf.pointer(&format!("/user_types/{name}")).is_some())
            || dwarf_structure_size(&profile.dwarf, name).is_some()
    });
    let member_offset = |member| {
        let record_type = record_type?;
        profile
            .isf
            .as_ref()
            .and_then(|isf| isf_member_offset(isf, record_type, member))
            .or_else(|| dwarf_member_offset(&profile.dwarf, record_type, member))
    };
    let log_record = match (
        member_offset("len"),
        member_offset("text_len"),
        member_offset("ts_nsec"),
        member_offset("facility"),
        member_offset("level"),
        profile
            .isf
            .as_ref()
            .and_then(|isf| {
                record_type.and_then(|name| crate::linux_network::isf_structure_size(isf, name))
            })
            .or_else(|| {
                record_type.and_then(|name| {
                    crate::linux_network::dwarf_structure_size(&profile.dwarf, name)
                })
            }),
    ) {
        (Some(len), Some(text_len), Some(timestamp), Some(facility), Some(level), Some(size))
            if size > 0
                && size <= 4096
                && len + 2 <= size
                && text_len + 2 <= size
                && timestamp + 8 <= size
                && facility < size
                && level < size =>
        {
            Some(LogRecordLayout {
                size,
                len,
                text_len,
                dict_len: member_offset("dict_len"),
                timestamp,
                facility,
                level,
                caller_id: member_offset("caller_id"),
            })
        }
        _ => None,
    };
    Some(DmesgLayout {
        pointer_width,
        modern_printk,
        log_record,
    })
}

fn extract_with_profile(
    image: &MemoryImage,
    profile: &LinuxProfile,
    layout: &DmesgLayout,
    tasks: &[LinuxTask],
    direct_map: Option<u64>,
    release: &str,
) -> LinuxDmesgResult {
    if layout.modern_printk {
        if !profile_has_modern_printk_layout(profile) {
            return LinuxDmesgResult {
                extractor: "linux_dmesg",
                status: "unsupported",
                kernel_release: Some(release.to_string()),
                profile_source: Some(profile.source.clone()),
                format: Some("modern_printk_ringbuffer"),
                buffer_virtual_address: None,
                buffer_physical_address: None,
                buffer_length: None,
                message_count: None,
                text: None,
                records: Vec::new(),
                completed_checks: vec![
                    "exact-release profile identifies the modern printk ring-buffer layout".into(),
                ],
                limitations: vec!["Profile lacks the modern printk ring-buffer type definitions."],
            };
        }
        return extract_modern_printk(image, profile, layout, tasks, direct_map, release);
    }

    let Some(log_buf_symbol) = linux_symbol_address(profile, "log_buf") else {
        return incomplete(profile, release, "profile has no log_buf symbol", None);
    };
    let Some(log_buf_len_symbol) = linux_symbol_address(profile, "log_buf_len") else {
        return incomplete(profile, release, "profile has no log_buf_len symbol", None);
    };
    let Some(symbol_physical) = symbol_to_physical(
        log_buf_symbol,
        profile,
        tasks,
        direct_map,
        layout.pointer_width,
    ) else {
        return incomplete(
            profile,
            release,
            "could not validate the profile symbol's runtime-to-physical mapping",
            None,
        );
    };
    let Some(len_symbol_physical) = symbol_to_physical(
        log_buf_len_symbol,
        profile,
        tasks,
        direct_map,
        layout.pointer_width,
    ) else {
        return incomplete(
            profile,
            release,
            "could not map log_buf_len through the exact profile",
            None,
        );
    };
    let Ok(symbol_bytes) = image.read_physical_range(symbol_physical, layout.pointer_width) else {
        return incomplete(profile, release, "log_buf pointer is not readable", None);
    };
    let Some(buffer_virtual) = read_pointer(&symbol_bytes, 0, layout.pointer_width) else {
        return incomplete(profile, release, "log_buf pointer is truncated", None);
    };
    let Ok(length_bytes) = image.read_physical_range(len_symbol_physical, 4) else {
        return incomplete(
            profile,
            release,
            "log_buf_len is not readable",
            Some(buffer_virtual),
        );
    };
    let length = i32::from_le_bytes(length_bytes.try_into().unwrap_or_default());
    if length <= 0 || length as usize > MAX_LOG_BYTES {
        return incomplete(
            profile,
            release,
            "log_buf_len is zero, negative, or exceeds the 16 MiB extraction bound",
            Some(buffer_virtual),
        );
    }
    let Some(buffer_physical) =
        pointer_to_physical(image, buffer_virtual, profile, tasks, direct_map)
    else {
        return incomplete(
            profile,
            release,
            "log_buf pointer could not be mapped to captured physical memory",
            Some(buffer_virtual),
        );
    };
    let Ok(bytes) = image.read_physical_range(buffer_physical, length as usize) else {
        return incomplete(
            profile,
            release,
            "printk buffer extends into uncaptured physical memory",
            Some(buffer_virtual),
        );
    };
    if let Some(record) = &layout.log_record {
        let ring_indices = read_legacy_ring_indices(
            image,
            profile,
            tasks,
            direct_map,
            layout.pointer_width,
            length as usize,
        );
        let (records, complete) = if let Some((first, next)) = ring_indices {
            decode_legacy_record_ring(&bytes, record, first, next)
        } else {
            decode_legacy_records(&bytes, record)
        };
        let count = records.len();
        let text = records
            .iter()
            .map(|record| format!("{}\n", record.line))
            .collect();
        LinuxDmesgResult {
            extractor: "linux_dmesg",
            status: if complete { "complete" } else { "incomplete" },
            kernel_release: Some(release.to_string()),
            profile_source: Some(profile.source.clone()),
            format: Some("legacy_struct_log"),
            buffer_virtual_address: Some(buffer_virtual),
            buffer_physical_address: Some(buffer_physical),
            buffer_length: Some(length as usize),
            message_count: Some(count),
            text: Some(text),
            records,
            completed_checks: vec![
                "exact-release profile supplied log_buf symbols and struct log layout".into(),
                "log_buf and log_buf_len were mapped through the validated kernel mapping".into(),
                format!("read {} bytes from the captured printk buffer", length),
            ],
            limitations: if complete {
                vec![
                    "Only finalized records represented in the captured legacy log buffer are returned.",
                ]
            } else {
                vec![
                    "The legacy record walk stopped at a malformed or incomplete record; the validated prefix is returned.",
                ]
            },
        }
    } else {
        let mut ordered_bytes = bytes;
        if let Some(log_end) = read_profile_u32_symbol(
            image,
            profile,
            tasks,
            direct_map,
            layout.pointer_width,
            "log_end",
        ) && log_end as usize > length as usize
        {
            let start = (log_end as usize - length as usize) % length as usize;
            ordered_bytes.rotate_left(start);
        }
        let raw_text = String::from_utf8_lossy(&ordered_bytes)
            .trim_matches(char::from(0))
            .to_string();
        let records = decode_legacy_char_buffer(&raw_text);
        let count = records.len();
        let text = records
            .iter()
            .map(|record| format!("{}\n", record.line))
            .collect();
        LinuxDmesgResult {
            extractor: "linux_dmesg",
            status: "complete",
            kernel_release: Some(release.to_string()),
            profile_source: Some(profile.source.clone()),
            format: Some("legacy_char_buffer"),
            buffer_virtual_address: Some(buffer_virtual),
            buffer_physical_address: Some(buffer_physical),
            buffer_length: Some(length as usize),
            message_count: Some(count),
            text: Some(text),
            records,
            completed_checks: vec![
                "exact-release profile supplied log_buf and log_buf_len symbols".into(),
                "symbol addresses and buffer pointer were mapped through validated kernel evidence"
                    .into(),
                format!("read {} bytes from the captured printk buffer", length),
            ],
            limitations: vec![
                "The legacy character buffer is returned in captured order; overwritten circular-buffer history is unavailable.",
            ],
        }
    }
}

fn read_profile_u32_symbol(
    image: &MemoryImage,
    profile: &LinuxProfile,
    tasks: &[LinuxTask],
    direct_map: Option<u64>,
    pointer_width: usize,
    name: &str,
) -> Option<u32> {
    let symbol = linux_symbol_address(profile, name)?;
    let physical = symbol_to_physical(symbol, profile, tasks, direct_map, pointer_width)?;
    let bytes = image.read_physical_range(physical, 4).ok()?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

fn read_legacy_ring_indices(
    image: &MemoryImage,
    profile: &LinuxProfile,
    tasks: &[LinuxTask],
    direct_map: Option<u64>,
    pointer_width: usize,
    ring_length: usize,
) -> Option<(usize, usize)> {
    let first = read_profile_u32_symbol(
        image,
        profile,
        tasks,
        direct_map,
        pointer_width,
        "log_first_idx",
    )? as usize;
    let next = read_profile_u32_symbol(
        image,
        profile,
        tasks,
        direct_map,
        pointer_width,
        "log_next_idx",
    )? as usize;
    (first < ring_length && next < ring_length).then_some((first, next))
}

fn symbol_to_physical(
    symbol: u64,
    profile: &LinuxProfile,
    tasks: &[LinuxTask],
    direct_map: Option<u64>,
    pointer_width: usize,
) -> Option<u64> {
    if pointer_width == 4 {
        let base = direct_map?;
        return symbol.checked_sub(base);
    }
    let init_symbol = linux_symbol_address(profile, "init_task")?;
    let (_, physical) = init_task_runtime_anchor(profile, tasks).or_else(|| {
        let task = tasks
            .iter()
            .find(|task| task.pid == 0 && task.tgid == 0 && task.comm == "swapper/0")?;
        Some((0, task.physical_address?))
    })?;
    relocated_physical(symbol, init_symbol, physical)
}

fn pointer_to_physical(
    image: &MemoryImage,
    pointer: u64,
    profile: &LinuxProfile,
    tasks: &[LinuxTask],
    direct_map: Option<u64>,
) -> Option<u64> {
    if let Some(physical) = direct_map_physical(image, pointer, direct_map)
        && physical < u64::MAX / 2
    {
        return Some(physical);
    }
    let init_symbol = linux_symbol_address(profile, "init_task")?;
    let task = tasks
        .iter()
        .find(|task| task.pid == 0 && task.tgid == 0 && task.comm == "swapper/0")?;
    let relocated = relocated_physical(pointer, init_symbol, task.physical_address?)?;
    image.read_physical_range(relocated, 1).ok()?;
    Some(relocated)
}

fn relocated_physical(address: u64, symbol_anchor: u64, physical_anchor: u64) -> Option<u64> {
    let delta = address.abs_diff(symbol_anchor);
    if delta > 512 * 1024 * 1024 {
        return None;
    }
    if address >= symbol_anchor {
        physical_anchor.checked_add(delta)
    } else {
        physical_anchor.checked_sub(delta)
    }
}

fn infer_kernel_slide(profile: &LinuxProfile, kernel_pointer: u64) -> Option<u64> {
    let prb_symbol = linux_symbol_address(profile, "prb")?;
    let difference = kernel_pointer.checked_sub(prb_symbol)?;
    let slide = difference & !((2 * 1024 * 1024) - 1);
    (slide != 0 && difference - slide < 2 * 1024 * 1024).then_some(slide)
}

fn kernel_page_table_root(
    image: &MemoryImage,
    profile: &LinuxProfile,
    tasks: &[LinuxTask],
    direct_map: Option<u64>,
) -> Option<u64> {
    let init_mm = linux_symbol_address(profile, "init_mm")?;
    let init_mm_physical = symbol_to_physical(init_mm, profile, tasks, direct_map, 8)?;
    let pgd_offset = profile
        .isf
        .as_ref()
        .and_then(|isf| isf_member_offset(isf, "mm_struct", "pgd"))
        .or_else(|| dwarf_member_offset(&profile.dwarf, "mm_struct", "pgd"))?;
    let mm = read_bytes(image, init_mm_physical, pgd_offset.checked_add(8)?)?;
    let pgd_virtual = read_pointer(&mm, pgd_offset, 8)?;
    if let Some(root) = direct_map_physical(image, pgd_virtual, direct_map) {
        return Some(root);
    }
    process_kernel_page_table_root(image, profile, tasks, direct_map, pgd_virtual)
}

/// Resolve a profile symbol through the captured Linux kernel page tables.
/// The returned tuple is `(kernel_page_table_root, relocated_symbol_address)`.
pub(crate) fn resolve_kernel_symbol_runtime(
    image: &MemoryImage,
    profile: &LinuxProfile,
    tasks: &[LinuxTask],
    direct_map: Option<u64>,
    symbol: &str,
) -> Option<(u64, u64)> {
    let root = kernel_page_table_root(image, profile, tasks, direct_map)?;
    let slide = kernel_slide_from_page_tables(image, profile, tasks, root, direct_map)?;
    let runtime = linux_symbol_address(profile, symbol)?.checked_add(slide)?;
    let physical = translate_kernel_pointer(image, root, direct_map, runtime)?;
    image.read_physical_range(physical, 1).ok()?;
    Some((root, runtime))
}

/// Resolve a relocated 32-bit Linux kernel symbol using init_mm and a
/// page-table root validated against the recovered init_task bytes.
pub(crate) fn resolve_kernel_symbol_runtime_x86(
    image: &MemoryImage,
    profile: &LinuxProfile,
    tasks: &[LinuxTask],
    direct_map: Option<u64>,
    symbol: &str,
) -> Option<(u64, u64)> {
    let pointer_width = profile
        .isf
        .as_ref()
        .and_then(crate::linux_processes::isf_pointer_width)
        .or_else(|| parse_task_layout_from_profile(profile).map(|layout| layout.pointer_width))?;
    if pointer_width != 4 {
        return None;
    }
    let direct_map = direct_map?;
    let init_task = tasks.iter().find(|task| {
        task.pid == 0 && task.tgid == 0 && matches!(task.comm.as_str(), "swapper/0" | "swapper")
    })?;
    let init_task_virtual = init_task
        .kernel_virtual_address
        .or_else(|| init_task.physical_address?.checked_add(direct_map))?;
    resolve_kernel_symbol_runtime_x86_at_anchor(
        image,
        profile,
        init_task_virtual,
        init_task.physical_address?,
        Some(direct_map),
        symbol,
    )
}

pub(crate) fn resolve_kernel_symbol_runtime_x86_at_anchor(
    image: &MemoryImage,
    profile: &LinuxProfile,
    init_task_virtual: u64,
    init_task_physical: u64,
    direct_map: Option<u64>,
    symbol: &str,
) -> Option<(u64, u64)> {
    let pointer_width = profile
        .isf
        .as_ref()
        .and_then(crate::linux_processes::isf_pointer_width)
        .or_else(|| parse_task_layout_from_profile(profile).map(|layout| layout.pointer_width))?;
    if pointer_width != 4 {
        return None;
    }
    let direct_map = direct_map?;
    let init_symbol = linux_symbol_address(profile, "init_task")?;
    let relocate = |address: u64| {
        if address >= init_symbol {
            init_task_virtual.checked_add(address - init_symbol)
        } else {
            init_task_virtual.checked_sub(init_symbol - address)
        }
    };
    let init_mm_virtual = relocate(linux_symbol_address(profile, "init_mm")?)?;
    let init_mm_physical = init_mm_virtual.checked_sub(direct_map)?;
    let mm_size = profile
        .isf
        .as_ref()
        .and_then(|isf| isf_structure_size(isf, "mm_struct"))
        .or_else(|| dwarf_structure_size(&profile.dwarf, "mm_struct"))
        .filter(|size| (1..=1024 * 1024).contains(size))?;
    let pgd_offset = profile
        .isf
        .as_ref()
        .and_then(|isf| isf_member_offset(isf, "mm_struct", "pgd"))
        .or_else(|| dwarf_member_offset(&profile.dwarf, "mm_struct", "pgd"))?;
    if pgd_offset.checked_add(pointer_width)? > mm_size {
        return None;
    }
    let mm = image.read_physical_range(init_mm_physical, mm_size).ok()?;
    let pgd_virtual = read_pointer(&mm, pgd_offset, pointer_width)?;
    let pgd_physical = pgd_virtual.checked_sub(direct_map).unwrap_or(pgd_virtual);
    let task_size = parse_task_layout_from_profile(profile)?.size;
    if !(64..=1024 * 1024).contains(&task_size) {
        return None;
    }
    let expected = image
        .read_page_frame_range(init_task_physical, task_size.min(256))
        .ok()?;
    let root = [pgd_physical, pgd_physical & !0x1f, pgd_physical & !0xfff]
        .into_iter()
        .filter(|root| *root != 0)
        .find(|root| {
            read_virtual_range_x86_auto(image, *root, init_task_virtual, expected.len())
                .is_ok_and(|bytes| bytes == expected)
        })?;
    let runtime_symbol = relocate(linux_symbol_address(profile, symbol)?)?;
    read_virtual_range_x86_auto(image, root, runtime_symbol, 1).ok()?;
    Some((root, runtime_symbol))
}

fn process_kernel_page_table_root(
    image: &MemoryImage,
    profile: &LinuxProfile,
    tasks: &[LinuxTask],
    direct_map: Option<u64>,
    init_mm_pgd_virtual: u64,
) -> Option<u64> {
    let task_mm_offset = profile
        .isf
        .as_ref()
        .and_then(|isf| isf_member_offset(isf, "task_struct", "mm"))
        .or_else(|| dwarf_member_offset(&profile.dwarf, "task_struct", "mm"))?;
    let mm_pgd_offset = profile
        .isf
        .as_ref()
        .and_then(|isf| isf_member_offset(isf, "mm_struct", "pgd"))
        .or_else(|| dwarf_member_offset(&profile.dwarf, "mm_struct", "pgd"))?;
    for task in tasks.iter().filter(|task| task.pid > 0) {
        let Some(task_physical) = task.physical_address else {
            continue;
        };
        let Some(task_bytes) = read_bytes(image, task_physical, task_mm_offset.saturating_add(8))
        else {
            continue;
        };
        let Some(mm_virtual) = read_pointer(&task_bytes, task_mm_offset, 8).filter(|p| *p != 0)
        else {
            continue;
        };
        let Some(mm_physical) = direct_map_physical(image, mm_virtual, direct_map) else {
            continue;
        };
        let Some(mm_bytes) = read_bytes(image, mm_physical, mm_pgd_offset.saturating_add(8)) else {
            continue;
        };
        let Some(pgd_virtual) = read_pointer(&mm_bytes, mm_pgd_offset, 8) else {
            continue;
        };
        let Some(root) = direct_map_physical(image, pgd_virtual, direct_map) else {
            continue;
        };
        if translate_kernel_pointer(image, root, direct_map, init_mm_pgd_virtual).is_some() {
            return Some(root);
        }
    }
    None
}

fn direct_map_physical(image: &MemoryImage, pointer: u64, direct_map: Option<u64>) -> Option<u64> {
    let base = direct_map?;
    let limit = if is_la57_direct_map(base) {
        0xff80_0000_0000_0000
    } else {
        0xffff_c000_0000_0000
    };
    if pointer < base || pointer >= limit {
        return None;
    }
    let physical = pointer.checked_sub(base)?;
    image.read_physical_range(physical, 1).ok()?;
    Some(physical)
}

fn kernel_slide_from_page_tables(
    image: &MemoryImage,
    profile: &LinuxProfile,
    tasks: &[LinuxTask],
    root: u64,
    direct_map: Option<u64>,
) -> Option<u64> {
    let init_symbol = linux_symbol_address(profile, "init_task")?;
    let init_task = tasks
        .iter()
        .find(|task| task.pid == 0 && task.tgid == 0 && task.comm == "swapper/0")?;
    let physical = init_task.physical_address?;
    let mappings = if direct_map.is_some_and(is_la57_direct_map) {
        map_kernel_physical_addresses_x86_64_la57(image, root, &[physical]).ok()?
    } else {
        map_kernel_physical_addresses_x86_64(image, root, &[physical]).ok()?
    };
    let runtime = mappings.get(&physical)?.iter().copied().find(|address| {
        linux_symbol_runtime_matches(init_symbol, *address)
            && translate_kernel_pointer(image, root, direct_map, *address) == Some(physical)
    })?;
    runtime.checked_sub(init_symbol)
}

fn is_la57_direct_map(base: u64) -> bool {
    (0xff00_0000_0000_0000..0xff80_0000_0000_0000).contains(&base)
}

fn translate_kernel_pointer(
    image: &MemoryImage,
    root: u64,
    direct_map: Option<u64>,
    address: u64,
) -> Option<u64> {
    if direct_map.is_some_and(is_la57_direct_map) {
        translate_x86_64_la57(image, root, address).ok().flatten()
    } else {
        translate_x86_64(image, root, address).ok().flatten()
    }
}

pub(crate) fn read_kernel_virtual_range(
    image: &MemoryImage,
    root: u64,
    direct_map: Option<u64>,
    address: u64,
    length: usize,
) -> Option<Vec<u8>> {
    if direct_map.is_some_and(is_la57_direct_map) {
        read_virtual_range_x86_64_la57(image, root, address, length).ok()
    } else {
        read_virtual_range_x86_64(image, root, address, length).ok()
    }
}

fn modern_pointer_to_physical(
    image: &MemoryImage,
    pointer: u64,
    profile: &LinuxProfile,
    tasks: &[LinuxTask],
    direct_map: Option<u64>,
    slide: u64,
    kernel_root: Option<u64>,
) -> Option<u64> {
    if let Some(root) = kernel_root
        && let Some(physical) = translate_kernel_pointer(image, root, direct_map, pointer)
        && image.read_physical_range(physical, 1).is_ok()
    {
        return Some(physical);
    }
    if let Some(physical) = direct_map_physical(image, pointer, direct_map) {
        return Some(physical);
    }
    let init_symbol = linux_symbol_address(profile, "init_task")?;
    let init_task = tasks
        .iter()
        .find(|task| task.pid == 0 && task.tgid == 0 && task.comm == "swapper/0")?;
    let normalized_pointer = pointer.checked_sub(slide)?;
    let physical =
        relocated_physical(normalized_pointer, init_symbol, init_task.physical_address?)?;
    image.read_physical_range(physical, 1).ok()?;
    Some(physical)
}

fn init_task_runtime_anchor(profile: &LinuxProfile, tasks: &[LinuxTask]) -> Option<(u64, u64)> {
    let init_task = tasks
        .iter()
        .find(|task| task.pid == 0 && task.tgid == 0 && task.comm == "swapper/0")?;
    let physical = init_task.physical_address?;
    let runtime = if let Some(runtime) = init_task.kernel_virtual_address {
        runtime
    } else {
        let init_symbol = linux_symbol_address(profile, "init_task")?;
        let tasks_offset = profile
            .isf
            .as_ref()
            .and_then(|isf| isf_member_offset(isf, "task_struct", "tasks"))
            .or_else(|| dwarf_member_offset(&profile.dwarf, "task_struct", "tasks"))?;
        init_task
            .task_links
            .iter()
            .filter_map(|link| link.checked_sub(tasks_offset as u64))
            .find(|candidate| linux_symbol_runtime_matches(init_symbol, *candidate))?
    };
    Some((runtime, physical))
}

fn extract_modern_printk(
    image: &MemoryImage,
    profile: &LinuxProfile,
    layout: &DmesgLayout,
    tasks: &[LinuxTask],
    direct_map: Option<u64>,
    release: &str,
) -> LinuxDmesgResult {
    let fail = |reason| incomplete(profile, release, reason, None);
    let kernel_root = kernel_page_table_root(image, profile, tasks, direct_map);
    let slide_from_tables = kernel_root
        .and_then(|root| kernel_slide_from_page_tables(image, profile, tasks, root, direct_map));
    let Some(prb_symbol) = linux_symbol_address(profile, "prb") else {
        return fail("modern printk profile has no prb symbol");
    };
    let prb_bytes = if let (Some(root), Some(slide)) = (kernel_root, slide_from_tables) {
        prb_symbol.checked_add(slide).and_then(|runtime| {
            read_kernel_virtual_range(image, root, direct_map, runtime, layout.pointer_width)
        })
    } else {
        symbol_to_physical(prb_symbol, profile, tasks, direct_map, layout.pointer_width)
            .and_then(|physical| read_bytes(image, physical, layout.pointer_width))
    };
    let Some(prb_bytes) = prb_bytes else {
        return fail("modern printk ring pointer is unreadable");
    };
    let Some(ring_virtual) =
        read_pointer(&prb_bytes, 0, layout.pointer_width).filter(|value| *value != 0)
    else {
        return fail("modern printk ring pointer is null or truncated");
    };
    let kernel_slide = slide_from_tables.or_else(|| infer_kernel_slide(profile, ring_virtual));
    let Some(kernel_slide) = kernel_slide else {
        return fail("could not resolve the kernel relocation from page tables or printk symbols");
    };
    let Some(ring_physical) = modern_pointer_to_physical(
        image,
        ring_virtual,
        profile,
        tasks,
        direct_map,
        kernel_slide,
        kernel_root,
    ) else {
        return incomplete(
            profile,
            release,
            "modern printk ring pointer is outside captured physical memory",
            Some(ring_virtual),
        );
    };

    let member_offset = |structure: &str, member: &str| {
        profile
            .isf
            .as_ref()
            .and_then(|isf| isf_member_offset(isf, structure, member))
            .or_else(|| dwarf_member_offset(&profile.dwarf, structure, member))
    };
    let structure_size = |structure| {
        profile
            .isf
            .as_ref()
            .and_then(|isf| isf_structure_size(isf, structure))
            .or_else(|| dwarf_structure_size(&profile.dwarf, structure))
    };
    let Some(ring_size) = structure_size("printk_ringbuffer") else {
        return fail("modern printk_ringbuffer size is absent from the exact profile");
    };
    let ring_bytes = if let Some(root) = kernel_root {
        read_kernel_virtual_range(image, root, direct_map, ring_virtual, ring_size)
    } else {
        read_bytes(image, ring_physical, ring_size)
    };
    let Some(ring_bytes) = ring_bytes else {
        return incomplete(
            profile,
            release,
            "modern printk ring header is truncated",
            Some(ring_virtual),
        );
    };
    let (Some(desc_ring_offset), Some(data_ring_offset)) = (
        member_offset("printk_ringbuffer", "desc_ring"),
        member_offset("printk_ringbuffer", "text_data_ring"),
    ) else {
        return fail(
            "modern printk descriptor/data ring offsets are absent from the exact profile",
        );
    };
    let field_u32 = |base: usize, structure: &str, field: &str| {
        let offset = base.checked_add(member_offset(structure, field)?)?;
        read_u32(&ring_bytes, offset)
    };
    let field_ptr = |base: usize, structure: &str, field: &str| {
        let offset = base.checked_add(member_offset(structure, field)?)?;
        read_pointer(&ring_bytes, offset, layout.pointer_width)
    };
    let desc_bits = field_u32(desc_ring_offset, "prb_desc_ring", "count_bits")
        .and_then(|value| usize::try_from(value).ok());
    let data_bits = field_u32(data_ring_offset, "prb_data_ring", "size_bits")
        .and_then(|value| usize::try_from(value).ok());
    let (Some(desc_bits), Some(data_bits)) = (desc_bits, data_bits) else {
        return fail("modern printk ring capacity fields are unreadable");
    };
    if !(1..=20).contains(&desc_bits) || !(4..layout.pointer_width * 8).contains(&data_bits) {
        return fail("modern printk ring capacities are outside safe extraction bounds");
    }
    let word_size = layout.pointer_width;
    let ulong_mask = if word_size == 8 {
        u64::MAX
    } else {
        u32::MAX as u64
    };
    let id_mask = (1u64 << (word_size * 8 - 2)) - 1;
    let desc_count = 1usize << desc_bits;
    let data_size = 1usize << data_bits;
    let data_index_mask = data_size - 1;
    let atomic_counter = member_offset("atomic64_t", "counter").unwrap_or(0);
    let (Some(head_id_offset), Some(tail_id_offset)) = (
        member_offset("prb_desc_ring", "head_id"),
        member_offset("prb_desc_ring", "tail_id"),
    ) else {
        return fail("modern printk head/tail descriptor ID offsets are absent");
    };
    let Some(head_id) = read_word(
        &ring_bytes,
        desc_ring_offset + head_id_offset + atomic_counter,
        word_size,
    ) else {
        return fail("modern printk head descriptor ID is unreadable");
    };
    let Some(tail_id) = read_word(
        &ring_bytes,
        desc_ring_offset + tail_id_offset + atomic_counter,
        word_size,
    ) else {
        return fail("modern printk tail descriptor counter is truncated");
    };
    let head_id = head_id & id_mask;
    let tail_id = tail_id & id_mask;
    // Volatility walks `[tail_id, head_id)`: head_id is the next descriptor
    // position, while tail_id is the oldest entry still in the ring.
    let descriptor_count = head_id.wrapping_sub(tail_id) & id_mask;
    if descriptor_count > desc_count as u64 {
        return fail("modern printk head/tail range exceeds the descriptor ring");
    }
    let (Some(descs_virtual), Some(infos_virtual), Some(data_virtual)) = (
        field_ptr(desc_ring_offset, "prb_desc_ring", "descs"),
        field_ptr(desc_ring_offset, "prb_desc_ring", "infos"),
        field_ptr(data_ring_offset, "prb_data_ring", "data"),
    ) else {
        return fail("modern printk ring array pointers are unreadable");
    };
    let mapped = |address| {
        modern_pointer_to_physical(
            image,
            address,
            profile,
            tasks,
            direct_map,
            kernel_slide,
            kernel_root,
        )
    };
    let (Some(descs_physical), Some(infos_physical), Some(data_physical)) = (
        mapped(descs_virtual),
        mapped(infos_virtual),
        mapped(data_virtual),
    ) else {
        return fail("modern printk descriptor/data arrays are outside captured memory");
    };
    let (Some(desc_stride), Some(info_stride), Some(desc_size), Some(info_size)) = (
        structure_size("prb_desc"),
        structure_size("printk_info"),
        structure_size("prb_desc"),
        structure_size("printk_info"),
    ) else {
        return fail("modern printk descriptor/info layouts are incomplete");
    };
    if desc_stride == 0 || info_stride == 0 || desc_stride > 4096 || info_stride > 4096 {
        return fail("modern printk descriptor/info strides are invalid");
    }
    let Some(state_offset) = member_offset("prb_desc", "state_var") else {
        return fail("modern printk descriptor state offset is absent");
    };
    let Some(block_offset) = member_offset("prb_desc", "text_blk_lpos") else {
        return fail("modern printk text block offset is absent");
    };
    let (Some(begin_offset), Some(next_offset)) = (
        member_offset("prb_data_blk_lpos", "begin"),
        member_offset("prb_data_blk_lpos", "next"),
    ) else {
        return fail("modern printk text block position layout is absent");
    };
    let (Some(seq_offset), Some(timestamp_offset), Some(text_len_offset)) = (
        member_offset("printk_info", "seq"),
        member_offset("printk_info", "ts_nsec"),
        member_offset("printk_info", "text_len"),
    ) else {
        return fail("modern printk message metadata layout is absent");
    };
    let (facility_offset, level_offset, caller_id_offset) = (
        member_offset("printk_info", "facility"),
        member_offset("printk_info", "level"),
        member_offset("printk_info", "caller_id"),
    );
    if facility_offset.is_none() || level_offset.is_none() {
        return fail("modern printk facility or level metadata is absent from the profile");
    }
    let device_info_layout = profile.isf.as_ref().and_then(parse_device_info_layout);
    let mut records = Vec::new();
    let mut total_data = 0usize;
    let mut walk_complete = true;
    for i in 0..descriptor_count as usize {
        let id = tail_id.wrapping_add(i as u64) & id_mask;
        let index = id as usize & (desc_count - 1);
        let Some(desc_address) = descs_physical.checked_add((index * desc_stride) as u64) else {
            walk_complete = false;
            break;
        };
        let Some(info_address) = infos_physical.checked_add((index * info_stride) as u64) else {
            walk_complete = false;
            break;
        };
        let (Some(desc), Some(info)) = (
            read_bytes(image, desc_address, desc_size),
            read_bytes(image, info_address, info_size),
        ) else {
            walk_complete = false;
            break;
        };
        let Some(state_value) = read_word(&desc, state_offset + atomic_counter, word_size) else {
            walk_complete = false;
            break;
        };
        let descriptor_state = state_value >> (word_size * 8 - 2);
        if state_value & id_mask != id || !matches!(descriptor_state, 1 | 2) {
            continue;
        }
        let (Some(sequence), Some(timestamp), Some(text_length)) = (
            read_u64(&info, seq_offset),
            read_u64(&info, timestamp_offset),
            read_u16(&info, text_len_offset).map(usize::from),
        ) else {
            walk_complete = false;
            break;
        };
        let (Some(begin), Some(next)) = (
            read_u64(&desc, block_offset + begin_offset),
            read_u64(&desc, block_offset + next_offset),
        ) else {
            walk_complete = false;
            break;
        };
        let block_size = next.wrapping_sub(begin) & ulong_mask;
        if block_size < word_size as u64 || block_size > data_size as u64 + word_size as u64 {
            continue;
        }
        let begin_index = begin as usize & data_index_mask;
        let next_index = next as usize & data_index_mask;
        let (block_index, text_index, available) =
            if begin_index as u64 + block_size <= data_size as u64 {
                (
                    begin_index,
                    begin_index + word_size,
                    block_size as usize - word_size,
                )
            } else {
                (0, word_size, next_index.saturating_sub(word_size))
            };
        if available < text_length
            || text_index
                .checked_add(text_length)
                .is_none_or(|end| end > data_size)
        {
            continue;
        }
        total_data = total_data.saturating_add(word_size + text_length);
        if total_data > MAX_LOG_BYTES {
            walk_complete = false;
            break;
        }
        let Some(block_address) = data_physical.checked_add(block_index as u64) else {
            walk_complete = false;
            break;
        };
        let Some(block) = read_bytes(image, block_address, word_size + text_length) else {
            walk_complete = false;
            break;
        };
        let Some(stored_id) = read_word(&block, 0, word_size) else {
            walk_complete = false;
            break;
        };
        if stored_id != id {
            continue;
        }
        let (Some(facility), Some(level)) = (
            read_u8(&info, facility_offset.unwrap_or(0)),
            read_u8(&info, level_offset.unwrap_or(0)),
        ) else {
            continue;
        };
        let caller_id = caller_id_offset.and_then(|offset| read_u32(&info, offset));
        let caller = caller_id.map(format_caller);
        let timestamp = format_timestamp(timestamp);
        let message = String::from_utf8_lossy(&block[word_size..]);
        let facility = format_facility(facility);
        let level = format_level(level);
        for line in message.lines() {
            records.push(LinuxKernelMessage {
                sequence: Some(sequence),
                facility: facility.clone(),
                level: level.clone(),
                timestamp: timestamp.clone(),
                caller: caller.clone(),
                line: line.to_string(),
            });
        }
        if let Some(layout) = device_info_layout
            && let Some((subsystem, device)) = decode_device_info(&info, layout)
        {
            if !subsystem.is_empty() {
                records.push(LinuxKernelMessage {
                    sequence: Some(sequence),
                    facility: facility.clone(),
                    level: level.clone(),
                    timestamp: timestamp.clone(),
                    caller: caller.clone(),
                    line: format!(" SUBSYSTEM={subsystem}"),
                });
            }
            if !device.is_empty() {
                records.push(LinuxKernelMessage {
                    sequence: Some(sequence),
                    facility: facility.clone(),
                    level: level.clone(),
                    timestamp: timestamp.clone(),
                    caller: caller.clone(),
                    line: format!(" DEVICE={device}"),
                });
            }
        }
    }
    records.sort_by_key(|record| record.sequence);
    let text = records
        .iter()
        .map(|record| format!("{}\n", record.line))
        .collect::<String>();
    let status = if walk_complete {
        "complete"
    } else {
        "incomplete"
    };
    let message_line_count = records.len();
    LinuxDmesgResult {
        extractor: "linux_dmesg",
        status,
        kernel_release: Some(release.to_string()),
        profile_source: Some(profile.source.clone()),
        format: Some("modern_printk_ringbuffer"),
        buffer_virtual_address: Some(ring_virtual),
        buffer_physical_address: Some(ring_physical),
        buffer_length: Some(total_data),
        message_count: Some(message_line_count),
        text: Some(text),
        records,
        completed_checks: vec![
            "exact-release profile supplied modern printk ring layouts".into(),
            if slide_from_tables.is_some() {
                "kernel relocation validated through the profile init_mm.pgd and init_task physical mapping".into()
            } else {
                "kernel relocation inferred from the printk ring pointer; page-table relocation evidence was unavailable".into()
            },
            format!(
                "walked {descriptor_count} descriptors and decoded {message_line_count} committed/finalized message lines"
            ),
        ],
        limitations: vec![if walk_complete {
            "Only committed or finalized records in the captured descriptor tail-to-head window are returned; device dictionary lines require matching ISF character-array fields."
        } else {
            "The descriptor walk stopped at unreadable data or the 16 MiB extraction bound; decoded rows are a validated prefix, and device dictionary lines require matching ISF character-array fields."
        }],
    }
}

fn read_bytes(image: &MemoryImage, address: u64, length: usize) -> Option<Vec<u8>> {
    (length <= MAX_LOG_BYTES).then_some(())?;
    image.read_physical_range(address, length).ok()
}

fn read_word(bytes: &[u8], offset: usize, width: usize) -> Option<u64> {
    let raw = bytes.get(offset..offset.checked_add(width)?)?;
    match width {
        4 => Some(u32::from_le_bytes(raw.try_into().ok()?) as u64),
        8 => Some(u64::from_le_bytes(raw.try_into().ok()?)),
        _ => None,
    }
}

fn profile_has_modern_printk_layout(profile: &LinuxProfile) -> bool {
    let has = |name: &str| {
        profile
            .isf
            .as_ref()
            .is_some_and(|isf| isf.pointer(&format!("/user_types/{name}")).is_some())
            || profile.dwarf.lines().any(|line| {
                line.starts_with("<1>")
                    && line.contains("DW_TAG_structure_type")
                    && crate::linux_processes::attribute_text(line, "DW_AT_name") == Some(name)
            })
    };
    has("printk_ringbuffer") && has("prb_desc") && has("printk_info")
}

fn decode_legacy_records(
    bytes: &[u8],
    layout: &LogRecordLayout,
) -> (Vec<LinuxKernelMessage>, bool) {
    let mut position = 0usize;
    let mut output = Vec::new();
    while position + layout.size <= bytes.len() {
        let Some(record_len) = read_u16(bytes, position + layout.len).map(usize::from) else {
            return (output, false);
        };
        if record_len == 0 {
            return (output, true);
        }
        let Some(text_len) = read_u16(bytes, position + layout.text_len).map(usize::from) else {
            return (output, false);
        };
        let dict_len = layout
            .dict_len
            .and_then(|offset| read_u16(bytes, position + offset))
            .map(usize::from)
            .unwrap_or(0);
        if record_len < layout.size
            || record_len > 4096
            || text_len > record_len - layout.size
            || dict_len > record_len.saturating_sub(layout.size + text_len)
        {
            return (output, false);
        }
        let Some(end) = position.checked_add(record_len) else {
            return (output, false);
        };
        let Some(record) = bytes.get(position..end) else {
            return (output, false);
        };
        let Some(timestamp) = read_u64(record, layout.timestamp) else {
            return (output, false);
        };
        let (Some(facility), Some(level)) = (
            read_u8(record, layout.facility),
            read_u8(record, layout.level),
        ) else {
            return (output, false);
        };
        let caller = layout
            .caller_id
            .and_then(|offset| read_u32(record, offset))
            .map(format_caller);
        let message = String::from_utf8_lossy(&record[layout.size..layout.size + text_len]);
        let facility = format_facility(facility);
        let level = format_level(level);
        let timestamp = format_timestamp(timestamp);
        for line in message.lines() {
            output.push(LinuxKernelMessage {
                sequence: None,
                facility: facility.clone(),
                level: level.clone(),
                timestamp: timestamp.clone(),
                caller: caller.clone(),
                line: line.to_string(),
            });
        }
        if dict_len > 0 {
            let dict_start = layout.size + text_len;
            for value in record[dict_start..dict_start + dict_len]
                .split(|byte| *byte == 0)
                .filter(|value| !value.is_empty())
            {
                output.push(LinuxKernelMessage {
                    sequence: None,
                    facility: facility.clone(),
                    level: level.clone(),
                    timestamp: timestamp.clone(),
                    caller: caller.clone(),
                    line: format!(" {}", String::from_utf8_lossy(value)),
                });
            }
        }
        position = end;
    }
    (output, position == bytes.len())
}

fn decode_legacy_record_ring(
    bytes: &[u8],
    layout: &LogRecordLayout,
    first: usize,
    next: usize,
) -> (Vec<LinuxKernelMessage>, bool) {
    if first >= bytes.len() || next >= bytes.len() {
        return (Vec::new(), false);
    }
    if first < next {
        return decode_legacy_records(&bytes[first..next], layout);
    }
    let (mut records, first_complete) = decode_legacy_records(&bytes[first..], layout);
    let (mut wrapped_records, wrapped_complete) = decode_legacy_records(&bytes[..next], layout);
    records.append(&mut wrapped_records);
    (records, first_complete && wrapped_complete)
}

fn decode_legacy_char_buffer(buffer: &str) -> Vec<LinuxKernelMessage> {
    let mut records = Vec::new();
    for entry in buffer.lines() {
        let Some(rest) = entry.strip_prefix('<') else {
            continue;
        };
        let Some((priority, after_priority)) = rest.split_once('>') else {
            continue;
        };
        let Ok(priority) = priority.parse::<u8>() else {
            continue;
        };
        let Some(timestamp_start) = after_priority.find('[') else {
            continue;
        };
        let Some(timestamp_end_rel) = after_priority[timestamp_start + 1..].find(']') else {
            continue;
        };
        let timestamp_end = timestamp_start + 1 + timestamp_end_rel;
        let timestamp = after_priority[timestamp_start + 1..timestamp_end]
            .trim()
            .to_string();
        let line = after_priority[timestamp_end + 1..]
            .strip_prefix(' ')
            .unwrap_or(&after_priority[timestamp_end + 1..])
            .to_string();
        records.push(LinuxKernelMessage {
            sequence: None,
            facility: format_facility(priority >> 3),
            level: format_level(priority & 7),
            timestamp,
            caller: None,
            line,
        });
    }
    records
}

fn format_timestamp(nanoseconds: u64) -> String {
    format!(
        "{}.{:06}",
        nanoseconds / 1_000_000_000,
        (nanoseconds % 1_000_000_000) / 1000
    )
}

fn format_caller(caller_id: u32) -> String {
    let caller_type = if caller_id & 0x8000_0000 != 0 {
        "CPU"
    } else {
        "Task"
    };
    format!("{caller_type}({})", caller_id & 0x7fff_ffff)
}

fn format_level(level: u8) -> String {
    [
        "emerg", "alert", "crit", "err", "warn", "notice", "info", "debug",
    ]
    .get(level as usize)
    .map_or_else(|| level.to_string(), |text| (*text).to_string())
}

fn format_facility(facility: u8) -> String {
    [
        "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron",
        "authpriv", "ftp",
    ]
    .get(facility as usize)
    .map_or_else(|| facility.to_string(), |text| (*text).to_string())
}

fn read_u8(bytes: &[u8], offset: usize) -> Option<u8> {
    bytes.get(offset).copied()
}

#[derive(Clone, Copy)]
struct DeviceInfoLayout {
    subsystem_offset: usize,
    subsystem_length: usize,
    device_offset: usize,
    device_length: usize,
}

fn parse_device_info_layout(isf: &serde_json::Value) -> Option<DeviceInfoLayout> {
    let dev_info = isf.pointer("/user_types/printk_info/fields/dev_info")?;
    let dev_info_offset = json_usize(dev_info.get("offset")?)?;
    let dev_info_type = dev_info.get("type")?;
    if dev_info_type.get("kind")?.as_str()? != "struct" {
        return None;
    }
    let dev_info_name = dev_info_type.get("name")?.as_str()?;
    let (subsystem_offset, subsystem_length) =
        isf_char_array_field_layout(isf, dev_info_name, "subsystem")?;
    let (device_offset, device_length) = isf_char_array_field_layout(isf, dev_info_name, "device")?;
    Some(DeviceInfoLayout {
        subsystem_offset: dev_info_offset.checked_add(subsystem_offset)?,
        subsystem_length,
        device_offset: dev_info_offset.checked_add(device_offset)?,
        device_length,
    })
}

fn isf_char_array_field_layout(
    isf: &serde_json::Value,
    structure: &str,
    field: &str,
) -> Option<(usize, usize)> {
    let field = isf.pointer(&format!("/user_types/{structure}/fields/{field}"))?;
    let offset = json_usize(field.get("offset")?)?;
    let field_type = field.get("type")?;
    if field_type.get("kind")?.as_str()? != "array" {
        return None;
    }
    let length = json_usize(field_type.get("count")?)?;
    let subtype = field_type.get("subtype")?;
    if subtype.get("kind")?.as_str()? != "base" {
        return None;
    }
    let base_type = subtype.get("name")?.as_str()?;
    let width = isf
        .pointer(&format!("/base_types/{base_type}/size"))?
        .as_u64()?;
    if width != 1 || !(1..=256).contains(&length) {
        return None;
    }
    Some((offset, length))
}

fn decode_device_info(info: &[u8], layout: DeviceInfoLayout) -> Option<(String, String)> {
    let decode = |offset: usize, length: usize| {
        let bytes = info.get(offset..offset.checked_add(length)?)?;
        Some(
            String::from_utf8_lossy(bytes.split(|byte| *byte == 0).next().unwrap_or_default())
                .trim_end()
                .to_string(),
        )
    };
    Some((
        decode(layout.subsystem_offset, layout.subsystem_length)?,
        decode(layout.device_offset, layout.device_length)?,
    ))
}

fn json_usize(value: &serde_json::Value) -> Option<usize> {
    usize::try_from(value.as_u64()?).ok()
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?,
    ))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn incomplete(
    profile: &LinuxProfile,
    release: &str,
    reason: &'static str,
    buffer_virtual_address: Option<u64>,
) -> LinuxDmesgResult {
    LinuxDmesgResult {
        extractor: "linux_dmesg",
        status: "incomplete",
        kernel_release: Some(release.to_string()),
        profile_source: Some(profile.source.clone()),
        format: None,
        buffer_virtual_address,
        buffer_physical_address: None,
        buffer_length: None,
        message_count: None,
        text: None,
        records: Vec::new(),
        completed_checks: vec![format!(
            "exact-release profile selected: {}",
            profile.source
        )],
        limitations: vec![reason],
    }
}

fn blocked(
    kernel_release: Option<String>,
    profile_source: Option<String>,
    reason: &'static str,
) -> LinuxDmesgResult {
    LinuxDmesgResult {
        extractor: "linux_dmesg",
        status: "blocked",
        kernel_release,
        profile_source,
        format: None,
        buffer_virtual_address: None,
        buffer_physical_address: None,
        buffer_length: None,
        message_count: None,
        text: None,
        records: Vec::new(),
        completed_checks: Vec::new(),
        limitations: vec![reason],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_multiple_legacy_log_records() {
        let layout = LogRecordLayout {
            size: 16,
            len: 0,
            text_len: 2,
            dict_len: None,
            timestamp: 8,
            facility: 4,
            level: 5,
            caller_id: None,
        };
        let mut bytes = Vec::new();
        for (timestamp, text) in [
            (1_500_000_000u64, b"one".as_slice()),
            (2_500_000_000, b"two"),
        ] {
            bytes.extend_from_slice(&((16 + text.len()) as u16).to_le_bytes());
            bytes.extend_from_slice(&(text.len() as u16).to_le_bytes());
            bytes.extend_from_slice(&[0, 0, 0, 0]);
            bytes.extend_from_slice(&timestamp.to_le_bytes());
            bytes.extend_from_slice(text);
        }
        let (records, complete) = decode_legacy_records(&bytes, &layout);
        assert_eq!(records.len(), 2);
        assert!(complete);
        assert_eq!(records[0].timestamp, "1.500000");
        assert_eq!(records[0].line, "one");
        assert_eq!(records[1].timestamp, "2.500000");
        assert_eq!(records[1].line, "two");
    }

    #[test]
    fn rejects_malformed_legacy_record() {
        let layout = LogRecordLayout {
            size: 16,
            len: 0,
            text_len: 2,
            dict_len: None,
            timestamp: 8,
            facility: 4,
            level: 5,
            caller_id: None,
        };
        let mut bytes = vec![0; 16];
        bytes[0..2].copy_from_slice(&u16::MAX.to_le_bytes());
        assert!(!decode_legacy_records(&bytes, &layout).1);
    }
}
