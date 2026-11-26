use anyhow::Result;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::linux_dmesg::resolve_kernel_symbol_runtime;
use crate::linux_network::{
    dwarf_member_offset, dwarf_structure_size, isf_member_offset, isf_structure_size,
};
use crate::linux_process_memory::infer_direct_map_base;
use crate::linux_processes::{
    LinuxProcessResult, LinuxProfile, LinuxTask, dwarf_type_size, isf_pointer_width,
    linux_symbol_address, scan_linux_processes, visit_linux_profiles_with,
};
use crate::x86_paging::{
    read_virtual_range_x86_64, read_virtual_range_x86_64_la57, read_virtual_range_x86_auto,
};

const MAX_RESOURCES: usize = 100_000;
const MAX_RESOURCE_DEPTH: usize = 256;
const MAX_RESOURCE_NAME: usize = 128;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxIoResource {
    pub kernel_virtual_address: u64,
    pub name: Option<String>,
    pub start: u64,
    pub end: u64,
    pub depth: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxIoMemResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub profile_symbol_address: Option<u64>,
    pub runtime_symbol_address: Option<u64>,
    pub resources: Vec<LinuxIoResource>,
    pub resource_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ResourceLayout {
    pointer_width: usize,
    size: usize,
    name: usize,
    start: usize,
    start_width: usize,
    end: usize,
    end_width: usize,
    child: usize,
    sibling: usize,
    task_size: Option<usize>,
    mm_size: Option<usize>,
    mm_pgd: Option<usize>,
}

#[derive(Clone, Copy)]
struct ResourceFields {
    name: u64,
    start: u64,
    end: u64,
    child: u64,
    sibling: u64,
}

/// Recover the Linux kernel resource tree, corresponding to `/proc/iomem`.
pub fn scan_linux_iomem(image: &MemoryImage, max_results: usize) -> Result<LinuxIoMemResult> {
    let process_scan = scan_linux_processes(image, 100_000)?;
    scan_linux_iomem_with_tasks(image, &process_scan, max_results)
}

/// Reuse a Linux process/profile scan when the caller already has one.
pub fn scan_linux_iomem_with_tasks(
    image: &MemoryImage,
    process_scan: &LinuxProcessResult,
    max_results: usize,
) -> Result<LinuxIoMemResult> {
    let max_results = max_results.clamp(1, MAX_RESOURCES);
    let Some(release) = process_scan.kernel_release.clone() else {
        return Ok(empty_result(
            process_scan.status,
            None,
            process_scan.profile_source.clone(),
            max_results,
            process_scan
                .limitations
                .iter()
                .map(|item| (*item).to_string())
                .collect(),
        ));
    };
    let banner_scan = crate::linux_banner::extract_linux_banners(image, 100)?;
    let Some(banner) = banner_scan.banners.first().map(|item| item.banner.as_str()) else {
        return Ok(empty_result(
            "blocked",
            Some(release),
            process_scan.profile_source.clone(),
            max_results,
            vec!["Linux kernel banner was not available for exact profile selection".into()],
        ));
    };
    let direct_map = infer_direct_map_base(&process_scan.tasks);
    let mut selected = None;
    visit_linux_profiles_with(&release, banner, parse_layout, |profile, layout| {
        let result = extract_resources(
            image,
            &process_scan.tasks,
            direct_map,
            &profile,
            &layout,
            &release,
            max_results,
            process_scan.status,
            &process_scan.limitations,
        );
        let retry = result.status == "unsupported";
        selected = Some(result);
        Ok(!retry)
    })?;
    Ok(selected.unwrap_or_else(|| {
        empty_result(
            "blocked",
            Some(release),
            process_scan.profile_source.clone(),
            max_results,
            vec![
                "no exact-release profile contains the iomem_resource symbol and resource layout"
                    .into(),
            ],
        )
    }))
}

fn parse_layout(profile: &LinuxProfile) -> Option<ResourceLayout> {
    let pointer_width = profile
        .isf
        .as_ref()
        .and_then(isf_pointer_width)
        .or_else(|| {
            let task = crate::linux_processes::parse_task_layout_from_profile(profile)?;
            Some(task.pointer_width)
        })?;
    if !matches!(pointer_width, 4 | 8) || linux_symbol_address(profile, "iomem_resource").is_none()
    {
        return None;
    }
    let member_offset = |member: &str| {
        profile
            .isf
            .as_ref()
            .and_then(|isf| isf_member_offset(isf, "resource", member))
            .or_else(|| dwarf_member_offset(&profile.dwarf, "resource", member))
    };
    let member_width = |member: &str| {
        let isf_width = profile.isf.as_ref().and_then(|isf| {
            let type_name = isf
                .get("user_types")?
                .get("resource")?
                .get("fields")?
                .get(member)?
                .get("type")?
                .get("name")?
                .as_str()?;
            isf.pointer(&format!("/base_types/{type_name}/size"))
                .and_then(serde_json::Value::as_u64)
                .or_else(|| {
                    isf.pointer(&format!("/user_types/{type_name}/size"))
                        .and_then(serde_json::Value::as_u64)
                })
                .and_then(|size| usize::try_from(size).ok())
        });
        let lines = profile.dwarf.lines().collect::<Vec<_>>();
        let dwarf_width =
            crate::linux_process_memory::dwarf_member_type(&profile.dwarf, "resource", member)
                .and_then(|member_type| dwarf_type_size(&lines, member_type, 0));
        isf_width.or(dwarf_width).or(Some(pointer_width))
    };
    let size = profile
        .isf
        .as_ref()
        .and_then(|isf| isf_structure_size(isf, "resource"))
        .or_else(|| dwarf_structure_size(&profile.dwarf, "resource"))?;
    let layout = ResourceLayout {
        pointer_width,
        size,
        name: member_offset("name")?,
        start: member_offset("start")?,
        start_width: member_width("start")?,
        end: member_offset("end")?,
        end_width: member_width("end")?,
        child: member_offset("child")?,
        sibling: member_offset("sibling")?,
        task_size: profile
            .isf
            .as_ref()
            .and_then(|isf| crate::linux_process_memory::isf_structure_size(isf, "task_struct"))
            .or_else(|| dwarf_structure_size(&profile.dwarf, "task_struct")),
        mm_size: profile
            .isf
            .as_ref()
            .and_then(|isf| crate::linux_process_memory::isf_structure_size(isf, "mm_struct"))
            .or_else(|| dwarf_structure_size(&profile.dwarf, "mm_struct")),
        mm_pgd: profile
            .isf
            .as_ref()
            .and_then(|isf| isf_member_offset(isf, "mm_struct", "pgd"))
            .or_else(|| dwarf_member_offset(&profile.dwarf, "mm_struct", "pgd")),
    };
    let fields_fit = [
        (layout.name, pointer_width),
        (layout.start, layout.start_width),
        (layout.end, layout.end_width),
        (layout.child, pointer_width),
        (layout.sibling, pointer_width),
    ]
    .into_iter()
    .all(|(offset, width)| offset.checked_add(width).is_some_and(|end| end <= size));
    (fields_fit
        && matches!(layout.start_width, 4 | 8)
        && matches!(layout.end_width, 4 | 8)
        && size <= 4096)
        .then_some(layout)
}

#[allow(clippy::too_many_arguments)]
fn extract_resources(
    image: &MemoryImage,
    tasks: &[LinuxTask],
    direct_map: Option<u64>,
    profile: &LinuxProfile,
    layout: &ResourceLayout,
    release: &str,
    max_results: usize,
    source_status: &'static str,
    source_limitations: &[&'static str],
) -> LinuxIoMemResult {
    let symbol = linux_symbol_address(profile, "iomem_resource");
    let resolved = symbol.and_then(|_| {
        if layout.pointer_width == 4 {
            resolve_iomem_x86(image, profile, tasks, direct_map, layout)
        } else {
            resolve_kernel_symbol_runtime(image, profile, tasks, direct_map, "iomem_resource")
        }
    });
    let Some((root, symbol_runtime)) = resolved else {
        return result(
            "incomplete",
            Some(release.to_string()),
            Some(profile.source.clone()),
            symbol,
            None,
            Vec::new(),
            max_results,
            false,
            vec![
                "could not resolve iomem_resource through the captured kernel page tables and KASLR slide".into(),
            ],
            Vec::new(),
        );
    };
    let read_virtual = |address: u64, length: usize| {
        read_kernel_virtual(
            image,
            root,
            direct_map,
            layout.pointer_width,
            address,
            length,
        )
    };
    let mut resources = Vec::new();
    let mut limitations = source_limitations
        .iter()
        .map(|item| (*item).to_string())
        .collect::<Vec<_>>();
    if source_status != "complete" {
        limitations.push(format!(
            "supporting Linux process/profile discovery reported status={source_status}"
        ));
    }
    let mut seen = std::collections::HashSet::new();
    let mut pending = vec![(symbol_runtime, 0usize)];
    let mut truncated = false;
    let mut visited_nodes = 0usize;
    while let Some((address, depth)) = pending.pop() {
        if address == 0 {
            continue;
        }
        if !seen.insert(address) {
            limitations.push(format!(
                "resource tree repeats kernel address 0x{address:x}; the remaining traversal was stopped"
            ));
            break;
        }
        visited_nodes += 1;
        if visited_nodes > MAX_RESOURCES {
            limitations.push("resource tree exceeded the 100,000 node safety bound".into());
            truncated = true;
            break;
        }
        if depth > MAX_RESOURCE_DEPTH {
            limitations.push(format!(
                "resource tree exceeded the depth bound at 0x{address:x}"
            ));
            continue;
        }
        let Some(bytes) = read_virtual(address, layout.size) else {
            limitations.push(format!("resource structure at 0x{address:x} is unreadable"));
            break;
        };
        let Some(fields) = parse_resource_fields(&bytes, layout) else {
            limitations.push(format!(
                "resource fields at 0x{address:x} are outside the validated layout"
            ));
            break;
        };
        let name = if fields.name == 0 {
            None
        } else {
            read_c_string(&read_virtual, fields.name)
        };
        if fields.name != 0 && name.is_none() {
            limitations.push(format!(
                "resource name pointer 0x{:x} at 0x{address:x} is unreadable",
                fields.name
            ));
        }
        if resources.len() == max_results {
            truncated = true;
            break;
        }
        resources.push(LinuxIoResource {
            kernel_virtual_address: address,
            name,
            start: fields.start,
            end: fields.end,
            depth,
        });
        if fields.sibling != 0 {
            pending.push((fields.sibling, depth));
        }
        if fields.child != 0 {
            pending.push((fields.child, depth.saturating_add(1)));
        }
    }
    if truncated {
        limitations.push(format!(
            "result or traversal bound stopped the resource tree at {max_results} output rows"
        ));
    }
    let status = if limitations.is_empty() && !truncated {
        "complete"
    } else {
        "incomplete"
    };
    result(
        status,
        Some(release.to_string()),
        Some(profile.source.clone()),
        symbol,
        Some(symbol_runtime),
        resources,
        max_results,
        truncated,
        limitations,
        vec![
            "matched the exact Linux release profile".into(),
            "resolved iomem_resource through the captured kernel page tables and KASLR slide".into(),
            "walked profile-described resource child and sibling pointers with cycle and depth bounds".into(),
        ],
    )
}

fn parse_resource_fields(bytes: &[u8], layout: &ResourceLayout) -> Option<ResourceFields> {
    let pointer = |offset| read_uint(bytes, offset, layout.pointer_width);
    Some(ResourceFields {
        name: pointer(layout.name)?,
        start: read_uint(bytes, layout.start, layout.start_width)?,
        end: read_uint(bytes, layout.end, layout.end_width)?,
        child: pointer(layout.child)?,
        sibling: pointer(layout.sibling)?,
    })
}

fn resolve_iomem_x86(
    image: &MemoryImage,
    profile: &LinuxProfile,
    tasks: &[LinuxTask],
    direct_map: Option<u64>,
    layout: &ResourceLayout,
) -> Option<(u64, u64)> {
    let direct_map = direct_map?;
    let init_symbol = linux_symbol_address(profile, "init_task")?;
    let init_task = tasks
        .iter()
        .find(|task| task.pid == 0 && task.tgid == 0 && task.comm == "swapper/0")?;
    let init_task_virtual = init_task.kernel_virtual_address?;
    let init_task_physical = init_task.physical_address?;
    let relocated = |symbol: u64| {
        if symbol >= init_symbol {
            init_task_virtual.checked_add(symbol - init_symbol)
        } else {
            init_task_virtual.checked_sub(init_symbol - symbol)
        }
    };
    let init_mm = relocated(linux_symbol_address(profile, "init_mm")?)?;
    let init_mm_physical = init_mm.checked_sub(direct_map)?;
    let mm_size = layout
        .mm_size
        .filter(|size| (1..=1024 * 1024).contains(size))?;
    let pgd_offset = layout.mm_pgd?;
    let pgd_end = pgd_offset.checked_add(layout.pointer_width)?;
    if pgd_end > mm_size {
        return None;
    }
    let mm = image.read_physical_range(init_mm_physical, mm_size).ok()?;
    let pgd_virtual = read_uint(&mm, pgd_offset, layout.pointer_width)?;
    let pgd_physical = pgd_virtual.checked_sub(direct_map).unwrap_or(pgd_virtual);
    let task_size = layout
        .task_size
        .filter(|size| (64..=1024 * 1024).contains(size))?;
    let expected = image
        .read_page_frame_range(init_task_physical, task_size.min(256))
        .ok()?;
    let init_runtime = relocated(init_symbol)?;
    let root = [pgd_physical, pgd_physical & !0x1f, pgd_physical & !0xfff]
        .into_iter()
        .filter(|root| *root != 0)
        .find(|root| {
            read_virtual_range_x86_auto(image, *root, init_runtime, expected.len())
                .is_ok_and(|bytes| bytes == expected)
        })?;
    let resource_runtime = relocated(linux_symbol_address(profile, "iomem_resource")?)?;
    read_virtual_range_x86_auto(image, root, resource_runtime, layout.size).ok()?;
    Some((root, resource_runtime))
}

fn read_uint(bytes: &[u8], offset: usize, width: usize) -> Option<u64> {
    let value = bytes.get(offset..offset.checked_add(width)?)?;
    match width {
        4 => Some(u32::from_le_bytes(value.try_into().ok()?) as u64),
        8 => Some(u64::from_le_bytes(value.try_into().ok()?)),
        _ => None,
    }
}

fn read_kernel_virtual(
    image: &MemoryImage,
    root: u64,
    direct_map: Option<u64>,
    pointer_width: usize,
    address: u64,
    length: usize,
) -> Option<Vec<u8>> {
    if pointer_width == 4 {
        read_virtual_range_x86_auto(image, root, address, length).ok()
    } else if direct_map
        .is_some_and(|base| (0xff00_0000_0000_0000..0xff80_0000_0000_0000).contains(&base))
    {
        read_virtual_range_x86_64_la57(image, root, address, length).ok()
    } else {
        read_virtual_range_x86_64(image, root, address, length).ok()
    }
}

fn read_c_string(
    read_virtual: &impl Fn(u64, usize) -> Option<Vec<u8>>,
    address: u64,
) -> Option<String> {
    let bytes = read_virtual(address, MAX_RESOURCE_NAME)?;
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    Some(String::from_utf8_lossy(&bytes[..end]).into_owned())
}

#[allow(clippy::too_many_arguments)]
fn result(
    status: &'static str,
    kernel_release: Option<String>,
    profile_source: Option<String>,
    profile_symbol_address: Option<u64>,
    runtime_symbol_address: Option<u64>,
    resources: Vec<LinuxIoResource>,
    result_limit: usize,
    truncated: bool,
    limitations: Vec<String>,
    completed_checks: Vec<String>,
) -> LinuxIoMemResult {
    LinuxIoMemResult {
        extractor: "linux_iomem",
        status,
        kernel_release,
        profile_source,
        resource_count: resources.len(),
        resources,
        result_limit,
        truncated,
        profile_symbol_address,
        runtime_symbol_address,
        completed_checks,
        limitations,
    }
}

fn empty_result(
    status: &'static str,
    kernel_release: Option<String>,
    profile_source: Option<String>,
    max_results: usize,
    limitations: Vec<String>,
) -> LinuxIoMemResult {
    result(
        status,
        kernel_release,
        profile_source,
        None,
        None,
        Vec::new(),
        max_results,
        false,
        limitations,
        Vec::new(),
    )
}
