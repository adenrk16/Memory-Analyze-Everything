use anyhow::Result;
use serde::Serialize;
use std::collections::{HashMap, HashSet};

use crate::image::MemoryImage;
use crate::linux_banner::extract_linux_banners;
use crate::linux_dmesg::resolve_kernel_symbol_runtime_x86_at_anchor;
use crate::linux_processes::{
    LinuxProfile, attribute_text, attribute_usize, die_identifier, dwarf_type_size,
    is_kernel_pointer, isf_pointer_width, linux_symbol_address, linux_symbol_runtime_matches,
    parse_task_candidate, parse_task_layout_from_profile, type_reference,
    visit_linux_profiles_with,
};
use crate::x86_paging::read_virtual_range_x86_64;

const MAX_MODULES: usize = 100_000;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct LinuxModule {
    pub file_offset: u64,
    pub physical_address: Option<u64>,
    pub kernel_virtual_address: Option<u64>,
    pub self_reference_valid: Option<bool>,
    pub name: String,
    pub state: u32,
    pub core_base: Option<u64>,
    pub core_size: Option<u64>,
    pub init_base: Option<u64>,
    pub init_size: Option<u64>,
    pub code_size: Option<u64>,
    pub reference_count: Option<i32>,
    pub taints: Option<u64>,
    pub taint_string: Option<String>,
    pub taint_labels: Option<Vec<String>>,
    pub validation: &'static str,
    pub list_links: [u64; 2],
    pub active_list_member: Option<bool>,
    pub section_status: &'static str,
    pub section_diagnostic: Option<String>,
    pub sections: Vec<LinuxModuleSection>,
    pub section_attributes: Option<u64>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct LinuxModuleSection {
    pub name: String,
    pub virtual_address: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxModuleResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub modules: Vec<LinuxModule>,
    pub active_list_status: &'static str,
    pub active_list_count: Option<usize>,
    pub active_list_diagnostic: Option<String>,
    pub module_address_min: Option<u64>,
    pub module_address_max: Option<u64>,
    pub module_address_alignment: Option<usize>,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
    #[serde(skip)]
    pub(crate) pointer_width: Option<usize>,
    #[serde(skip)]
    pub(crate) kernel_page_table_root: Option<u64>,
    #[serde(skip)]
    pub(crate) direct_map_base: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ModuleLayout {
    size: usize,
    alignment: usize,
    pointer_width: usize,
    size_width: usize,
    state: usize,
    list: usize,
    name: usize,
    name_len: usize,
    reference_count: Option<usize>,
    taints: Option<(usize, usize)>,
    memory_segments: Vec<(usize, usize)>,
    module_memory_types: Option<ModuleMemoryTypes>,
    self_pointer: Option<usize>,
    section_attributes: Option<usize>,
    section_layout: Option<ModuleSectionLayout>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ModuleMemoryTypes {
    core_text: usize,
    core_segments: Vec<usize>,
    init_text: usize,
    init_segments: Vec<usize>,
}

struct ModuleMemoryGroup {
    text_base: Option<u64>,
    text_size: Option<u64>,
    total_size: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ModuleSectionLayout {
    header_size: usize,
    section_count: usize,
    attributes: usize,
    entry_size: usize,
    name_pointer: usize,
    address: usize,
    name_limit: usize,
}

#[derive(Clone, Copy)]
struct TaintFlagTableLayout {
    address: u64,
    count: usize,
    entry_size: usize,
    c_true: usize,
    c_false: usize,
    module: usize,
}

#[derive(Clone, Copy)]
struct LinuxTaintFlag {
    c_true: u8,
    c_false: u8,
    module: bool,
}

/// Find Linux kernel module structures using the matched kernel's DWARF layout.
/// Cross-check candidates against the profile's global modules list when its
/// address can be mapped and every active node is present in the scan.
pub fn scan_linux_modules(image: &MemoryImage, max_results: usize) -> Result<LinuxModuleResult> {
    let max_results = max_results.clamp(1, MAX_MODULES);
    let banner_result = extract_linux_banners(image, 100)?;
    let Some(banner) = banner_result.banners.first() else {
        return Ok(result_without_scan(
            "blocked",
            None,
            None,
            max_results,
            vec!["Linux kernel version banner was not recovered".to_string()],
        ));
    };
    let release = banner
        .banner
        .split_whitespace()
        .nth(2)
        .unwrap_or_default()
        .to_string();
    if release.is_empty() {
        return Ok(result_without_scan(
            "blocked",
            None,
            None,
            max_results,
            vec!["Linux banner did not include a parseable kernel release".to_string()],
        ));
    }
    let mut attempts = 0usize;
    let mut last_result = None;
    let mut attempt_history = Vec::new();
    visit_linux_profiles_with(
        &release,
        &banner.banner,
        parse_module_layout,
        |profile, layout| {
            attempts += 1;
            let acquired_isf = profile.isf.is_some();
            let mut modules = Vec::new();
            let task_context = parse_task_layout_from_profile(&profile).and_then(|task_layout| {
                linux_symbol_address(&profile, "init_task")
                    .map(|init_task_symbol| (task_layout, init_task_symbol))
            });
            let mut init_task_anchors = Vec::new();
            let mut scan_truncated = false;
            image.scan_image_chunks_while(
                layout.size.max(
                    task_context
                        .as_ref()
                        .map_or(0, |(task_layout, _)| task_layout.size),
                ),
                |physical_start, file_start, owned_len, bytes| {
                    let alignment_base = physical_start.unwrap_or(file_start);
                    let mut relative = (layout.alignment as u64
                        - alignment_base % layout.alignment as u64)
                        % layout.alignment as u64;
                    while relative < owned_len as u64 {
                        let local = relative as usize;
                        if let Some(module) = parse_module_candidate(
                            bytes,
                            local,
                            file_start + relative,
                            physical_start.map(|start| start + relative),
                            &layout,
                        ) {
                            if modules.len() == MAX_MODULES {
                                scan_truncated = true;
                                return Ok(false);
                            }
                            modules.push(module);
                        }
                        relative += layout.alignment as u64;
                    }
                    if let Some((task_layout, init_task_symbol)) = &task_context {
                        for comm_offset in memchr::memmem::find_iter(bytes, b"swapper/0\0") {
                            let Some(task_offset) = comm_offset.checked_sub(task_layout.comm)
                            else {
                                continue;
                            };
                            if task_offset >= owned_len
                                || task_offset
                                    .checked_add(task_layout.size)
                                    .is_none_or(|end| end > bytes.len())
                            {
                                continue;
                            }
                            let task_alignment_base = physical_start.unwrap_or(file_start);
                            if task_alignment_base
                                .checked_add(task_offset as u64)
                                .is_none_or(|address| address % task_layout.alignment as u64 != 0)
                            {
                                continue;
                            }
                            let task_file_offset = file_start + task_offset as u64;
                            let task_physical = physical_start
                                .and_then(|start| start.checked_add(task_offset as u64));
                            let Some(task) = parse_task_candidate(
                                bytes,
                                task_offset,
                                task_file_offset,
                                task_physical,
                                task_layout,
                            ) else {
                                continue;
                            };
                            let init_anchor_matches = if task_layout.pointer_width == 8 {
                                linux_symbol_runtime_matches(
                                    *init_task_symbol,
                                    task.real_parent_pointer,
                                )
                            } else {
                                task.real_parent_pointer >= 0x8000_0000
                                    && task.real_parent_pointer <= u32::MAX as u64
                            };
                            if task.pid == 0
                                && task.tgid == 0
                                && task.comm == "swapper/0"
                                && init_anchor_matches
                                && let Some(physical) = task.physical_address
                            {
                                init_task_anchors.push((task.real_parent_pointer, physical));
                            }
                        }
                    }
                    Ok(true)
                },
            )?;
            modules.sort_unstable_by_key(|module| (module.name.clone(), module.file_offset));
            modules.dedup_by(|left, right| {
                left.file_offset == right.file_offset
                    && left.name == right.name
                    && left.state == right.state
            });
            let mut active_list = validate_active_module_list(
                image,
                &profile,
                &layout,
                &mut modules,
                scan_truncated,
                &init_task_anchors,
            );
            if layout.pointer_width == 4 && active_list.kernel_page_table_root.is_none() {
                if let Some(direct_map_base) = active_list.direct_map_base {
                    active_list.kernel_page_table_root =
                        init_task_anchors
                            .iter()
                            .find_map(|(virtual_address, physical_address)| {
                                resolve_kernel_symbol_runtime_x86_at_anchor(
                                    image,
                                    &profile,
                                    *virtual_address,
                                    *physical_address,
                                    Some(direct_map_base),
                                    "init_task",
                                )
                                .map(|(root, _)| root)
                            });
                }
            }
            validate_module_self_references(image, &mut modules, &layout, &active_list);
            complete_active_module_list_validation(&modules, &mut active_list);
            for module in &mut modules {
                read_module_sections(image, module, layout.pointer_width, &layout, &active_list);
            }
            if let Some(flags) = read_taint_flag_table(
                image,
                &profile,
                layout.pointer_width,
                &init_task_anchors,
                &active_list,
            ) {
                for module in &mut modules {
                    if let Some(mask) = module.taints {
                        let (taint_string, taint_labels) = decode_module_taints(mask, &flags);
                        module.taint_string = Some(taint_string);
                        module.taint_labels = Some(taint_labels);
                    }
                }
            }
            modules.sort_unstable_by_key(|module| {
                (
                    module.active_list_member != Some(true),
                    module.name.clone(),
                    module.file_offset,
                )
            });
            let output_truncated = modules.len() > max_results;
            if output_truncated {
                modules.truncate(max_results);
            }
            let truncated = scan_truncated || output_truncated;
            let found = truncated || !modules.is_empty();
            attempt_history.push(format!(
                "module profile scan source={} candidates={} truncated={}",
                profile.source,
                modules.len(),
                truncated
            ));
            let status = if truncated
                || modules.is_empty()
                || modules
                    .iter()
                    .any(|module| module.validation != "structure_validated")
                || modules.iter().any(|module| {
                    matches!(
                        module.section_status,
                        "unsupported_layout" | "unavailable_translation" | "incomplete"
                    )
                }) {
                "incomplete"
            } else {
                "found"
            };
            let module_address_bounds = read_module_address_bounds(
                image,
                &profile,
                &layout,
                &active_list,
                &init_task_anchors,
            );
            last_result = Some(LinuxModuleResult {
                extractor: "linux_modules",
                status,
                kernel_release: Some(release.clone()),
                profile_source: Some(profile.source),
                modules,
                active_list_status: active_list.status,
                active_list_count: active_list.count,
                active_list_diagnostic: Some(active_list.diagnostic.clone()),
                module_address_min: module_address_bounds.map(|bounds| bounds.0),
                module_address_max: module_address_bounds.map(|bounds| bounds.1),
                module_address_alignment: module_address_bounds
                    .map(|_| layout.pointer_width),
                result_limit: max_results,
                truncated,
                completed_checks: vec![
                    "Linux kernel banner detection".to_string(),
                    if acquired_isf {
                        "extractor-compatible exact-banner Linux ISF loaded from the MAE symbol cache or trusted profile source".to_string()
                    } else {
                        "extractor-compatible exact-release local profile selected".to_string()
                    },
                    "complete aligned module structure scan with profile-derived offsets"
                        .to_string(),
                    "module name, state, and kernel list-pointer validation".to_string(),
                    "profile-described module section attributes checked using validated address translation where available".to_string(),
                    format!(
                        "active module list status={} count={}: {}",
                        active_list.status,
                        active_list
                            .count
                            .map_or_else(|| "unknown".to_string(), |count| count.to_string()),
                        active_list.diagnostic
                    ),
                ],
                limitations: vec![
                    "Candidates come from a structure scan; active-list membership is available only when the exact profile exposes the list and its links can be cross-checked.",
                    "The scan does not distinguish stale freed module structures from live hidden modules in every case.",
                    "Candidates with missing core-memory evidence, unavailable reference counts, or out-of-range counts are returned with partial validation.",
                    "Profile-described section names and virtual addresses are returned when the module section-attribute layout and validated direct-map translation are available; absent or unreadable attributes remain unavailable or incomplete.",
                ],
                pointer_width: Some(layout.pointer_width),
                kernel_page_table_root: active_list.kernel_page_table_root,
                direct_map_base: active_list.direct_map_base,
            });
            Ok(found)
        },
    )?;

    if let Some(mut result) = last_result {
        if attempts > 1 {
            result.completed_checks.push(format!(
                "retried {attempts} extractor-compatible profile layouts after earlier scans found no module candidates"
            ));
        }
        result.completed_checks.extend(attempt_history);
        if result.modules.is_empty() && !result.truncated {
            result.completed_checks.push(format!(
                "no module candidates recovered after {attempts} compatible profile layout scans; absence is not established"
            ));
        }
        return Ok(result);
    }
    Ok(result_without_scan(
        "blocked",
        Some(release),
        None,
        max_results,
        vec!["no exact-release local profile or exact-banner ISF provided the required module fields".to_string()],
    ))
}

/// Produce the Volatility `linux.lsmod` view when the exact-profile active
/// module list can be validated. Retain scan candidates if list validation is
/// unavailable so callers still receive the extractor's best available data.
pub fn scan_linux_lsmod(image: &MemoryImage, max_results: usize) -> Result<LinuxModuleResult> {
    let mut result = scan_linux_modules(image, max_results)?;
    if result.active_list_count.is_none() {
        result.completed_checks.push(
            "active module list could not be validated; returned structure-scan candidates with membership marked unknown".into(),
        );
        return Ok(result);
    }

    result
        .modules
        .retain(|module| module.active_list_member == Some(true));
    result.completed_checks.push(
        "Volatility lsmod view restricted to candidates validated as members of the complete global modules list".into(),
    );
    let active_count = result.active_list_count.unwrap_or(usize::MAX);
    if active_count <= result.result_limit && result.modules.len() == active_count {
        result.truncated = false;
    } else {
        result.truncated = true;
    }
    result.status = if result.truncated
        || result.active_list_status != "complete"
        || result.modules.iter().any(|module| {
            module.validation != "structure_validated"
                || module.code_size.is_none()
                || matches!(
                    module.section_status,
                    "unsupported_layout" | "unavailable_translation" | "incomplete"
                )
        }) {
        "incomplete"
    } else if result.modules.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    Ok(result)
}

fn result_without_scan(
    status: &'static str,
    release: Option<String>,
    source: Option<String>,
    max_results: usize,
    completed_checks: Vec<String>,
) -> LinuxModuleResult {
    LinuxModuleResult {
        extractor: "linux_modules",
        status,
        kernel_release: release,
        profile_source: source,
        modules: Vec::new(),
        active_list_status: "not_attempted",
        active_list_count: None,
        active_list_diagnostic: None,
        module_address_min: None,
        module_address_max: None,
        module_address_alignment: None,
        result_limit: max_results,
        truncated: false,
        completed_checks,
        limitations: vec![
            "Linux module enumeration requires an exact-release local profile or a matching x86/x86_64 Linux ISF in the configured remote index.",
            "No module candidates are returned when profile matching or parsing is blocked.",
        ],
        pointer_width: None,
        kernel_page_table_root: None,
        direct_map_base: None,
    }
}

fn parse_module_layout(profile: &LinuxProfile) -> Option<ModuleLayout> {
    if let Some(isf) = &profile.isf {
        return parse_module_layout_isf(isf);
    }
    let lines = profile.dwarf.lines().collect::<Vec<_>>();
    let mut in_module = false;
    let mut size = None;
    let mut alignment = None;
    let mut state = None;
    let mut list = None;
    let mut name = None;
    let mut name_type = None;
    let mut taints = None;
    let mut taints_type = None;
    let mut memory_layout_offset = None;
    let mut memory_layout_type = None;
    let mut reference_count = None;
    let mut legacy_core_base = None;
    let mut legacy_core_size = None;
    let mut legacy_core_size_type = None;
    for line in &lines {
        if line.contains("DW_TAG_structure_type> DW_AT_name<module>") {
            in_module = true;
            size = attribute_usize(line, "DW_AT_byte_size");
            alignment = attribute_usize(line, "DW_AT_alignment");
            continue;
        }
        if in_module && line.starts_with("<1>") {
            break;
        }
        if !in_module || !line.contains("DW_TAG_member") {
            continue;
        }
        let Some(member_name) = attribute_text(line, "DW_AT_name") else {
            continue;
        };
        let Some(offset) = attribute_usize(line, "DW_AT_data_member_location") else {
            continue;
        };
        match member_name {
            "state" => state = Some(offset),
            "list" => list = Some(offset),
            "name" => {
                name = Some(offset);
                name_type = type_reference(line, "DW_AT_type");
            }
            "mem" => {
                memory_layout_offset = Some(offset);
                memory_layout_type = type_reference(line, "DW_AT_type");
            }
            "refcnt" => reference_count = Some(offset),
            "taints" => {
                taints = Some(offset);
                taints_type = type_reference(line, "DW_AT_type");
            }
            "module_core" => legacy_core_base = Some(offset),
            "core_size" => {
                legacy_core_size = Some(offset);
                legacy_core_size_type = type_reference(line, "DW_AT_type");
            }
            _ => {}
        }
    }
    let name_len = name_type.and_then(|type_id| array_length(&lines, type_id))?;
    let pointer_width = named_structure_size(&lines, "list_head")?.checked_div(2)?;
    let taints = taints
        .zip(taints_type)
        .and_then(|(offset, type_id)| {
            dwarf_type_size(&lines, type_id, 0).map(|width| (offset, width))
        })
        .filter(|(_, width)| matches!(width, 4 | 8));
    let (size_width, memory_segments) = if let Some(mem_type_id) = memory_layout_type {
        let memory_count = array_length(&lines, mem_type_id)?;
        if memory_count == 0 || memory_count > 16 {
            return None;
        }
        let mem_type = array_element_type(&lines, mem_type_id)?;
        let mem_name = structure_name(&lines, mem_type)?;
        let mem_offset = memory_layout_offset?;
        let base_offset = named_structure_member(&lines, mem_name, "base")?;
        let size_offset = named_structure_member(&lines, mem_name, "size")?;
        let mem_element_size = named_structure_size(&lines, mem_name)?;
        let size_width = named_structure_member_type(&lines, mem_name, "size")
            .and_then(|type_id| dwarf_type_size(&lines, type_id, 0))?;
        let mut memory_segments = Vec::with_capacity(memory_count);
        for index in 0..memory_count {
            let entry_offset = mem_offset.checked_add(index.checked_mul(mem_element_size)?)?;
            memory_segments.push((
                entry_offset.checked_add(base_offset)?,
                entry_offset.checked_add(size_offset)?,
            ));
        }
        (size_width, memory_segments)
    } else {
        // Linux 2.6.26 stores core memory as a pointer and size directly in
        // struct module rather than in mem[] or core_layout.
        let core_base = legacy_core_base?;
        let core_size = legacy_core_size?;
        let size_width =
            legacy_core_size_type.and_then(|type_id| dwarf_type_size(&lines, type_id, 0))?;
        (size_width, vec![(core_base, core_size)])
    };
    let section_attributes = named_structure_member(&lines, "module", "sect_attrs");
    let section_layout = parse_module_section_layout_dwarf(&lines, pointer_width);
    let self_pointer = named_structure_member(&lines, "module", "mkobj")
        .zip(named_structure_member(&lines, "module_kobject", "mod"))
        .and_then(|(mkobj, module)| mkobj.checked_add(module));
    let layout = ModuleLayout {
        size: size?,
        alignment: alignment?,
        pointer_width,
        size_width,
        state: state?,
        list: list?,
        name: name?,
        name_len,
        reference_count,
        taints,
        memory_segments,
        module_memory_types: None,
        self_pointer,
        section_attributes,
        section_layout,
    };
    if layout.size < 64
        || layout.size > 1024 * 1024
        || !matches!(layout.pointer_width, 4 | 8)
        || !matches!(layout.size_width, 4 | 8)
        || layout.alignment < layout.pointer_width
        || !layout.alignment.is_power_of_two()
        || layout.alignment < layout.pointer_width
        || !layout.alignment.is_power_of_two()
        || layout.name_len == 0
        || layout.name_len > 128
        || [layout.state, layout.list, layout.name]
            .into_iter()
            .any(|offset| offset >= layout.size)
        || layout
            .list
            .checked_add(layout.pointer_width.checked_mul(2)?)
            .is_none_or(|end| end > layout.size)
        || layout
            .name
            .checked_add(layout.name_len)
            .is_none_or(|end| end > layout.size)
        || layout.self_pointer.is_some_and(|offset| {
            offset
                .checked_add(layout.pointer_width)
                .is_none_or(|end| end > layout.size)
        })
        || layout
            .reference_count
            .is_some_and(|offset| offset.checked_add(4).is_none_or(|end| end > layout.size))
        || layout.taints.is_some_and(|(offset, width)| {
            offset
                .checked_add(width)
                .is_none_or(|end| end > layout.size)
        })
        || layout.section_attributes.is_some_and(|offset| {
            offset
                .checked_add(layout.pointer_width)
                .is_none_or(|end| end > layout.size)
        })
        || layout.memory_segments.iter().any(|(base, size)| {
            base.checked_add(layout.pointer_width)
                .is_none_or(|end| end > layout.size)
                || size
                    .checked_add(layout.size_width)
                    .is_none_or(|end| end > layout.size)
        })
    {
        return None;
    }
    Some(layout)
}

fn parse_module_memory_types(
    isf: &serde_json::Value,
    memory_count: usize,
) -> Option<ModuleMemoryTypes> {
    let constants = isf.pointer("/enums/mod_mem_type/constants")?;
    let index = |name: &str| {
        constants
            .get(name)
            .and_then(serde_json::Value::as_i64)
            .and_then(|value| usize::try_from(value).ok())
            .filter(|value| *value < memory_count)
    };
    let core_text = index("MOD_TEXT")?;
    let core_segments = ["MOD_TEXT", "MOD_DATA", "MOD_RODATA", "MOD_RO_AFTER_INIT"]
        .into_iter()
        .map(index)
        .collect::<Option<Vec<_>>>()?;
    let init_text = index("MOD_INIT_TEXT")?;
    let init_segments = ["MOD_INIT_TEXT", "MOD_INIT_DATA", "MOD_INIT_RODATA"]
        .into_iter()
        .map(index)
        .collect::<Option<Vec<_>>>()?;
    Some(ModuleMemoryTypes {
        core_text,
        core_segments,
        init_text,
        init_segments,
    })
}

fn parse_module_layout_isf(isf: &serde_json::Value) -> Option<ModuleLayout> {
    let module = isf.pointer("/user_types/module")?;
    let module_size = json_usize(module.get("size")?)?;
    let pointer_width = isf_pointer_width(isf)?;
    let state = isf_field_offset(module, "state")?;
    let list = isf_field_offset(module, "list")?;
    let name = isf_field_offset(module, "name")?;
    let name_len = isf_field_type(module, "name")?
        .get("count")
        .and_then(json_usize)?;
    let self_pointer = module
        .get("fields")
        .and_then(|fields| fields.get("mkobj"))
        .and_then(|field| json_usize(field.get("offset")?))
        .and_then(|mkobj_offset| {
            let mkobj_type = isf_field_type(module, "mkobj")?;
            isf_field_offset_recursive(
                isf,
                isf.pointer(&format!(
                    "/user_types/{}",
                    mkobj_type.get("name")?.as_str()?
                ))?,
                "mod",
                0,
            )
            .and_then(|mod_offset| mkobj_offset.checked_add(mod_offset))
        });
    let (memory_segments, size_width, module_memory_types) =
        if let Some(mem_field) = isf_field_type(module, "mem") {
            let memory_count = mem_field.get("count").and_then(json_usize)?;
            if memory_count == 0 || memory_count > 16 {
                return None;
            }
            let memory_name = mem_field.get("subtype")?.get("name")?.as_str()?;
            let memory_layout = isf.pointer(&format!("/user_types/{memory_name}"))?;
            let element_size = json_usize(memory_layout.get("size")?)?;
            let base_offset = isf_field_offset_recursive(isf, memory_layout, "base", 0)?;
            let segment_size_offset = isf_field_offset_recursive(isf, memory_layout, "size", 0)?;
            let size_width = isf_type_width(isf, isf_field_type(memory_layout, "size")?)?;
            let mem_offset = isf_field_offset(module, "mem")?;
            let mut memory_segments = Vec::with_capacity(memory_count);
            for index in 0..memory_count {
                let element_offset = mem_offset.checked_add(index.checked_mul(element_size)?)?;
                memory_segments.push((
                    element_offset.checked_add(base_offset)?,
                    element_offset.checked_add(segment_size_offset)?,
                ));
            }
            (
                memory_segments,
                size_width,
                parse_module_memory_types(isf, memory_count),
            )
        } else {
            let mut memory_segments = Vec::new();
            let mut size_width = None;
            for field_name in ["core_layout", "init_layout"] {
                let Some(field_offset) = module
                    .get("fields")
                    .and_then(|fields| fields.get(field_name))
                    .and_then(|field| field.get("offset"))
                    .and_then(json_usize)
                else {
                    continue;
                };
                let layout_type = isf_field_type(module, field_name)?;
                let layout_name = layout_type.get("name")?.as_str()?;
                let module_layout = isf.pointer(&format!("/user_types/{layout_name}"))?;
                let base_offset = isf_field_offset_recursive(isf, module_layout, "base", 0)?;
                let size_offset = isf_field_offset_recursive(isf, module_layout, "size", 0)?;
                let field_size_width = isf_type_width(isf, isf_field_type(module_layout, "size")?)?;
                if size_width.is_some_and(|width| width != field_size_width) {
                    return None;
                }
                size_width = Some(field_size_width);
                memory_segments.push((
                    field_offset.checked_add(base_offset)?,
                    field_offset.checked_add(size_offset)?,
                ));
            }
            (memory_segments, size_width?, None)
        };
    if memory_segments.is_empty() {
        return None;
    }
    let refcnt = isf_field_offset(module, "refcnt")?;
    let refcnt_type = isf_field_type(module, "refcnt")?;
    let counter_offset = isf_integer_field_offset(isf, refcnt_type, 0)?;
    let reference_count = refcnt.checked_add(counter_offset)?;
    let taints = isf_field_offset(module, "taints")
        .zip(
            isf_field_type(module, "taints").and_then(|field_type| isf_type_width(isf, field_type)),
        )
        .filter(|(_, width)| matches!(width, 4 | 8));
    let layout = ModuleLayout {
        size: module_size,
        alignment: if pointer_width == 8 { 64 } else { 8 },
        pointer_width,
        size_width,
        state,
        list,
        name,
        name_len,
        reference_count: Some(reference_count),
        taints,
        memory_segments,
        module_memory_types,
        self_pointer,
        section_attributes: isf_field_offset(module, "sect_attrs"),
        section_layout: parse_module_section_layout_isf(isf, pointer_width),
    };
    if layout.size < 64
        || layout.size > 1024 * 1024
        || !matches!(layout.pointer_width, 4 | 8)
        || !matches!(layout.size_width, 4 | 8)
        || [
            layout.state,
            layout.list,
            layout.name,
            layout.reference_count?,
        ]
        .into_iter()
        .any(|offset| offset >= layout.size)
        || layout
            .list
            .checked_add(layout.pointer_width.checked_mul(2)?)
            .is_none_or(|end| end > layout.size)
        || layout
            .name
            .checked_add(layout.name_len)
            .is_none_or(|end| end > layout.size)
        || layout.self_pointer.is_some_and(|offset| {
            offset
                .checked_add(layout.pointer_width)
                .is_none_or(|end| end > layout.size)
        })
        || layout
            .reference_count
            .is_some_and(|offset| offset.checked_add(4).is_none_or(|end| end > layout.size))
        || layout.taints.is_some_and(|(offset, width)| {
            offset
                .checked_add(width)
                .is_none_or(|end| end > layout.size)
        })
        || layout.section_attributes.is_some_and(|offset| {
            offset
                .checked_add(layout.pointer_width)
                .is_none_or(|end| end > layout.size)
        })
        || layout.memory_segments.iter().any(|(base, size)| {
            base.checked_add(layout.pointer_width)
                .is_none_or(|end| end > layout.size)
                || size
                    .checked_add(layout.size_width)
                    .is_none_or(|end| end > layout.size)
        })
    {
        return None;
    }
    Some(layout)
}

fn parse_taint_flag_table_layout(profile: &LinuxProfile) -> Option<TaintFlagTableLayout> {
    let isf = profile.isf.as_ref()?;
    let symbol = isf.pointer("/symbols/taint_flags")?;
    let address = symbol.get("address")?.as_u64()?;
    let flag_type = symbol.pointer("/type")?;
    if flag_type.get("kind")?.as_str()? != "array" {
        return None;
    }
    let count = json_usize(flag_type.get("count")?)?;
    let subtype = flag_type.get("subtype")?;
    if subtype.get("kind")?.as_str()? != "struct" {
        return None;
    }
    let type_name = subtype.get("name")?.as_str()?;
    let structure = isf.pointer(&format!("/user_types/{type_name}"))?;
    let entry_size = json_usize(structure.get("size")?)?;
    let c_true = isf_field_offset(structure, "c_true")?;
    let c_false = isf_field_offset(structure, "c_false")?;
    let module = isf_field_offset(structure, "module")?;
    let byte_field = |field_name| {
        isf_field_type(structure, field_name).and_then(|field_type| isf_type_width(isf, field_type))
            == Some(1)
    };
    if !(1..=64).contains(&count)
        || entry_size == 0
        || entry_size > 64
        || !byte_field("c_true")
        || !byte_field("c_false")
        || !byte_field("module")
        || [c_true, c_false, module]
            .into_iter()
            .any(|offset| offset >= entry_size)
    {
        return None;
    }
    Some(TaintFlagTableLayout {
        address,
        count,
        entry_size,
        c_true,
        c_false,
        module,
    })
}

fn read_taint_flag_table(
    image: &MemoryImage,
    profile: &LinuxProfile,
    pointer_width: usize,
    init_task_anchors: &[(u64, u64)],
    active_list: &ActiveModuleListCheck,
) -> Option<Vec<LinuxTaintFlag>> {
    let layout = parse_taint_flag_table_layout(profile)?;
    let (init_task_runtime, init_task_physical) = init_task_anchors.first().copied()?;
    let (root, runtime, direct_map) = if pointer_width == 4 {
        let direct_map = active_list.direct_map_base?;
        let (root, runtime) = resolve_kernel_symbol_runtime_x86_at_anchor(
            image,
            profile,
            init_task_runtime,
            init_task_physical,
            Some(direct_map),
            "taint_flags",
        )?;
        (Some(root), runtime, Some(direct_map))
    } else if pointer_width == 8 {
        let init_task_symbol = linux_symbol_address(profile, "init_task")?;
        if !linux_symbol_runtime_matches(init_task_symbol, init_task_runtime) {
            return None;
        }
        let slide = init_task_runtime.checked_sub(init_task_symbol)?;
        let runtime = layout.address.checked_add(slide)?;
        let direct_map = active_list
            .direct_map_base
            .or_else(|| init_task_runtime.checked_sub(init_task_physical));
        (active_list.kernel_page_table_root, runtime, direct_map)
    } else {
        return None;
    };
    let byte_count = layout.count.checked_mul(layout.entry_size)?;
    let bytes =
        read_kernel_virtual_range(image, pointer_width, root, direct_map, runtime, byte_count)
            .ok()?;
    let mut flags = Vec::with_capacity(layout.count);
    for index in 0..layout.count {
        let entry = index.checked_mul(layout.entry_size)?;
        let c_true = *bytes.get(entry.checked_add(layout.c_true)?)?;
        let c_false = *bytes.get(entry.checked_add(layout.c_false)?)?;
        let module = *bytes.get(entry.checked_add(layout.module)?)?;
        if !(c_true.is_ascii_graphic() || c_true == b' ')
            || !(c_false.is_ascii_graphic() || c_false == b' ')
            || module > 1
        {
            return None;
        }
        flags.push(LinuxTaintFlag {
            c_true,
            c_false,
            module: module == 1,
        });
    }
    Some(flags)
}

fn decode_module_taints(mask: u64, flags: &[LinuxTaintFlag]) -> (String, Vec<String>) {
    let mut characters = String::new();
    let mut labels = Vec::new();
    for (index, flag) in flags.iter().enumerate() {
        if !flag.module {
            continue;
        }
        if mask & (1u64 << index) != 0 {
            characters.push(char::from(flag.c_true));
            match taint_description(flag.c_true) {
                Some((description, true)) => labels.push(description.to_string()),
                Some((_, false)) => {}
                None => labels.push(format!("<UNKNOWN_TAINT_CHAR_{}>", char::from(flag.c_true))),
            }
        } else if flag.c_false != b' ' {
            characters.push(char::from(flag.c_false));
        }
    }
    (characters, labels)
}

fn taint_description(character: u8) -> Option<(&'static str, bool)> {
    Some(match character {
        b'A' => ("OVERRIDDEN_ACPI_TABLE", true),
        b'B' => ("BAD_PAGE", true),
        b'C' => ("CRAP", true),
        b'D' => ("DIE", true),
        b'E' => ("UNSIGNED_MODULE", true),
        b'F' => ("FORCED_MODULE", true),
        b'G' => ("PROPRIETARY_MODULE", false),
        b'I' => ("FIRMWARE_WORKAROUND", true),
        b'J' => ("FWCTL", true),
        b'K' => ("LIVEPATCH", true),
        b'L' => ("SOFTLOCKUP", true),
        b'M' => ("MACHINE_CHECK", true),
        b'N' => ("TEST", true),
        b'O' => ("OOT_MODULE", true),
        b'P' => ("PROPRIETARY_MODULE", true),
        b'R' => ("FORCED_RMMOD", true),
        b'S' => ("CPU_OUT_OF_SPEC", true),
        b'T' => ("RANDSTRUCT", true),
        b'U' => ("USER", true),
        b'W' => ("WARN", true),
        b'X' => ("AUX", true),
        _ => return None,
    })
}

fn isf_type_width(isf: &serde_json::Value, field_type: &serde_json::Value) -> Option<usize> {
    if field_type.get("kind")?.as_str()? == "pointer" {
        return isf_pointer_width(isf);
    }
    let name = field_type.get("name")?.as_str()?;
    json_usize(isf.pointer(&format!("/base_types/{name}/size"))?)
}

fn isf_integer_field_offset(
    isf: &serde_json::Value,
    structure_type: &serde_json::Value,
    depth: usize,
) -> Option<usize> {
    if depth > 4 {
        return None;
    }
    let name = structure_type.get("name")?.as_str()?;
    let structure = isf.pointer(&format!("/user_types/{name}"))?;
    let fields = structure.get("fields")?.as_object()?;
    for (field_name, field) in fields {
        let offset = json_usize(field.get("offset")?)?;
        let ty = field.get("type")?;
        match ty.get("kind")?.as_str()? {
            "base" | "enum" => return Some(offset),
            "struct" => {
                if let Some(inner) = isf_integer_field_offset(isf, ty, depth + 1) {
                    return offset.checked_add(inner);
                }
            }
            _ => {
                let _ = field_name;
            }
        }
    }
    None
}

fn named_structure_member_type(
    lines: &[&str],
    structure_name: &str,
    member_name: &str,
) -> Option<usize> {
    let mut in_structure = false;
    for line in lines {
        if line.starts_with("<1>") && line.contains("DW_TAG_structure_type") {
            in_structure = attribute_text(line, "DW_AT_name") == Some(structure_name);
            continue;
        }
        if in_structure && line.starts_with("<1>") {
            in_structure = false;
        }
        if in_structure
            && line.contains("DW_TAG_member")
            && attribute_text(line, "DW_AT_name") == Some(member_name)
        {
            return type_reference(line, "DW_AT_type");
        }
    }
    None
}

fn isf_field_offset(structure: &serde_json::Value, name: &str) -> Option<usize> {
    json_usize(structure.get("fields")?.get(name)?.get("offset")?)
}

fn isf_field_offset_recursive(
    isf: &serde_json::Value,
    structure: &serde_json::Value,
    name: &str,
    depth: usize,
) -> Option<usize> {
    if depth > 16 {
        return None;
    }
    if let Some(offset) = isf_field_offset(structure, name) {
        return Some(offset);
    }
    let fields = structure.get("fields")?.as_object()?;
    fields.values().find_map(|field| {
        if field.get("anonymous").and_then(serde_json::Value::as_bool) != Some(true) {
            return None;
        }
        let offset = json_usize(field.get("offset")?)?;
        let nested_name = field.get("type")?.get("name")?.as_str()?;
        let nested = isf.pointer(&format!("/user_types/{nested_name}"))?;
        offset.checked_add(isf_field_offset_recursive(isf, nested, name, depth + 1)?)
    })
}

fn isf_field_type<'a>(
    structure: &'a serde_json::Value,
    name: &str,
) -> Option<&'a serde_json::Value> {
    structure.get("fields")?.get(name)?.get("type")
}

fn json_usize(value: &serde_json::Value) -> Option<usize> {
    usize::try_from(value.as_u64()?).ok()
}

fn array_element_type(lines: &[&str], type_id: usize) -> Option<usize> {
    let wanted = format!("0x{type_id:x}");
    lines.iter().find_map(|line| {
        (line.starts_with("<1>")
            && line.contains("DW_TAG_array_type")
            && die_identifier(line) == Some(wanted.as_str()))
        .then(|| type_reference(line, "DW_AT_type"))
        .flatten()
    })
}

fn structure_name<'a>(lines: &'a [&'a str], type_id: usize) -> Option<&'a str> {
    let wanted = format!("0x{type_id:x}");
    lines.iter().find_map(|line| {
        (line.starts_with("<1>")
            && line.contains("DW_TAG_structure_type")
            && die_identifier(line) == Some(wanted.as_str()))
        .then(|| attribute_text(line, "DW_AT_name"))
        .flatten()
    })
}

fn named_structure_member(
    lines: &[&str],
    structure_name: &str,
    member_name: &str,
) -> Option<usize> {
    let mut in_structure = false;
    for line in lines {
        if line.starts_with("<1>") && line.contains("DW_TAG_structure_type") {
            in_structure = attribute_text(line, "DW_AT_name") == Some(structure_name);
            continue;
        }
        if in_structure && line.starts_with("<1>") {
            in_structure = false;
        }
        if in_structure
            && line.contains("DW_TAG_member")
            && attribute_text(line, "DW_AT_name") == Some(member_name)
        {
            if let Some(offset) = attribute_usize(line, "DW_AT_data_member_location") {
                return Some(offset);
            }
        }
    }
    None
}

fn parse_module_section_layout_dwarf(
    lines: &[&str],
    pointer_width: usize,
) -> Option<ModuleSectionLayout> {
    let header_size = named_structure_size(lines, "module_sect_attrs")?;
    let entry_size = named_structure_size(lines, "module_sect_attr")?;
    let section_count = named_structure_member(lines, "module_sect_attrs", "nsections")?;
    let attributes = named_structure_member(lines, "module_sect_attrs", "attrs")?;
    let name_pointer = named_structure_member(lines, "module_sect_attr", "mattr")?
        .checked_add(named_structure_member(lines, "module_attribute", "attr")?)?
        .checked_add(named_structure_member(lines, "attribute", "name")?)?;
    let address = named_structure_member(lines, "module_sect_attr", "address")?;
    let name_type = named_structure_member_type(lines, "attribute", "name")?;
    let address_type = named_structure_member_type(lines, "module_sect_attr", "address")?;
    if dwarf_type_size(lines, name_type, 0)? != pointer_width
        || dwarf_type_size(lines, address_type, 0)? != pointer_width
        || section_count.checked_add(4)? > header_size
        || attributes > header_size
        || name_pointer.checked_add(pointer_width)? > entry_size
        || address.checked_add(pointer_width)? > entry_size
        || entry_size > 4096
    {
        return None;
    }
    Some(ModuleSectionLayout {
        header_size,
        section_count,
        attributes,
        entry_size,
        name_pointer,
        address,
        name_limit: 128,
    })
}

fn parse_module_section_layout_isf(
    isf: &serde_json::Value,
    pointer_width: usize,
) -> Option<ModuleSectionLayout> {
    let section_attrs_type = isf_field_type(isf.pointer("/user_types/module")?, "sect_attrs")?;
    let section_attrs_name = section_attrs_type.get("subtype")?.get("name")?.as_str()?;
    let header = isf.pointer(&format!("/user_types/{section_attrs_name}"))?;
    let header_size = json_usize(header.get("size")?)?;
    let section_count = isf_field_offset(header, "nsections")?;
    let attrs_type = isf_field_type(header, "attrs")?;
    let attrs_type_name = attrs_type.get("subtype")?.get("name")?.as_str()?;
    let entry = isf.pointer(&format!("/user_types/{attrs_type_name}"))?;
    let entry_size = json_usize(entry.get("size")?)?;
    let attribute_type = if let Some(field_name) = ["battr", "mattr"]
        .into_iter()
        .find(|field_name| isf_field_type(entry, field_name).is_some())
    {
        let parent_offset = isf_field_offset(entry, field_name)?;
        let parent_type = isf_field_type(entry, field_name)?;
        let parent_type_name = parent_type.get("name")?.as_str()?;
        let parent = isf.pointer(&format!("/user_types/{parent_type_name}"))?;
        let attr_offset = isf_field_offset(parent, "attr")?;
        let attr_type = isf_field_type(parent, "attr")?;
        let attr_type_name = attr_type.get("name")?.as_str()?;
        let attr = isf.pointer(&format!("/user_types/{attr_type_name}"))?;
        (
            parent_offset
                .checked_add(attr_offset)?
                .checked_add(isf_field_offset(attr, "name")?)?,
            isf_field_type(attr, "name")?,
        )
    } else {
        (
            isf_field_offset(entry, "name")?,
            isf_field_type(entry, "name")?,
        )
    };
    let (name_pointer, name_field_type) = attribute_type;
    let address = isf_field_offset(entry, "address")?;
    let name_width = isf_type_width(isf, name_field_type)?;
    let address_width = isf_type_width(isf, isf_field_type(entry, "address")?)?;
    let attributes = isf_field_offset(header, "attrs")?;
    if name_width != pointer_width
        || address_width != pointer_width
        || section_count.checked_add(4)? > header_size
        || attributes > header_size
        || name_pointer.checked_add(pointer_width)? > entry_size
        || address.checked_add(pointer_width)? > entry_size
        || entry_size > 4096
    {
        return None;
    }
    Some(ModuleSectionLayout {
        header_size,
        section_count,
        attributes,
        entry_size,
        name_pointer,
        address,
        name_limit: 128,
    })
}

fn named_structure_size(lines: &[&str], structure_name: &str) -> Option<usize> {
    lines.iter().find_map(|line| {
        (line.starts_with("<1>")
            && line.contains("DW_TAG_structure_type")
            && attribute_text(line, "DW_AT_name") == Some(structure_name))
        .then(|| attribute_usize(line, "DW_AT_byte_size"))
        .flatten()
    })
}

fn array_length(lines: &[&str], type_id: usize) -> Option<usize> {
    let wanted = format!("0x{type_id:x}");
    let mut in_array = false;
    for line in lines {
        if line.starts_with("<1>") && line.contains("DW_TAG_array_type") {
            in_array = die_identifier(line) == Some(wanted.as_str());
            continue;
        }
        if in_array && line.starts_with("<1>") {
            in_array = false;
        }
        if in_array && let Some(upper) = attribute_usize(line, "DW_AT_upper_bound") {
            return upper.checked_add(1);
        }
    }
    None
}

fn parse_module_candidate(
    bytes: &[u8],
    base: usize,
    file_offset: u64,
    physical_address: Option<u64>,
    layout: &ModuleLayout,
) -> Option<LinuxModule> {
    let state = read_u32(bytes, base + layout.state)?;
    if state != 0 {
        return None;
    }
    let flink = read_pointer(bytes, base + layout.list, layout.pointer_width)?;
    let blink = read_pointer(
        bytes,
        base + layout.list + layout.pointer_width,
        layout.pointer_width,
    )?;
    if !is_kernel_module_pointer(flink, layout.pointer_width)
        || !is_kernel_module_pointer(blink, layout.pointer_width)
    {
        return None;
    }
    let kernel_virtual_address = layout
        .self_pointer
        .and_then(|offset| read_pointer(bytes, base.checked_add(offset)?, layout.pointer_width))
        .filter(|address| is_kernel_module_pointer(*address, layout.pointer_width));
    let self_reference_valid = layout
        .self_pointer
        .map(|_| kernel_virtual_address.is_some());
    let reference_count = layout
        .reference_count
        .and_then(|offset| read_u32(bytes, base + offset))
        // module.refcnt is atomic_t; its counter is a signed kernel int.
        .map(|count| count as i32);
    let (core_memory, init_memory) = if let Some(memory_types) = &layout.module_memory_types {
        let core = read_module_memory_group(
            bytes,
            base,
            layout,
            &memory_types.core_segments,
            memory_types.core_text,
        );
        let init = read_module_memory_group(
            bytes,
            base,
            layout,
            &memory_types.init_segments,
            memory_types.init_text,
        );
        (
            core.filter(|group| group.text_size.is_some_and(|size| size > 0))
                .and_then(|group| Some((group.text_base?, group.total_size))),
            init,
        )
    } else {
        let core_memory = layout
            .memory_segments
            .iter()
            .filter_map(|(base_offset, size_offset)| {
                let core_base = read_pointer(bytes, base + base_offset, layout.pointer_width)?;
                let core_size = read_uint(bytes, base + size_offset, layout.size_width)?;
                (is_kernel_pointer(core_base, layout.pointer_width)
                    && core_base & 0xfff == 0
                    && (0x1000..=1024 * 1024 * 1024).contains(&core_size))
                .then_some((core_base, core_size))
            })
            .next();
        (core_memory, None)
    };
    let name_bytes = bytes.get(base + layout.name..base + layout.name + layout.name_len)?;
    let name_len = name_bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(name_bytes.len());
    if name_len == 0
        || !name_bytes[..name_len]
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
    {
        return None;
    }
    let validation = if self_reference_valid == Some(false) {
        "partial_self_reference_unavailable"
    } else {
        match (core_memory.is_some(), reference_count) {
            (true, Some(count)) if (0..=100_000).contains(&count) => "structure_validated",
            (false, Some(count)) if (0..=100_000).contains(&count) => "partial_core_memory_missing",
            (true, Some(_)) => "partial_refcount_out_of_range",
            (false, Some(_)) => "partial_core_memory_and_refcount",
            (true, None) => "partial_refcount_unavailable",
            (false, None) => "partial_core_memory_and_refcount_unavailable",
        }
    };
    Some(LinuxModule {
        file_offset,
        physical_address,
        kernel_virtual_address,
        self_reference_valid,
        name: String::from_utf8_lossy(&name_bytes[..name_len]).into_owned(),
        state,
        core_base: core_memory.map(|(base, _)| base),
        core_size: core_memory.map(|(_, size)| size),
        init_base: init_memory.as_ref().and_then(|group| group.text_base),
        init_size: init_memory.as_ref().map(|group| group.total_size),
        code_size: core_memory.and_then(|(_, core_size)| {
            init_memory
                .as_ref()
                .and_then(|init| core_size.checked_add(init.total_size))
        }),
        reference_count,
        taints: layout
            .taints
            .and_then(|(offset, width)| read_uint(bytes, base + offset, width)),
        taint_string: None,
        taint_labels: None,
        validation,
        list_links: [flink, blink],
        active_list_member: None,
        section_status: "not_attempted",
        section_diagnostic: None,
        sections: Vec::new(),
        section_attributes: layout
            .section_attributes
            .and_then(|offset| read_pointer(bytes, base + offset, layout.pointer_width))
            .filter(|address| *address != 0),
    })
}

fn validate_module_self_references(
    image: &MemoryImage,
    modules: &mut [LinuxModule],
    layout: &ModuleLayout,
    active_list: &ActiveModuleListCheck,
) {
    if layout.self_pointer.is_none() {
        return;
    }
    for module in modules.iter_mut() {
        let Some(address) = module.kernel_virtual_address else {
            continue;
        };
        // File offsets and guest physical addresses are not interchangeable for
        // sparse or mapped dumps, so verify identity through the kernel VA layer.
        let mapped_bytes = read_kernel_virtual_range(
            image,
            layout.pointer_width,
            active_list.kernel_page_table_root,
            active_list.direct_map_base,
            address,
            layout.size,
        );
        let Some(mapped_bytes) = mapped_bytes.ok() else {
            module.self_reference_valid = None;
            module.validation = "partial_self_reference_unverified";
            continue;
        };
        let mapped_module = parse_module_candidate(&mapped_bytes, 0, 0, None, layout);
        let valid = mapped_module.as_ref().is_some_and(|mapped| {
            mapped.kernel_virtual_address == Some(address)
                && mapped.name == module.name
                && mapped.state == module.state
                && mapped.list_links == module.list_links
        });
        module.self_reference_valid = Some(valid);
        if let Some(mapped) = mapped_module.filter(|_| valid) {
            module.core_base = mapped.core_base;
            module.core_size = mapped.core_size;
            module.init_base = mapped.init_base;
            module.init_size = mapped.init_size;
            module.code_size = mapped.code_size;
            module.reference_count = mapped.reference_count;
            module.taints = mapped.taints;
            module.section_attributes = mapped.section_attributes;
            module.validation = mapped.validation;
        } else {
            module.validation = "partial_self_reference_mismatch";
        }
    }
}

fn complete_active_module_list_validation(
    modules: &[LinuxModule],
    active_list: &mut ActiveModuleListCheck,
) {
    let Some(expected_count) = active_list.count else {
        return;
    };
    let active_modules = modules
        .iter()
        .filter(|module| module.active_list_member == Some(true))
        .collect::<Vec<_>>();
    if active_modules.len() != expected_count
        || active_modules
            .iter()
            .any(|module| module.self_reference_valid != Some(true))
    {
        return;
    }
    active_list.status = "complete";
    active_list.diagnostic.push_str(&format!(
        "; virtual mapping validated all {expected_count} active module self-references"
    ));
}

fn read_module_memory_group(
    bytes: &[u8],
    base: usize,
    layout: &ModuleLayout,
    indices: &[usize],
    text_index: usize,
) -> Option<ModuleMemoryGroup> {
    let mut text_base = None;
    let mut text_size = None;
    let mut total_size = 0u64;
    for index in indices {
        let (base_offset, size_offset) = *layout.memory_segments.get(*index)?;
        let segment_base =
            read_pointer(bytes, base.checked_add(base_offset)?, layout.pointer_width)?;
        let segment_size = read_uint(bytes, base.checked_add(size_offset)?, layout.size_width)?;
        if *index == text_index {
            text_base = Some(segment_base);
            text_size = Some(segment_size);
        }
        if segment_size == 0 {
            continue;
        }
        if !is_kernel_pointer(segment_base, layout.pointer_width)
            || segment_size > 1024 * 1024 * 1024
        {
            return None;
        }
        total_size = total_size.checked_add(segment_size)?;
    }
    Some(ModuleMemoryGroup {
        text_base,
        text_size,
        total_size,
    })
}

fn read_module_sections(
    image: &MemoryImage,
    module: &mut LinuxModule,
    pointer_width: usize,
    layout: &ModuleLayout,
    active_list: &ActiveModuleListCheck,
) {
    if layout.section_attributes.is_none() {
        module.section_status = "unsupported_layout";
        module.section_diagnostic = Some("profile does not describe module.sect_attrs".into());
        return;
    }
    let Some(section_layout) = layout.section_layout.as_ref() else {
        module.section_status = "unsupported_layout";
        module.section_diagnostic =
            Some("profile lacks a validated module section-attribute layout".into());
        return;
    };
    let direct_map_base = active_list.direct_map_base;
    let kernel_page_table_root = active_list.kernel_page_table_root;
    if direct_map_base.is_none() && kernel_page_table_root.is_none() {
        module.section_status = "unavailable_translation";
        module.section_diagnostic =
            Some("kernel direct-map base and page-table root were not validated".into());
        return;
    }
    let Some(section_attrs) = module.section_attributes else {
        module.section_status = "not_available";
        return;
    };
    let Ok(header) = read_kernel_virtual_range(
        image,
        pointer_width,
        kernel_page_table_root,
        direct_map_base,
        section_attrs,
        section_layout.header_size,
    ) else {
        module.section_status = "incomplete";
        module.section_diagnostic = Some(format!(
            "section-attribute header at {section_attrs:#x} is unreadable"
        ));
        return;
    };
    let Some(count) = read_u32(&header, section_layout.section_count).map(|count| count as usize)
    else {
        module.section_status = "incomplete";
        module.section_diagnostic = Some("section count field is unavailable".into());
        return;
    };
    if count > 4096 {
        module.section_status = "incomplete";
        module.section_diagnostic = Some(format!(
            "section count {count} exceeds the 4096-entry bound"
        ));
        return;
    }
    let Some(entries_virtual) = section_attrs.checked_add(section_layout.attributes as u64) else {
        module.section_status = "incomplete";
        module.section_diagnostic = Some("section attribute array address overflowed".into());
        return;
    };
    let mut incomplete = false;
    let mut first_diagnostic = None;
    for index in 0..count {
        let Some(entry_virtual) = entries_virtual
            .checked_add((index as u64).saturating_mul(section_layout.entry_size as u64))
        else {
            incomplete = true;
            first_diagnostic.get_or_insert_with(|| "section entry address overflowed".to_string());
            break;
        };
        let entry = match read_kernel_virtual_range(
            image,
            pointer_width,
            kernel_page_table_root,
            direct_map_base,
            entry_virtual,
            section_layout.entry_size,
        ) {
            Ok(entry) => entry,
            Err(error) => {
                incomplete = true;
                first_diagnostic.get_or_insert_with(|| {
                    format!("section entry {index} at {entry_virtual:#x}: {error:#}")
                });
                continue;
            }
        };
        if entry.len() != section_layout.entry_size {
            incomplete = true;
            continue;
        }
        let Some(name_pointer) = read_pointer(&entry, section_layout.name_pointer, pointer_width)
        else {
            incomplete = true;
            first_diagnostic
                .get_or_insert_with(|| format!("section entry {index} has no name pointer"));
            continue;
        };
        let Some(address) = read_pointer(&entry, section_layout.address, pointer_width) else {
            incomplete = true;
            first_diagnostic.get_or_insert_with(|| format!("section entry {index} has no address"));
            continue;
        };
        if !is_kernel_pointer(name_pointer, pointer_width)
            || !is_kernel_address(address, pointer_width)
        {
            incomplete = true;
            first_diagnostic.get_or_insert_with(|| {
                format!(
                    "section entry {index} has implausible name/address pointers name={name_pointer:#x} address={address:#x}"
                )
            });
            continue;
        }
        let name_bytes = match read_kernel_virtual_range(
            image,
            pointer_width,
            kernel_page_table_root,
            direct_map_base,
            name_pointer,
            section_layout.name_limit,
        ) {
            Ok(bytes) => bytes,
            Err(error) => {
                incomplete = true;
                first_diagnostic.get_or_insert_with(|| {
                    format!("section name pointer {name_pointer:#x}: {error:#}")
                });
                continue;
            }
        };
        if name_bytes.is_empty() {
            incomplete = true;
            continue;
        }
        let name_len = name_bytes
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(name_bytes.len());
        if name_len == 0
            || !name_bytes[..name_len]
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(*byte, b'_' | b'.' | b'-'))
        {
            incomplete = true;
            first_diagnostic.get_or_insert_with(|| {
                format!("section entry {index} has an empty or malformed name")
            });
            continue;
        }
        module.sections.push(LinuxModuleSection {
            name: String::from_utf8_lossy(&name_bytes[..name_len]).into_owned(),
            virtual_address: address,
        });
    }
    module
        .sections
        .sort_by(|left, right| left.name.cmp(&right.name));
    module.sections.dedup_by(|left, right| {
        left.name == right.name && left.virtual_address == right.virtual_address
    });
    module.section_status = if incomplete {
        module.section_diagnostic = first_diagnostic.or_else(|| {
            Some("one or more section records or names were unreadable or malformed".into())
        });
        "incomplete"
    } else {
        "complete"
    };
}

fn is_kernel_address(address: u64, pointer_width: usize) -> bool {
    match pointer_width {
        4 => address >= 0x8000_0000 && address <= u32::MAX as u64,
        8 => address >= 0xff00_0000_0000_0000,
        _ => false,
    }
}

pub(crate) fn read_module_virtual_range(
    image: &MemoryImage,
    modules: &LinuxModuleResult,
    address: u64,
    length: usize,
) -> Result<Vec<u8>> {
    if modules.pointer_width == Some(8)
        && let Some(root) = modules.kernel_page_table_root
    {
        let direct_map_base = modules.direct_map_base;
        let la57 = direct_map_base
            .is_some_and(|base| (0xff00_0000_0000_0000..0xff80_0000_0000_0000).contains(&base));
        if la57 {
            if let Ok(bytes) =
                crate::x86_paging::read_virtual_range_x86_64_la57(image, root, address, length)
            {
                return Ok(bytes);
            }
        } else if let Ok(bytes) = read_virtual_range_x86_64(image, root, address, length) {
            return Ok(bytes);
        }
        if let Some(direct_map_base) = direct_map_base
            && address >= direct_map_base
            && let Some(physical) = address.checked_sub(direct_map_base)
            && let Ok(bytes) = image.read_physical_range(physical, length)
        {
            return Ok(bytes);
        }
        anyhow::bail!(
            "kernel virtual range at {address:#x} is unreadable with the validated page-table mode"
        );
    }
    read_kernel_virtual_range(
        image,
        modules.pointer_width.unwrap_or(8),
        modules.kernel_page_table_root,
        modules.direct_map_base,
        address,
        length,
    )
}

fn read_kernel_virtual_range(
    image: &MemoryImage,
    pointer_width: usize,
    kernel_page_table_root: Option<u64>,
    direct_map_base: Option<u64>,
    address: u64,
    length: usize,
) -> Result<Vec<u8>> {
    if pointer_width == 8
        && let Some(root) = kernel_page_table_root
        && let Ok(bytes) = read_virtual_range_x86_64(image, root, address, length)
    {
        return Ok(bytes);
    }
    if pointer_width == 4
        && let Some(root) = kernel_page_table_root
        && let Ok(bytes) =
            crate::x86_paging::read_virtual_range_x86_auto(image, root, address, length)
    {
        return Ok(bytes);
    }
    let Some(direct_map_base) = direct_map_base else {
        anyhow::bail!("no validated kernel mapping can read {address:#x}");
    };
    let physical = address
        .checked_sub(direct_map_base)
        .ok_or_else(|| anyhow::anyhow!("{address:#x} is outside the direct map"))?;
    image.read_physical_range(physical, length)
}

struct ActiveModuleListCheck {
    status: &'static str,
    count: Option<usize>,
    diagnostic: String,
    direct_map_base: Option<u64>,
    kernel_page_table_root: Option<u64>,
}

fn validate_active_module_list(
    image: &MemoryImage,
    profile: &LinuxProfile,
    layout: &ModuleLayout,
    modules: &mut [LinuxModule],
    truncated: bool,
    x64_init_tasks: &[(u64, u64)],
) -> ActiveModuleListCheck {
    if truncated {
        return ActiveModuleListCheck {
            status: "incomplete",
            count: None,
            diagnostic: "module candidate scan was truncated before cross-checking the list".into(),
            direct_map_base: None,
            kernel_page_table_root: None,
        };
    }
    if !matches!(layout.pointer_width, 4 | 8) {
        return ActiveModuleListCheck {
            status: "not_attempted",
            count: None,
            diagnostic:
                "active-list address translation supports x86 and x86_64 Linux profiles only".into(),
            direct_map_base: None,
            kernel_page_table_root: None,
        };
    }
    let Some(head_virtual) = linux_symbol_address(profile, "modules") else {
        return ActiveModuleListCheck {
            status: "not_attempted",
            count: None,
            diagnostic: "the matched profile does not provide the Linux modules global symbol"
                .into(),
            direct_map_base: None,
            kernel_page_table_root: None,
        };
    };

    if layout.pointer_width == 8 {
        return validate_active_module_list_x64(
            image,
            profile,
            layout,
            modules,
            head_virtual,
            x64_init_tasks,
        );
    }

    let page_offsets = [0xc000_0000u64, 0xb000_0000, 0x8000_0000, 0x4000_0000];
    let mut last_error = "modules global address was not present in the image".to_string();
    for page_offset in page_offsets {
        let Some(head_physical) = head_virtual.checked_sub(page_offset) else {
            continue;
        };
        let Ok(head_bytes) = image.read_physical_range(head_physical, 8) else {
            continue;
        };
        let Some(head_next) = read_pointer(&head_bytes, 0, layout.pointer_width) else {
            continue;
        };
        let Some(head_previous) = read_pointer(&head_bytes, 4, layout.pointer_width) else {
            continue;
        };
        if !is_kernel_module_pointer(head_next, layout.pointer_width)
            || !is_kernel_module_pointer(head_previous, layout.pointer_width)
        {
            last_error =
                format!("modules head links are implausible for PAGE_OFFSET 0x{page_offset:x}");
            continue;
        }
        let Some(active_indices) = walk_active_module_candidates(
            head_virtual,
            head_next,
            head_previous,
            modules,
            layout.pointer_width,
            layout.list as u64,
            layout.self_pointer.is_some(),
        ) else {
            last_error = format!(
                "candidate list links did not form a unique complete cycle for PAGE_OFFSET 0x{page_offset:x}"
            );
            continue;
        };
        for module in modules.iter_mut() {
            module.active_list_member = Some(false);
        }
        for index in &active_indices {
            modules[*index].active_list_member = Some(true);
        }
        let recovered_addresses = recover_active_module_addresses(
            modules,
            &active_indices,
            head_next,
            layout.list as u64,
        );
        let invalid_self_references = active_indices
            .iter()
            .filter(|index| modules[**index].self_reference_valid == Some(false))
            .count();
        let unavailable_self_references = active_indices
            .iter()
            .filter(|index| modules[**index].self_reference_valid.is_none())
            .count();
        return ActiveModuleListCheck {
            status: if invalid_self_references == 0 && unavailable_self_references == 0 {
                "complete"
            } else {
                "incomplete"
            },
            count: Some(active_indices.len()),
            diagnostic: format!(
                "walked the exact-profile modules list using PAGE_OFFSET 0x{page_offset:x}; {} linked modules closed consistently; recovered {recovered_addresses} object addresses from list nodes; {invalid_self_references} module self-references mismatched and {unavailable_self_references} were unavailable",
                active_indices.len(),
            ),
            direct_map_base: Some(page_offset),
            kernel_page_table_root: None,
        };
    }
    ActiveModuleListCheck {
        status: "incomplete",
        count: None,
        diagnostic: last_error,
        direct_map_base: None,
        kernel_page_table_root: None,
    }
}

fn validate_active_module_list_x64(
    image: &MemoryImage,
    profile: &LinuxProfile,
    layout: &ModuleLayout,
    modules: &mut [LinuxModule],
    head_symbol: u64,
    init_tasks: &[(u64, u64)],
) -> ActiveModuleListCheck {
    let Some(init_task_symbol) = linux_symbol_address(profile, "init_task") else {
        return ActiveModuleListCheck {
            status: "not_attempted",
            count: None,
            diagnostic: "the exact profile does not provide the init_task global needed to map x86_64 kernel image symbols".into(),
            direct_map_base: None,
            kernel_page_table_root: None,
        };
    };
    if init_tasks.len() != 1 {
        return ActiveModuleListCheck {
            status: "incomplete",
            count: None,
            diagnostic: format!(
                "expected one exact-profile swapper/0 root to map x86_64 kernel symbols; found {}",
                init_tasks.len()
            ),
            direct_map_base: None,
            kernel_page_table_root: None,
        };
    }
    let (init_task_runtime, init_task_physical) = init_tasks[0];
    let Some((head_runtime, head_physical)) = map_x64_kernel_symbol(
        init_task_symbol,
        init_task_runtime,
        init_task_physical,
        head_symbol,
    ) else {
        return ActiveModuleListCheck {
            status: "incomplete",
            count: None,
            diagnostic:
                "swapper/0 did not provide a valid exact-profile x86_64 kernel image relocation"
                    .into(),
            direct_map_base: None,
            kernel_page_table_root: None,
        };
    };
    let Ok(head_bytes) = image.read_physical_range(head_physical, layout.pointer_width * 2) else {
        return ActiveModuleListCheck {
            status: "incomplete",
            count: None,
            diagnostic: format!(
                "relocated modules list head at virtual 0x{head_runtime:x} (physical 0x{head_physical:x}) is unmapped"
            ),
            direct_map_base: None,
            kernel_page_table_root: None,
        };
    };
    let Some(head_next) = read_pointer(&head_bytes, 0, layout.pointer_width) else {
        return ActiveModuleListCheck {
            status: "incomplete",
            count: None,
            diagnostic: "truncated x86_64 modules list head".into(),
            direct_map_base: None,
            kernel_page_table_root: None,
        };
    };
    let Some(head_previous) = read_pointer(&head_bytes, layout.pointer_width, layout.pointer_width)
    else {
        return ActiveModuleListCheck {
            status: "incomplete",
            count: None,
            diagnostic: "truncated x86_64 modules list tail pointer".into(),
            direct_map_base: None,
            kernel_page_table_root: None,
        };
    };
    if !is_kernel_module_pointer(head_next, layout.pointer_width)
        || !is_kernel_module_pointer(head_previous, layout.pointer_width)
    {
        return ActiveModuleListCheck {
            status: "incomplete",
            count: None,
            diagnostic: format!(
                "relocated modules head at physical 0x{head_physical:x} has implausible links"
            ),
            direct_map_base: None,
            kernel_page_table_root: None,
        };
    }
    let Some(active_indices) = walk_active_module_candidates(
        head_runtime,
        head_next,
        head_previous,
        modules,
        layout.pointer_width,
        layout.list as u64,
        layout.self_pointer.is_some(),
    ) else {
        return ActiveModuleListCheck {
            status: "incomplete",
            count: None,
            diagnostic: format!(
                "candidate module links did not form one complete reciprocal cycle from modules head 0x{head_runtime:x}"
            ),
            direct_map_base: None,
            kernel_page_table_root: None,
        };
    };
    for module in modules.iter_mut() {
        module.active_list_member = Some(false);
    }
    for index in &active_indices {
        modules[*index].active_list_member = Some(true);
    }
    let recovered_addresses =
        recover_active_module_addresses(modules, &active_indices, head_next, layout.list as u64);
    let direct_map_base = linux_symbol_address(profile, "page_offset_base")
        .and_then(|symbol| {
            map_x64_kernel_symbol(
                init_task_symbol,
                init_task_runtime,
                init_task_physical,
                symbol,
            )
        })
        .and_then(|(_, physical)| image.read_physical_range(physical, 8).ok())
        .and_then(|bytes| read_u64(&bytes, 0))
        .filter(|base| is_supported_x64_direct_map_base(*base))
        .or_else(|| {
            infer_module_direct_map_base(
                head_runtime,
                head_next,
                head_previous,
                layout,
                modules,
                &active_indices,
            )
        });
    let (kernel_page_table_root, root_diagnostic) = match direct_map_base {
        Some(direct_map_base) => match linux_kernel_page_table_root(
            image,
            profile,
            init_task_symbol,
            init_task_runtime,
            init_task_physical,
            direct_map_base,
        ) {
            Ok((root, source)) => (Some(root), format!("validated {source}")),
            Err(diagnostic) => (None, diagnostic),
        },
        None => (None, "validated direct-map base is unavailable".into()),
    };
    let invalid_self_references = active_indices
        .iter()
        .filter(|index| modules[**index].self_reference_valid == Some(false))
        .count();
    let unavailable_self_references = active_indices
        .iter()
        .filter(|index| modules[**index].self_reference_valid.is_none())
        .count();
    ActiveModuleListCheck {
        status: if invalid_self_references == 0 && unavailable_self_references == 0 {
            "complete"
        } else {
            "incomplete"
        },
        count: Some(active_indices.len()),
        diagnostic: format!(
            "walked the exact-profile x86_64 modules list using the init_task relocation and kernel image physical mapping; {} linked modules closed consistently; recovered {recovered_addresses} object addresses from list nodes; {invalid_self_references} module self-references mismatched and {unavailable_self_references} were unavailable; direct-map base={}; init_mm page-table root={}; root diagnostic={}",
            active_indices.len(),
            direct_map_base.map_or_else(|| "unavailable".into(), |base| format!("{base:#x}")),
            kernel_page_table_root
                .map_or_else(|| "unavailable".into(), |root| format!("{root:#x}")),
            root_diagnostic,
        ),
        direct_map_base,
        kernel_page_table_root,
    }
}

fn linux_kernel_page_table_root(
    image: &MemoryImage,
    profile: &LinuxProfile,
    init_task_symbol: u64,
    init_task_runtime: u64,
    init_task_physical: u64,
    direct_map_base: u64,
) -> Result<(u64, &'static str), String> {
    for symbol_name in ["init_top_pgt", "init_level4_pgt", "swapper_pg_dir"] {
        let Some(symbol) = linux_symbol_address(profile, symbol_name) else {
            continue;
        };
        let Some((_, root)) = map_x64_kernel_symbol(
            init_task_symbol,
            init_task_runtime,
            init_task_physical,
            symbol,
        ) else {
            continue;
        };
        if !root.is_multiple_of(4096) || image.physical_to_file_offset(root).is_none() {
            continue;
        }
        let Ok(table) = image.read_physical_range(root, 4096) else {
            continue;
        };
        let present_entries = table
            .chunks_exact(8)
            .filter_map(|entry| read_u64(entry, 0))
            .filter(|entry| entry & 1 != 0)
            .count();
        if present_entries > 0 {
            return Ok((root, symbol_name));
        }
    }

    let pgd_offset = if let Some(isf) = &profile.isf {
        let mm_struct = isf
            .pointer("/user_types/mm_struct")
            .ok_or_else(|| "ISF has no mm_struct type".to_string())?;
        isf_field_offset_recursive(isf, mm_struct, "pgd", 0)
            .ok_or_else(|| "ISF has no mm_struct.pgd offset".to_string())?
    } else {
        let lines = profile.dwarf.lines().collect::<Vec<_>>();
        named_structure_member(&lines, "mm_struct", "pgd")
            .ok_or_else(|| "DWARF has no mm_struct.pgd offset".to_string())?
    };
    let init_mm_symbol = linux_symbol_address(profile, "init_mm")
        .ok_or_else(|| "profile has no init_mm symbol".to_string())?;
    let (_, init_mm_physical) = map_x64_kernel_symbol(
        init_task_symbol,
        init_task_runtime,
        init_task_physical,
        init_mm_symbol,
    )
    .ok_or_else(|| "init_mm does not map into the validated kernel image range".to_string())?;
    let pgd_field_physical = init_mm_physical
        .checked_add(pgd_offset as u64)
        .ok_or_else(|| "init_mm.pgd physical address overflows".to_string())?;
    let pgd_field = image
        .read_physical_range(pgd_field_physical, 8)
        .map_err(|error| {
            format!("init_mm.pgd at physical {pgd_field_physical:#x} is unreadable: {error}")
        })?;
    let pgd_virtual =
        read_u64(&pgd_field, 0).ok_or_else(|| "init_mm.pgd pointer is truncated".to_string())?;
    let root = pgd_virtual.checked_sub(direct_map_base).ok_or_else(|| {
        format!("init_mm.pgd {pgd_virtual:#x} is outside direct map {direct_map_base:#x}")
    })?;
    if !root.is_multiple_of(4096) {
        return Err(format!("init_mm.pgd resolves to unaligned root {root:#x}"));
    }
    if image.physical_to_file_offset(root).is_none() {
        return Err(format!(
            "init_mm.pgd root {root:#x} is absent from the image physical map"
        ));
    }
    Ok((root, "init_mm.pgd"))
}

fn is_supported_x64_direct_map_base(base: u64) -> bool {
    const DIRECT_MAP_ALIGNMENT: u64 = 1 << 30;
    const X64_DIRECT_MAP_START: u64 = 0xffff_8000_0000_0000;
    const X64_DIRECT_MAP_END: u64 = 0xffff_c000_0000_0000;
    const LA57_DIRECT_MAP_START: u64 = 0xff00_0000_0000_0000;
    const LA57_DIRECT_MAP_END: u64 = 0xff80_0000_0000_0000;
    ((X64_DIRECT_MAP_START..X64_DIRECT_MAP_END).contains(&base)
        || (LA57_DIRECT_MAP_START..LA57_DIRECT_MAP_END).contains(&base))
        && base.is_multiple_of(DIRECT_MAP_ALIGNMENT)
}

fn infer_module_direct_map_base(
    head_runtime: u64,
    head_next: u64,
    head_previous: u64,
    layout: &ModuleLayout,
    modules: &[LinuxModule],
    active_indices: &[usize],
) -> Option<u64> {
    const DIRECT_MAP_ALIGNMENT: u64 = 1 << 30;
    const X64_DIRECT_MAP_START: u64 = 0xffff_8000_0000_0000;
    const X64_DIRECT_MAP_END: u64 = 0xffff_c000_0000_0000;
    const LA57_DIRECT_MAP_START: u64 = 0xff00_0000_0000_0000;
    const LA57_DIRECT_MAP_END: u64 = 0xff80_0000_0000_0000;
    let first = modules.get(*active_indices.first()?)?;
    let physical = first.physical_address?;
    let node_virtual = head_next;
    let object_virtual = node_virtual.checked_sub(layout.list as u64)?;
    let base = object_virtual.checked_sub(physical)?;
    let supported = (X64_DIRECT_MAP_START..X64_DIRECT_MAP_END).contains(&base)
        || (LA57_DIRECT_MAP_START..LA57_DIRECT_MAP_END).contains(&base);
    if !supported || !base.is_multiple_of(DIRECT_MAP_ALIGNMENT) {
        return None;
    }
    let mut previous = head_runtime;
    for (position, index) in active_indices.iter().enumerate() {
        let module = modules.get(*index)?;
        let physical = module.physical_address?;
        let node = base
            .checked_add(physical)?
            .checked_add(layout.list as u64)?;
        let expected_previous = if position == 0 {
            head_runtime
        } else {
            previous
        };
        if (position == 0 && node != head_next) || module.list_links[1] != expected_previous {
            return None;
        }
        let expected_next = if let Some(next_index) = active_indices.get(position + 1) {
            let next_module = modules.get(*next_index)?;
            base.checked_add(next_module.physical_address?)?
                .checked_add(layout.list as u64)?
        } else {
            head_runtime
        };
        if module.list_links[0] != expected_next {
            return None;
        }
        previous = node;
    }
    if previous != head_previous {
        return None;
    }
    Some(base)
}

fn read_module_address_bounds(
    image: &MemoryImage,
    profile: &LinuxProfile,
    layout: &ModuleLayout,
    active_list: &ActiveModuleListCheck,
    init_tasks: &[(u64, u64)],
) -> Option<(u64, u64)> {
    read_mod_tree_address_bounds(image, profile, layout, active_list, init_tasks).or_else(|| {
        let minimum = read_kernel_global_pointer(
            image,
            profile,
            "module_addr_min",
            layout,
            active_list,
            init_tasks,
        )?;
        let maximum = read_kernel_global_pointer(
            image,
            profile,
            "module_addr_max",
            layout,
            active_list,
            init_tasks,
        )?;
        (is_kernel_module_pointer(minimum, layout.pointer_width)
            && is_kernel_module_pointer(maximum, layout.pointer_width)
            && minimum < maximum)
            .then_some((minimum, maximum))
    })
}

fn read_mod_tree_address_bounds(
    image: &MemoryImage,
    profile: &LinuxProfile,
    layout: &ModuleLayout,
    active_list: &ActiveModuleListCheck,
    init_tasks: &[(u64, u64)],
) -> Option<(u64, u64)> {
    let isf = profile.isf.as_ref()?;
    let symbol_address = linux_symbol_address(profile, "mod_tree")?;
    let symbol = isf.pointer("/symbols/mod_tree")?;
    let type_name = symbol.pointer("/type/name")?.as_str()?;
    let root_type = isf.pointer(&format!("/user_types/{type_name}"))?;
    let minimum_offset = isf_field_offset(root_type, "addr_min")?;
    let maximum_offset = isf_field_offset(root_type, "addr_max")?;
    let minimum_width = isf_type_width(isf, isf_field_type(root_type, "addr_min")?)?;
    let maximum_width = isf_type_width(isf, isf_field_type(root_type, "addr_max")?)?;
    if minimum_width != layout.pointer_width || maximum_width != layout.pointer_width {
        return None;
    }
    let symbol_physical = kernel_symbol_physical_address(
        image,
        profile,
        symbol_address,
        layout.pointer_width,
        active_list,
        init_tasks,
    )?;
    let extent = minimum_offset
        .checked_add(layout.pointer_width)?
        .max(maximum_offset.checked_add(layout.pointer_width)?);
    let bytes = image.read_physical_range(symbol_physical, extent).ok()?;
    let minimum = read_uint(&bytes, minimum_offset, layout.pointer_width)?;
    let maximum = read_uint(&bytes, maximum_offset, layout.pointer_width)?;
    if !is_kernel_module_pointer(minimum, layout.pointer_width)
        || !is_kernel_module_pointer(maximum, layout.pointer_width)
        || minimum >= maximum
    {
        return None;
    }
    Some((minimum, maximum))
}

fn read_kernel_global_pointer(
    image: &MemoryImage,
    profile: &LinuxProfile,
    symbol: &str,
    layout: &ModuleLayout,
    active_list: &ActiveModuleListCheck,
    init_tasks: &[(u64, u64)],
) -> Option<u64> {
    let symbol_address = linux_symbol_address(profile, symbol)?;
    let physical = kernel_symbol_physical_address(
        image,
        profile,
        symbol_address,
        layout.pointer_width,
        active_list,
        init_tasks,
    )?;
    let bytes = image
        .read_physical_range(physical, layout.pointer_width)
        .ok()?;
    read_uint(&bytes, 0, layout.pointer_width)
}

fn kernel_symbol_physical_address(
    image: &MemoryImage,
    profile: &LinuxProfile,
    symbol_address: u64,
    pointer_width: usize,
    active_list: &ActiveModuleListCheck,
    init_tasks: &[(u64, u64)],
) -> Option<u64> {
    match pointer_width {
        8 => {
            let init_task_symbol = linux_symbol_address(profile, "init_task")?;
            let [(init_task_runtime, init_task_physical)] = init_tasks else {
                return None;
            };
            Some(
                map_x64_kernel_symbol(
                    init_task_symbol,
                    *init_task_runtime,
                    *init_task_physical,
                    symbol_address,
                )?
                .1,
            )
        }
        4 => {
            let physical = symbol_address.checked_sub(active_list.direct_map_base?)?;
            image.read_physical_range(physical, 1).ok()?;
            Some(physical)
        }
        _ => None,
    }
}

fn map_x64_kernel_symbol(
    init_task_symbol: u64,
    init_task_runtime: u64,
    init_task_physical: u64,
    target_symbol: u64,
) -> Option<(u64, u64)> {
    if !linux_symbol_runtime_matches(init_task_symbol, init_task_runtime) {
        return None;
    }
    let slide = init_task_runtime.checked_sub(init_task_symbol)?;
    let runtime = target_symbol.checked_add(slide)?;
    let physical = if target_symbol >= init_task_symbol {
        init_task_physical.checked_add(target_symbol - init_task_symbol)?
    } else {
        init_task_physical.checked_sub(init_task_symbol - target_symbol)?
    };
    Some((runtime, physical))
}

fn walk_active_module_candidates(
    head: u64,
    head_next: u64,
    head_previous: u64,
    modules: &[LinuxModule],
    pointer_width: usize,
    list_offset: u64,
    require_self_pointer: bool,
) -> Option<Vec<usize>> {
    let mut candidates_by_previous: HashMap<u64, Vec<usize>> = HashMap::new();
    for (index, module) in modules.iter().enumerate() {
        candidates_by_previous
            .entry(module.list_links[1])
            .or_default()
            .push(index);
    }

    let mut active = Vec::new();
    let mut visited_nodes = HashSet::new();
    let mut used_candidates = HashSet::new();
    let mut previous = head;
    let mut current = head_next;
    while current != head {
        if active.len() >= MAX_MODULES || !visited_nodes.insert(current) {
            return None;
        }
        let matches = candidates_by_previous.get(&previous)?;
        let expected_module_address = current.checked_sub(list_offset)?;
        let matching_candidates = matches
            .iter()
            .copied()
            .filter(|index| {
                let self_pointer = modules[*index].kernel_virtual_address;
                if require_self_pointer {
                    self_pointer == Some(expected_module_address)
                        || (self_pointer.is_none() && matches.len() == 1)
                } else {
                    self_pointer
                        .is_none_or(|address| address.checked_add(list_offset) == Some(current))
                }
            })
            .collect::<Vec<_>>();
        if matching_candidates.len() != 1 {
            return None;
        }
        let candidate_index = matching_candidates[0];
        if !used_candidates.insert(candidate_index) {
            return None;
        }
        let candidate = &modules[candidate_index];
        let next = candidate.list_links[0];
        if !is_kernel_module_pointer(next, pointer_width) || next == current {
            return None;
        }
        active.push(candidate_index);
        previous = current;
        current = next;
    }
    (previous == head_previous).then_some(active)
}

fn recover_active_module_addresses(
    modules: &mut [LinuxModule],
    active_indices: &[usize],
    first_list_node: u64,
    list_offset: u64,
) -> usize {
    const X64_CANONICAL_ADDRESS_MASK: u64 = 0x0000_ffff_ffff_ffff;

    let mut list_node = first_list_node;
    let mut recovered = 0;
    for index in active_indices {
        let Some(module_address) = list_node.checked_sub(list_offset) else {
            break;
        };
        let Some(module) = modules.get_mut(*index) else {
            break;
        };
        if module.kernel_virtual_address.is_some_and(|address| {
            address & X64_CANONICAL_ADDRESS_MASK != module_address & X64_CANONICAL_ADDRESS_MASK
        }) {
            module.self_reference_valid = Some(false);
            module.validation = "partial_self_reference_mismatch";
        }
        if module.kernel_virtual_address != Some(module_address) {
            recovered += 1;
        }
        module.kernel_virtual_address = Some(module_address);
        list_node = module.list_links[0];
    }
    recovered
}

fn is_kernel_module_pointer(pointer: u64, pointer_width: usize) -> bool {
    match pointer_width {
        4 => pointer >= 0x8000_0000 && pointer <= u32::MAX as u64 && pointer & 3 == 0,
        8 => pointer >= 0xffff_8000_0000_0000 && pointer & 7 == 0,
        _ => false,
    }
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset + 8)?.try_into().ok()?,
    ))
}

fn read_pointer(bytes: &[u8], offset: usize, pointer_width: usize) -> Option<u64> {
    match pointer_width {
        4 => Some(read_u32(bytes, offset)? as u64),
        8 => read_u64(bytes, offset),
        _ => None,
    }
}

fn read_uint(bytes: &[u8], offset: usize, width: usize) -> Option<u64> {
    match width {
        4 => Some(read_u32(bytes, offset)? as u64),
        8 => read_u64(bytes, offset),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MODULE_DWARF: &str = "\
<1><0x100><DW_TAG_structure_type> DW_AT_name<module> DW_AT_byte_size<0x00000300> DW_AT_alignment<64>
<2><0x101><DW_TAG_member> DW_AT_name<state> DW_AT_data_member_location<0>
<2><0x102><DW_TAG_member> DW_AT_name<list> DW_AT_data_member_location<8>
<2><0x103><DW_TAG_member> DW_AT_name<name> DW_AT_type<<0x200>> DW_AT_data_member_location<24>
<2><0x104><DW_TAG_member> DW_AT_name<mem> DW_AT_type<<0x210>> DW_AT_data_member_location<80>
<2><0x105><DW_TAG_member> DW_AT_name<refcnt> DW_AT_data_member_location<96>
<1><0x200><DW_TAG_array_type> DW_AT_type<<0x220>>
<2><0x201><DW_TAG_subrange_type> DW_AT_upper_bound<55>
<1><0x210><DW_TAG_array_type> DW_AT_type<<0x230>>
<2><0x211><DW_TAG_subrange_type> DW_AT_upper_bound<6>
<1><0x230><DW_TAG_structure_type> DW_AT_name<module_memory> DW_AT_byte_size<0x48> DW_AT_alignment<8>
<2><0x231><DW_TAG_member> DW_AT_name<base> DW_AT_type<<0x240>> DW_AT_data_member_location<0>
<2><0x232><DW_TAG_member> DW_AT_name<size> DW_AT_type<<0x241>> DW_AT_data_member_location<8>
<1><0x240><DW_TAG_pointer_type> DW_AT_byte_size<8>
<1><0x241><DW_TAG_base_type> DW_AT_byte_size<8> DW_AT_name<unsigned long>
<1><0x250><DW_TAG_structure_type> DW_AT_name<list_head> DW_AT_byte_size<16>
";

    const LEGACY_MODULE_DWARF: &str = "\
<1><0x10><DW_TAG_structure_type> DW_AT_name<module> DW_AT_byte_size<576> DW_AT_alignment<32>
<2><0x11><DW_TAG_member> DW_AT_name<state> DW_AT_type<<0x40>> DW_AT_data_member_location<0>
<2><0x12><DW_TAG_member> DW_AT_name<list> DW_AT_type<<0x20>> DW_AT_data_member_location<4>
<2><0x13><DW_TAG_member> DW_AT_name<name> DW_AT_type<<0x30>> DW_AT_data_member_location<12>
<2><0x14><DW_TAG_member> DW_AT_name<module_core> DW_AT_type<<0x21>> DW_AT_data_member_location<212>
<2><0x15><DW_TAG_member> DW_AT_name<core_size> DW_AT_type<<0x41> Refers to: unsigned int> DW_AT_data_member_location<220>
<1><0x20><DW_TAG_structure_type> DW_AT_name<list_head> DW_AT_byte_size<8>
<1><0x21><DW_TAG_pointer_type> DW_AT_byte_size<4>
<1><0x30><DW_TAG_array_type> DW_AT_type<<0x50>>
<2><0x31><DW_TAG_subrange_type> DW_AT_upper_bound<59>
<1><0x40><DW_TAG_base_type> DW_AT_byte_size<4>
<1><0x41><DW_TAG_base_type> DW_AT_byte_size<4>
<1><0x50><DW_TAG_base_type> DW_AT_byte_size<1> DW_AT_name<char>
";

    #[test]
    fn walks_x64_active_module_list_with_kernel_image_links() {
        let head = 0xffff_ffff_8bbd_8100;
        let nodes = [
            0xffff_ffff_c074_18c8,
            0xffff_ffff_c073_d188,
            0xffff_ffff_c02e_b748,
        ];
        let modules = vec![
            x64_module("alpha", 0x20_0000, [nodes[1], head]),
            x64_module("beta", 0x30_0000, [nodes[2], nodes[0]]),
            x64_module("gamma", 0x40_0000, [head, nodes[1]]),
            x64_module(
                "stale",
                0x50_0000,
                [0xffff_ffff_c088_0000, 0xffff_ffff_c099_0000],
            ),
        ];

        let active =
            walk_active_module_candidates(head, nodes[0], nodes[2], &modules, 8, 8, false).unwrap();
        assert_eq!(
            active
                .iter()
                .map(|index| modules[*index].name.as_str())
                .collect::<Vec<_>>(),
            vec!["alpha", "beta", "gamma"]
        );
    }

    #[test]
    fn x64_symbol_mapping_uses_exact_init_task_relocation() {
        let init_symbol = 0xffff_ffff_8320_fbc0;
        let init_runtime = 0xffff_ffff_8ba0_fbc0;
        let init_physical = 0x1_17a0_fbc0;
        let modules_symbol = 0xffff_ffff_833d_8100;
        assert_eq!(
            map_x64_kernel_symbol(init_symbol, init_runtime, init_physical, modules_symbol,),
            Some((0xffff_ffff_8bbd_8100, 0x1_17bd_8100))
        );
        assert!(
            map_x64_kernel_symbol(
                init_symbol,
                init_runtime + 0x1000,
                init_physical,
                modules_symbol,
            )
            .is_none()
        );
    }

    #[test]
    fn x64_active_module_list_rejects_broken_backlinks() {
        let head = 0xffff_ffff_8bbd_8100;
        let nodes = [0xffff_ffff_c074_18c8, 0xffff_ffff_c073_d188];
        let modules = vec![
            x64_module("alpha", 0x20_0000, [nodes[1], head]),
            x64_module("beta", 0x30_0000, [head, nodes[0] + 8]),
        ];
        assert!(
            walk_active_module_candidates(head, nodes[0], nodes[1], &modules, 8, 8, false)
                .is_none()
        );
    }

    fn x64_module(name: &str, physical: u64, list_links: [u64; 2]) -> LinuxModule {
        LinuxModule {
            file_offset: physical,
            physical_address: Some(physical),
            kernel_virtual_address: None,
            self_reference_valid: None,
            name: name.into(),
            state: 0,
            core_base: Some(0xffff_ffff_a000_0000),
            core_size: Some(0x10000),
            init_base: None,
            init_size: None,
            code_size: None,
            reference_count: Some(1),
            taints: None,
            taint_string: None,
            taint_labels: None,
            validation: "structure_validated",
            list_links,
            active_list_member: None,
            section_status: "not_attempted",
            section_diagnostic: None,
            sections: Vec::new(),
            section_attributes: None,
        }
    }

    #[test]
    fn parses_module_layout_from_profile_dwarf() {
        let profile = LinuxProfile {
            source: "test.zip".into(),
            dwarf: MODULE_DWARF.into(),
            isf: None,
            system_map: None,
        };
        let layout = parse_module_layout(&profile).unwrap();
        assert_eq!(layout.size, 0x300);
        assert_eq!(layout.alignment, 64);
        assert_eq!(layout.pointer_width, 8);
        assert_eq!(layout.size_width, 8);
        assert_eq!(layout.state, 0);
        assert_eq!(layout.list, 8);
        assert_eq!(layout.name, 24);
        assert_eq!(layout.name_len, 56);
        assert_eq!(layout.memory_segments.len(), 7);
        assert_eq!(layout.memory_segments[0], (80, 88));
        assert_eq!(layout.reference_count, Some(96));
    }

    #[test]
    fn parses_legacy_module_core_and_core_size_dwarf_fields() {
        let profile = LinuxProfile {
            source: "legacy-test.zip".into(),
            dwarf: LEGACY_MODULE_DWARF.into(),
            isf: None,
            system_map: None,
        };
        let layout = parse_module_layout(&profile).unwrap();
        assert_eq!(layout.size, 576);
        assert_eq!(layout.pointer_width, 4);
        assert_eq!(layout.size_width, 4);
        assert_eq!(layout.memory_segments, vec![(212, 220)]);
        assert_eq!(layout.reference_count, None);

        let mut bytes = vec![0; layout.size];
        bytes[0..4].copy_from_slice(&0u32.to_le_bytes());
        bytes[4..8].copy_from_slice(&0xc010_0000u32.to_le_bytes());
        bytes[8..12].copy_from_slice(&0xc010_0010u32.to_le_bytes());
        bytes[12..18].copy_from_slice(b"e1000\0");
        bytes[212..216].copy_from_slice(&0xc100_0000u32.to_le_bytes());
        bytes[220..224].copy_from_slice(&0x20000u32.to_le_bytes());
        let candidate = parse_module_candidate(&bytes, 0, 0x1000, Some(0x1000), &layout).unwrap();
        assert_eq!(candidate.name, "e1000");
        assert_eq!(candidate.core_base, Some(0xc100_0000));
        assert_eq!(candidate.core_size, Some(0x20000));
        assert_eq!(candidate.validation, "partial_refcount_unavailable");
    }

    #[test]
    fn parses_module_layout_from_linux_isf() {
        let isf = serde_json::json!({
            "base_types":{
                "long unsigned int":{"size":8},
                "unsigned int":{"size":4}
            },
            "user_types": {
                "module": {
                    "size": 1280,
                    "fields": {
                        "state":{"offset":0},
                        "list":{"offset":8},
                        "name":{"offset":24,"type":{"kind":"array","count":56}},
                        "mem":{"offset":320,"type":{"kind":"array","count":7,"subtype":{"kind":"struct","name":"module_memory"}}},
                        "refcnt":{"offset":1176,"type":{"kind":"struct","name":"atomic_t"}}
                    }
                },
                "module_memory": {
                    "size":72,
                    "fields":{
                        "base":{"offset":0,"type":{"kind":"pointer"}},
                        "size":{"offset":8,"type":{"kind":"base","name":"unsigned int"}}
                    }
                },
                "atomic_t": {
                    "size":4,
                    "fields":{"counter":{"offset":0,"type":{"kind":"base","name":"int"}}}
                },
                "int":{"size":4}
            }
        });
        let layout = parse_module_layout_isf(&isf).unwrap();
        assert_eq!(layout.size, 1280);
        assert_eq!(layout.alignment, 64);
        assert_eq!(layout.pointer_width, 8);
        assert_eq!(layout.size_width, 4);
        assert_eq!(layout.name_len, 56);
        assert_eq!(layout.reference_count, Some(1176));
        assert_eq!(layout.memory_segments.len(), 7);
        assert_eq!(layout.memory_segments[0], (320, 328));
        assert_eq!(layout.memory_segments[6], (752, 760));
    }

    #[test]
    fn parses_and_validates_32_bit_module_candidates() {
        let isf = serde_json::json!({
            "base_types":{"long unsigned int":{"size":4},"unsigned int":{"size":4}},
            "user_types":{
                "module":{"size":128,"fields":{
                    "state":{"offset":0},"list":{"offset":4},
                    "name":{"offset":12,"type":{"kind":"array","count":32}},
                    "mem":{"offset":96,"type":{"kind":"array","count":1,"subtype":{"kind":"struct","name":"module_memory"}}},
                    "refcnt":{"offset":84,"type":{"kind":"struct","name":"atomic_t"}}
                }},
                "module_memory":{"size":8,"fields":{
                    "base":{"offset":0,"type":{"kind":"pointer"}},
                    "size":{"offset":4,"type":{"kind":"base","name":"unsigned int"}}
                }},
                "atomic_t":{"size":4,"fields":{"counter":{"offset":0,"type":{"kind":"base","name":"int"}}}},
                "int":{"size":4}
            }
        });
        let layout = parse_module_layout_isf(&isf).unwrap();
        assert_eq!(layout.pointer_width, 4);
        assert_eq!(layout.size_width, 4);
        assert_eq!(layout.alignment, 8);
        let mut bytes = vec![0; layout.size];
        bytes[0..4].copy_from_slice(&0u32.to_le_bytes());
        bytes[4..8].copy_from_slice(&0xc010_0000u32.to_le_bytes());
        bytes[8..12].copy_from_slice(&0xc010_0010u32.to_le_bytes());
        bytes[12..19].copy_from_slice(b"e1000\0\0");
        bytes[84..88].copy_from_slice(&1u32.to_le_bytes());
        bytes[96..100].copy_from_slice(&0xc100_0000u32.to_le_bytes());
        bytes[100..104].copy_from_slice(&0x20000u32.to_le_bytes());
        let module = parse_module_candidate(&bytes, 0, 0x1000, Some(0x1000), &layout).unwrap();
        assert_eq!(module.name, "e1000");
        assert_eq!(module.core_base, Some(0xc100_0000));
        assert_eq!(module.core_size, Some(0x20000));
        assert_eq!(module.validation, "structure_validated");
    }

    #[test]
    fn supports_legacy_module_core_and_init_layout_isf_fields() {
        let isf = serde_json::json!({
            "base_types":{"long unsigned int":{"size":4},"unsigned int":{"size":4}},
            "user_types":{
                "module":{"size":512,"fields":{
                    "state":{"offset":0},"list":{"offset":4},
                    "name":{"offset":12,"type":{"kind":"array","count":60}},
                    "core_layout":{"offset":256,"type":{"kind":"struct","name":"module_layout"}},
                    "init_layout":{"offset":304,"type":{"kind":"struct","name":"module_layout"}},
                    "refcnt":{"offset":496,"type":{"kind":"struct","name":"atomic_t"}}
                }},
                "module_layout":{"size":48,"fields":{
                    "base":{"offset":0,"type":{"kind":"pointer"}},
                    "size":{"offset":4,"type":{"kind":"base","name":"unsigned int"}}
                }},
                "atomic_t":{"size":4,"fields":{"counter":{"offset":0,"type":{"kind":"base","name":"int"}}}}
            }
        });
        let layout = parse_module_layout_isf(&isf).unwrap();
        assert_eq!(layout.pointer_width, 4);
        assert_eq!(layout.size_width, 4);
        assert_eq!(layout.memory_segments, vec![(256, 260), (304, 308)]);
        let mut bytes = vec![0; layout.size];
        bytes[0..4].copy_from_slice(&0u32.to_le_bytes());
        bytes[4..8].copy_from_slice(&0xc010_0000u32.to_le_bytes());
        bytes[8..12].copy_from_slice(&0xc010_0010u32.to_le_bytes());
        bytes[12..19].copy_from_slice(b"e1000\0\0");
        bytes[256..260].copy_from_slice(&0xc100_0000u32.to_le_bytes());
        bytes[260..264].copy_from_slice(&0x20000u32.to_le_bytes());
        bytes[496..500].copy_from_slice(&2u32.to_le_bytes());
        let module = parse_module_candidate(&bytes, 0, 0x1000, None, &layout).unwrap();
        assert_eq!(module.name, "e1000");
        assert_eq!(module.core_size, Some(0x20000));
    }

    #[test]
    fn walks_a_complete_active_module_list_from_candidate_links() {
        let head = 0xc035_0000;
        let nodes = [0xc100_0000, 0xc100_0100, 0xc100_0200];
        let make_module = |name: &str, next: u64, previous: u64| LinuxModule {
            file_offset: 0,
            physical_address: None,
            kernel_virtual_address: None,
            self_reference_valid: None,
            name: name.to_string(),
            state: 0,
            core_base: None,
            core_size: None,
            init_base: None,
            init_size: None,
            code_size: None,
            reference_count: None,
            taints: None,
            taint_string: None,
            taint_labels: None,
            validation: "partial_refcount_unavailable",
            list_links: [next, previous],
            active_list_member: None,
            section_status: "not_attempted",
            section_diagnostic: None,
            sections: Vec::new(),
            section_attributes: None,
        };
        let modules = vec![
            make_module("first", nodes[1], head),
            make_module("second", nodes[2], nodes[0]),
            make_module("third", head, nodes[1]),
        ];
        assert_eq!(
            walk_active_module_candidates(head, nodes[0], nodes[2], &modules, 4, 4, false),
            Some(vec![0, 1, 2])
        );

        let mut broken = modules.clone();
        broken[2].list_links[0] = nodes[0];
        assert!(
            walk_active_module_candidates(head, nodes[0], nodes[2], &broken, 4, 4, false).is_none()
        );

        let mut ambiguous = modules.clone();
        ambiguous.push(make_module("duplicate", nodes[1], head));
        assert!(
            walk_active_module_candidates(head, nodes[0], nodes[2], &ambiguous, 4, 4, false)
                .is_none()
        );
    }

    #[test]
    fn resolves_kernel_globals_from_system_map_and_isf_symbols() {
        let mut profile = LinuxProfile {
            source: "profile.zip".into(),
            dwarf: String::new(),
            isf: None,
            system_map: Some("c03535e0 D modules\nc034e300 D init_task\n".into()),
        };
        assert_eq!(linux_symbol_address(&profile, "modules"), Some(0xc035_35e0));
        assert_eq!(linux_symbol_address(&profile, "missing"), None);

        profile.isf = Some(serde_json::json!({
            "symbols":{"modules":{"address":0xc03535e0u64}}
        }));
        profile.system_map = None;
        assert_eq!(linux_symbol_address(&profile, "modules"), Some(0xc035_35e0));
    }

    #[test]
    fn validates_module_candidates_and_rejects_noise() {
        let layout = ModuleLayout {
            size: 0x100,
            alignment: 64,
            pointer_width: 8,
            size_width: 8,
            state: 0,
            list: 8,
            name: 24,
            name_len: 56,
            reference_count: Some(96),
            taints: None,
            memory_segments: vec![(80, 88)],
            module_memory_types: None,
            self_pointer: None,
            section_attributes: None,
            section_layout: None,
        };
        let mut bytes = vec![0; 0x100];
        bytes[0..4].copy_from_slice(&0u32.to_le_bytes());
        bytes[8..16].copy_from_slice(&0xffff_ffff_c064_2250u64.to_le_bytes());
        bytes[16..24].copy_from_slice(&0xffff_ffff_c064_2260u64.to_le_bytes());
        bytes[24..32].copy_from_slice(b"e1000e\0\0");
        bytes[80..88].copy_from_slice(&0xffff_ffff_c000_0000u64.to_le_bytes());
        bytes[88..96].copy_from_slice(&0x20000u64.to_le_bytes());
        bytes[96..100].copy_from_slice(&1u32.to_le_bytes());
        let found = parse_module_candidate(&bytes, 0, 0x1000, Some(0x2000), &layout).unwrap();
        assert_eq!(found.name, "e1000e");
        assert_eq!(found.state, 0);
        assert_eq!(found.core_base, Some(0xffff_ffff_c000_0000));
        assert_eq!(found.core_size, Some(0x20000));
        assert_eq!(found.reference_count, Some(1));
        assert_eq!(found.file_offset, 0x1000);
        assert_eq!(found.physical_address, Some(0x2000));

        bytes[8..16].fill(0);
        assert!(parse_module_candidate(&bytes, 0, 0, None, &layout).is_none());
    }
}
