use anyhow::{Context, Result};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::path::Path;

use crate::image::MemoryImage;
use crate::windows_processes::{WindowsProcessResult, scan_windows_processes};
use crate::windows_registry::extract_windows_registry_from_hives;
use crate::windows_registry_hives::{WindowsRegistryHiveResult, extract_windows_registry_hives};
use crate::windows_service_sids::extract_windows_service_sids_from_services;
use crate::windows_services::extract_windows_services_with_hives;
use crate::windows_symbols::read_windows_pdb_type_layouts;
use crate::windows_x86_paging::{
    WindowsX86PagingMode, detect_xp_paging_mode, read_xp_range, translate_xp_address,
};
use crate::x86_paging::{read_virtual_range_windows_x86_64, translate_windows_x86_64};

const WIN7_X64: &str = "Windows 6.1.7601 x64";
const XP_SP2_X86: &str = "Windows XP SP2 x86";
const XP_SP3_X86: &str = "Windows XP SP3 x86";
const MAX_GROUPS_PER_TOKEN: usize = 1024;
const MAX_SID_SUBAUTHORITIES: usize = 15;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsSid {
    pub sid: String,
    pub name: Option<String>,
    pub attributes: u32,
    pub attribute_flags: Vec<&'static str>,
    pub source_file_offset: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsSidProcess {
    pub pid: u64,
    pub image_name: String,
    pub process_kernel_address: Option<u64>,
    pub active_list_member: Option<bool>,
    pub token_kernel_address: Option<u64>,
    pub token_reference_file_offset: Option<u64>,
    pub token_reference_source: Option<&'static str>,
    pub status: &'static str,
    pub diagnostic: Option<String>,
    pub sids: Vec<WindowsSid>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsSidsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub symbol_source: Option<String>,
    pub processes: Vec<WindowsSidProcess>,
    pub process_count: usize,
    pub sid_count: usize,
    pub profile_name_resolution_status: &'static str,
    pub service_name_resolution_status: &'static str,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Copy, Debug)]
struct SidLayout {
    eprocess_size: u64,
    eprocess_token: u64,
    token_size: u64,
    token_group_count: u64,
    token_groups: u64,
    group_size: u64,
    group_sid: u64,
    group_attributes: u64,
    sid_size: u64,
    sid_revision: u64,
    sid_count: u64,
    sid_authority: u64,
    sid_subauthority: u64,
    pointer_width: usize,
    fast_ref_count_mask: u64,
}

pub fn scan_windows_sids(
    image: &MemoryImage,
    pid: Option<u64>,
    max_results: usize,
) -> Result<WindowsSidsResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    extract_windows_sids(image, &processes, pid, max_results)
}

pub fn extract_windows_sids(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    pid: Option<u64>,
    max_results: usize,
) -> Result<WindowsSidsResult> {
    extract_windows_sids_with_hives(image, processes, None, pid, max_results)
}

pub fn extract_windows_sids_with_hives(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    registry_hives: Option<&WindowsRegistryHiveResult>,
    pid: Option<u64>,
    max_results: usize,
) -> Result<WindowsSidsResult> {
    let max_results = max_results.clamp(1, 100_000);
    let mut result = base_result(processes, max_results);
    let selected_layout = processes.selected_layout.unwrap_or_default();
    let is_xp = matches!(selected_layout, XP_SP2_X86 | XP_SP3_X86);
    let paging_mode = if is_xp {
        let Some(system_dtb) = processes
            .processes
            .iter()
            .find(|process| process.pid == 4)
            .map(|process| process.directory_table_base)
            .filter(|dtb| *dtb != 0)
        else {
            result.status = "blocked";
            result
                .limitations
                .push("XP SID reads require the System process paging root.");
            return Ok(result);
        };
        match detect_xp_paging_mode(image, system_dtb) {
            Ok(mode) => Some(mode),
            Err(_) => {
                result.status = "blocked";
                result.limitations.push(
                    "XP PAE or non-PAE mode could not be uniquely validated from the KPCR self pointer.",
                );
                return Ok(result);
            }
        }
    } else {
        None
    };
    let layout = if selected_layout == WIN7_X64 {
        Some(win7_x64_sid_layout())
    } else if is_xp {
        Some(xp_sp3_x86_sid_layout())
    } else if selected_layout == "PDB-derived AMD64 EPROCESS" {
        let Some(pdb_path) = processes.symbol_source.as_deref() else {
            result.status = "blocked";
            result.limitations.push(
                "PDB-derived AMD64 SID extraction requires the verified kernel PDB used to describe EPROCESS and token fields.",
            );
            return Ok(result);
        };
        read_sid_layout(Path::new(pdb_path))?
    } else {
        None
    };
    let Some(layout) = layout else {
        result.status = "blocked";
        result.limitations.push(
            "SID decoding supports Windows 7 SP1 x64, XP SP2/SP3 x86, or AMD64 layouts described by a matching PDB.",
        );
        return Ok(result);
    };

    let mut output = Vec::new();
    let mut sid_count = 0usize;
    let mut truncated = false;
    for process in processes
        .processes
        .iter()
        .filter(|p| pid.is_none_or(|wanted| p.pid == wanted))
    {
        if sid_count >= max_results {
            truncated = true;
            break;
        }
        let mut row = WindowsSidProcess {
            pid: process.pid,
            image_name: process.image_name.clone(),
            process_kernel_address: process.kernel_virtual_address,
            active_list_member: process.active_list_member,
            token_kernel_address: None,
            token_reference_file_offset: None,
            token_reference_source: None,
            status: "unavailable",
            diagnostic: None,
            sids: Vec::new(),
        };
        let pointer_width = layout.pointer_width as u64;
        if layout.eprocess_token.saturating_add(pointer_width) > layout.eprocess_size {
            row.diagnostic = Some("The token field exceeds the selected EPROCESS layout.".into());
            output.push(row);
            continue;
        }
        let token_reference_file_offset = process
            .file_offset
            .checked_add(layout.eprocess_token)
            .filter(|offset| offset.saturating_add(pointer_width) <= image.len());
        let token_ref = process
            .kernel_virtual_address
            .and_then(|process_address| process_address.checked_add(layout.eprocess_token))
            .and_then(|token_field| {
                read_process_range(
                    image,
                    process.directory_table_base,
                    token_field,
                    layout.pointer_width,
                    paging_mode,
                )
                .ok()
                .filter(|bytes| bytes.len() == layout.pointer_width)
            });
        let (token_ref, token_reference_source) = if let Some(bytes) = token_ref {
            (bytes, "translated_eprocess_virtual_address")
        } else if let Some(offset) = token_reference_file_offset {
            match image.read_file_range(offset, layout.pointer_width) {
                Ok(bytes) if bytes.len() == layout.pointer_width => {
                    (bytes.to_vec(), "process_candidate_file_offset")
                }
                Ok(_) => {
                    row.diagnostic = Some(
                        "The EPROCESS token fast-reference field was partially readable by file offset."
                            .into(),
                    );
                    output.push(row);
                    continue;
                }
                Err(error) => {
                    row.diagnostic = Some(format!(
                        "Cannot read the process token fast reference by file offset: {error:#}"
                    ));
                    output.push(row);
                    continue;
                }
            }
        } else {
            row.diagnostic = Some("The EPROCESS token fast-reference field is unreadable by virtual address and its candidate file offset is outside the image.".into());
            output.push(row);
            continue;
        };
        let fast_ref =
            read_pointer(&token_ref, layout.pointer_width).expect("checked token pointer width");
        row.token_reference_file_offset = token_reference_file_offset;
        row.token_reference_source = Some(token_reference_source);
        let token = fast_ref & !layout.fast_ref_count_mask;
        let kernel_minimum = if layout.pointer_width == 8 {
            0xffff_8000_0000_0000
        } else {
            0x8000_0000
        };
        let token_alignment_mask = if layout.pointer_width == 8 { 0xf } else { 0x7 };
        if token < kernel_minimum || token & token_alignment_mask != 0 {
            row.diagnostic = Some(
                "The token fast reference does not contain an aligned kernel token address.".into(),
            );
            output.push(row);
            continue;
        }
        row.token_kernel_address = Some(token);
        if layout.token_group_count.saturating_add(4) > layout.token_size
            || layout.token_groups.saturating_add(pointer_width) > layout.token_size
        {
            row.diagnostic =
                Some("The user/group fields exceed the selected _TOKEN layout.".into());
            output.push(row);
            continue;
        }
        let token_fields = read_process_range(
            image,
            process.directory_table_base,
            token,
            layout.token_size as usize,
            paging_mode,
        );
        let token_fields = match token_fields {
            Ok(bytes) if bytes.len() == layout.token_size as usize => bytes,
            Ok(_) => {
                row.diagnostic = Some("The token structure was partially readable.".into());
                output.push(row);
                continue;
            }
            Err(error) => {
                row.diagnostic = Some(format!("Cannot read token fields: {error:#}"));
                output.push(row);
                continue;
            }
        };
        let count = read_u32(&token_fields, layout.token_group_count as usize)
            .context("token group count is out of range")? as usize;
        let groups = read_pointer_at(
            &token_fields,
            layout.token_groups as usize,
            layout.pointer_width,
        )
        .context("token group pointer is out of range")?;
        if count > MAX_GROUPS_PER_TOKEN {
            row.diagnostic = Some(format!(
                "Token reports {count} groups, exceeding the safety bound of {MAX_GROUPS_PER_TOKEN}."
            ));
            output.push(row);
            continue;
        }
        let group_array_alignment_mask = if layout.pointer_width == 8 { 7 } else { 3 };
        if count > 0 && (groups < kernel_minimum || groups & group_array_alignment_mask != 0) {
            row.diagnostic = Some(
                "The token user/group array pointer is not a canonical aligned kernel address."
                    .into(),
            );
            output.push(row);
            continue;
        }
        row.status = "read";
        for index in 0..count {
            if sid_count >= max_results {
                truncated = true;
                row.status = "partial";
                row.diagnostic = Some("SID rows reached the configured result limit.".into());
                break;
            }
            let Some(group_address) =
                groups.checked_add((index as u64).saturating_mul(layout.group_size))
            else {
                row.status = "partial";
                row.diagnostic = Some(format!("Token group {index} address overflowed."));
                break;
            };
            let group_bytes = match read_process_range(
                image,
                process.directory_table_base,
                group_address,
                layout.group_size as usize,
                paging_mode,
            ) {
                Ok(bytes) if bytes.len() == layout.group_size as usize => bytes,
                Ok(_) => {
                    row.status = "partial";
                    row.diagnostic = Some(format!("Token group {index} was partially readable."));
                    break;
                }
                Err(error) => {
                    row.status = "partial";
                    row.diagnostic = Some(format!("Cannot read token group {index}: {error:#}"));
                    break;
                }
            };
            let sid_address = read_pointer_at(
                &group_bytes,
                layout.group_sid as usize,
                layout.pointer_width,
            )
            .context("group SID pointer is out of range")?;
            let attributes = read_u32(&group_bytes, layout.group_attributes as usize)
                .context("PDB-derived group attributes are out of range")?;
            match read_sid(
                image,
                process.directory_table_base,
                sid_address,
                &layout,
                paging_mode,
            ) {
                Ok((sid, file_offset)) => {
                    row.sids.push(WindowsSid {
                        name: known_sid_name(&sid).map(str::to_string),
                        sid,
                        attributes,
                        attribute_flags: sid_attribute_flags(attributes),
                        source_file_offset: file_offset,
                    });
                    sid_count = sid_count.saturating_add(1);
                }
                Err(error) => {
                    row.status = "partial";
                    row.diagnostic = Some(format!(
                        "Cannot decode token SID at group {index}: {error:#}"
                    ));
                    break;
                }
            }
        }
        output.push(row);
        if truncated {
            break;
        }
    }
    let profile_sids = output
        .iter()
        .flat_map(|process| &process.sids)
        .any(|sid| sid.name.is_none() && is_profile_sid(&sid.sid));
    let service_sids = output
        .iter()
        .flat_map(|process| &process.sids)
        .any(|sid| sid.name.is_none() && is_service_sid(&sid.sid));
    let owned_hives = if (profile_sids || service_sids) && registry_hives.is_none() {
        extract_windows_registry_hives(image, processes, 10_000).ok()
    } else {
        None
    };
    let hives = registry_hives.or(owned_hives.as_ref());
    let (profile_name_resolution_status, profile_names) =
        resolve_profile_names(image, processes, hives, &output);
    let (service_name_resolution_status, service_names) =
        resolve_service_names(image, processes, hives, &output);
    for process in &mut output {
        for sid in &mut process.sids {
            if sid.name.is_none() {
                sid.name = profile_names
                    .get(&sid.sid)
                    .or_else(|| service_names.get(&sid.sid))
                    .cloned();
            }
        }
    }
    let process_count = output.len();
    let partial = output.iter().any(|row| row.status != "read")
        || processes.status != "found"
        || processes.active_list_status != "complete";
    result.processes = output;
    result.process_count = process_count;
    result.sid_count = sid_count;
    result.profile_name_resolution_status = profile_name_resolution_status;
    result.service_name_resolution_status = service_name_resolution_status;
    result.truncated = truncated;
    result.status = if process_count == 0 {
        if pid.is_some()
            && processes.status == "found"
            && processes.active_list_status == "complete"
        {
            "not_found"
        } else {
            "incomplete"
        }
    } else if partial || truncated {
        "incomplete"
    } else {
        "found"
    };
    result.completed_checks.extend([
        "Process candidates and active-list status came from the Windows process scanner.".into(),
        "Primary-token user/group SIDs and attributes were decoded using a fixed supported profile or matching PDB structure layouts.".into(),
    ]);
    if let Some(mode) = paging_mode {
        result.completed_checks.push(format!(
            "XP page-table mode was uniquely validated as {} from the KPCR self pointer.",
            if mode == WindowsX86PagingMode::Pae {
                "PAE"
            } else {
                "non-PAE"
            }
        ));
    }
    Ok(result)
}

fn resolve_profile_names(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    provided_hives: Option<&WindowsRegistryHiveResult>,
    sid_processes: &[WindowsSidProcess],
) -> (&'static str, HashMap<String, String>) {
    let profile_sids = sid_processes
        .iter()
        .flat_map(|process| &process.sids)
        .filter(|sid| sid.name.is_none() && is_profile_sid(&sid.sid))
        .map(|sid| sid.sid.clone())
        .collect::<HashSet<_>>();
    if profile_sids.is_empty() {
        return ("not_needed", HashMap::new());
    }

    let Some(hives) = provided_hives else {
        return ("unavailable", HashMap::new());
    };
    let Ok(registry) = extract_windows_registry_from_hives(
        image,
        processes,
        hives,
        Some("software"),
        Some("Microsoft\\Windows NT\\CurrentVersion\\ProfileList"),
        10_000,
        1,
    ) else {
        return ("unavailable", HashMap::new());
    };
    let mut names = HashMap::new();
    for key in &registry.keys {
        let Some(sid) = key.path.rsplit('\\').next() else {
            continue;
        };
        if !profile_sids.contains(sid) {
            continue;
        }
        let Some(path) = key.values.iter().find_map(|value| {
            (value.name.eq_ignore_ascii_case("ProfileImagePath")
                && matches!(value.value_type, 1 | 2)
                && value.data_status == "read")
                .then_some(value.data_display.as_deref())
                .flatten()
        }) else {
            continue;
        };
        let normalized = path.trim_matches(['\\', '/']);
        let profile_name = normalized.rsplit(['\\', '/']).next().unwrap_or(normalized);
        if !profile_name.is_empty() {
            names.insert(sid.to_string(), profile_name.to_string());
        }
    }
    let status = if names.is_empty() {
        match registry.status {
            "not_found" | "blocked" | "unsupported" => "unavailable",
            _ => "partial",
        }
    } else if names.len() == profile_sids.len() && registry.status == "found" {
        "found"
    } else {
        "partial"
    };
    (status, names)
}

fn resolve_service_names(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    registry_hives: Option<&WindowsRegistryHiveResult>,
    sid_processes: &[WindowsSidProcess],
) -> (&'static str, HashMap<String, String>) {
    let service_sids = sid_processes
        .iter()
        .flat_map(|process| &process.sids)
        .filter(|sid| sid.name.is_none() && is_service_sid(&sid.sid))
        .map(|sid| sid.sid.clone())
        .collect::<HashSet<_>>();
    if service_sids.is_empty() {
        return ("not_needed", HashMap::new());
    }
    let Some(hives) = registry_hives else {
        return ("unavailable", HashMap::new());
    };
    let Ok(services) = extract_windows_services_with_hives(image, processes, hives, 100_000) else {
        return ("unavailable", HashMap::new());
    };
    let Ok(service_sid_rows) = extract_windows_service_sids_from_services(&services, 100_000)
    else {
        return ("unavailable", HashMap::new());
    };
    let mut names = HashMap::new();
    for row in service_sid_rows.service_sids {
        if service_sids.contains(&row.sid) {
            names.insert(row.sid, row.service_name);
        }
    }
    let status = if services.registry_service_status != "found" {
        if names.is_empty() {
            "unavailable"
        } else {
            "partial"
        }
    } else if names.is_empty() {
        "not_found"
    } else if names.len() == service_sids.len() {
        "found"
    } else {
        "partial"
    };
    (status, names)
}

fn is_service_sid(sid: &str) -> bool {
    let Some(subauthorities) = sid.strip_prefix("S-1-5-80-") else {
        return false;
    };
    let parts = subauthorities.split('-').collect::<Vec<_>>();
    parts.len() == 5 && parts.iter().all(|value| value.parse::<u32>().is_ok())
}

fn is_profile_sid(sid: &str) -> bool {
    let Some(rest) = sid.strip_prefix("S-1-5-21-") else {
        return false;
    };
    let parts = rest.split('-').collect::<Vec<_>>();
    parts.len() == 4 && parts.iter().all(|part| part.parse::<u32>().is_ok())
}

fn read_sid(
    image: &MemoryImage,
    dtb: u64,
    address: u64,
    layout: &SidLayout,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<(String, Option<u64>)> {
    let kernel_minimum = if layout.pointer_width == 8 {
        0xffff_8000_0000_0000
    } else {
        0x8000_0000
    };
    anyhow::ensure!(
        address >= kernel_minimum && address & 3 == 0,
        "SID pointer is not an aligned kernel address"
    );
    anyhow::ensure!(
        layout.sid_revision < layout.sid_size
            && layout.sid_count < layout.sid_size
            && layout.sid_authority.saturating_add(6) <= layout.sid_size
            && layout.sid_subauthority.saturating_add(4) <= layout.sid_size,
        "SID fields exceed the selected _SID layout"
    );
    let header = read_process_range(image, dtb, address, layout.sid_size as usize, paging_mode)?;
    anyhow::ensure!(
        header.len() == layout.sid_size as usize,
        "SID header is partially readable"
    );
    let revision = *header
        .get(layout.sid_revision as usize)
        .context("SID revision offset out of range")?;
    let count = *header
        .get(layout.sid_count as usize)
        .context("SID count offset out of range")? as usize;
    anyhow::ensure!(
        count <= MAX_SID_SUBAUTHORITIES,
        "SID has {count} subauthorities; maximum is {MAX_SID_SUBAUTHORITIES}"
    );
    let authority_bytes = header
        .get(layout.sid_authority as usize..layout.sid_authority as usize + 6)
        .context("SID authority offset out of range")?;
    let authority = authority_bytes
        .iter()
        .fold(0u64, |value, byte| (value << 8) | u64::from(*byte));
    let length = (layout.sid_subauthority as usize)
        .checked_add(count.checked_mul(4).context("SID length overflow")?)
        .context("SID length overflow")?;
    let bytes = read_process_range(image, dtb, address, length, paging_mode)?;
    anyhow::ensure!(bytes.len() == length, "SID body is partially readable");
    let mut sid = format!("S-{revision}-{authority}");
    for index in 0..count {
        let offset = layout.sid_subauthority as usize + index * 4;
        let value = read_u32(&bytes, offset).context("SID subauthority offset out of range")?;
        sid.push_str(&format!("-{value}"));
    }
    let file_offset =
        translate_process_address(image, dtb, address, layout.pointer_width, paging_mode)
            .ok()
            .flatten()
            .and_then(|physical| image.physical_to_file_offset(physical));
    Ok((sid, file_offset))
}

fn read_sid_layout(path: &Path) -> Result<Option<SidLayout>> {
    let types = read_windows_pdb_type_layouts(
        path,
        &[
            "_EPROCESS",
            "_EX_FAST_REF",
            "_TOKEN",
            "_SID_AND_ATTRIBUTES",
            "_SID",
        ],
    )?;
    let (Some(eprocess), Some(fast_ref), Some(token), Some(group), Some(sid)) = (
        types.get("_EPROCESS"),
        types.get("_EX_FAST_REF"),
        types.get("_TOKEN"),
        types.get("_SID_AND_ATTRIBUTES"),
        types.get("_SID"),
    ) else {
        return Ok(None);
    };
    let (
        Some(&eprocess_token),
        Some(&(ref_offset, ref_position, ref_width)),
        Some(&token_group_count),
        Some(&token_groups),
        Some(&group_sid),
        Some(&group_attributes),
        Some(&sid_revision),
        Some(&sid_count),
        Some(&sid_authority),
        Some(&sid_subauthority),
    ) = (
        eprocess.members.get("Token"),
        fast_ref.bitfields.get("RefCnt"),
        token.members.get("UserAndGroupCount"),
        token.members.get("UserAndGroups"),
        group.members.get("Sid"),
        group.members.get("Attributes"),
        sid.members.get("Revision"),
        sid.members.get("SubAuthorityCount"),
        sid.members.get("IdentifierAuthority"),
        sid.members.get("SubAuthority"),
    )
    else {
        return Ok(None);
    };
    if ref_offset != 0
        || ref_position != 0
        || !(1..=8).contains(&ref_width)
        || eprocess_token.saturating_add(8) > eprocess.size
        || group.size < 8
        || group.size > 64
        || sid.size < 12
        || sid.size > 64
        || token.size > 0x10000
        || token_group_count.saturating_add(4) > token.size
        || token_groups.saturating_add(8) > token.size
        || group_sid.saturating_add(8) > group.size
        || group_attributes.saturating_add(4) > group.size
        || [sid_revision, sid_count]
            .iter()
            .any(|offset| *offset >= sid.size)
        || sid_authority.saturating_add(6) > sid.size
        || sid_subauthority.saturating_add(4) > sid.size
    {
        return Ok(None);
    }
    Ok(Some(SidLayout {
        eprocess_size: eprocess.size,
        eprocess_token,
        token_size: token.size,
        token_group_count,
        token_groups,
        group_size: group.size,
        group_sid,
        group_attributes,
        sid_size: sid.size,
        sid_revision,
        sid_count,
        sid_authority,
        sid_subauthority,
        pointer_width: 8,
        fast_ref_count_mask: (1u64 << ref_width) - 1,
    }))
}

fn win7_x64_sid_layout() -> SidLayout {
    SidLayout {
        eprocess_size: 0x210,
        eprocess_token: 0x208,
        token_size: 0x310,
        token_group_count: 0x78,
        token_groups: 0x90,
        group_size: 0x10,
        group_sid: 0,
        group_attributes: 8,
        sid_size: 0xc,
        sid_revision: 0,
        sid_count: 1,
        sid_authority: 2,
        sid_subauthority: 8,
        pointer_width: 8,
        fast_ref_count_mask: 0xf,
    }
}

fn xp_sp3_x86_sid_layout() -> SidLayout {
    SidLayout {
        eprocess_size: 0xcc,
        eprocess_token: 0xc8,
        token_size: 0xa8,
        token_group_count: 0x4c,
        token_groups: 0x68,
        group_size: 8,
        group_sid: 0,
        group_attributes: 4,
        sid_size: 0xc,
        sid_revision: 0,
        sid_count: 1,
        sid_authority: 2,
        sid_subauthority: 8,
        pointer_width: 4,
        fast_ref_count_mask: 0x7,
    }
}

fn read_process_range(
    image: &MemoryImage,
    dtb: u64,
    address: u64,
    length: usize,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<Vec<u8>> {
    match paging_mode {
        Some(mode) => read_xp_range(image, dtb, mode, address, length),
        None => read_virtual_range_windows_x86_64(image, dtb, address, length),
    }
}

fn translate_process_address(
    image: &MemoryImage,
    dtb: u64,
    address: u64,
    pointer_width: usize,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<Option<u64>> {
    if pointer_width == 4 {
        translate_xp_address(
            image,
            dtb,
            paging_mode.context("XP paging mode was not validated")?,
            address,
        )
    } else {
        translate_windows_x86_64(image, dtb, address)
    }
}

fn read_pointer(bytes: &[u8], pointer_width: usize) -> Option<u64> {
    match pointer_width {
        4 => Some(u64::from(u32::from_le_bytes(
            bytes.get(..4)?.try_into().ok()?,
        ))),
        8 => Some(u64::from_le_bytes(bytes.get(..8)?.try_into().ok()?)),
        _ => None,
    }
}

fn read_pointer_at(bytes: &[u8], offset: usize, pointer_width: usize) -> Option<u64> {
    read_pointer(bytes.get(offset..)?, pointer_width)
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}
fn sid_attribute_flags(value: u32) -> Vec<&'static str> {
    [
        (0x0000_0001, "Mandatory"),
        (0x0000_0002, "EnabledByDefault"),
        (0x0000_0004, "Enabled"),
        (0x0000_0008, "Owner"),
        (0x0000_0010, "UseForDenyOnly"),
        (0x0000_0020, "Integrity"),
        (0x0000_0040, "IntegrityEnabled"),
        (0x2000_0000, "Resource"),
        (0xC000_0000, "LogonId"),
    ]
    .into_iter()
    .filter_map(|(mask, name)| (value & mask != 0).then_some(name))
    .collect()
}

fn known_sid_name(sid: &str) -> Option<&'static str> {
    Some(match sid {
        "S-1-0" => "Null Authority",
        "S-1-0-0" => "Nobody",
        "S-1-1" => "World Authority",
        "S-1-1-0" => "Everyone",
        "S-1-2" => "Local Authority",
        "S-1-3" => "Creator Authority",
        "S-1-3-0" => "Creator Owner",
        "S-1-3-1" => "Creator Group",
        "S-1-3-2" => "Creator Owner Server",
        "S-1-3-3" => "Creator Group Server",
        "S-1-3-4" => "Owner Rights",
        "S-1-4" => "Non-unique Authority",
        "S-1-5" => "NT Authority",
        "S-1-5-1" => "Dialup",
        "S-1-5-2" => "Network",
        "S-1-5-3" => "Batch",
        "S-1-5-4" => "Interactive",
        "S-1-5-6" => "Service",
        "S-1-5-7" => "Anonymous",
        "S-1-5-8" => "Proxy",
        "S-1-5-9" => "Enterprise Domain Controllers",
        "S-1-5-10" => "Principal Self",
        "S-1-5-11" => "Authenticated Users",
        "S-1-5-12" => "Restricted Code",
        "S-1-5-13" => "Terminal Server Users",
        "S-1-5-14" => "Remote Interactive Logon",
        "S-1-5-15" => "This Organization",
        "S-1-5-17" => "This Organization (Used by the default IIS user)",
        "S-1-5-18" => "Local System",
        "S-1-5-19" => "NT Authority",
        "S-1-5-20" => "NT Authority",
        "S-1-5-32-544" => "Administrators",
        "S-1-5-32-545" => "Users",
        "S-1-5-32-546" => "Guests",
        "S-1-5-32-547" => "Power Users",
        "S-1-5-32-548" => "Account Operators",
        "S-1-5-32-549" => "Server Operators",
        "S-1-5-32-550" => "Print Operators",
        "S-1-5-32-551" => "Backup Operators",
        "S-1-5-32-552" => "Replicators",
        "S-1-5-32-554" => "BUILTIN\\Pre-Windows 2000 Compatible Access",
        "S-1-5-32-555" => "BUILTIN\\Remote Desktop Users",
        "S-1-5-32-556" => "BUILTIN\\Network Configuration Operators",
        "S-1-5-32-557" => "BUILTIN\\Incoming Forest Trust Builders",
        "S-1-5-32-558" => "BUILTIN\\Performance Monitor Users",
        "S-1-5-32-559" => "BUILTIN\\Performance Log Users",
        "S-1-5-32-560" => "BUILTIN\\Windows Authorization Access Group",
        "S-1-5-32-561" => "BUILTIN\\Terminal Server License Servers",
        "S-1-5-32-562" => "BUILTIN\\Distributed COM Users",
        "S-1-5-32-568" => "BUILTIN\\IIS IUSRS",
        "S-1-5-32-569" => "Cryptographic Operators",
        "S-1-5-32-573" => "BUILTIN\\Event Log Readers",
        "S-1-5-32-574" => "BUILTIN\\Certificate Service DCOM Access",
        "S-1-5-32-575" => "RDS Remote Application Services",
        "S-1-5-32-576" => "RDS Endpoint Servers",
        "S-1-5-32-577" => "RDS Management Servers",
        "S-1-5-32-578" => "Hyper-V Admins",
        "S-1-5-32-579" => "Access Control Assistance Ops",
        "S-1-5-32-580" => "Remote Management Users",
        "S-1-5-33" => "Write Restricted",
        "S-1-5-64-14" => "SChannel Authentication",
        "S-1-5-64-21" => "Digest Authentication",
        "S-1-5-80" => "NT Service",
        "S-1-5-86-1544737700-199408000-2549878335-3519669259-381336952" => "WMI (Local Service)",
        "S-1-5-86-615999462-62705297-2911207457-59056572-3668589837" => "WMI (Network Service)",
        "S-1-5-1000" => "Other Organization",
        "S-1-16-4096" => "Low Mandatory Level",
        "S-1-16-8448" => "Medium Plus Mandatory Level",
        "S-1-5-113" => "Local Account",
        "S-1-5-114" => "Local Account (Member of Administrators)",
        "S-1-5-64-10" => "NTLM Authentication",
        "S-1-16-0" => "Untrusted Mandatory Level",
        "S-1-16-8192" => "Medium Mandatory Level",
        "S-1-16-12288" => "High Mandatory Level",
        "S-1-16-16384" => "System Mandatory Level",
        "S-1-16-20480" => "Protected Process Mandatory Level",
        "S-1-16-28672" => "Secure Process Mandatory Level",
        "S-1-18-1" => "Authentication Authority Asserted Identity",
        "S-1-18-2" => "Service Asserted Identity",
        "S-1-15-2-1" => "Application Package Context",
        "S-1-5-65-1" => "This Organization Certificate (Kerberos PAC)",
        "S-1-5-84-0-0-0-0-0" => "Usermode Drivers",
        "S-1-2-0" => "Local (Users with the ability to log in locally)",
        "S-1-2-1" => "Console Logon (Users who are logged onto the physical console)",
        value if value.starts_with("S-1-5-5-") => "Logon Session",
        value if is_profile_sid(value) => match value.rsplit('-').next()? {
            "500" => "Administrator",
            "501" => "Guest",
            "502" => "KRBTGT",
            "512" => "Domain Admins",
            "513" => "Domain Users",
            "514" => "Domain Guests",
            "515" => "Domain Computers",
            "516" => "Domain Controllers",
            "517" => "Cert Publishers",
            "518" => "Schema Admins",
            "519" => "Enterprise Admins",
            "520" => "Group Policy Creator Owners",
            "521" => "Read-Only Domain Controllers",
            "522" => "Cloneable Domain Controllers",
            "525" => "Protected Users",
            "496" => "Enterprise Read-Only Domain Controllers",
            "497" => "Read-Only Domain Controllers",
            "533" => "RAS and IAS Servers",
            "553" => "RAS Servers",
            _ => return None,
        },
        _ => return None,
    })
}

fn base_result(processes: &WindowsProcessResult, max_results: usize) -> WindowsSidsResult {
    WindowsSidsResult {
        extractor: "windows_sids",
        status: "incomplete",
        selected_layout: processes.selected_layout,
        symbol_source: processes.symbol_source.clone(),
        processes: Vec::new(),
        process_count: 0,
        sid_count: 0,
        profile_name_resolution_status: "not_attempted",
        service_name_resolution_status: "not_attempted",
        result_limit: max_results,
        truncated: false,
        completed_checks: processes
            .completed_checks
            .iter()
            .map(|check| (*check).to_string())
            .collect(),
        limitations: vec![
            "SIDs describe the process primary token; an impersonation token can give a thread a different identity.",
            "Volatility 2's built-in SID labels and common domain RID labels are resolved; ProfileList user names and NT SERVICE names are looked up from recovered hives when available. Custom domain group names may remain unresolved.",
            "Fixed layouts cover Windows 7 SP1 x64 and XP SP2/SP3 x86; other AMD64 layouts require a matching kernel PDB and readable token memory.",
            "Processes outside a complete active-process list may be stale; active-list membership is preserved per row.",
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::known_sid_name;

    #[test]
    fn labels_common_well_known_sids_and_leaves_custom_accounts_unresolved() {
        assert_eq!(known_sid_name("S-1-5-18"), Some("Local System"));
        assert_eq!(known_sid_name("S-1-5-32-544"), Some("Administrators"));
        assert_eq!(
            known_sid_name("S-1-16-8192"),
            Some("Medium Mandatory Level")
        );
        assert_eq!(known_sid_name("S-1-5-5-0-266373"), Some("Logon Session"));
        assert_eq!(
            known_sid_name("S-1-5-21-1436863340-1643918414-1194066286-513"),
            Some("Domain Users")
        );
        assert_eq!(
            known_sid_name("S-1-16-0"),
            Some("Untrusted Mandatory Level")
        );
        assert_eq!(
            known_sid_name("S-1-5-21-1436863340-1643918414-1194066286-1000"),
            None
        );
    }
}
