use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashSet;
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_list_files::scan_macos_list_files;
use crate::macos_list_zones::scan_macos_list_zones_with_process_scan;
use crate::macos_processes::{
    MacosProcessResult, load_isf, read_virtual_bytes, read_virtual_u64, scan_macos_processes,
};

const MAX_VNODES: usize = 1_000_000;
const MAX_VNODES_PER_ZONE: usize = 100_000;
const MAX_VNODE_BYTES: u64 = 4096;
const MAX_PATH_DEPTH: usize = 256;
const MAX_NAME_BYTES: usize = 255;
const KERNEL_BASE: u64 = 0xffff_ff80_0000_0000;

#[derive(Clone, Debug, Serialize)]
pub struct MacosDeadVnode {
    pub zone_address: u64,
    pub vnode_address: u64,
    pub free_list_index: usize,
    pub path: Option<String>,
    pub name: Option<String>,
    pub parent_address: Option<u64>,
    pub mount_address: Option<u64>,
    pub vnode_type: Option<u16>,
    pub flags: Option<u32>,
    pub vnode_id: Option<u32>,
    pub active_mount_member: bool,
    pub status: &'static str,
    pub diagnostics: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosDeadVnodesResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub symbol_source: Option<String>,
    pub vnode_zone_count: usize,
    pub vnode_count: usize,
    pub vnodes: Vec<MacosDeadVnode>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<String>,
}

/// Recover vnode structures from the allocator's freed `vnodes` zone.
pub fn scan_macos_dead_vnodes(
    image: &MemoryImage,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosDeadVnodesResult> {
    let process_scan = scan_macos_processes(image, 100_000, symbols_path)?;
    scan_macos_dead_vnodes_with_process_scan(image, &process_scan, max_results)
}

pub(crate) fn scan_macos_dead_vnodes_with_process_scan(
    image: &MemoryImage,
    process_scan: &MacosProcessResult,
    max_results: usize,
) -> Result<MacosDeadVnodesResult> {
    let max_results = max_results.clamp(1, MAX_VNODES);
    let (Some(source), Some(root)) = (
        process_scan.symbol_source.as_deref(),
        process_scan.kernel_page_table_root,
    ) else {
        return Ok(blocked(process_scan, max_results));
    };
    let zone_scan = scan_macos_list_zones_with_process_scan(image, process_scan, 4096)?;
    let vnode_zones = zone_scan
        .zones
        .iter()
        .filter(|zone| zone.name.as_deref() == Some("vnodes"))
        .collect::<Vec<_>>();
    if vnode_zones.is_empty() {
        return Ok(MacosDeadVnodesResult {
            extractor: "macos_dead_vnodes",
            status: if zone_scan.status == "complete" {
                "not_found"
            } else {
                zone_scan.status
            },
            kernel_banner: process_scan.kernel_banner.clone(),
            symbol_source: process_scan.symbol_source.clone(),
            vnode_zone_count: 0,
            vnode_count: 0,
            vnodes: Vec::new(),
            result_limit: max_results,
            truncated: zone_scan.truncated,
            diagnostics: zone_scan.diagnostics,
            limitations: vec![
                "No `vnodes` allocator zone was present in the matched profile's zone list.".into(),
            ],
        });
    }
    let isf = load_isf(Path::new(source))?;
    let zone_fields = fields(&isf, "zone")?;
    let free_head_offset = field(zone_fields, "free_elements")?;
    let free_element_size = structure_size(&isf, "zone_free_element")?;
    let free_next_offset = field(fields(&isf, "zone_free_element")?, "next")?;
    anyhow::ensure!(
        free_next_offset
            .checked_add(8)
            .is_some_and(|end| end <= free_element_size),
        "zone free-element next field exceeds its structure"
    );
    let vnode = fields(&isf, "vnode")?;
    let vnode_size = structure_size(&isf, "vnode")?;
    anyhow::ensure!(
        vnode_size <= MAX_VNODE_BYTES,
        "ISF vnode structure exceeds supported size"
    );
    let name_offset = field(vnode, "v_name")?;
    let parent_offset = field(vnode, "v_parent")?;
    let mount_offset = field(vnode, "v_mount")?;
    let type_offset = field(vnode, "v_type")?;
    let flag_offset = field(vnode, "v_flag")?;
    let id_offset = field(vnode, "v_id")?;
    for (name, offset, width) in [
        ("v_name", name_offset, 8),
        ("v_parent", parent_offset, 8),
        ("v_mount", mount_offset, 8),
        ("v_type", type_offset, 2),
        ("v_flag", flag_offset, 4),
        ("v_id", id_offset, 4),
    ] {
        anyhow::ensure!(
            offset
                .checked_add(width)
                .is_some_and(|end| end <= vnode_size),
            "ISF vnode.{name} exceeds vnode structure"
        );
    }

    let active_files = scan_macos_list_files(image, MAX_VNODES, Some(Path::new(source)))?;
    let active_paths = active_files
        .files
        .iter()
        .map(|file| (file.vnode_address, file.path.clone()))
        .collect::<std::collections::HashMap<_, _>>();
    let mut vnodes = Vec::new();
    let mut diagnostics = zone_scan.diagnostics.clone();
    if active_files.status != "complete" {
        diagnostics.push("active vnode path cross-check was incomplete".into());
    }
    let mut truncated = zone_scan.truncated || active_files.truncated;
    let mut seen_all = HashSet::new();
    'zones: for zone in &vnode_zones {
        if zone.element_size < vnode_size {
            diagnostics.push(format!("vnodes zone at 0x{:x} element size {} is smaller than vnode structure size {vnode_size}", zone.kernel_virtual_address, zone.element_size));
            continue;
        }
        let Some(head_address) = zone.kernel_virtual_address.checked_add(free_head_offset) else {
            diagnostics.push(format!(
                "vnodes zone at 0x{:x} free-list address overflows",
                zone.kernel_virtual_address
            ));
            continue;
        };
        let mut current = match read_virtual_u64(image, root, head_address) {
            Ok(address) => address,
            Err(error) => {
                diagnostics.push(format!(
                    "vnodes zone free-list head is unreadable: {error:#}"
                ));
                continue;
            }
        };
        let mut seen_zone = HashSet::new();
        let mut index = 0usize;
        while current != 0 {
            if vnodes.len() >= max_results {
                truncated = true;
                break 'zones;
            }
            if index >= MAX_VNODES_PER_ZONE
                || !kernel_pointer(current)
                || !seen_zone.insert(current)
            {
                diagnostics.push(format!("vnodes free-element chain is cyclic, invalid, or exceeded its {MAX_VNODES_PER_ZONE}-entry bound at 0x{current:x}"));
                break;
            }
            let Some(next_address) = current.checked_add(free_next_offset) else {
                diagnostics.push(format!(
                    "free vnode 0x{current:x} next-field address overflows"
                ));
                break;
            };
            let next = match read_virtual_u64(image, root, next_address) {
                Ok(address) => address,
                Err(error) => {
                    diagnostics.push(format!(
                        "free vnode 0x{current:x} next pointer is unreadable: {error:#}"
                    ));
                    break;
                }
            };
            if seen_all.insert(current) {
                let (mut vnode, mut row_diagnostics) = read_vnode(
                    image,
                    root,
                    zone.kernel_virtual_address,
                    current,
                    index,
                    type_offset,
                    flag_offset,
                    id_offset,
                    name_offset,
                    parent_offset,
                    mount_offset,
                    &active_paths,
                );
                if vnode.path.is_none() {
                    row_diagnostics.push("no complete path could be reconstructed from the residual vnode and active vnode cache".into());
                    vnode.status = "partial";
                }
                vnodes.push(MacosDeadVnode {
                    diagnostics: row_diagnostics,
                    ..vnode
                });
            } else {
                diagnostics.push(format!(
                    "free vnode 0x{current:x} appears in multiple zone lists"
                ));
            }
            current = next;
            index += 1;
        }
    }
    let partial = vnodes.iter().any(|vnode| vnode.status != "complete");
    let status = if truncated
        || !diagnostics.is_empty()
        || partial
        || zone_scan.status != "complete"
        || process_scan.status != "complete"
    {
        "incomplete"
    } else if vnodes.is_empty() {
        "not_found"
    } else {
        "complete"
    };
    let mut limitations = zone_scan.limitations;
    limitations.push("Free-zone vnodes may be stale, reused, or partially overwritten. Paths are reconstructed from residual parent/name pointers and the active vnode cache and may not represent their state at free time.".into());
    limitations.push("Requires exact-banner macOS symbols and captured x86_64 kernel page tables. The initial profile path covers Mavericks 10.9.3 x64; broader releases and image comparison remain pending.".into());
    Ok(MacosDeadVnodesResult {
        extractor: "macos_dead_vnodes",
        status,
        kernel_banner: process_scan.kernel_banner.clone(),
        symbol_source: process_scan.symbol_source.clone(),
        vnode_zone_count: vnode_zones.len(),
        vnode_count: vnodes.len(),
        vnodes,
        result_limit: max_results,
        truncated,
        diagnostics,
        limitations,
    })
}

#[allow(clippy::too_many_arguments)]
fn read_vnode(
    image: &MemoryImage,
    root: u64,
    zone_address: u64,
    address: u64,
    index: usize,
    type_offset: u64,
    flag_offset: u64,
    id_offset: u64,
    name_offset: u64,
    parent_offset: u64,
    mount_offset: u64,
    active_paths: &std::collections::HashMap<u64, String>,
) -> (MacosDeadVnode, Vec<String>) {
    let mut diagnostics = Vec::new();
    let name_pointer = read_virtual_u64(image, root, address.saturating_add(name_offset));
    let name = match name_pointer {
        Ok(pointer) if kernel_pointer(pointer) => match read_kernel_string(image, root, pointer) {
            Ok(name) => Some(name),
            Err(error) => {
                diagnostics.push(format!("v_name is unreadable: {error:#}"));
                None
            }
        },
        Ok(_) => None,
        Err(error) => {
            diagnostics.push(format!("v_name pointer is unreadable: {error:#}"));
            None
        }
    };
    let mut parent_invalid = false;
    let parent = match read_virtual_u64(image, root, address.saturating_add(parent_offset)) {
        Ok(parent) if parent == 0 || kernel_pointer(parent) => Some(parent),
        Ok(parent) => {
            parent_invalid = true;
            diagnostics.push(format!("v_parent has invalid pointer 0x{parent:x}"));
            None
        }
        Err(error) => {
            parent_invalid = true;
            diagnostics.push(format!("v_parent is unreadable: {error:#}"));
            None
        }
    };
    let mount = read_virtual_u64(image, root, address.saturating_add(mount_offset))
        .ok()
        .filter(|p| kernel_pointer(*p));
    let vnode_type = read_virtual_bytes(image, root, address.saturating_add(type_offset), 2)
        .ok()
        .and_then(|b| Some(u16::from_le_bytes(b.get(..2)?.try_into().ok()?)));
    let flags = read_virtual_bytes(image, root, address.saturating_add(flag_offset), 4)
        .ok()
        .and_then(|b| Some(u32::from_le_bytes(b.get(..4)?.try_into().ok()?)));
    let vnode_id = read_virtual_bytes(image, root, address.saturating_add(id_offset), 4)
        .ok()
        .and_then(|b| Some(u32::from_le_bytes(b.get(..4)?.try_into().ok()?)));
    let (path, path_error) = if let Some(path) = active_paths.get(&address) {
        (Some(path.clone()), None)
    } else if parent_invalid {
        (
            None,
            Some("cannot resolve a path through the unreadable parent pointer".into()),
        )
    } else {
        reconstruct_path(
            image,
            root,
            address,
            name.clone(),
            parent,
            active_paths,
            parent_offset,
            name_offset,
        )
    };
    if let Some(error) = path_error {
        diagnostics.push(error);
    }
    let active_mount_member = active_paths.contains_key(&address);
    let status = if diagnostics.is_empty()
        && vnode_type.is_some()
        && flags.is_some()
        && vnode_id.is_some()
    {
        "complete"
    } else {
        "partial"
    };
    (
        MacosDeadVnode {
            zone_address,
            vnode_address: address,
            free_list_index: index,
            path,
            name,
            parent_address: parent,
            mount_address: mount,
            vnode_type,
            flags,
            vnode_id,
            active_mount_member,
            status,
            diagnostics: Vec::new(),
        },
        diagnostics,
    )
}

#[allow(clippy::too_many_arguments)]
fn reconstruct_path(
    image: &MemoryImage,
    root: u64,
    start: u64,
    initial_name: Option<String>,
    initial_parent: Option<u64>,
    active_paths: &std::collections::HashMap<u64, String>,
    parent_offset: u64,
    name_offset: u64,
) -> (Option<String>, Option<String>) {
    if let Some(path) = active_paths.get(&start) {
        return (Some(path.clone()), None);
    }
    let mut components = Vec::new();
    if let Some(name) = initial_name.filter(|name| !name.is_empty()) {
        components.push(name);
    }
    let mut current = initial_parent.unwrap_or(0);
    let mut seen = HashSet::from([start]);
    let mut terminated = current == 0 || current == start;
    while kernel_pointer(current) && seen.insert(current) && seen.len() <= MAX_PATH_DEPTH {
        if let Some(path) = active_paths.get(&current) {
            let suffix = components.into_iter().rev().collect::<Vec<_>>().join("/");
            return (
                Some(if suffix.is_empty() {
                    path.clone()
                } else {
                    format!("{}/{}", path.trim_end_matches('/'), suffix)
                }),
                None,
            );
        }
        let name_pointer = match read_virtual_u64(image, root, current.saturating_add(name_offset))
        {
            Ok(pointer) if kernel_pointer(pointer) => pointer,
            Ok(_) => {
                return (
                    None,
                    Some("parent vnode has an invalid name pointer".into()),
                );
            }
            Err(error) => {
                return (
                    None,
                    Some(format!(
                        "parent vnode name pointer is unreadable: {error:#}"
                    )),
                );
            }
        };
        match read_kernel_string(image, root, name_pointer) {
            Ok(name) if !name.is_empty() => components.push(name),
            Ok(_) => return (None, Some("parent vnode has an empty name".into())),
            Err(error) => {
                return (
                    None,
                    Some(format!("parent vnode name is unreadable: {error:#}")),
                );
            }
        }
        let parent = match read_virtual_u64(image, root, current.saturating_add(parent_offset)) {
            Ok(parent) => parent,
            Err(error) => {
                return (
                    None,
                    Some(format!("parent vnode link is unreadable: {error:#}")),
                );
            }
        };
        if parent == 0 || parent == current {
            terminated = true;
            break;
        }
        if !kernel_pointer(parent) {
            return (
                None,
                Some(format!("parent vnode link is invalid: 0x{parent:x}")),
            );
        }
        current = parent;
    }
    if seen.len() > MAX_PATH_DEPTH {
        return (
            None,
            Some("vnode parent chain exceeded its depth bound".into()),
        );
    }
    if !terminated {
        return (
            None,
            Some("vnode parent chain is cyclic or incomplete".into()),
        );
    }
    if components.is_empty() {
        (None, None)
    } else {
        (
            Some(format!(
                "/{}",
                components.into_iter().rev().collect::<Vec<_>>().join("/")
            )),
            None,
        )
    }
}

fn read_kernel_string(image: &MemoryImage, root: u64, address: u64) -> Result<String> {
    let mut bytes = Vec::new();
    while bytes.len() < MAX_NAME_BYTES {
        let current = address
            .checked_add(bytes.len() as u64)
            .context("vnode name address overflows")?;
        if !kernel_pointer(current) {
            break;
        }
        let chunk = (MAX_NAME_BYTES - bytes.len()).min((4096 - current as usize % 4096).max(1));
        let data = read_virtual_bytes(image, root, current, chunk)?;
        if let Some(end) = data.iter().position(|byte| *byte == 0) {
            bytes.extend_from_slice(&data[..end]);
            break;
        }
        bytes.extend_from_slice(&data);
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}
fn fields<'a>(isf: &'a Value, name: &str) -> Result<&'a Value> {
    isf.pointer(&format!("/user_types/{name}/fields"))
        .with_context(|| format!("ISF does not describe {name}"))
}
fn structure_size(isf: &Value, name: &str) -> Result<u64> {
    isf.pointer(&format!("/user_types/{name}/size"))
        .and_then(Value::as_u64)
        .with_context(|| format!("ISF {name} structure size is missing"))
}
fn field(fields: &Value, name: &str) -> Result<u64> {
    fields
        .pointer(&format!("/{name}/offset"))
        .and_then(Value::as_u64)
        .with_context(|| format!("ISF field {name} offset is missing"))
}
fn kernel_pointer(address: u64) -> bool {
    (KERNEL_BASE..0xffff_ffff_ffff_f000).contains(&address)
}
fn blocked(process_scan: &MacosProcessResult, max_results: usize) -> MacosDeadVnodesResult {
    MacosDeadVnodesResult {
        extractor: "macos_dead_vnodes",
        status: process_scan.status,
        kernel_banner: process_scan.kernel_banner.clone(),
        symbol_source: process_scan.symbol_source.clone(),
        vnode_zone_count: 0,
        vnode_count: 0,
        vnodes: Vec::new(),
        result_limit: max_results,
        truncated: false,
        diagnostics: process_scan.limitations.clone(),
        limitations: vec![
            "Requires matching macOS zone/vnode layouts and captured x86_64 kernel page tables."
                .into(),
        ],
    }
}
