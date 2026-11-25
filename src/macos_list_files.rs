use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_mounts::scan_macos_mounts;
use crate::macos_processes::{load_isf, read_virtual_bytes, read_virtual_u64};

const MAX_MOUNTS: usize = 4096;
const MAX_VNODES: usize = 1_000_000;
const MAX_VNODE_LIST: usize = 100_000;
const MAX_NAME: usize = 255;
const MAX_PATH: usize = 1024;
const KERNEL_BASE: u64 = 0xffff_ff80_0000_0000;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct MacosFileEntry {
    pub vnode_address: u64,
    pub path: String,
    pub parent_address: Option<u64>,
    pub mount_address: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosListFilesResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub kaslr_slide: Option<u64>,
    pub kernel_page_table_root: Option<u64>,
    pub symbol_source: Option<String>,
    pub mount_count: usize,
    pub vnode_count: usize,
    pub files: Vec<MacosFileEntry>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Enumerate vnodes reachable from active mount lists, plus their parent chains.
pub fn scan_macos_list_files(
    image: &MemoryImage,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosListFilesResult> {
    let max_results = max_results.clamp(1, MAX_VNODES);
    let mounts = scan_macos_mounts(image, MAX_MOUNTS, symbols_path)?;
    let Some(symbol_source) = mounts.symbol_source.as_deref() else {
        return Ok(blocked_result(mounts, max_results));
    };
    let Some(kernel_root) = mounts.kernel_page_table_root else {
        return Ok(blocked_result(mounts, max_results));
    };
    let Some(slide) = mounts.kaslr_slide else {
        return Ok(blocked_result(mounts, max_results));
    };
    let isf = load_isf(Path::new(symbol_source))?;
    let mount_type = type_info(&isf, "mount")?;
    let mount_size = structure_size(mount_type, "mount")?;
    let source_fields = ["mnt_vnodelist", "mnt_workerqueue", "mnt_newvnodes"];
    let mut source_offsets = Vec::new();
    for name in source_fields {
        let list_offset = field_offset(mount_type, name)?;
        let list_type_name = field_type(mount_type, name)?
            .get("name")
            .and_then(Value::as_str)
            .context("mount vnode list does not name its structure type")?;
        let list_type = type_info(&isf, list_type_name)?;
        let first_offset = field_offset(list_type, "tqh_first")?;
        source_offsets.push(
            list_offset
                .checked_add(first_offset)
                .context("mount vnode-list offset overflows")?,
        );
    }
    let direct_mount_fields = ["mnt_vnodecovered", "mnt_realrootvp", "mnt_devvp"];
    let direct_offsets: Vec<usize> = direct_mount_fields
        .iter()
        .map(|name| field_offset(mount_type, name))
        .collect::<Result<_>>()?;
    let vnode_type = type_info(&isf, "vnode")?;
    let vnode_size = structure_size(vnode_type, "vnode")?;
    let name_offset = field_offset(vnode_type, "v_name")?;
    let parent_offset = field_offset(vnode_type, "v_parent")?;
    let flag_offset = field_offset(vnode_type, "v_flag")?;
    let mount_offset = field_offset(vnode_type, "v_mount")?;
    let mntvnodes_offset = field_offset(vnode_type, "v_mntvnodes")?;
    let mntvnodes_type = field_type(vnode_type, "v_mntvnodes")?
        .get("name")
        .and_then(Value::as_str)
        .context("vnode.v_mntvnodes has no link type")?;
    let mntvnodes_type = type_info(&isf, mntvnodes_type)?;
    let vnode_next = mntvnodes_offset
        .checked_add(field_offset(mntvnodes_type, "tqe_next")?)
        .context("vnode list next offset overflows")?;
    for (offset, size, bound, label) in [
        (name_offset, 8, vnode_size, "vnode.v_name"),
        (parent_offset, 8, vnode_size, "vnode.v_parent"),
        (flag_offset, 4, vnode_size, "vnode.v_flag"),
        (mount_offset, 8, vnode_size, "vnode.v_mount"),
        (vnode_next, 8, vnode_size, "vnode.v_mntvnodes.tqe_next"),
    ] {
        if offset.checked_add(size).is_none_or(|end| end > bound) {
            bail!("ISF field {label} exceeds its containing structure");
        }
    }

    let mut diagnostics = mounts.diagnostics.clone();
    let mut truncated = mounts.truncated || mounts.mounts.len() >= MAX_MOUNTS;
    let mut vnodes = BTreeMap::<u64, VnodeRecord>::new();
    let mut mount_seen = HashSet::new();
    for mount in &mounts.mounts {
        let address = mount.kernel_virtual_address;
        if !mount_seen.insert(address) || !is_kernel_pointer(address) {
            if !is_kernel_pointer(address) {
                diagnostics.push(format!("Invalid mount address 0x{address:x}"));
                truncated = true;
            }
            continue;
        }
        let mount_bytes = match read_virtual_bytes(image, kernel_root, address, mount_size) {
            Ok(bytes) => bytes,
            Err(error) => {
                diagnostics.push(format!("Mount 0x{address:x} unreadable: {error:#}"));
                truncated = true;
                continue;
            }
        };
        for offset in &source_offsets {
            let head = read_u64(&mount_bytes, *offset)?;
            let mut current = head;
            let mut seen = HashSet::new();
            while current != 0 {
                if !is_kernel_pointer(current)
                    || !seen.insert(current)
                    || seen.len() > MAX_VNODE_LIST
                {
                    diagnostics.push(format!(
                        "Mount 0x{address:x} vnode list stopped at 0x{current:x}"
                    ));
                    truncated = true;
                    break;
                }
                if !insert_vnode(
                    image,
                    kernel_root,
                    current,
                    vnode_size,
                    name_offset,
                    parent_offset,
                    flag_offset,
                    mount_offset,
                    &mut vnodes,
                    &mut diagnostics,
                )? {
                    truncated = true;
                    break;
                }
                let Some(next_address) = current.checked_add(vnode_next as u64) else {
                    truncated = true;
                    break;
                };
                current = match read_virtual_u64(image, kernel_root, next_address) {
                    Ok(next) => next,
                    Err(error) => {
                        diagnostics.push(format!(
                            "Mount 0x{address:x} vnode link unreadable: {error:#}"
                        ));
                        truncated = true;
                        break;
                    }
                };
            }
        }
        for offset in &direct_offsets {
            let vnode = read_u64(&mount_bytes, *offset)?;
            if vnode != 0 && is_kernel_pointer(vnode) {
                let _ = insert_vnode(
                    image,
                    kernel_root,
                    vnode,
                    vnode_size,
                    name_offset,
                    parent_offset,
                    flag_offset,
                    mount_offset,
                    &mut vnodes,
                    &mut diagnostics,
                )?;
            }
        }
    }

    let candidates: Vec<u64> = vnodes.keys().copied().collect();
    for start in candidates {
        let mut current = vnodes.get(&start).and_then(|record| record.parent);
        let mut seen = HashSet::from([start]);
        while let Some(address) = current {
            if !seen.insert(address) || seen.len() > MAX_PATH {
                diagnostics.push(format!(
                    "Vnode parent chain from 0x{start:x} is cyclic or too deep"
                ));
                truncated = true;
                break;
            }
            if !vnodes.contains_key(&address)
                && !insert_vnode(
                    image,
                    kernel_root,
                    address,
                    vnode_size,
                    name_offset,
                    parent_offset,
                    flag_offset,
                    mount_offset,
                    &mut vnodes,
                    &mut diagnostics,
                )?
            {
                truncated = true;
                break;
            }
            current = vnodes.get(&address).and_then(|record| record.parent);
        }
    }

    let mut files = Vec::new();
    for (address, record) in &vnodes {
        let path = if record.flags & 1 != 0 {
            match full_vnode_path(
                image,
                kernel_root,
                *address,
                vnode_size,
                name_offset,
                parent_offset,
                flag_offset,
                mount_offset,
                mount_size,
                mount_flag_offset(&isf)?,
                mount_covered_offset(&isf)?,
            ) {
                Ok(path) => path,
                Err(error) => {
                    diagnostics.push(format!(
                        "Vnode 0x{address:x} root path incomplete: {error:#}"
                    ));
                    truncated = true;
                    continue;
                }
            }
        } else {
            build_path(*address, record, &vnodes)
        };
        files.push(MacosFileEntry {
            vnode_address: *address,
            path,
            parent_address: record.parent,
            mount_address: record.mount,
        });
        if files.len() == max_results {
            truncated = true;
            break;
        }
    }
    truncated |= !diagnostics.is_empty();
    Ok(MacosListFilesResult {
        extractor: "macos-list-files",
        status: if truncated { "partial" } else { "complete" },
        kernel_banner: mounts.kernel_banner,
        kaslr_slide: Some(slide),
        kernel_page_table_root: Some(kernel_root),
        symbol_source: Some(symbol_source.to_string()),
        mount_count: mounts.mounts.len(),
        vnode_count: files.len(),
        files,
        result_limit: max_results,
        truncated,
        diagnostics,
        limitations: vec![
            "Initial exact-symbol layout supports the validated macOS Mavericks 10.9.3 x86_64 profile; other releases are not validated.",
            "Only vnodes reachable from active mount lists and their parent chains are enumerated.",
            "Image-backed comparison against Volatility List_Files remains pending.",
        ],
    })
}

#[derive(Clone)]
struct VnodeRecord {
    name: String,
    parent: Option<u64>,
    flags: u32,
    mount: Option<u64>,
}

fn insert_vnode(
    image: &MemoryImage,
    root: u64,
    address: u64,
    size: usize,
    name_off: usize,
    parent_off: usize,
    flag_off: usize,
    mount_off: usize,
    vnodes: &mut BTreeMap<u64, VnodeRecord>,
    diagnostics: &mut Vec<String>,
) -> Result<bool> {
    if vnodes.contains_key(&address) {
        return Ok(true);
    }
    if vnodes.len() >= MAX_VNODES {
        diagnostics.push("Vnode count exceeds safety bound".into());
        return Ok(false);
    }
    let bytes = match read_virtual_bytes(image, root, address, size) {
        Ok(bytes) => bytes,
        Err(error) => {
            diagnostics.push(format!("Vnode 0x{address:x} unreadable: {error:#}"));
            return Ok(false);
        }
    };
    let name_ptr = read_u64(&bytes, name_off)?;
    if name_ptr == 0 {
        return Ok(true);
    }
    let name = match read_name(image, root, name_ptr) {
        Ok(name) => name,
        Err(error) => {
            diagnostics.push(format!("Vnode 0x{address:x} name unreadable: {error:#}"));
            return Ok(false);
        }
    };
    let parent = read_u64(&bytes, parent_off)?;
    let mount = read_u64(&bytes, mount_off)?;
    vnodes.insert(
        address,
        VnodeRecord {
            name,
            parent: (parent != 0 && is_kernel_pointer(parent)).then_some(parent),
            flags: read_u32(&bytes, flag_off)?,
            mount: (mount != 0 && is_kernel_pointer(mount)).then_some(mount),
        },
    );
    Ok(true)
}

fn build_path(address: u64, record: &VnodeRecord, vnodes: &BTreeMap<u64, VnodeRecord>) -> String {
    let mut parts = vec![record.name.clone()];
    let mut current = record.parent;
    let mut seen = HashSet::from([address]);
    while let Some(parent) = current {
        if !seen.insert(parent) {
            return record.name.clone();
        }
        let Some(parent_record) = vnodes.get(&parent) else {
            break;
        };
        parts.push(parent_record.name.clone());
        current = parent_record.parent;
        if parts.len() >= MAX_PATH {
            return record.name.clone();
        }
    }
    parts.reverse();
    let path = parts.join("/");
    if path.starts_with("//") {
        path[1..].to_string()
    } else {
        path
    }
}

fn full_vnode_path(
    image: &MemoryImage,
    root: u64,
    initial: u64,
    vnode_size: usize,
    name_offset: usize,
    parent_offset: usize,
    flag_offset: usize,
    mount_offset: usize,
    mount_size: usize,
    mount_flag: usize,
    mount_covered: usize,
) -> Result<String> {
    let first = read_virtual_bytes(image, root, initial, vnode_size)?;
    let first_flags = read_u32(&first, flag_offset)?;
    let first_mount = read_u64(&first, mount_offset)?;
    if first_flags & 1 != 0 && first_mount != 0 && is_kernel_pointer(first_mount) {
        let mnt = read_virtual_bytes(image, root, first_mount, mount_size)?;
        if read_u32(&mnt, mount_flag)? & 0x4000 != 0 {
            return Ok("/".into());
        }
    }
    let mut current = initial;
    let mut seen = HashSet::new();
    let mut parts = Vec::new();
    while current != 0 && seen.len() < MAX_PATH {
        if !seen.insert(current) {
            return Ok(String::new());
        }
        let vnode = read_virtual_bytes(image, root, current, vnode_size)?;
        let name = read_u64(&vnode, name_offset)?;
        if name != 0 {
            parts.push(read_name(image, root, name)?);
        }
        let flags = read_u32(&vnode, flag_offset)?;
        let mount = read_u64(&vnode, mount_offset)?;
        if flags & 1 != 0 && mount != 0 && is_kernel_pointer(mount) {
            let mnt = read_virtual_bytes(image, root, mount, mount_size)?;
            let covered = read_u64(&mnt, mount_covered)?;
            if covered == 0 || !is_kernel_pointer(covered) {
                break;
            }
            current = covered;
        } else {
            current = read_u64(&vnode, parent_offset)?;
        }
    }
    parts.reverse();
    if parts.is_empty() {
        Ok(String::new())
    } else {
        Ok(format!("/{}", parts.join("/")))
    }
}

fn mount_flag_offset(isf: &Value) -> Result<usize> {
    field_offset(type_info(isf, "mount")?, "mnt_flag")
}
fn mount_covered_offset(isf: &Value) -> Result<usize> {
    field_offset(type_info(isf, "mount")?, "mnt_vnodecovered")
}
fn blocked_result(m: crate::macos_mounts::MacosMountsResult, max: usize) -> MacosListFilesResult {
    MacosListFilesResult {
        extractor: "macos-list-files",
        status: m.status,
        kernel_banner: m.kernel_banner,
        kaslr_slide: m.kaslr_slide,
        kernel_page_table_root: m.kernel_page_table_root,
        symbol_source: m.symbol_source,
        mount_count: 0,
        vnode_count: 0,
        files: Vec::new(),
        result_limit: max,
        truncated: m.truncated,
        diagnostics: m.diagnostics,
        limitations: m.limitations,
    }
}
fn read_name(image: &MemoryImage, root: u64, address: u64) -> Result<String> {
    let bytes = read_virtual_bytes(image, root, address, MAX_NAME)?;
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    Ok(String::from_utf8_lossy(&bytes[..end]).into_owned())
}
fn type_info<'a>(isf: &'a Value, name: &str) -> Result<&'a Value> {
    isf.pointer(&format!("/user_types/{name}"))
        .with_context(|| format!("matched ISF has no {name} type"))
}
fn field_offset(info: &Value, name: &str) -> Result<usize> {
    info.pointer(&format!("/fields/{name}/offset"))
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .with_context(|| format!("ISF field {name} has no valid offset"))
}
fn field_type<'a>(info: &'a Value, name: &str) -> Result<&'a Value> {
    info.pointer(&format!("/fields/{name}/type"))
        .with_context(|| format!("ISF field {name} has no type"))
}
fn structure_size(info: &Value, name: &str) -> Result<usize> {
    info.pointer("/size")
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .filter(|v| *v > 0 && *v <= 16 * 1024)
        .with_context(|| format!("ISF type {name} has invalid size"))
}
fn read_u64(bytes: &[u8], offset: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(
        bytes
            .get(offset..offset + 8)
            .context("truncated ISF structure")?
            .try_into()?,
    ))
}
fn read_u32(bytes: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        bytes
            .get(offset..offset + 4)
            .context("truncated ISF structure")?
            .try_into()?,
    ))
}
fn is_kernel_pointer(address: u64) -> bool {
    address >= KERNEL_BASE && address < 0xffff_ffff_ffff_f000 && address & 7 == 0
}
