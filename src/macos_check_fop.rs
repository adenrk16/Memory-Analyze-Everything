use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashMap;
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_processes::{
    load_isf, read_virtual_bytes, read_virtual_u32, read_virtual_u64, scan_macos_processes,
};

const MAX_VFS_SLOTS: usize = 4096;
const MAX_VNODE_VECTORS: usize = 64;
const MAX_VNODE_OPERATIONS: usize = 64;
const MAX_HANDLERS: usize = 50_000;

#[derive(Clone, Debug, Serialize)]
pub struct MacosFileOperationHandler {
    pub source: &'static str,
    pub source_address: u64,
    pub source_name: String,
    pub operation: String,
    pub handler_address: u64,
    pub handler_symbol: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosCheckFopResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub symbol_source: Option<String>,
    pub vfs_slots_declared: usize,
    pub vfs_slots_scanned: usize,
    pub vnode_vectors_declared: usize,
    pub handlers: Vec<MacosFileOperationHandler>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<String>,
}

/// Enumerate vfsops and vnode operation handlers from exact-profile tables.
pub fn scan_macos_check_fop(
    image: &MemoryImage,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosCheckFopResult> {
    let max_results = max_results.clamp(1, MAX_HANDLERS);
    let process_scan = scan_macos_processes(image, 100_000, symbols_path)?;
    let (Some(symbol_source), Some(kernel_root), Some(slide)) = (
        process_scan.symbol_source.as_deref(),
        process_scan.kernel_page_table_root,
        process_scan.kaslr_slide,
    ) else {
        return Ok(blocked_result(process_scan, max_results));
    };
    let isf = load_isf(Path::new(symbol_source))?;
    let symbols = exact_symbols(&isf, slide);
    let mut handlers = Vec::new();
    let mut diagnostics = Vec::new();
    let mut truncated = false;
    let (vfs_slots_declared, vfs_slots_scanned) = match walk_vfsops(
        image,
        kernel_root,
        slide,
        &isf,
        &symbols,
        &mut handlers,
        &mut diagnostics,
        max_results,
    ) {
        Ok(counts) => counts,
        Err(error) => {
            diagnostics.push(format!("cannot enumerate vfsops handlers: {error:#}"));
            (0, 0)
        }
    };
    if handlers.len() >= max_results {
        truncated = true;
    } else if let Err(error) = walk_vnode_ops(
        image,
        kernel_root,
        slide,
        &isf,
        &symbols,
        &mut handlers,
        &mut diagnostics,
        max_results,
    ) {
        diagnostics.push(format!(
            "cannot enumerate vnode operation handlers: {error:#}"
        ));
    }
    if handlers.len() >= max_results {
        truncated = true;
    }
    let vnode_vectors_declared = isf
        .pointer("/symbols/vfs_opv_descs/type/count")
        .and_then(Value::as_u64)
        .and_then(|value| usize::try_from(value).ok())
        .unwrap_or(0);
    let status = if truncated || !diagnostics.is_empty() || process_scan.status != "complete" {
        "incomplete"
    } else if handlers.is_empty() {
        "not_found"
    } else {
        "complete"
    };
    let mut limitations = process_scan.limitations;
    limitations.push("Enumerates non-null vfsops function pointers and vnode operation vector entries. Exact kernel symbols are named; kext/module attribution, other macOS layouts, and image comparison remain pending. A non-null callback is not proof of a hook.".into());
    Ok(MacosCheckFopResult {
        extractor: "macos_check_fop",
        status,
        kernel_banner: process_scan.kernel_banner,
        symbol_source: Some(symbol_source.to_string()),
        vfs_slots_declared,
        vfs_slots_scanned,
        vnode_vectors_declared,
        handlers,
        result_limit: max_results,
        truncated,
        diagnostics,
        limitations,
    })
}

#[allow(clippy::too_many_arguments)]
fn walk_vfsops(
    image: &MemoryImage,
    root: u64,
    slide: u64,
    isf: &Value,
    symbols: &HashMap<u64, String>,
    output: &mut Vec<MacosFileOperationHandler>,
    diagnostics: &mut Vec<String>,
    limit: usize,
) -> Result<(usize, usize)> {
    let vfstbllist = symbol_address(isf, "vfstbllist", slide)?;
    let maxvfsconf = isf
        .pointer("/symbols/maxvfsconf/address")
        .and_then(Value::as_u64)
        .or_else(|| {
            isf.pointer("/symbols/maxvfsslots/address")
                .and_then(Value::as_u64)
        })
        .and_then(|address| address.checked_add(slide))
        .context("ISF has no maxvfsconf/maxvfsslots symbol")?;
    let declared = read_virtual_u32(image, root, maxvfsconf)? as usize;
    let table_type = isf
        .pointer("/symbols/vfstbllist/type")
        .context("ISF has no vfstbllist type")?;
    let slots = table_type
        .pointer("/count")
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .context("ISF vfstbllist has no array count")?;
    let slot_size = type_size(isf, "vfstable")?;
    let scanned = declared.min(slots).min(MAX_VFS_SLOTS);
    if declared > slots {
        diagnostics.push(format!(
            "maxvfsconf declares {declared} slots but ISF array has {slots}"
        ));
    }
    if declared > MAX_VFS_SLOTS {
        diagnostics.push(format!(
            "vfs slot count {declared} exceeded {MAX_VFS_SLOTS} bound"
        ));
    }
    let name_offset = field_offset(isf, "vfstable", "vfc_name")?;
    let name_len = field_count(isf, "vfstable", "vfc_name")?
        .unwrap_or(16)
        .min(256);
    let ops_offset = field_offset(isf, "vfstable", "vfc_vfsops")?;
    let ops_fields = fields(isf, "vfsops")?;
    let mut function_fields = Vec::new();
    for (name, value) in ops_fields
        .as_object()
        .context("vfsops fields are not an object")?
    {
        if value.pointer("/type/kind").and_then(Value::as_str) != Some("pointer")
            || value.pointer("/type/subtype/kind").and_then(Value::as_str) != Some("function")
        {
            continue;
        }
        if name == "vfs_reserved" {
            continue;
        }
        function_fields.push((field_offset(isf, "vfsops", name)?, name.clone()));
    }
    function_fields.sort_by_key(|(offset, _)| *offset);
    for index in 0..scanned {
        if output.len() >= limit {
            break;
        }
        let entry = vfstbllist
            .checked_add((index * slot_size) as u64)
            .context("vfstable address overflow")?;
        let name = read_string(
            image,
            root,
            entry
                .checked_add(name_offset)
                .context("vfstable name address overflow")?,
            name_len,
        )?;
        if name == "<unassigned>" {
            break;
        }
        if name.is_empty() {
            continue;
        }
        let ops = read_virtual_u64(
            image,
            root,
            entry
                .checked_add(ops_offset)
                .context("vfstable ops address overflow")?,
        )?;
        if ops == 0 {
            continue;
        }
        for (offset, operation) in &function_fields {
            if output.len() >= limit {
                break;
            }
            let address = read_virtual_u64(
                image,
                root,
                ops.checked_add(*offset)
                    .context("vfsops field address overflow")?,
            )?;
            if address == 0 {
                continue;
            }
            output.push(MacosFileOperationHandler {
                source: "vfsops",
                source_address: entry,
                source_name: name.clone(),
                operation: operation.clone(),
                handler_address: address,
                handler_symbol: symbols.get(&address).cloned(),
            });
        }
    }
    Ok((declared, scanned))
}

#[allow(clippy::too_many_arguments)]
fn walk_vnode_ops(
    image: &MemoryImage,
    root: u64,
    slide: u64,
    isf: &Value,
    symbols: &HashMap<u64, String>,
    output: &mut Vec<MacosFileOperationHandler>,
    diagnostics: &mut Vec<String>,
    limit: usize,
) -> Result<()> {
    let table = symbol_address(isf, "vfs_opv_descs", slide)?;
    let slots = isf
        .pointer("/symbols/vfs_opv_descs/type/count")
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .context("ISF vfs_opv_descs has no array count")?
        .min(MAX_VNODE_VECTORS);
    let desc_size = type_size(isf, "vnodeopv_desc")?;
    let ops_offset = field_offset(isf, "vnodeopv_desc", "opv_desc_ops")?;
    let entry_size = type_size(isf, "vnodeopv_entry_desc")?;
    let impl_offset = field_offset(isf, "vnodeopv_entry_desc", "opve_impl")?;
    let op_offset = field_offset(isf, "vnodeopv_entry_desc", "opve_op")?;
    let name_offset = field_offset(isf, "vnodeop_desc", "vdesc_name")?;
    for vector_index in 0..slots {
        if output.len() >= limit {
            break;
        }
        let slot = table
            .checked_add((vector_index * 8) as u64)
            .context("vfs_opv_descs slot address overflow")?;
        let desc = read_virtual_u64(image, root, slot)?;
        if desc == 0 {
            break;
        }
        if !is_kernel_pointer(desc) {
            diagnostics.push(format!(
                "vfs_opv_descs[{vector_index}] has invalid pointer 0x{desc:x}"
            ));
            continue;
        }
        let _desc_extent = desc
            .checked_add(desc_size as u64)
            .context("vnodeopv_desc extent overflow")?;
        let entries = read_virtual_u64(
            image,
            root,
            desc.checked_add(ops_offset)
                .context("vnodeopv_desc ops address overflow")?,
        )?;
        if entries == 0 {
            continue;
        }
        if !is_kernel_pointer(entries) {
            diagnostics.push(format!(
                "vnode operation vector {vector_index} has invalid pointer 0x{entries:x}"
            ));
            continue;
        }
        for op_index in 0..MAX_VNODE_OPERATIONS {
            if output.len() >= limit {
                break;
            }
            let entry = entries
                .checked_add((op_index * entry_size) as u64)
                .context("vnode operation entry address overflow")?;
            let handler = read_virtual_u64(
                image,
                root,
                entry
                    .checked_add(impl_offset)
                    .context("vnode operation handler address overflow")?,
            )?;
            if handler == 0 {
                break;
            }
            let op_desc = read_virtual_u64(
                image,
                root,
                entry
                    .checked_add(op_offset)
                    .context("vnode operation descriptor address overflow")?,
            )?;
            if op_desc == 0 || !is_kernel_pointer(op_desc) {
                diagnostics.push(format!(
                    "vnode operation vector {vector_index} entry {op_index} has invalid descriptor"
                ));
                continue;
            }
            let op_name_ptr = read_virtual_u64(
                image,
                root,
                op_desc
                    .checked_add(name_offset)
                    .context("vnode op name pointer overflow")?,
            )?;
            let operation = read_string(image, root, op_name_ptr, 64)?;
            output.push(MacosFileOperationHandler {
                source: "vnode_opv",
                source_address: desc,
                source_name: format!("vnodeopv_desc[{vector_index}]"),
                operation,
                handler_address: handler,
                handler_symbol: symbols.get(&handler).cloned(),
            });
        }
    }
    Ok(())
}

fn exact_symbols(isf: &Value, slide: u64) -> HashMap<u64, String> {
    isf.pointer("/symbols")
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(|symbols| symbols.iter())
        .filter_map(|(name, value)| {
            value
                .get("address")
                .and_then(Value::as_u64)
                .and_then(|address| address.checked_add(slide))
                .map(|address| (address, name.clone()))
        })
        .collect()
}
fn symbol_address(isf: &Value, name: &str, slide: u64) -> Result<u64> {
    isf.pointer(&format!("/symbols/{name}/address"))
        .and_then(Value::as_u64)
        .and_then(|address| address.checked_add(slide))
        .with_context(|| format!("ISF has no usable {name} symbol"))
}
fn fields<'a>(isf: &'a Value, type_name: &str) -> Result<&'a Value> {
    isf.pointer(&format!("/user_types/{type_name}/fields"))
        .with_context(|| format!("ISF does not describe {type_name}"))
}
fn field_offset(isf: &Value, type_name: &str, field: &str) -> Result<u64> {
    fields(isf, type_name)?
        .pointer(&format!("/{field}/offset"))
        .and_then(Value::as_u64)
        .with_context(|| format!("ISF does not describe {type_name}.{field}"))
}
fn field_count(isf: &Value, type_name: &str, field: &str) -> Result<Option<usize>> {
    Ok(fields(isf, type_name)?
        .pointer(&format!("/{field}/type/count"))
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok()))
}
fn type_size(isf: &Value, name: &str) -> Result<usize> {
    isf.pointer(&format!("/user_types/{name}/size"))
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .filter(|n| *n > 0 && *n <= 4096)
        .with_context(|| format!("ISF does not describe a valid {name} size"))
}
fn read_string(image: &MemoryImage, root: u64, address: u64, max: usize) -> Result<String> {
    if address == 0 {
        return Ok(String::new());
    }
    let bytes = read_virtual_bytes(image, root, address, max)?;
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    Ok(String::from_utf8_lossy(&bytes[..end]).into_owned())
}
fn is_kernel_pointer(address: u64) -> bool {
    address >= 0xffff_ff80_0000_0000 && address < 0xffff_ffff_ffff_f000 && address & 7 == 0
}
fn blocked_result(
    scan: crate::macos_processes::MacosProcessResult,
    max_results: usize,
) -> MacosCheckFopResult {
    MacosCheckFopResult {
        extractor: "macos_check_fop",
        status: scan.status,
        kernel_banner: scan.kernel_banner,
        symbol_source: scan.symbol_source,
        vfs_slots_declared: 0,
        vfs_slots_scanned: 0,
        vnode_vectors_declared: 0,
        handlers: Vec::new(),
        result_limit: max_results,
        truncated: false,
        diagnostics: scan.limitations.clone(),
        limitations: scan.limitations,
    }
}
