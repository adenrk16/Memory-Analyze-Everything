use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashSet;
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_processes::{
    MacosProcessResult, load_isf, read_virtual_bytes, read_virtual_u64, scan_macos_processes,
};

const MAX_PROCESSES: usize = 100_000;
const MAX_GROUPS: usize = 100_000;
const MAX_BUCKETS: u64 = 1_048_576;
const MAX_STRUCTURE_SIZE: usize = 16 * 1024;
const KERNEL_BASE: u64 = 0xffff_ff80_0000_0000;

#[derive(Clone, Debug, Serialize)]
pub struct MacosPgrpHashProcess {
    pub process_address: u64,
    pub process_id: i32,
    pub process_name: String,
    pub process_group_id: i32,
    pub bucket_index: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosPgrpHashResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub symbol_source: Option<String>,
    pub bucket_count: usize,
    pub group_count: usize,
    pub process_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub processes: Vec<MacosPgrpHashProcess>,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Walk process groups in pgrphashtbl and each group's linked member processes.
pub fn scan_macos_pgrp_hash(
    image: &MemoryImage,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosPgrpHashResult> {
    let process_scan = scan_macos_processes(image, MAX_PROCESSES, symbols_path)?;
    scan_macos_pgrp_hash_with_process_scan(image, &process_scan, max_results)
}

pub(crate) fn scan_macos_pgrp_hash_with_process_scan(
    image: &MemoryImage,
    process_scan: &MacosProcessResult,
    max_results: usize,
) -> Result<MacosPgrpHashResult> {
    let max_results = max_results.clamp(1, MAX_PROCESSES);
    let (Some(symbol_source), Some(kernel_root), Some(slide)) = (
        process_scan.symbol_source.as_deref(),
        process_scan.kernel_page_table_root,
        process_scan.kaslr_slide,
    ) else {
        return Ok(blocked_result(process_scan, max_results));
    };
    let isf = load_isf(Path::new(symbol_source))?;
    let pointer_width = field_width(&isf, "/base_types/pointer/size")?;
    if pointer_width != 8 {
        bail!("macOS process-group hash walk currently requires 64-bit pointers");
    }
    let proc_type = type_info(&isf, "proc")?;
    let pgrp_type = type_info(&isf, "pgrp")?;
    let bucket_type = type_info(&isf, "pgrphashhead")?;
    let proc_size = structure_size(proc_type, "proc")?;
    let pgrp_size = structure_size(pgrp_type, "pgrp")?;
    let bucket_size = structure_size(bucket_type, "pgrphashhead")?;
    let pg_hash_type = type_info(
        &isf,
        field_type(pgrp_type, "pg_hash")?
            .get("name")
            .and_then(Value::as_str)
            .context("ISF pgrp.pg_hash has no structure type")?,
    )?;
    let pg_members_type = type_info(
        &isf,
        field_type(pgrp_type, "pg_members")?
            .get("name")
            .and_then(Value::as_str)
            .context("ISF pgrp.pg_members has no structure type")?,
    )?;
    let proc_pglist_type = type_info(
        &isf,
        field_type(proc_type, "p_pglist")?
            .get("name")
            .and_then(Value::as_str)
            .context("ISF proc.p_pglist has no structure type")?,
    )?;
    let pg_hash_offset = field_offset(pgrp_type, "pg_hash")?;
    let pg_hash_next_offset = field_offset(pg_hash_type, "le_next")?;
    let pg_members_offset = field_offset(pgrp_type, "pg_members")?;
    let pg_members_first_offset = field_offset(pg_members_type, "lh_first")?;
    let pg_id_offset = field_offset(pgrp_type, "pg_id")?;
    let proc_pglist_offset = field_offset(proc_type, "p_pglist")?;
    let proc_pglist_next_offset = field_offset(proc_pglist_type, "le_next")?;
    let bucket_first_offset = field_offset(bucket_type, "lh_first")?;
    let pid_spec = FieldSpec {
        offset: field_offset(proc_type, "p_pid")?,
        width: field_width_of(&isf, proc_type, "p_pid")?,
    };
    let pgid_spec = FieldSpec {
        offset: pg_id_offset,
        width: field_width_of(&isf, pgrp_type, "pg_id")?,
    };
    let name_offset = field_offset(proc_type, "p_comm")?;
    let name_length = array_length(proc_type, "p_comm")?.min(256);
    for (offset, width, limit, name) in [
        (
            bucket_first_offset,
            pointer_width,
            bucket_size as u64,
            "pgrphashhead.lh_first",
        ),
        (
            pg_hash_offset
                .checked_add(pg_hash_next_offset)
                .context("pgrp.pg_hash.le_next offset overflows")?,
            pointer_width,
            pgrp_size as u64,
            "pgrp.pg_hash.le_next",
        ),
        (
            pg_members_offset
                .checked_add(pg_members_first_offset)
                .context("pgrp.pg_members.lh_first offset overflows")?,
            pointer_width,
            pgrp_size as u64,
            "pgrp.pg_members.lh_first",
        ),
        (
            proc_pglist_offset
                .checked_add(proc_pglist_next_offset)
                .context("proc.p_pglist.le_next offset overflows")?,
            pointer_width,
            proc_size as u64,
            "proc.p_pglist.le_next",
        ),
        (
            pid_spec.offset,
            pid_spec.width,
            proc_size as u64,
            "proc.p_pid",
        ),
        (
            pgid_spec.offset,
            pgid_spec.width,
            pgrp_size as u64,
            "pgrp.pg_id",
        ),
        (name_offset, name_length, proc_size as u64, "proc.p_comm"),
    ] {
        if width == 0
            || offset
                .checked_add(width as u64)
                .is_none_or(|end| end > limit)
        {
            bail!("ISF field {name} exceeds its containing structure");
        }
    }
    let bucket_mask = read_global_u64(&isf, image, kernel_root, slide, "pgrphash")?;
    let bucket_count = bucket_mask
        .checked_add(1)
        .filter(|count| (1..=MAX_BUCKETS).contains(count))
        .context("pgrphash bucket count is outside the safety bound")?;
    let table = read_global_u64(&isf, image, kernel_root, slide, "pgrphashtbl")?;
    if !is_kernel_pointer(table) {
        bail!("pgrphashtbl points outside the kernel address range");
    }
    let mut processes = Vec::new();
    let mut diagnostics = Vec::new();
    let mut seen_groups = HashSet::new();
    let mut seen_processes = HashSet::new();
    let mut truncated = process_scan.truncated;
    'buckets: for bucket_index in 0..bucket_count {
        let bucket_address = table
            .checked_add(
                bucket_index
                    .checked_mul(bucket_size as u64)
                    .context("process-group bucket address overflows")?,
            )
            .context("process-group bucket address overflows")?;
        let first_address = bucket_address
            .checked_add(bucket_first_offset)
            .context("process-group bucket first-entry address overflows")?;
        let mut group_address = match read_virtual_u64(image, kernel_root, first_address) {
            Ok(address) => address,
            Err(error) => {
                add_diagnostic(
                    &mut diagnostics,
                    format!("process-group bucket {bucket_index} is unreadable: {error:#}"),
                );
                truncated = true;
                continue;
            }
        };
        let mut bucket_groups = HashSet::new();
        while group_address != 0 {
            if seen_groups.len() >= MAX_GROUPS {
                truncated = true;
                break 'buckets;
            }
            if !is_kernel_pointer(group_address)
                || group_address % pointer_width as u64 != 0
                || !bucket_groups.insert(group_address)
            {
                add_diagnostic(
                    &mut diagnostics,
                    format!(
                        "process-group bucket {bucket_index} contains invalid or repeated pgrp pointer 0x{group_address:x}"
                    ),
                );
                truncated = true;
                break;
            }
            if !seen_groups.insert(group_address) {
                add_diagnostic(
                    &mut diagnostics,
                    format!("pgrp 0x{group_address:x} appears in more than one hash chain"),
                );
                truncated = true;
                break;
            }
            let group_bytes = match read_virtual_bytes(image, kernel_root, group_address, pgrp_size)
            {
                Ok(bytes) => bytes,
                Err(error) => {
                    add_diagnostic(
                        &mut diagnostics,
                        format!("pgrp 0x{group_address:x} is unreadable: {error:#}"),
                    );
                    truncated = true;
                    break;
                }
            };
            let group_id = read_integer(&group_bytes, pgid_spec.offset, pgid_spec.width)? as i32;
            let member_head = group_address
                .checked_add(pg_members_offset)
                .and_then(|address| address.checked_add(pg_members_first_offset))
                .context("process-group member-head address overflows")?;
            let mut process_address = match read_virtual_u64(image, kernel_root, member_head) {
                Ok(address) => address,
                Err(error) => {
                    add_diagnostic(
                        &mut diagnostics,
                        format!("pgrp {group_id} member head is unreadable: {error:#}"),
                    );
                    truncated = true;
                    let (next_group, failed) = read_next_group(
                        image,
                        kernel_root,
                        group_address,
                        pg_hash_offset,
                        pg_hash_next_offset,
                        &mut diagnostics,
                    )?;
                    truncated |= failed;
                    group_address = next_group;
                    continue;
                }
            };
            let mut member_seen = HashSet::new();
            while process_address != 0 {
                if processes.len() >= max_results || seen_processes.len() >= MAX_PROCESSES {
                    truncated = true;
                    break 'buckets;
                }
                if !is_kernel_pointer(process_address)
                    || process_address % pointer_width as u64 != 0
                    || !member_seen.insert(process_address)
                {
                    add_diagnostic(
                        &mut diagnostics,
                        format!(
                            "pgrp {group_id} contains invalid or repeated proc pointer 0x{process_address:x}"
                        ),
                    );
                    truncated = true;
                    break;
                }
                if !seen_processes.insert(process_address) {
                    add_diagnostic(
                        &mut diagnostics,
                        format!(
                            "proc 0x{process_address:x} appears in more than one process group"
                        ),
                    );
                    truncated = true;
                    break;
                }
                let proc_bytes = match read_virtual_bytes(
                    image,
                    kernel_root,
                    process_address,
                    proc_size,
                ) {
                    Ok(bytes) => bytes,
                    Err(error) => {
                        add_diagnostic(
                            &mut diagnostics,
                            format!(
                                "pgrp member proc 0x{process_address:x} is unreadable: {error:#}"
                            ),
                        );
                        truncated = true;
                        break;
                    }
                };
                let name_bytes = proc_bytes
                    .get(name_offset as usize..name_offset as usize + name_length)
                    .context("ISF proc.p_comm field is truncated")?;
                let name_end = name_bytes
                    .iter()
                    .position(|byte| *byte == 0)
                    .unwrap_or(name_bytes.len());
                processes.push(MacosPgrpHashProcess {
                    process_address,
                    process_id: read_integer(&proc_bytes, pid_spec.offset, pid_spec.width)? as i32,
                    process_name: String::from_utf8_lossy(&name_bytes[..name_end])
                        .trim()
                        .to_string(),
                    process_group_id: group_id,
                    bucket_index,
                });
                let next_address = process_address
                    .checked_add(proc_pglist_offset)
                    .and_then(|address| address.checked_add(proc_pglist_next_offset))
                    .context("proc process-group next-link address overflows")?;
                process_address = match read_virtual_u64(image, kernel_root, next_address) {
                    Ok(address) => address,
                    Err(error) => {
                        add_diagnostic(
                            &mut diagnostics,
                            format!(
                                "proc 0x{process_address:x} p_pglist link is unreadable: {error:#}"
                            ),
                        );
                        truncated = true;
                        break;
                    }
                };
            }
            let (next_group, failed) = read_next_group(
                image,
                kernel_root,
                group_address,
                pg_hash_offset,
                pg_hash_next_offset,
                &mut diagnostics,
            )?;
            truncated |= failed;
            group_address = next_group;
        }
    }
    let status = if truncated || !diagnostics.is_empty() {
        "incomplete"
    } else if processes.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    Ok(MacosPgrpHashResult {
        extractor: "macos_pgrp_hash",
        status,
        kernel_banner: process_scan.kernel_banner.clone(),
        symbol_source: Some(symbol_source.to_owned()),
        bucket_count: bucket_count as usize,
        group_count: seen_groups.len(),
        process_count: processes.len(),
        result_limit: max_results,
        truncated,
        processes,
        diagnostics,
        limitations: vec![
            "Walks pgrphashtbl, pgrp.pg_hash, and pgrp.pg_members/proc.p_pglist chains with pointer, cycle, and count bounds.",
            "The initial exact-profile layout covers Mavericks 10.9.3 x64; other releases and image comparison remain pending.",
        ],
    })
}

fn read_next_group(
    image: &MemoryImage,
    root: u64,
    group: u64,
    hash_offset: u64,
    next_offset: u64,
    diagnostics: &mut Vec<String>,
) -> Result<(u64, bool)> {
    let address = group
        .checked_add(hash_offset)
        .and_then(|address| address.checked_add(next_offset))
        .context("pgrp hash next-link address overflows")?;
    match read_virtual_u64(image, root, address) {
        Ok(next) => Ok((next, false)),
        Err(error) => {
            add_diagnostic(
                diagnostics,
                format!("pgrp 0x{group:x} next hash link is unreadable: {error:#}"),
            );
            Ok((0, true))
        }
    }
}

#[derive(Clone, Copy)]
struct FieldSpec {
    offset: u64,
    width: usize,
}

fn field_width(isf: &Value, path: &str) -> Result<usize> {
    isf.pointer(path)
        .and_then(Value::as_u64)
        .and_then(|width| usize::try_from(width).ok())
        .context("ISF field width is unavailable")
}

fn field_width_of(isf: &Value, info: &Value, name: &str) -> Result<usize> {
    let ty = field_type(info, name)?;
    match ty.get("kind").and_then(Value::as_str) {
        Some("pointer") => field_width(isf, "/base_types/pointer/size"),
        Some("base") => {
            let name = ty
                .get("name")
                .and_then(Value::as_str)
                .context("ISF base type has no name")?;
            field_width(isf, &format!("/base_types/{name}/size"))
        }
        other => bail!("unsupported ISF field kind {other:?}"),
    }
}

fn field_type<'a>(info: &'a Value, name: &str) -> Result<&'a Value> {
    info.pointer(&format!("/fields/{name}/type"))
        .with_context(|| format!("ISF field {name} has no type"))
}

fn type_info<'a>(isf: &'a Value, name: &str) -> Result<&'a Value> {
    isf.pointer(&format!("/user_types/{name}"))
        .with_context(|| format!("ISF does not describe {name}"))
}

fn structure_size(info: &Value, name: &str) -> Result<usize> {
    info.get("size")
        .and_then(Value::as_u64)
        .and_then(|size| usize::try_from(size).ok())
        .filter(|size| (1..=MAX_STRUCTURE_SIZE).contains(size))
        .with_context(|| format!("ISF {name} structure size is invalid"))
}

fn field_offset(info: &Value, name: &str) -> Result<u64> {
    info.pointer(&format!("/fields/{name}/offset"))
        .and_then(Value::as_u64)
        .with_context(|| format!("ISF does not describe field {name}"))
}

fn array_length(info: &Value, name: &str) -> Result<usize> {
    info.pointer(&format!("/fields/{name}/type/count"))
        .and_then(Value::as_u64)
        .and_then(|length| usize::try_from(length).ok())
        .context("ISF array length is unavailable")
}

fn read_global_u64(
    isf: &Value,
    image: &MemoryImage,
    root: u64,
    slide: u64,
    name: &str,
) -> Result<u64> {
    let symbol = isf
        .pointer(&format!("/symbols/{name}/address"))
        .and_then(Value::as_u64)
        .with_context(|| format!("matched ISF has no {name} global"))?;
    let address = symbol
        .checked_add(slide)
        .context("slid global address overflows")?;
    read_virtual_u64(image, root, address).with_context(|| format!("cannot read {name} global"))
}

fn read_integer(bytes: &[u8], offset: u64, width: usize) -> Result<u64> {
    if width == 0 || width > 8 {
        bail!("unsupported integer width {width}");
    }
    let start = usize::try_from(offset).context("ISF field offset does not fit memory")?;
    let end = start
        .checked_add(width)
        .context("ISF field extent overflows")?;
    let value = bytes
        .get(start..end)
        .context("ISF integer field is truncated")?;
    let mut padded = [0u8; 8];
    padded[..width].copy_from_slice(value);
    Ok(u64::from_le_bytes(padded))
}

fn is_kernel_pointer(address: u64) -> bool {
    address >= KERNEL_BASE && address != u64::MAX
}

fn add_diagnostic(diagnostics: &mut Vec<String>, diagnostic: String) {
    if diagnostics.len() < 100 {
        diagnostics.push(diagnostic);
    }
}

fn blocked_result(process_scan: &MacosProcessResult, max_results: usize) -> MacosPgrpHashResult {
    MacosPgrpHashResult {
        extractor: "macos_pgrp_hash",
        status: process_scan.status,
        kernel_banner: process_scan.kernel_banner.clone(),
        symbol_source: process_scan.symbol_source.clone(),
        bucket_count: 0,
        group_count: 0,
        process_count: 0,
        result_limit: max_results,
        truncated: process_scan.truncated,
        processes: Vec::new(),
        diagnostics: process_scan.limitations.clone(),
        limitations: vec![
            "Requires exact-banner macOS symbols and captured x86_64 kernel page tables.",
        ],
    }
}
