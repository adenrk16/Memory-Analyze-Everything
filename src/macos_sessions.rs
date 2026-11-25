use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashSet;
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_processes::{
    MacosProcessResult, load_isf, read_virtual_bytes, read_virtual_u64, scan_macos_processes,
};

const MAX_SESSIONS: usize = 100_000;
const MAX_BUCKETS: u64 = 1_048_576;
const MAX_STRUCTURE_SIZE: usize = 16 * 1024;
const MAX_LOGIN_LENGTH: usize = 4096;
const KERNEL_BASE: u64 = 0xffff_ff80_0000_0000;

#[derive(Clone, Debug, Serialize)]
pub struct MacosSessionLeader {
    pub process_address: u64,
    pub process_id: i32,
    pub process_name: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosSession {
    pub session_address: u64,
    pub session_id: i32,
    pub login_name: String,
    pub leader: Option<MacosSessionLeader>,
    pub bucket_index: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosSessionsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub symbol_source: Option<String>,
    pub bucket_count: usize,
    pub session_count: usize,
    pub leader_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub sessions: Vec<MacosSession>,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Walk sesshashtbl and recover session leader processes.
pub fn scan_macos_sessions(
    image: &MemoryImage,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosSessionsResult> {
    let process_scan = scan_macos_processes(image, MAX_SESSIONS, symbols_path)?;
    scan_macos_sessions_with_process_scan(image, &process_scan, max_results)
}

pub(crate) fn scan_macos_sessions_with_process_scan(
    image: &MemoryImage,
    process_scan: &MacosProcessResult,
    max_results: usize,
) -> Result<MacosSessionsResult> {
    let max_results = max_results.clamp(1, MAX_SESSIONS);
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
        bail!("macOS session hash walk currently requires 64-bit pointers");
    }
    let session_type = type_info(&isf, "session")?;
    let leader_type = type_info(&isf, "proc")?;
    let bucket_type = type_info(&isf, "sesshashhead")?;
    let session_size = structure_size(session_type, "session")?;
    let leader_size = structure_size(leader_type, "proc")?;
    let bucket_size = structure_size(bucket_type, "sesshashhead")?;
    let hash_type = type_info(
        &isf,
        field_type(session_type, "s_hash")?
            .get("name")
            .and_then(Value::as_str)
            .context("ISF session.s_hash has no link structure type")?,
    )?;
    let hash_offset = field_offset(session_type, "s_hash")?;
    let hash_next_offset = field_offset(hash_type, "le_next")?;
    let bucket_first_offset = field_offset(bucket_type, "lh_first")?;
    let sid_spec = FieldSpec {
        offset: field_offset(session_type, "s_sid")?,
        width: field_width_of(&isf, session_type, "s_sid")?,
    };
    let leader_spec = FieldSpec {
        offset: field_offset(session_type, "s_leader")?,
        width: field_width_of(&isf, session_type, "s_leader")?,
    };
    let login_offset = field_offset(session_type, "s_login")?;
    let login_length = array_length(session_type, "s_login")?.min(MAX_LOGIN_LENGTH);
    let pid_spec = FieldSpec {
        offset: field_offset(leader_type, "p_pid")?,
        width: field_width_of(&isf, leader_type, "p_pid")?,
    };
    let name_offset = field_offset(leader_type, "p_comm")?;
    let name_length = array_length(leader_type, "p_comm")?.min(256);
    for (offset, width, limit, name) in [
        (
            bucket_first_offset,
            pointer_width,
            bucket_size as u64,
            "sesshashhead.lh_first",
        ),
        (
            hash_offset
                .checked_add(hash_next_offset)
                .context("session.s_hash.le_next offset overflows")?,
            pointer_width,
            session_size as u64,
            "session.s_hash.le_next",
        ),
        (
            sid_spec.offset,
            sid_spec.width,
            session_size as u64,
            "session.s_sid",
        ),
        (
            leader_spec.offset,
            leader_spec.width,
            session_size as u64,
            "session.s_leader",
        ),
        (
            login_offset,
            login_length,
            session_size as u64,
            "session.s_login",
        ),
        (
            pid_spec.offset,
            pid_spec.width,
            leader_size as u64,
            "proc.p_pid",
        ),
        (name_offset, name_length, leader_size as u64, "proc.p_comm"),
    ] {
        if width == 0
            || width > 8 && name != "session.s_login"
            || offset
                .checked_add(width as u64)
                .is_none_or(|end| end > limit)
        {
            bail!("ISF field {name} exceeds its containing structure");
        }
    }
    let mask = read_global_u64(&isf, image, kernel_root, slide, "sesshash")?;
    let bucket_count = mask
        .checked_add(1)
        .filter(|count| (1..=MAX_BUCKETS).contains(count))
        .context("sesshash bucket count is outside the safety bound")?;
    let table = read_global_u64(&isf, image, kernel_root, slide, "sesshashtbl")?;
    if !is_kernel_pointer(table) {
        bail!("sesshashtbl points outside the kernel address range");
    }
    let mut sessions = Vec::new();
    let mut diagnostics = Vec::new();
    let mut seen = HashSet::new();
    let mut truncated = process_scan.truncated;
    'buckets: for bucket_index in 0..bucket_count {
        let bucket_address = table
            .checked_add(
                bucket_index
                    .checked_mul(bucket_size as u64)
                    .context("session bucket address overflows")?,
            )
            .context("session bucket address overflows")?;
        let first_address = bucket_address
            .checked_add(bucket_first_offset)
            .context("session bucket first-entry address overflows")?;
        let mut session_address = match read_virtual_u64(image, kernel_root, first_address) {
            Ok(address) => address,
            Err(error) => {
                add_diagnostic(
                    &mut diagnostics,
                    format!("session bucket {bucket_index} is unreadable: {error:#}"),
                );
                truncated = true;
                continue;
            }
        };
        let mut chain_seen = HashSet::new();
        while session_address != 0 {
            if sessions.len() >= max_results || seen.len() >= MAX_SESSIONS {
                truncated = true;
                break 'buckets;
            }
            if !is_kernel_pointer(session_address)
                || session_address % pointer_width as u64 != 0
                || !chain_seen.insert(session_address)
            {
                add_diagnostic(
                    &mut diagnostics,
                    format!(
                        "session bucket {bucket_index} contains invalid or repeated session pointer 0x{session_address:x}"
                    ),
                );
                truncated = true;
                break;
            }
            if !seen.insert(session_address) {
                add_diagnostic(
                    &mut diagnostics,
                    format!("session 0x{session_address:x} appears in more than one hash chain"),
                );
                truncated = true;
                break;
            }
            let session_bytes =
                match read_virtual_bytes(image, kernel_root, session_address, session_size) {
                    Ok(bytes) => bytes,
                    Err(error) => {
                        add_diagnostic(
                            &mut diagnostics,
                            format!("session 0x{session_address:x} is unreadable: {error:#}"),
                        );
                        truncated = true;
                        break;
                    }
                };
            let login_bytes = session_bytes
                .get(login_offset as usize..login_offset as usize + login_length)
                .context("ISF session.s_login field is truncated")?;
            let login_end = login_bytes
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(login_bytes.len());
            let leader_address =
                read_integer(&session_bytes, leader_spec.offset, leader_spec.width)?;
            let leader = if leader_address == 0 {
                None
            } else if !is_kernel_pointer(leader_address) {
                add_diagnostic(
                    &mut diagnostics,
                    format!(
                        "session at 0x{session_address:x} has invalid leader pointer 0x{leader_address:x}"
                    ),
                );
                None
            } else {
                match read_virtual_bytes(image, kernel_root, leader_address, leader_size) {
                    Ok(bytes) => {
                        let name_bytes = bytes
                            .get(name_offset as usize..name_offset as usize + name_length)
                            .context("ISF proc.p_comm field is truncated")?;
                        let name_end = name_bytes
                            .iter()
                            .position(|byte| *byte == 0)
                            .unwrap_or(name_bytes.len());
                        Some(MacosSessionLeader {
                            process_address: leader_address,
                            process_id: read_integer(&bytes, pid_spec.offset, pid_spec.width)?
                                as i32,
                            process_name: String::from_utf8_lossy(&name_bytes[..name_end])
                                .trim()
                                .to_string(),
                        })
                    }
                    Err(error) => {
                        add_diagnostic(
                            &mut diagnostics,
                            format!(
                                "session leader proc 0x{leader_address:x} is unreadable: {error:#}"
                            ),
                        );
                        None
                    }
                }
            };
            sessions.push(MacosSession {
                session_address,
                session_id: read_integer(&session_bytes, sid_spec.offset, sid_spec.width)? as i32,
                login_name: String::from_utf8_lossy(&login_bytes[..login_end])
                    .trim()
                    .to_string(),
                leader,
                bucket_index,
            });
            let next_address = session_address
                .checked_add(hash_offset)
                .and_then(|address| address.checked_add(hash_next_offset))
                .context("session hash next-link address overflows")?;
            session_address = match read_virtual_u64(image, kernel_root, next_address) {
                Ok(address) => address,
                Err(error) => {
                    add_diagnostic(
                        &mut diagnostics,
                        format!(
                            "session 0x{:x} hash link is unreadable: {error:#}",
                            sessions.last().map_or(0, |row| row.session_address)
                        ),
                    );
                    truncated = true;
                    break;
                }
            };
        }
    }
    let leader_count = sessions
        .iter()
        .filter(|session| session.leader.is_some())
        .count();
    let status = if truncated || !diagnostics.is_empty() {
        "incomplete"
    } else if sessions.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    Ok(MacosSessionsResult {
        extractor: "macos_sessions",
        status,
        kernel_banner: process_scan.kernel_banner.clone(),
        symbol_source: Some(symbol_source.to_owned()),
        bucket_count: bucket_count as usize,
        session_count: sessions.len(),
        leader_count,
        result_limit: max_results,
        truncated,
        sessions,
        diagnostics,
        limitations: vec![
            "Walks sesshashtbl buckets and session.s_hash chains; leaders are resolved from session.s_leader.",
            "The initial exact-profile layout covers Mavericks 10.9.3 x64; other releases and image comparison remain pending.",
        ],
    })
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
        other => bail!("unsupported ISF field type {other:?}"),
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
        .with_context(|| format!("ISF does not describe {name} offset"))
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

fn blocked_result(process_scan: &MacosProcessResult, max_results: usize) -> MacosSessionsResult {
    MacosSessionsResult {
        extractor: "macos_sessions",
        status: process_scan.status,
        kernel_banner: process_scan.kernel_banner.clone(),
        symbol_source: process_scan.symbol_source.clone(),
        bucket_count: 0,
        session_count: 0,
        leader_count: 0,
        result_limit: max_results,
        truncated: process_scan.truncated,
        sessions: Vec::new(),
        diagnostics: process_scan.limitations.clone(),
        limitations: vec![
            "Requires exact-banner macOS symbols and captured x86_64 kernel page tables.",
        ],
    }
}
