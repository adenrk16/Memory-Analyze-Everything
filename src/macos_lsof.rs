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
const MAX_FDS_PER_PROCESS: usize = 4096;
const MAX_PATH_COMPONENTS: usize = 1024;
const KERNEL_BASE: u64 = 0xffff_ff80_0000_0000;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct MacosOpenFile {
    pub process_id: i32,
    pub process_name: String,
    pub descriptor: usize,
    pub path: String,
    pub fileproc_address: u64,
    pub fileglob_address: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosLsofResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub kaslr_slide: Option<u64>,
    pub kernel_page_table_root: Option<u64>,
    pub symbol_source: Option<String>,
    pub process_count: usize,
    pub descriptor_count: usize,
    pub open_files: Vec<MacosOpenFile>,
    pub result_limit: usize,
    pub pid_filter: Option<i32>,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// List active processes' open descriptors and recover vnode paths where possible.
pub fn scan_macos_lsof(
    image: &MemoryImage,
    pid_filter: Option<i32>,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosLsofResult> {
    let max_results = max_results.clamp(1, 100_000);
    let processes = scan_macos_processes(image, MAX_PROCESSES, symbols_path)?;
    let (Some(symbol_source), Some(kernel_root), Some(slide)) = (
        processes.symbol_source.as_deref(),
        processes.kernel_page_table_root,
        processes.kaslr_slide,
    ) else {
        return Ok(blocked_result(processes, pid_filter, max_results));
    };
    let isf = load_isf(Path::new(symbol_source))?;
    let pointer_size = isf
        .pointer("/base_types/pointer/size")
        .and_then(Value::as_u64);
    if pointer_size != Some(8) {
        bail!("macOS lsof extraction currently requires 64-bit pointers");
    }

    let proc_type = type_info(&isf, "proc")?;
    let proc_size = structure_size(proc_type, "proc")?;
    let p_fd = field_offset(proc_type, "p_fd")?;
    let fd_type = type_info(&isf, "filedesc")?;
    let fd_size = structure_size(fd_type, "filedesc")?;
    let fd_ofiles = field_offset(fd_type, "fd_ofiles")?;
    let fd_nfiles = field_offset(fd_type, "fd_nfiles")?;
    let fd_lastfile = field_offset(fd_type, "fd_lastfile")?;
    let fileproc_type = type_info(&isf, "fileproc")?;
    let fileproc_size = structure_size(fileproc_type, "fileproc")?;
    let f_fglob = field_offset(fileproc_type, "f_fglob")?;
    let fileglob_type = type_info(&isf, "fileglob")?;
    let fileglob_size = structure_size(fileglob_type, "fileglob")?;
    let fg_data = field_offset(fileglob_type, "fg_data")?;
    let fg_ops = field_offset(fileglob_type, "fg_ops")?;
    let fileops_type = type_info(&isf, "fileops")?;
    let fo_type = field_offset(fileops_type, "fo_type")?;
    let enum_name = field_type(fileops_type, "fo_type")?
        .get("name")
        .and_then(Value::as_str)
        .context("ISF fileops.fo_type has no enum type")?;
    let enum_values = isf
        .pointer(&format!("/enums/{enum_name}/constants"))
        .and_then(Value::as_object)
        .context("ISF fileops.fo_type enum has no constants")?;
    let file_types: Vec<(i64, String)> = enum_values
        .iter()
        .filter_map(|(name, value)| {
            Some((value.as_i64()?, name.strip_prefix("DTYPE_")?.to_lowercase()))
        })
        .collect();
    let vnode_type = file_types
        .iter()
        .find_map(|(value, name)| (name == "vnode").then_some(*value))
        .context("ISF fileops enum does not define DTYPE_VNODE")?;
    let vnode_info = type_info(&isf, "vnode")?;
    let vnode_size = structure_size(vnode_info, "vnode")?;
    let v_flag = field_offset(vnode_info, "v_flag")?;
    let v_name = field_offset(vnode_info, "v_name")?;
    let v_parent = field_offset(vnode_info, "v_parent")?;
    let v_mount = field_offset(vnode_info, "v_mount")?;
    let mount_info = type_info(&isf, "mount")?;
    let mount_size = structure_size(mount_info, "mount")?;
    let mnt_flag = field_offset(mount_info, "mnt_flag")?;
    let mnt_vnodecovered = field_offset(mount_info, "mnt_vnodecovered")?;

    for (off, size, max, label) in [
        (p_fd, 8, proc_size, "proc.p_fd"),
        (fd_ofiles, 8, fd_size, "filedesc.fd_ofiles"),
        (fd_nfiles, 4, fd_size, "filedesc.fd_nfiles"),
        (fd_lastfile, 4, fd_size, "filedesc.fd_lastfile"),
        (f_fglob, 8, fileproc_size, "fileproc.f_fglob"),
        (fg_data, 8, fileglob_size, "fileglob.fg_data"),
        (fg_ops, 8, fileglob_size, "fileglob.fg_ops"),
        (
            fo_type,
            4,
            structure_size(fileops_type, "fileops")?,
            "fileops.fo_type",
        ),
        (v_flag, 4, vnode_size, "vnode.v_flag"),
        (v_name, 8, vnode_size, "vnode.v_name"),
        (v_parent, 8, vnode_size, "vnode.v_parent"),
        (v_mount, 8, vnode_size, "vnode.v_mount"),
        (mnt_flag, 4, mount_size, "mount.mnt_flag"),
        (mnt_vnodecovered, 8, mount_size, "mount.mnt_vnodecovered"),
    ] {
        if off.checked_add(size).is_none_or(|end| end > max) {
            bail!("ISF field {label} exceeds its containing structure");
        }
    }

    let mut open_files = Vec::new();
    let mut diagnostics = Vec::new();
    let mut descriptor_count = 0usize;
    let mut process_count = 0usize;
    let mut truncated = processes.status != "complete";
    'processes: for process in &processes.processes {
        if pid_filter.is_some_and(|pid| pid != process.pid) {
            continue;
        }
        process_count += 1;
        let proc_bytes = match read_virtual_bytes(
            image,
            kernel_root,
            process.kernel_virtual_address,
            proc_size,
        ) {
            Ok(bytes) => bytes,
            Err(error) => {
                diagnostics.push(format!("PID {} proc is unreadable: {error:#}", process.pid));
                continue;
            }
        };
        let fd_address = read_u64(&proc_bytes, p_fd)?;
        if fd_address == 0 {
            continue;
        }
        if !is_kernel_pointer(fd_address) {
            diagnostics.push(format!(
                "PID {} has invalid p_fd pointer 0x{fd_address:x}",
                process.pid
            ));
            continue;
        }
        let fd_bytes = match read_virtual_bytes(image, kernel_root, fd_address, fd_size) {
            Ok(bytes) => bytes,
            Err(error) => {
                diagnostics.push(format!(
                    "PID {} filedesc is unreadable: {error:#}",
                    process.pid
                ));
                continue;
            }
        };
        let table = read_u64(&fd_bytes, fd_ofiles)?;
        let nfiles = read_u32(&fd_bytes, fd_nfiles)? as usize;
        let lastfile = read_i32(&fd_bytes, fd_lastfile)?;
        let count = nfiles.max(lastfile.saturating_add(1).max(0) as usize);
        if count > MAX_FDS_PER_PROCESS {
            diagnostics.push(format!(
                "PID {} descriptor count {count} exceeds {MAX_FDS_PER_PROCESS}",
                process.pid
            ));
            truncated = true;
        }
        if table == 0 {
            continue;
        }
        if !is_kernel_pointer(table) {
            diagnostics.push(format!(
                "PID {} has invalid fd_ofiles pointer 0x{table:x}",
                process.pid
            ));
            continue;
        }
        for descriptor in 0..count.min(MAX_FDS_PER_PROCESS) {
            let Some(slot) = table.checked_add((descriptor as u64) * 8) else {
                diagnostics.push(format!(
                    "PID {} descriptor table address overflows",
                    process.pid
                ));
                truncated = true;
                break;
            };
            let fileproc = match read_virtual_u64(image, kernel_root, slot) {
                Ok(value) => value,
                Err(error) => {
                    diagnostics.push(format!(
                        "PID {} fd {descriptor} pointer unreadable: {error:#}",
                        process.pid
                    ));
                    continue;
                }
            };
            if fileproc == 0 {
                continue;
            }
            if !is_kernel_pointer(fileproc) {
                diagnostics.push(format!(
                    "PID {} fd {descriptor} has invalid fileproc pointer 0x{fileproc:x}",
                    process.pid
                ));
                continue;
            }
            let fp = match read_virtual_bytes(image, kernel_root, fileproc, fileproc_size) {
                Ok(bytes) => bytes,
                Err(error) => {
                    diagnostics.push(format!(
                        "PID {} fd {descriptor} fileproc unreadable: {error:#}",
                        process.pid
                    ));
                    continue;
                }
            };
            let fg_address = read_u64(&fp, f_fglob)?;
            if fg_address == 0 || !is_kernel_pointer(fg_address) {
                continue;
            }
            let fg = match read_virtual_bytes(image, kernel_root, fg_address, fileglob_size) {
                Ok(bytes) => bytes,
                Err(error) => {
                    diagnostics.push(format!(
                        "PID {} fd {descriptor} fileglob unreadable: {error:#}",
                        process.pid
                    ));
                    continue;
                }
            };
            let ops = read_u64(&fg, fg_ops)?;
            if ops == 0 || !is_kernel_pointer(ops) {
                continue;
            }
            let ops_bytes = match read_virtual_bytes(
                image,
                kernel_root,
                ops,
                structure_size(fileops_type, "fileops")?,
            ) {
                Ok(bytes) => bytes,
                Err(error) => {
                    diagnostics.push(format!(
                        "PID {} fd {descriptor} fileops unreadable: {error:#}",
                        process.pid
                    ));
                    continue;
                }
            };
            let kind = read_u32(&ops_bytes, fo_type)? as i64;
            let data = read_u64(&fg, fg_data)?;
            let path = if kind == vnode_type && data != 0 && is_kernel_pointer(data) {
                match vnode_path(
                    image,
                    kernel_root,
                    data,
                    vnode_size,
                    v_flag,
                    v_name,
                    v_parent,
                    v_mount,
                    mount_size,
                    mnt_flag,
                    mnt_vnodecovered,
                ) {
                    Ok(Some(path)) if !path.is_empty() => path,
                    Ok(_) => continue,
                    Err(error) => {
                        diagnostics.push(format!(
                            "PID {} fd {descriptor} vnode path incomplete: {error:#}",
                            process.pid
                        ));
                        continue;
                    }
                }
            } else if let Some((_, name)) = file_types.iter().find(|(value, _)| *value == kind) {
                format!("<{name}>")
            } else {
                continue;
            };
            if open_files.len() == max_results {
                truncated = true;
                break 'processes;
            }
            descriptor_count += 1;
            open_files.push(MacosOpenFile {
                process_id: process.pid,
                process_name: process.name.clone(),
                descriptor,
                path,
                fileproc_address: fileproc,
                fileglob_address: fg_address,
            });
        }
    }
    truncated |= !diagnostics.is_empty();
    Ok(MacosLsofResult {
        extractor: "macos-lsof",
        status: if truncated { "partial" } else { "complete" },
        kernel_banner: processes.kernel_banner,
        kaslr_slide: Some(slide),
        kernel_page_table_root: Some(kernel_root),
        symbol_source: Some(symbol_source.to_string()),
        process_count,
        descriptor_count,
        open_files,
        result_limit: max_results,
        pid_filter,
        truncated,
        diagnostics,
        limitations: vec![
            "Initial exact-symbol layout supports the validated macOS Mavericks 10.9.3 x86_64 profile; other releases are not validated.",
            "Only active allproc processes are scanned.",
            "Image-backed comparison against Volatility lsof remains pending.",
        ],
    })
}

fn vnode_path(
    image: &MemoryImage,
    root: u64,
    initial: u64,
    vnode_size: usize,
    v_flag: usize,
    v_name: usize,
    v_parent: usize,
    v_mount: usize,
    mount_size: usize,
    mnt_flag: usize,
    mnt_covered: usize,
) -> Result<Option<String>> {
    let initial_bytes = read_virtual_bytes(image, root, initial, vnode_size)?;
    let initial_flags = read_u32(&initial_bytes, v_flag)?;
    let initial_mount = read_u64(&initial_bytes, v_mount)?;
    if initial_flags & 1 != 0 && initial_mount != 0 && is_kernel_pointer(initial_mount) {
        let mount = read_virtual_bytes(image, root, initial_mount, mount_size)?;
        if read_u32(&mount, mnt_flag)? & 0x4000 != 0 {
            return Ok(Some("/".to_string()));
        }
    }
    let mut current = initial;
    let mut seen = HashSet::new();
    let mut parts = Vec::new();
    while current != 0 {
        if !seen.insert(current) || seen.len() > MAX_PATH_COMPONENTS {
            return Ok(None);
        }
        let bytes = read_virtual_bytes(image, root, current, vnode_size)?;
        let flags = read_u32(&bytes, v_flag)?;
        let name_ptr = read_u64(&bytes, v_name)?;
        if name_ptr != 0 {
            parts.push(read_c_string(image, root, name_ptr, 255)?);
        }
        let mount = read_u64(&bytes, v_mount)?;
        if flags & 1 != 0 && mount != 0 && is_kernel_pointer(mount) {
            let mnt = read_virtual_bytes(image, root, mount, mount_size)?;
            if read_u32(&mnt, mnt_flag)? & 0x4000 != 0 {
                parts.reverse();
                return Ok(Some(format!("/{}", parts.join("/"))));
            }
            current = read_u64(&mnt, mnt_covered)?;
        } else {
            current = read_u64(&bytes, v_parent)?;
        }
    }
    parts.reverse();
    Ok((!parts.is_empty()).then(|| format!("/{}", parts.join("/"))))
}

fn read_c_string(image: &MemoryImage, root: u64, address: u64, max: usize) -> Result<String> {
    let bytes = read_virtual_bytes(image, root, address, max)?;
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    Ok(String::from_utf8_lossy(&bytes[..end]).into_owned())
}
fn blocked_result(
    p: MacosProcessResult,
    pid_filter: Option<i32>,
    max_results: usize,
) -> MacosLsofResult {
    MacosLsofResult {
        extractor: "macos-lsof",
        status: p.status,
        kernel_banner: p.kernel_banner,
        kaslr_slide: p.kaslr_slide,
        kernel_page_table_root: p.kernel_page_table_root,
        symbol_source: p.symbol_source,
        process_count: 0,
        descriptor_count: 0,
        open_files: Vec::new(),
        result_limit: max_results,
        pid_filter,
        truncated: p.truncated,
        diagnostics: p.limitations.clone(),
        limitations: vec![
            "Requires an exact-banner macOS symbol table and captured x86_64 kernel page tables.",
        ],
    }
}
fn type_info<'a>(isf: &'a Value, name: &str) -> Result<&'a Value> {
    isf.pointer(&format!("/user_types/{name}"))
        .with_context(|| format!("matched ISF has no {name} type"))
}
fn field_offset(info: &Value, field: &str) -> Result<usize> {
    info.pointer(&format!("/fields/{field}/offset"))
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .with_context(|| {
            format!(
                "ISF field {}.{field} has no valid offset",
                info.pointer("/name")
                    .and_then(Value::as_str)
                    .unwrap_or("structure")
            )
        })
}
fn field_type<'a>(info: &'a Value, field: &str) -> Result<&'a Value> {
    info.pointer(&format!("/fields/{field}/type"))
        .with_context(|| format!("ISF field {field} has no type"))
}
fn structure_size(info: &Value, name: &str) -> Result<usize> {
    info.pointer("/size")
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .filter(|n| *n > 0 && *n <= 16 * 1024)
        .with_context(|| format!("ISF type {name} has invalid size"))
}
fn read_u64(b: &[u8], o: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(
        b.get(o..o + 8)
            .context("truncated macOS structure field")?
            .try_into()?,
    ))
}
fn read_u32(b: &[u8], o: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        b.get(o..o + 4)
            .context("truncated macOS structure field")?
            .try_into()?,
    ))
}
fn read_i32(b: &[u8], o: usize) -> Result<i32> {
    Ok(i32::from_le_bytes(
        b.get(o..o + 4)
            .context("truncated macOS structure field")?
            .try_into()?,
    ))
}
fn is_kernel_pointer(address: u64) -> bool {
    address >= KERNEL_BASE && address < 0xffff_ffff_ffff_f000 && address & 7 == 0
}
