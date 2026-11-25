use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashSet;
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_processes::{
    load_isf, read_virtual_bytes, read_virtual_u64, scan_macos_processes,
};

const MAX_MOUNTS: usize = 4096;
const MAX_STRUCTURE_SIZE: usize = 16 * 1024;
const MAX_NAME_LENGTH: usize = 4096;
const KERNEL_BASE: u64 = 0xffff_ff80_0000_0000;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct MacosMount {
    pub kernel_virtual_address: u64,
    /// Matches Volatility 3's Device column (`f_mntonname`).
    pub device: String,
    /// Matches Volatility 3's Mount Point column (`f_mntfromname`).
    pub mount_point: String,
    pub file_system_type: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosMountsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub kaslr_slide: Option<u64>,
    pub kernel_page_table_root: Option<u64>,
    pub symbol_source: Option<String>,
    pub list_status: &'static str,
    pub mounts: Vec<MacosMount>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Walk XNU's profile-described `mountlist` TAILQ.
pub fn scan_macos_mounts(
    image: &MemoryImage,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosMountsResult> {
    let max_results = max_results.clamp(1, MAX_MOUNTS);
    let process_scan = scan_macos_processes(image, 100_000, symbols_path)?;
    let (Some(symbol_source), Some(kernel_root), Some(slide)) = (
        process_scan.symbol_source.as_deref(),
        process_scan.kernel_page_table_root,
        process_scan.kaslr_slide,
    ) else {
        return Ok(blocked_result(
            process_scan.kernel_banner,
            process_scan.kaslr_slide,
            process_scan.kernel_page_table_root,
            process_scan.symbol_source,
            max_results,
            process_scan.status,
            process_scan.limitations.join("; "),
        ));
    };

    let isf = load_isf(Path::new(symbol_source))?;
    let mountlist = isf
        .pointer("/symbols/mountlist")
        .context("matched ISF has no mountlist symbol")?;
    let mountlist_address = mountlist
        .pointer("/address")
        .and_then(Value::as_u64)
        .and_then(|address| address.checked_add(slide))
        .context("ISF mountlist symbol address is missing or overflows after KASLR slide")?;
    let mountlist_type = mountlist
        .pointer("/type/name")
        .and_then(Value::as_str)
        .context("ISF mountlist symbol does not identify its structure type")?;
    let mountlist_info = type_info(&isf, mountlist_type)?;
    let first_offset = field_offset(mountlist_info, "tqh_first")?;
    let first_pointer = read_virtual_u64(
        image,
        kernel_root,
        mountlist_address
            .checked_add(first_offset as u64)
            .context("mountlist first pointer address overflows")?,
    )?;

    let mount_info = type_info(&isf, "mount")?;
    let mount_size = structure_size(mount_info, "mount")?;
    let mount_list_offset = field_offset(mount_info, "mnt_list")?;
    let list_field_type = field_type(mount_info, "mnt_list")?;
    let list_type_name = list_field_type
        .get("name")
        .and_then(Value::as_str)
        .context("ISF mount.mnt_list does not identify its structure type")?;
    let list_info = type_info(&isf, list_type_name)?;
    let next_offset = mount_list_offset
        .checked_add(field_offset(list_info, "tqe_next")?)
        .context("mount TAILQ next offset overflows")?;
    let vfsstat_offset = field_offset(mount_info, "mnt_vfsstat")?;
    let vfsstat_type = field_type(mount_info, "mnt_vfsstat")?
        .get("name")
        .and_then(Value::as_str)
        .context("ISF mount.mnt_vfsstat does not identify its structure type")?;
    let vfsstat_info = type_info(&isf, vfsstat_type)?;
    let vfsstat_size = structure_size(vfsstat_info, vfsstat_type)?;
    let mnton = array_field(vfsstat_info, "f_mntonname")?;
    let mntfrom = array_field(vfsstat_info, "f_mntfromname")?;
    let fstype = array_field(vfsstat_info, "f_fstypename")?;
    for (offset, length, field) in [
        (next_offset, 8usize, "mount.mnt_list.tqe_next"),
        (vfsstat_offset, vfsstat_size, "mount.mnt_vfsstat"),
        (vfsstat_offset + mnton.0, mnton.1, "vfsstatfs.f_mntonname"),
        (
            vfsstat_offset + mntfrom.0,
            mntfrom.1,
            "vfsstatfs.f_mntfromname",
        ),
        (
            vfsstat_offset + fstype.0,
            fstype.1,
            "vfsstatfs.f_fstypename",
        ),
    ] {
        if offset
            .checked_add(length)
            .is_none_or(|end| end > mount_size)
        {
            bail!("ISF field {field} exceeds the declared mount structure size");
        }
    }

    let mut mounts = Vec::new();
    let mut diagnostics = Vec::new();
    let mut seen = HashSet::new();
    let mut current = first_pointer;
    let mut truncated = process_scan.status != "complete";
    while current != 0 {
        if !is_kernel_pointer(current) || current % 8 != 0 {
            diagnostics.push(format!(
                "mountlist contains an invalid pointer 0x{current:x}"
            ));
            break;
        }
        if !seen.insert(current) {
            diagnostics.push(format!("mountlist cycle repeated 0x{current:x}"));
            break;
        }
        if mounts.len() >= max_results {
            truncated = true;
            break;
        }
        if seen.len() > MAX_MOUNTS {
            diagnostics.push("mountlist exceeded the 4,096-entry safety bound".to_string());
            truncated = true;
            break;
        }
        let record = match read_virtual_bytes(image, kernel_root, current, mount_size) {
            Ok(bytes) => bytes,
            Err(error) => {
                diagnostics.push(format!("unreadable mount at 0x{current:x}: {error:#}"));
                break;
            }
        };
        let device = read_c_string(&record, vfsstat_offset + mnton.0, mnton.1)?;
        let mount_point = read_c_string(&record, vfsstat_offset + mntfrom.0, mntfrom.1)?;
        let file_system_type = read_c_string(&record, vfsstat_offset + fstype.0, fstype.1)?;
        if device.is_empty() && mount_point.is_empty() && file_system_type.is_empty() {
            diagnostics.push(format!("mount at 0x{current:x} has no readable VFS names"));
            break;
        }
        mounts.push(MacosMount {
            kernel_virtual_address: current,
            device,
            mount_point,
            file_system_type,
        });
        current = read_u64(&record, next_offset)?;
    }

    let status = if truncated || !diagnostics.is_empty() {
        "incomplete"
    } else if mounts.is_empty() {
        "not_found"
    } else {
        "found"
    };
    Ok(MacosMountsResult {
        extractor: "macos_mounts",
        status,
        kernel_banner: process_scan.kernel_banner,
        kaslr_slide: Some(slide),
        kernel_page_table_root: Some(kernel_root),
        symbol_source: Some(symbol_source.to_string()),
        list_status: if diagnostics.is_empty() && !truncated {
            "complete"
        } else {
            "incomplete"
        },
        mounts,
        result_limit: max_results,
        truncated,
        diagnostics,
        limitations: vec![
            "Walks the ISF-described mountlist TAILQ and uses profile-described vfsstatfs name fields, matching Volatility 3's Device, Mount Point, and Type columns.",
            "Requires exact-banner macOS symbols and captured x86_64 kernel page tables. The initial profile path covers Mavericks 10.9.3 x64; additional releases and image comparison remain pending.",
            "Only mounts reachable from the active mountlist are reported; stale or unlinked mount records are not scanned.",
        ],
    })
}

fn type_info<'a>(isf: &'a Value, name: &str) -> Result<&'a Value> {
    isf.pointer(&format!("/user_types/{name}"))
        .with_context(|| format!("ISF does not describe {name}"))
}

fn structure_size(info: &Value, name: &str) -> Result<usize> {
    info.get("size")
        .and_then(Value::as_u64)
        .and_then(|size| usize::try_from(size).ok())
        .filter(|size| (8..=MAX_STRUCTURE_SIZE).contains(size))
        .with_context(|| format!("ISF {name} structure size is invalid"))
}

fn field_type<'a>(info: &'a Value, name: &str) -> Result<&'a Value> {
    info.pointer(&format!("/fields/{name}/type"))
        .with_context(|| format!("ISF does not provide {name} field type"))
}

fn field_offset(info: &Value, name: &str) -> Result<usize> {
    info.pointer(&format!("/fields/{name}/offset"))
        .and_then(Value::as_u64)
        .and_then(|offset| usize::try_from(offset).ok())
        .with_context(|| format!("ISF does not provide {name} field offset"))
}

fn array_field(info: &Value, name: &str) -> Result<(usize, usize)> {
    let offset = field_offset(info, name)?;
    let length = field_type(info, name)?
        .get("count")
        .and_then(Value::as_u64)
        .and_then(|count| usize::try_from(count).ok())
        .filter(|count| (0 < *count) && (*count <= MAX_NAME_LENGTH))
        .with_context(|| format!("ISF {name} field is not a bounded fixed-size array"))?;
    Ok((offset, length))
}

fn read_c_string(record: &[u8], offset: usize, length: usize) -> Result<String> {
    let bytes = record
        .get(offset..offset + length)
        .context("ISF VFS name field is truncated")?;
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    Ok(String::from_utf8_lossy(&bytes[..end]).trim().to_string())
}

fn read_u64(record: &[u8], offset: usize) -> Result<u64> {
    let bytes = record
        .get(offset..offset + 8)
        .context("mount TAILQ pointer is truncated")?;
    Ok(u64::from_le_bytes(bytes.try_into().expect("8-byte slice")))
}

fn is_kernel_pointer(address: u64) -> bool {
    address >= KERNEL_BASE || address >= 0x0000_00ff_8000_0000
}

fn blocked_result(
    banner: Option<String>,
    slide: Option<u64>,
    kernel_root: Option<u64>,
    symbol_source: Option<String>,
    max_results: usize,
    process_status: &'static str,
    diagnostic: String,
) -> MacosMountsResult {
    MacosMountsResult {
        extractor: "macos_mounts",
        status: "blocked",
        kernel_banner: banner,
        kaslr_slide: slide,
        kernel_page_table_root: kernel_root,
        symbol_source,
        list_status: process_status,
        mounts: Vec::new(),
        result_limit: max_results,
        truncated: false,
        diagnostics: vec![diagnostic],
        limitations: vec![
            "Requires exact-banner macOS symbols and captured x86_64 kernel page tables.",
            "The initial profile path covers Mavericks 10.9.3 x64; additional releases and image comparison remain pending.",
        ],
    }
}
