use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::image::MemoryImage;
use crate::macos_list_files::scan_macos_list_files;
use crate::macos_processes::{load_isf, read_virtual_bytes, read_virtual_u64};

const PAGE_SIZE: u64 = 4096;
const MAX_FILE_SIZE: u64 = 1024 * 1024 * 1024;
const MAX_CACHED_PAGES: usize = 262_144;

#[derive(Clone, Debug, Serialize)]
pub struct MacosDumpFileResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub symbol_source: Option<String>,
    pub vnode_address: u64,
    pub file_path: Option<String>,
    pub file_size: u64,
    pub output_path: PathBuf,
    pub cached_pages: usize,
    pub bytes_recovered: u64,
    pub missing_ranges: Vec<(u64, u64)>,
    pub sha256: String,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Export pages resident in a vnode's UBC VM object, preserving file offsets.
pub fn dump_macos_file(
    image: &MemoryImage,
    vnode_address: u64,
    output_path: &Path,
    max_bytes: u64,
    symbols_path: Option<&Path>,
) -> Result<MacosDumpFileResult> {
    let files = scan_macos_list_files(image, 1_000_000, symbols_path)?;
    let Some(vnode) = files
        .files
        .iter()
        .find(|row| row.vnode_address == vnode_address)
    else {
        bail!("vnode 0x{vnode_address:x} was not found in the active mounted vnode lists");
    };
    dump_macos_file_from_index(
        image,
        &files,
        vnode_address,
        &vnode.path,
        output_path,
        max_bytes,
    )
}

pub(crate) fn dump_macos_file_from_index(
    image: &MemoryImage,
    files: &crate::macos_list_files::MacosListFilesResult,
    vnode_address: u64,
    file_path: &str,
    output_path: &Path,
    max_bytes: u64,
) -> Result<MacosDumpFileResult> {
    let (Some(source), Some(root)) = (files.symbol_source.as_deref(), files.kernel_page_table_root)
    else {
        bail!("exact-banner macOS symbols and a captured kernel page-table root are required");
    };
    let isf = load_isf(Path::new(source))?;
    dump_macos_file_with_isf(
        image,
        files,
        &isf,
        root,
        vnode_address,
        file_path,
        output_path,
        max_bytes,
    )
}

pub(crate) fn dump_macos_file_with_isf(
    image: &MemoryImage,
    files: &crate::macos_list_files::MacosListFilesResult,
    isf: &Value,
    root: u64,
    vnode_address: u64,
    file_path: &str,
    output_path: &Path,
    max_bytes: u64,
) -> Result<MacosDumpFileResult> {
    let vnode_type = user_type(&isf, "vnode")?;
    let vnode_size = struct_size(vnode_type, "vnode")?;
    let vnode_kind = macos_vnode_kind(image, root, isf, vnode_address)?;
    if vnode_kind != 1 {
        bail!("vnode 0x{vnode_address:x} is not a regular file (v_type={vnode_kind})");
    }
    let vnode_bytes = read_virtual_bytes(image, root, vnode_address, vnode_size)?;
    let union_name = field_type_name(vnode_type, "v_un")?;
    let union_type = user_type(&isf, union_name)?;
    let ubc_offset = field(union_type, "vu_ubcinfo")?;
    let ubc = read_u64_at(&vnode_bytes, field(vnode_type, "v_un")? + ubc_offset)?;
    ensure_kernel_pointer(ubc, "vnode UBC information")?;
    let ubc_type = user_type(&isf, "ubc_info")?;
    let ubc_bytes = read_virtual_bytes(image, root, ubc, struct_size(ubc_type, "ubc_info")?)?;
    let file_size = read_u64_at(&ubc_bytes, field(ubc_type, "ui_size")?)?;
    let control = read_u64_at(&ubc_bytes, field(ubc_type, "ui_control")?)?;
    ensure_kernel_pointer(control, "memory object control")?;
    let max_bytes = max_bytes.clamp(PAGE_SIZE, MAX_FILE_SIZE);
    if file_size == 0 || file_size > max_bytes {
        bail!("file size {file_size} is zero or exceeds the configured {max_bytes}-byte bound");
    }
    let control_type = user_type(&isf, "memory_object_control")?;
    let control_bytes = read_virtual_bytes(
        image,
        root,
        control,
        struct_size(control_type, "memory_object_control")?,
    )?;
    let object = read_u64_at(&control_bytes, field(control_type, "moc_object")?)?;
    ensure_kernel_pointer(object, "VM object")?;
    let object_type = user_type(&isf, "vm_object")?;
    let _object_bytes =
        read_virtual_bytes(image, root, object, struct_size(object_type, "vm_object")?)?;
    let memq = object
        .checked_add(field(object_type, "memq")? as u64)
        .context("VM object queue address overflow")?;
    let queue_type = user_type(&isf, "queue_entry")?;
    let queue_next = field(queue_type, "next")?;
    let page_type = user_type(&isf, "vm_page")?;
    let page_link = field(page_type, "listq")?;
    let page_offset = field(page_type, "offset")?;
    let physical_page = field(page_type, "phys_page")?;
    let first_link = read_virtual_u64(image, root, memq + queue_next as u64)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output_path)
        .with_context(|| {
            format!(
                "cannot create output without overwriting: {}",
                output_path.display()
            )
        })?;
    file.set_len(file_size)?;
    let mut diagnostics = Vec::new();
    let mut covered = Vec::<(u64, u64)>::new();
    let mut seen = HashSet::new();
    let mut link = first_link;
    let mut cached_pages = 0usize;
    let mut bytes_recovered = 0u64;
    let export_result = (|| -> Result<()> {
        while link != memq {
            if !is_kernel_pointer(link) || !seen.insert(link) {
                diagnostics.push(format!(
                    "VM object page queue stopped at invalid or repeated link 0x{link:x}"
                ));
                break;
            }
            if seen.len() > MAX_CACHED_PAGES {
                diagnostics.push("VM object page queue exceeded the 262,144-page bound".into());
                break;
            }
            let page = link
                .checked_sub(page_link as u64)
                .context("vm_page list link underflows its containing object")?;
            let bytes = read_virtual_bytes(image, root, page, struct_size(page_type, "vm_page")?)?;
            let offset = read_u64_at(&bytes, page_offset)?;
            let phys = read_u32_at(&bytes, physical_page)? as u64;
            let next = read_virtual_u64(image, root, link + queue_next as u64)?;
            cached_pages = cached_pages.saturating_add(1);
            if offset < file_size && phys != 0 {
                let len = PAGE_SIZE.min(file_size - offset) as usize;
                let pa = phys
                    .checked_mul(PAGE_SIZE)
                    .context("physical page address overflow")?;
                match image.read_physical_range(pa, len) {
                    Ok(data) => {
                        file.seek(SeekFrom::Start(offset))?;
                        file.write_all(&data)?;
                        covered.push((offset, offset + len as u64));
                        bytes_recovered = bytes_recovered.saturating_add(len as u64);
                    }
                    Err(error) => diagnostics.push(format!(
                        "cached file page at offset 0x{offset:x} is unavailable: {error:#}"
                    )),
                }
            }
            link = next;
        }
        file.flush()?;
        Ok(())
    })();
    if let Err(error) = export_result {
        drop(file);
        let _ = fs::remove_file(output_path);
        return Err(error);
    }
    drop(file);
    covered.sort_unstable();
    let missing_ranges = find_missing_ranges(file_size, &covered);
    let mut hash_file = fs::File::open(output_path)?;
    let mut digest = Sha256::new();
    let mut buffer = vec![0u8; 1024 * 1024];
    loop {
        use std::io::Read;
        let count = hash_file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        digest.update(&buffer[..count]);
    }
    let sha256 = format!("{:x}", digest.finalize());
    let partial =
        !missing_ranges.is_empty() || files.status != "complete" || !diagnostics.is_empty();
    Ok(MacosDumpFileResult {
        extractor: "macos_dump_file",
        status: if partial { "partial" } else { "complete" },
        kernel_banner: files.kernel_banner.clone(),
        symbol_source: files.symbol_source.clone(),
        vnode_address,
        file_path: Some(file_path.to_owned()),
        file_size,
        output_path: output_path.to_path_buf(),
        cached_pages,
        bytes_recovered,
        missing_ranges,
        sha256,
        diagnostics,
        limitations: vec![
            "Exports resident vnode UBC pages to their file offsets. Uncached or unavailable pages are zero-filled in the sparse output and listed as missing ranges.",
            "The matched local profile and current validation cover Mavericks 10.9.3 x64; non-HFS vnode sources and broader macOS releases remain pending.",
            "This recovers the in-memory cached file contents, not a complete disk filesystem or original metadata.",
        ],
    })
}

pub(crate) fn macos_vnode_kind(
    image: &MemoryImage,
    root: u64,
    isf: &Value,
    vnode_address: u64,
) -> Result<u16> {
    let vnode_type = user_type(isf, "vnode")?;
    let bytes = read_virtual_bytes(
        image,
        root,
        vnode_address,
        struct_size(vnode_type, "vnode")?,
    )?;
    read_u16(&bytes, field(vnode_type, "v_type")?)
}

fn find_missing_ranges(size: u64, covered: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut ranges = Vec::new();
    let mut cursor = 0;
    for &(start, end) in covered {
        if start > cursor {
            ranges.push((cursor, start.min(size)));
        }
        cursor = cursor.max(end.min(size));
    }
    if cursor < size {
        ranges.push((cursor, size));
    }
    ranges.retain(|(a, b)| a < b);
    ranges
}
fn user_type<'a>(isf: &'a Value, name: &str) -> Result<&'a Value> {
    isf.pointer(&format!("/user_types/{name}"))
        .with_context(|| format!("ISF does not describe {name}"))
}
fn struct_size(info: &Value, name: &str) -> Result<usize> {
    info.get("size")
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .filter(|v| *v > 0 && *v <= 4096)
        .with_context(|| format!("invalid {name} size in ISF"))
}
fn field(info: &Value, name: &str) -> Result<usize> {
    info.pointer(&format!("/fields/{name}/offset"))
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .with_context(|| format!("ISF does not describe field {name}"))
}
fn field_type_name<'a>(info: &'a Value, name: &str) -> Result<&'a str> {
    info.pointer(&format!("/fields/{name}/type/name"))
        .and_then(Value::as_str)
        .with_context(|| format!("ISF does not name {name} type"))
}
fn read_u16(bytes: &[u8], offset: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(
        bytes
            .get(offset..offset + 2)
            .context("truncated u16")?
            .try_into()?,
    ))
}
fn read_u32_at(bytes: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        bytes
            .get(offset..offset + 4)
            .context("truncated u32")?
            .try_into()?,
    ))
}
fn read_u64_at(bytes: &[u8], offset: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(
        bytes
            .get(offset..offset + 8)
            .context("truncated u64")?
            .try_into()?,
    ))
}
fn ensure_kernel_pointer(value: u64, label: &str) -> Result<()> {
    if value < 0xffff_ff80_0000_0000 && value < 0x0000_00ff_8000_0000 {
        bail!("{label} pointer 0x{value:x} is invalid")
    };
    if value % 8 != 0 {
        bail!("{label} pointer 0x{value:x} is unaligned")
    };
    Ok(())
}
fn is_kernel_pointer(value: u64) -> bool {
    value >= 0xffff_ff80_0000_0000 || value >= 0x0000_00ff_8000_0000
}
