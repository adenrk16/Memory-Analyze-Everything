use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_list_files::{MacosFileEntry, scan_macos_list_files};
use crate::macos_processes::{load_isf, read_virtual_bytes, read_virtual_u32, read_virtual_u64};

const MAX_FILES: usize = 1_000_000;
const MAX_FUNCTIONS: usize = 2_000_000;
const MAX_CDEV_COUNT: u32 = 4096;
const KERNEL_BASE: u64 = 0xffff_ff80_0000_0000;
const CALLBACK_MEMBERS: &[&str] = &[
    "d_open",
    "d_close",
    "d_read",
    "d_write",
    "d_ioctl",
    "d_stop",
    "d_reset",
    "d_select",
    "d_mmap",
    "d_strategy",
    "d_reserved_1",
    "d_reserved_2",
];

#[derive(Clone, Debug, Serialize)]
pub struct MacosDevfsHandler {
    pub device_path: String,
    pub vnode_address: u64,
    pub device_major: u8,
    pub device_minor: u32,
    pub cdevsw_address: u64,
    pub callback: String,
    pub handler_address: u64,
    pub kernel_symbol: Option<String>,
    pub module: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosDevfsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub symbol_source: Option<String>,
    pub file_count: usize,
    pub device_count: usize,
    pub handler_count: usize,
    pub handlers: Vec<MacosDevfsHandler>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<String>,
}

/// Find character/block device vnodes and report active cdevsw callbacks.
pub fn scan_macos_devfs(
    image: &MemoryImage,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosDevfsResult> {
    let max_results = max_results.clamp(1, MAX_FILES);
    let files = scan_macos_list_files(image, MAX_FILES, symbols_path)?;
    let (Some(source), Some(root), Some(slide)) = (
        files.symbol_source.as_deref(),
        files.kernel_page_table_root,
        files.kaslr_slide,
    ) else {
        return Ok(blocked(files, max_results));
    };
    let isf = load_isf(Path::new(source))?;
    let cdevsw_symbol = symbol(&isf, "cdevsw")?;
    let nchrdev_symbol = symbol(&isf, "nchrdev")?;
    let cdevsw_address = cdevsw_symbol
        .checked_add(slide)
        .context("slid cdevsw address overflows")?;
    let nchrdev_address = nchrdev_symbol
        .checked_add(slide)
        .context("slid nchrdev address overflows")?;
    let nchrdev = read_virtual_u32(image, root, nchrdev_address)?;
    anyhow::ensure!(
        nchrdev > 0 && nchrdev <= MAX_CDEV_COUNT,
        "nchrdev value {nchrdev} is outside the supported bound"
    );
    let cdevsw_type = isf
        .pointer("/symbols/cdevsw/type")
        .context("ISF cdevsw symbol has no type")?;
    let cdev_count = cdevsw_type
        .pointer("/count")
        .and_then(Value::as_u64)
        .context("ISF cdevsw array has no count")?;
    let cdev_count = u32::try_from(cdev_count).context("ISF cdevsw count is invalid")?;
    let cdev_type_name = cdevsw_type
        .pointer("/subtype/name")
        .and_then(Value::as_str)
        .context("ISF cdevsw array has no structure type")?;
    let cdev_type = isf
        .pointer(&format!("/user_types/{cdev_type_name}"))
        .context("ISF does not describe cdevsw")?;
    let cdev_size = cdev_type
        .get("size")
        .and_then(Value::as_u64)
        .context("ISF cdevsw size is missing")?;
    anyhow::ensure!(
        cdev_size > 0 && cdev_size <= 4096,
        "ISF cdevsw structure size is invalid"
    );
    let mut callback_offsets = Vec::new();
    for name in CALLBACK_MEMBERS {
        let Some(offset) = cdev_type
            .pointer(&format!("/fields/{name}/offset"))
            .and_then(Value::as_u64)
        else {
            continue;
        };
        if offset.checked_add(8).is_some_and(|end| end <= cdev_size) {
            callback_offsets.push(((*name).to_string(), offset));
        }
    }
    anyhow::ensure!(
        !callback_offsets.is_empty(),
        "ISF cdevsw has no supported callback fields"
    );
    let vnode_type = isf
        .pointer("/user_types/vnode/fields")
        .context("ISF has no vnode fields")?;
    let vnode_type_offset = field(vnode_type, "v_type")?;
    let vnode_data_offset = field(vnode_type, "v_data")?;
    let vnode_size = isf
        .pointer("/user_types/vnode/size")
        .and_then(Value::as_u64)
        .context("ISF vnode size is missing")?;
    let devnode_type = isf
        .pointer("/user_types/devnode/fields")
        .context("ISF has no devnode fields")?;
    let devnode_dev_offset = field(devnode_type, "dn_typeinfo")?
        .checked_add(field(
            isf.pointer("/user_types/devnode_type/fields")
                .context("ISF has no devnode_type fields")?,
            "dev",
        )?)
        .context("devnode device field offset overflows")?;
    let devnode_type_offset = field(devnode_type, "dn_type")?;
    let devnode_size = isf
        .pointer("/user_types/devnode/size")
        .and_then(Value::as_u64)
        .context("ISF devnode size is missing")?;
    anyhow::ensure!(
        vnode_data_offset
            .checked_add(8)
            .is_some_and(|end| end <= vnode_size),
        "vnode.v_data offset is invalid"
    );
    anyhow::ensure!(
        vnode_type_offset
            .checked_add(2)
            .is_some_and(|end| end <= vnode_size),
        "vnode.v_type offset is invalid"
    );
    anyhow::ensure!(
        devnode_dev_offset
            .checked_add(4)
            .is_some_and(|end| end <= devnode_size),
        "devnode device offset is invalid"
    );
    let vtype_enum = vnode_type
        .pointer("/v_type/type/name")
        .and_then(Value::as_str)
        .context("ISF vnode.v_type enum is missing")?;
    let vnode_types = isf
        .pointer(&format!("/enums/{vtype_enum}/constants"))
        .context("ISF vnode type constants are missing")?;
    let vchr = vnode_types
        .get("VCHR")
        .and_then(Value::as_u64)
        .context("ISF has no VCHR vnode type")? as u32;
    let vblk = vnode_types
        .get("VBLK")
        .and_then(Value::as_u64)
        .context("ISF has no VBLK vnode type")? as u32;
    let dn_enum = devnode_type
        .pointer("/dn_type/type/name")
        .and_then(Value::as_str)
        .context("ISF devnode type enum is missing")?;
    let dn_types = isf
        .pointer(&format!("/enums/{dn_enum}/constants"))
        .context("ISF devnode type constants are missing")?;
    let dn_char = dn_types
        .get("DEV_CDEV")
        .and_then(Value::as_u64)
        .context("ISF has no DEV_CDEV value")? as u32;
    let dn_block = dn_types
        .get("DEV_BDEV")
        .and_then(Value::as_u64)
        .context("ISF has no DEV_BDEV value")? as u32;

    let functions = exact_symbol_names(&isf, slide);
    let modules =
        crate::macos_lsmod::scan_macos_lsmod(image, 16_384, Some(Path::new(source)))?.modules;
    let mut handlers = Vec::new();
    let mut diagnostics = files.diagnostics.clone();
    let mut device_count = 0usize;
    let mut truncated = files.truncated;
    for file in &files.files {
        if handlers.len() >= max_results {
            truncated = true;
            break;
        }
        match collect_file_handlers(
            image,
            root,
            file,
            cdevsw_address,
            nchrdev,
            cdev_count,
            cdev_size,
            vnode_type_offset,
            vnode_data_offset,
            devnode_type_offset,
            devnode_dev_offset,
            vchr,
            vblk,
            dn_char,
            dn_block,
            &callback_offsets,
            &functions,
            &modules,
        ) {
            Ok(Some(mut found)) => {
                device_count += 1;
                handlers.append(&mut found);
            }
            Ok(None) => {}
            Err(error) => diagnostics.push(format!(
                "vnode 0x{:x} {} could not be inspected: {error:#}",
                file.vnode_address, file.path
            )),
        }
    }
    if handlers.len() > max_results {
        handlers.truncate(max_results);
        truncated = true;
    }
    let status = if truncated || !diagnostics.is_empty() || files.status != "complete" {
        "incomplete"
    } else {
        "complete"
    };
    Ok(MacosDevfsResult {
        extractor: "macos_devfs", status, kernel_banner: files.kernel_banner,
        symbol_source: files.symbol_source, file_count: files.files.len(), device_count,
        handler_count: handlers.len(), handlers, result_limit: max_results, truncated, diagnostics,
        limitations: vec![
            "Only device vnodes recovered through active mount vnode lists are examined; freed/unlinked devfs entries may be missed.".into(),
            "Callback addresses are joined to exact kernel ISF function addresses and linked kmod address ranges when available. Unknown handlers remain unattributed; image comparison remains pending.".into(),
            "The initial layout is the exact-banner Mavericks 10.9.3 x64 profile; other macOS releases and image-backed parity are pending.".into(),
        ],
    })
}

#[allow(clippy::too_many_arguments)]
fn collect_file_handlers(
    image: &MemoryImage,
    root: u64,
    file: &MacosFileEntry,
    table: u64,
    nchrdev: u32,
    count: u32,
    entry_size: u64,
    vnode_type_offset: u64,
    vnode_data_offset: u64,
    dn_type_offset: u64,
    dn_dev_offset: u64,
    vchr: u32,
    vblk: u32,
    dn_char: u32,
    dn_block: u32,
    callbacks: &[(String, u64)],
    functions: &BTreeMap<u64, String>,
    modules: &[crate::macos_lsmod::MacosKernelModule],
) -> Result<Option<Vec<MacosDevfsHandler>>> {
    let vtype_bytes = read_virtual_bytes(image, root, file.vnode_address + vnode_type_offset, 2)?;
    let vtype = u16::from_le_bytes(vtype_bytes[..2].try_into()?) as u32;
    if vtype != vchr && vtype != vblk {
        return Ok(None);
    }
    let devnode = read_virtual_u64(image, root, file.vnode_address + vnode_data_offset)?;
    if !kernel_pointer(devnode) {
        return Ok(None);
    }
    let dn_type = read_virtual_u32(image, root, devnode + dn_type_offset)?;
    let expected_dn_type = if vtype == vchr { dn_char } else { dn_block };
    if expected_dn_type != dn_type {
        return Ok(None);
    }
    let device = read_virtual_u32(image, root, devnode + dn_dev_offset)?;
    let major = ((device >> 24) & 0xff) as u8;
    let minor = device & 0x00ff_ffff;
    if u32::from(major) > nchrdev || u32::from(major) >= count {
        return Ok(None);
    }
    let cdev = table
        .checked_add(
            u64::from(major)
                .checked_mul(entry_size)
                .context("cdevsw index overflows")?,
        )
        .context("cdevsw address overflows")?;
    let mut found = Vec::new();
    for (member, offset) in callbacks {
        let address = read_virtual_u64(image, root, cdev + offset)?;
        if address == 0 {
            continue;
        }
        let module = modules.iter().find_map(|module| {
            let base = module.module_address?;
            let end = base.checked_add(module.size)?;
            (base <= address && address < end).then(|| module.name.clone())
        });
        found.push(MacosDevfsHandler {
            device_path: file.path.clone(),
            vnode_address: file.vnode_address,
            device_major: major,
            device_minor: minor,
            cdevsw_address: cdev,
            callback: member.clone(),
            handler_address: address,
            kernel_symbol: functions.get(&address).cloned(),
            module,
        });
    }
    Ok(Some(found))
}

fn exact_symbol_names(isf: &Value, slide: u64) -> BTreeMap<u64, String> {
    let mut symbols = BTreeMap::new();
    if let Some(entries) = isf.get("symbols").and_then(Value::as_object) {
        for (name, entry) in entries.iter().take(MAX_FUNCTIONS) {
            let Some(address) = entry.get("address").and_then(Value::as_u64) else {
                continue;
            };
            if let Some(runtime) = address.checked_add(slide) {
                symbols.entry(runtime).or_insert_with(|| name.clone());
            }
        }
    }
    symbols
}

fn symbol(isf: &Value, name: &str) -> Result<u64> {
    isf.pointer(&format!("/symbols/{name}/address"))
        .and_then(Value::as_u64)
        .with_context(|| format!("matched ISF has no {name} symbol"))
}
fn field(fields: &Value, name: &str) -> Result<u64> {
    fields
        .pointer(&format!("/{name}/offset"))
        .and_then(Value::as_u64)
        .with_context(|| format!("ISF has no {name} field offset"))
}
fn kernel_pointer(address: u64) -> bool {
    (KERNEL_BASE..0xffff_ffff_ffff_f000).contains(&address)
}
fn blocked(
    files: crate::macos_list_files::MacosListFilesResult,
    max_results: usize,
) -> MacosDevfsResult {
    MacosDevfsResult {
        extractor: "macos_devfs", status: files.status, kernel_banner: files.kernel_banner,
        symbol_source: files.symbol_source, file_count: files.files.len(), device_count: 0,
        handler_count: 0, handlers: Vec::new(), result_limit: max_results,
        truncated: files.truncated, diagnostics: files.diagnostics,
        limitations: vec!["Requires an exact-banner macOS ISF with cdevsw, nchrdev, vnode and devnode layouts plus captured x86_64 kernel page tables.".into()],
    }
}
