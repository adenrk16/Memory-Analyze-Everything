use anyhow::{Context, Result, bail};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::image::MemoryImage;
use crate::windows_device_tree::extract_windows_device_tree;
use crate::windows_processes::{WindowsProcessResult, scan_windows_processes};
use crate::windows_symbols::read_windows_pdb_type_layouts;
use crate::x86_paging::read_virtual_range_windows_x86_64;

const TC_70A: TrueCryptLayout = TrueCryptLayout {
    version: "7.0a",
    crypto_info: 0x98,
    volume_path: 0x3b8,
    removable: 0x3a4,
    read_only: 0x3a0,
    host_length: 0xa0,
    disk_length: 0xa8,
};
const TC_71A: TrueCryptLayout = TrueCryptLayout {
    version: "7.1a",
    crypto_info: 0x90,
    volume_path: 0x358,
    removable: 0x344,
    read_only: 0x340,
    host_length: 0x98,
    disk_length: 0xa0,
};
const MASTER_KEY_OFFSET: u64 = 0x41a8;
const MASTER_KEY_SIZE: usize = 64;
const MAX_DEVICES: usize = 100_000;

#[derive(Clone, Copy)]
struct TrueCryptLayout {
    version: &'static str,
    crypto_info: usize,
    volume_path: usize,
    removable: usize,
    read_only: usize,
    host_length: usize,
    disk_length: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsTrueCryptMasterKey {
    pub driver_object_address: u64,
    pub device_object_address: u64,
    pub device_extension_address: u64,
    pub crypto_info_address: u64,
    pub master_key_address: u64,
    pub volume_path: Option<String>,
    pub hidden_volume: Option<bool>,
    pub removable: Option<bool>,
    pub read_only: Option<bool>,
    pub host_length: Option<u64>,
    pub disk_length: Option<u64>,
    pub encryption_algorithm: Option<&'static str>,
    pub cipher_mode: Option<&'static str>,
    pub key_hex: String,
    pub key_sha256: String,
    pub dump_path: Option<PathBuf>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsTrueCryptMasterResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub truecrypt_version_layout: &'static str,
    pub device_tree_status: &'static str,
    pub master_keys: Vec<WindowsTrueCryptMasterKey>,
    pub result_limit: usize,
    pub truncated: bool,
    pub output_directory: Option<PathBuf>,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Recover TrueCrypt 7.0a/7.1a master keys from PDB-described AMD64 disk devices.
pub fn scan_windows_truecrypt_master_keys(
    image: &MemoryImage,
    version: &str,
    max_results: usize,
    output_directory: Option<&Path>,
) -> Result<WindowsTrueCryptMasterResult> {
    let layout = match version {
        "7.0a" => TC_70A,
        "7.1a" => TC_71A,
        _ => bail!("unsupported TrueCrypt layout {version:?}; choose 7.0a or 7.1a"),
    };
    let max_results = max_results.clamp(1, MAX_DEVICES);
    let output_directory = output_directory.map(Path::to_path_buf);
    if let Some(directory) = &output_directory {
        if directory.exists() {
            bail!(
                "TrueCrypt key output directory already exists: {}",
                directory.display()
            );
        }
        fs::create_dir(directory)
            .with_context(|| format!("creating TrueCrypt key directory {}", directory.display()))?;
    }
    let processes = scan_windows_processes(image, 100_000)?;
    extract_windows_truecrypt_master_keys(image, &processes, layout, max_results, output_directory)
}

fn extract_windows_truecrypt_master_keys(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    layout: TrueCryptLayout,
    max_results: usize,
    output_directory: Option<PathBuf>,
) -> Result<WindowsTrueCryptMasterResult> {
    let mut result = empty_result(
        processes.selected_layout,
        layout.version,
        max_results,
        output_directory,
    );
    if processes.selected_layout != Some("PDB-derived AMD64 EPROCESS")
        || !image
            .windows_crash_dump_info()
            .is_some_and(|dump| matches!(dump.minor_version, 19041 | 26100))
    {
        result.status = "unsupported";
        result.diagnostics.push(
            "TrueCrypt master-key extraction requires the validated Windows 10 build 19041 or Windows 11 build 26100 AMD64 PDB layout.".into(),
        );
        return Ok(result);
    }
    let Some(pdb_path) = processes.symbol_source.as_deref() else {
        result.status = "blocked";
        result
            .diagnostics
            .push("the identity-matched kernel PDB is unavailable".into());
        return Ok(result);
    };
    let device_layouts = read_windows_pdb_type_layouts(Path::new(pdb_path), &["_DEVICE_OBJECT"])?;
    let Some(device_layout) = device_layouts.get("_DEVICE_OBJECT") else {
        result.status = "blocked";
        result
            .diagnostics
            .push("the matching kernel PDB has no _DEVICE_OBJECT layout".into());
        return Ok(result);
    };
    let Some(device_extension_offset) = device_layout
        .members
        .get("DeviceExtension")
        .and_then(|offset| usize::try_from(*offset).ok())
    else {
        result.status = "blocked";
        result
            .diagnostics
            .push("the matching _DEVICE_OBJECT layout has no DeviceExtension member".into());
        return Ok(result);
    };
    let Some(system_dtb) = processes
        .processes
        .iter()
        .find(|process| process.pid == 4)
        .map(|process| process.directory_table_base)
        .filter(|dtb| *dtb != 0)
    else {
        result.status = "blocked";
        result
            .diagnostics
            .push("System process page tables are unavailable".into());
        return Ok(result);
    };
    let tree = extract_windows_device_tree(image, processes, MAX_DEVICES)?;
    result.device_tree_status = tree.status;
    result.truncated = tree.truncated;
    let drivers = tree
        .rows
        .iter()
        .filter(|row| row.row_type == "DRV")
        .filter(|row| row.driver_name.as_deref().is_some_and(is_truecrypt_name))
        .filter_map(|row| row.driver_object_address)
        .collect::<std::collections::HashSet<_>>();
    if drivers.is_empty() {
        result.status = if tree.status == "incomplete" {
            "incomplete"
        } else {
            "not_found"
        };
        result
            .diagnostics
            .push("no TrueCrypt driver object was found in the validated device tree".into());
        result
            .completed_checks
            .push("walked supported PDB-described driver/device chains".into());
        return Ok(result);
    }
    let mut seen_devices = std::collections::HashSet::new();
    for row in tree.rows.iter().filter(|row| {
        row.row_type != "DRV"
            && row.device_type == Some(7)
            && row
                .driver_object_address
                .is_some_and(|driver| drivers.contains(&driver))
    }) {
        let Some(device_address) = row.device_object_address else {
            continue;
        };
        if !seen_devices.insert(device_address) {
            continue;
        }
        if result.master_keys.len() >= max_results {
            result.truncated = true;
            break;
        }
        let extension_address =
            match read_pointer_at(image, system_dtb, device_address, device_extension_offset) {
                Ok(address) if is_kernel_pointer(address) => address,
                Ok(_) => {
                    result.diagnostics.push(format!(
                        "disk device 0x{device_address:x} has no valid DeviceExtension pointer"
                    ));
                    continue;
                }
                Err(error) => {
                    result.diagnostics.push(format!(
                    "cannot read DeviceExtension for disk device 0x{device_address:x}: {error:#}"
                ));
                    continue;
                }
            };
        let crypto_address =
            match read_pointer_at(image, system_dtb, extension_address, layout.crypto_info) {
                Ok(address) if is_kernel_pointer(address) => address,
                Ok(_) => {
                    result.diagnostics.push(format!(
                        "TrueCrypt disk device 0x{device_address:x} has no valid cryptoInfo pointer"
                    ));
                    continue;
                }
                Err(error) => {
                    result.diagnostics.push(format!(
                        "cannot read cryptoInfo pointer for device 0x{device_address:x}: {error:#}"
                    ));
                    continue;
                }
            };
        let master_key_address = crypto_address
            .checked_add(MASTER_KEY_OFFSET)
            .context("TrueCrypt master-key address overflows")?;
        let crypto =
            match read_virtual_range_windows_x86_64(image, system_dtb, crypto_address, 0x29a4) {
                Ok(bytes) => bytes,
                Err(error) => {
                    result.diagnostics.push(format!(
                        "cannot read TrueCrypt crypto metadata at 0x{crypto_address:x}: {error:#}"
                    ));
                    continue;
                }
            };
        let Some(encryption_algorithm) = read_u32(&crypto, 0).and_then(algorithm_name) else {
            result.diagnostics.push(format!(
                "device 0x{device_address:x} has an invalid TrueCrypt encryption-algorithm field"
            ));
            continue;
        };
        let Some(cipher_mode) = read_u32(&crypto, 4).and_then(mode_name) else {
            result.diagnostics.push(format!(
                "device 0x{device_address:x} has an invalid TrueCrypt cipher-mode field"
            ));
            continue;
        };
        let Some(hidden_volume_raw) = read_u32(&crypto, 0x29a0).filter(|value| *value <= 1) else {
            result.diagnostics.push(format!(
                "device 0x{device_address:x} has an invalid TrueCrypt hidden-volume field"
            ));
            continue;
        };
        let key = match read_virtual_range_windows_x86_64(
            image,
            system_dtb,
            master_key_address,
            MASTER_KEY_SIZE,
        ) {
            Ok(key) if key.len() == MASTER_KEY_SIZE => key,
            Ok(_) => {
                result.diagnostics.push(format!(
                    "master-key bytes for device 0x{device_address:x} are truncated"
                ));
                continue;
            }
            Err(error) => {
                result.diagnostics.push(format!(
                    "cannot read master-key bytes for device 0x{device_address:x}: {error:#}"
                ));
                continue;
            }
        };
        if key.iter().all(|byte| *byte == 0) {
            result.diagnostics.push(format!(
                "device 0x{device_address:x} has an all-zero master-key area"
            ));
            continue;
        }
        let extension = match read_virtual_range_windows_x86_64(
            image,
            system_dtb,
            extension_address,
            layout.volume_path + 520 * 2,
        ) {
            Ok(bytes) => Some(bytes),
            Err(error) => {
                result.diagnostics.push(format!(
                    "cannot read TrueCrypt {} extension metadata at 0x{extension_address:x}: {error:#}",
                    layout.version
                ));
                None
            }
        };
        let volume_path = extension
            .as_deref()
            .and_then(|bytes| read_utf16_z(bytes, layout.volume_path, 520));
        let hidden_volume = Some(hidden_volume_raw == 1);
        let removable = extension
            .as_deref()
            .and_then(|bytes| read_u32(bytes, layout.removable))
            .map(|value| value == 1);
        let read_only = extension
            .as_deref()
            .and_then(|bytes| read_u32(bytes, layout.read_only))
            .map(|value| value == 1);
        let host_length = extension
            .as_deref()
            .and_then(|bytes| read_u64(bytes, layout.host_length));
        let disk_length = extension
            .as_deref()
            .and_then(|bytes| read_u64(bytes, layout.disk_length));
        let key_sha256 = format!("{:x}", Sha256::digest(&key));
        let dump_path = if let Some(directory) = &result.output_directory {
            let path = directory.join(format!("{master_key_address:#x}_master.key"));
            let mut output = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
                .with_context(|| format!("creating TrueCrypt key file {}", path.display()))?;
            output
                .write_all(&key)
                .with_context(|| format!("writing TrueCrypt key file {}", path.display()))?;
            Some(path)
        } else {
            None
        };
        result.master_keys.push(WindowsTrueCryptMasterKey {
            driver_object_address: row.driver_object_address.unwrap_or_default(),
            device_object_address: device_address,
            device_extension_address: extension_address,
            crypto_info_address: crypto_address,
            master_key_address,
            volume_path,
            hidden_volume,
            removable,
            read_only,
            host_length,
            disk_length,
            encryption_algorithm: Some(encryption_algorithm),
            cipher_mode: Some(cipher_mode),
            key_hex: encode_hex(&key),
            key_sha256,
            dump_path,
        });
    }
    result.status =
        if result.truncated || !result.diagnostics.is_empty() || tree.status == "incomplete" {
            if result.master_keys.is_empty() {
                "incomplete"
            } else {
                "partial"
            }
        } else if result.master_keys.is_empty() {
            "not_found"
        } else {
            "found"
        };
    result.completed_checks.extend([
        "walked supported PDB-described driver/device chains and selected FILE_DEVICE_DISK devices owned by a TrueCrypt driver".into(),
        format!("used the TrueCrypt {} AMD64 extension layout and read 64 master-key bytes per recovered device", layout.version),
    ]);
    Ok(result)
}

fn empty_result(
    selected_layout: Option<&'static str>,
    version: &'static str,
    max_results: usize,
    output_directory: Option<PathBuf>,
) -> WindowsTrueCryptMasterResult {
    WindowsTrueCryptMasterResult {
        extractor: "windows_truecrypt_master_keys",
        status: "not_found",
        selected_layout,
        truecrypt_version_layout: version,
        device_tree_status: "not_scanned",
        master_keys: Vec::new(),
        result_limit: max_results,
        truncated: false,
        output_directory,
        diagnostics: Vec::new(),
        completed_checks: Vec::new(),
        limitations: vec![
            "Supports only PDB-derived AMD64 layouts validated for Windows 10 build 19041 and Windows 11 build 26100.",
            "TrueCrypt 7.0a and 7.1a are supported; x86, other versions, and unlinked drivers are not scanned.",
            "Recovered key bytes reflect memory at capture time; device and pool candidates can be stale.",
            "Volume metadata offsets follow the explicitly selected TrueCrypt version and must match the loaded driver.",
        ],
    }
}

fn read_pointer_at(image: &MemoryImage, dtb: u64, base: u64, offset: usize) -> Result<u64> {
    let address = base
        .checked_add(offset as u64)
        .context("field address overflows")?;
    let bytes = read_virtual_range_windows_x86_64(image, dtb, address, 8)?;
    Ok(u64::from_le_bytes(bytes[..8].try_into().unwrap()))
}

fn is_kernel_pointer(address: u64) -> bool {
    (0xffff_8000_0000_0000..=0xffff_ffff_ffff_ffff).contains(&address)
}

fn is_truecrypt_name(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    lower == "truecrypt" || lower == "truecrypt.sys" || lower.ends_with("\\truecrypt.sys")
}

fn read_utf16_z(bytes: &[u8], offset: usize, maximum_units: usize) -> Option<String> {
    let mut units = Vec::new();
    for index in 0..maximum_units {
        let start = offset.checked_add(index.checked_mul(2)?)?;
        let pair = bytes.get(start..start.checked_add(2)?)?;
        let value = u16::from_le_bytes(pair.try_into().ok()?);
        if value == 0 {
            break;
        }
        units.push(value);
    }
    (!units.is_empty()).then(|| String::from_utf16_lossy(&units))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?,
    ))
}

fn algorithm_name(value: u32) -> Option<&'static str> {
    match value {
        1 => Some("AES"),
        2 => Some("Serpent"),
        3 => Some("Twofish"),
        4 => Some("Blowfish"),
        5 => Some("CAST"),
        6 => Some("TripleDES"),
        _ => None,
    }
}

fn mode_name(value: u32) -> Option<&'static str> {
    match value {
        1 => Some("XTS"),
        2 => Some("LWR"),
        3 => Some("CBC"),
        4 => Some("OUTER_CBC"),
        5 => Some("INNER_CBC"),
        _ => None,
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[usize::from(byte >> 4)] as char);
        output.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    output
}
