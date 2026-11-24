use anyhow::{Context, Result, bail};
use base64::Engine;
use memchr::memmem;
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;
use xz2::read::XzDecoder;
use zip::ZipArchive;

use crate::image::MemoryImage;

const BANNER_PREFIX: &[u8] = b"Darwin Kernel Version ";
const KERNEL_BASE: u64 = 0xffff_ff80_0000_0000;
const PHYSICAL_MASK: u64 = 0x000f_ffff_ffff_f000;
const MAX_PROCESSES: usize = 100_000;
const MAC_SYMBOLS_URL: &str =
    "https://downloads.volatilityfoundation.org/volatility3/symbols/mac.zip";
const MAC_SYMBOLS_SHA256: &str = "fd12c8338724b175b0c5765af3313328b700ad53de4a00b4aa50e9a8bcef9129";
const MAX_MAC_SYMBOL_PACK_BYTES: u64 = 128 * 1024 * 1024;
const MAX_MAC_SYMBOL_ISF_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct MacosProcess {
    pub kernel_virtual_address: u64,
    pub pid: i32,
    pub parent_pid: i32,
    pub process_group_id: i32,
    pub user_id: u32,
    pub group_id: u32,
    pub name: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosProcessResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub kaslr_slide: Option<u64>,
    pub kernel_page_table_root: Option<u64>,
    pub symbol_source: Option<String>,
    pub processes: Vec<MacosProcess>,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

/// Walk the Darwin `allproc` list using an exact kernel ISF and the image's
/// captured x86_64 page tables. MAE never invokes Volatility.
pub fn scan_macos_processes(
    image: &MemoryImage,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosProcessResult> {
    let max_results = max_results.clamp(1, MAX_PROCESSES);
    let Some((banner_offset, banner)) = find_banner(image.bytes()) else {
        return Ok(blocked_result(
            max_results,
            "Darwin kernel banner was not found",
        ));
    };
    let Some(banner_physical) = file_offset_to_physical(image, banner_offset) else {
        return Ok(blocked_with_banner(
            max_results,
            &banner,
            "image format does not provide a physical address for the Darwin banner",
        ));
    };
    let symbol_path = match symbols_path.map(PathBuf::from) {
        Some(path) => path,
        None => match find_symbols_path(&banner) {
            Ok(Some(path)) => path,
            Ok(None) => {
                return Ok(blocked_with_banner(
                    max_results,
                    &banner,
                    "no ISF in the verified official macOS symbol pack matched the in-image Darwin banner",
                ));
            }
            Err(error) => {
                return Ok(blocked_with_banner(
                    max_results,
                    &banner,
                    &format!("macOS symbol discovery failed: {error:#}"),
                ));
            }
        },
    };
    let isf = load_isf(&symbol_path)?;
    let expected_banner = isf
        .pointer("/symbols/version/constant_data")
        .and_then(Value::as_str)
        .context("ISF version symbol has no constant banner data")?;
    let expected_banner = base64::engine::general_purpose::STANDARD
        .decode(expected_banner)
        .context("ISF version banner is not valid base64")?;
    let expected_banner = expected_banner
        .split(|byte| *byte == 0)
        .next()
        .unwrap_or_default();
    if expected_banner != banner.as_bytes() {
        return Ok(blocked_with_banner(
            max_results,
            &banner,
            "in-image Darwin banner does not exactly match the ISF version symbol",
        ));
    }
    let version_symbol = symbol_address(&isf, "version")?;
    let Some(version_physical) = virtual_to_physical(version_symbol) else {
        return Ok(blocked_with_banner(
            max_results,
            &banner,
            "ISF version symbol is not a supported kernel address",
        ));
    };
    let Some(slide) = banner_physical.checked_sub(version_physical) else {
        return Ok(blocked_with_banner(
            max_results,
            &banner,
            "Darwin banner precedes the ISF version symbol",
        ));
    };
    if slide == 0 || slide % 0x1000 != 0 {
        return Ok(blocked_with_banner(
            max_results,
            &banner,
            "derived kernel KASLR slide is zero or not page aligned",
        ));
    }

    let major_symbol = adjusted_symbol(&isf, "version_major", slide)?;
    let minor_symbol = adjusted_symbol(&isf, "version_minor", slide)?;
    let major_address = virtual_to_physical(major_symbol)
        .context("version_major symbol is outside supported x86_64 kernel address space")?;
    let minor_address = virtual_to_physical(minor_symbol)
        .context("version_minor symbol is outside supported x86_64 kernel address space")?;
    let major = read_u32_physical(image, major_address)?;
    let minor = read_u32_physical(image, minor_address)?;
    let (banner_major, banner_minor) = parse_darwin_version(&banner).unwrap_or((0, 0));
    if (major, minor) != (banner_major, banner_minor) {
        return Ok(blocked_with_banner(
            max_results,
            &banner,
            "ISF version_major/version_minor values do not match the in-image banner",
        ));
    }

    let boot_symbol = adjusted_symbol(&isf, "BootPML4", slide)?;
    let boot_root = virtual_to_physical(boot_symbol)
        .context("BootPML4 symbol is outside supported x86_64 kernel address space")?;
    if boot_root == 0 || boot_root % 0x1000 != 0 {
        return Ok(blocked_with_banner(
            max_results,
            &banner,
            "BootPML4 symbol did not resolve to an aligned page-table root",
        ));
    }
    let idle_symbol = adjusted_symbol(&isf, "IdlePML4", slide)?;
    // XNU's exported IdlePML4 pointer occupies the low 32 bits in this
    // profile; Volatility's Mac stacker reads the same four-byte value.
    let kernel_root = u64::from(read_virtual_u32(image, boot_root, idle_symbol)?);
    if kernel_root == 0 || kernel_root % 0x1000 != 0 {
        return Ok(blocked_with_banner(
            max_results,
            &banner,
            "IdlePML4 did not contain a valid page-aligned page-table root",
        ));
    }

    let proc_layout = isf
        .pointer("/user_types/proc/fields")
        .context("ISF does not describe the Darwin proc structure")?;
    let offset = |field: &str| -> Result<u64> {
        proc_layout
            .get(field)
            .and_then(|field| field.get("offset"))
            .and_then(Value::as_u64)
            .with_context(|| format!("ISF does not describe proc.{field}"))
    };
    let pid_offset = offset("p_pid")?;
    let ppid_offset = offset("p_ppid")?;
    let pgid_offset = offset("p_pgrpid")?;
    let uid_offset = offset("p_uid")?;
    let gid_offset = offset("p_gid")?;
    let comm_offset = offset("p_comm")?;
    let list_offset = offset("p_list")? + nested_offset(&isf, "proc", "p_list", "le_next")?;
    let proclist_offset = nested_offset(&isf, "proclist", "lh_first", "")?;
    let allproc = adjusted_symbol(&isf, "allproc", slide)?;
    let mut process = read_virtual_u64(image, kernel_root, allproc + proclist_offset)?;
    let mut processes = Vec::new();
    let mut visited = std::collections::HashSet::new();
    let mut diagnostics = Vec::new();
    let mut truncated = false;
    while process != 0 {
        if !visited.insert(process) {
            diagnostics.push(format!(
                "allproc list repeated process address 0x{process:x}"
            ));
            break;
        }
        if visited.len() > MAX_PROCESSES {
            diagnostics.push("allproc list exceeded the 100,000 process safety bound".into());
            break;
        }
        let Ok(pid) = read_virtual_i32(image, kernel_root, process + pid_offset) else {
            diagnostics.push(format!("unreadable proc.p_pid at 0x{process:x}"));
            break;
        };
        let Ok(parent_pid) = read_virtual_i32(image, kernel_root, process + ppid_offset) else {
            diagnostics.push(format!("unreadable proc.p_ppid at 0x{process:x}"));
            break;
        };
        let Ok(process_group_id) = read_virtual_i32(image, kernel_root, process + pgid_offset)
        else {
            diagnostics.push(format!("unreadable proc.p_pgrpid at 0x{process:x}"));
            break;
        };
        let Ok(user_id) = read_virtual_u32(image, kernel_root, process + uid_offset) else {
            diagnostics.push(format!("unreadable proc.p_uid at 0x{process:x}"));
            break;
        };
        let Ok(group_id) = read_virtual_u32(image, kernel_root, process + gid_offset) else {
            diagnostics.push(format!("unreadable proc.p_gid at 0x{process:x}"));
            break;
        };
        let Ok(comm) = read_virtual_bytes(image, kernel_root, process + comm_offset, 17) else {
            diagnostics.push(format!("unreadable proc.p_comm at 0x{process:x}"));
            break;
        };
        if !(0..=1_000_000).contains(&pid) {
            diagnostics.push(format!("invalid PID {pid} at proc 0x{process:x}"));
            break;
        }
        let name = String::from_utf8_lossy(
            &comm[..comm
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(comm.len())],
        )
        .into_owned();
        processes.push(MacosProcess {
            kernel_virtual_address: process,
            pid,
            parent_pid,
            process_group_id,
            user_id,
            group_id,
            name,
        });
        if processes.len() >= max_results {
            truncated = read_virtual_u64(image, kernel_root, process + list_offset)
                .is_ok_and(|next| next != 0);
            break;
        }
        process = match read_virtual_u64(image, kernel_root, process + list_offset) {
            Ok(next) => next,
            Err(error) => {
                diagnostics.push(format!("cannot continue allproc list: {error:#}"));
                break;
            }
        };
    }
    if processes.is_empty() {
        return Ok(blocked_with_banner(
            max_results,
            &banner,
            "validated symbols and page tables but recovered no proc entries",
        ));
    }
    let status = if diagnostics.is_empty() && !truncated {
        "complete"
    } else {
        "incomplete"
    };
    let mut limitations = Vec::new();
    if !diagnostics.is_empty() {
        limitations.push(diagnostics.join("; "));
    }
    if truncated {
        limitations.push(format!(
            "result limit {max_results} stopped the allproc walk"
        ));
    }
    Ok(MacosProcessResult {
        extractor: "macos_processes",
        status,
        kernel_banner: Some(banner),
        kaslr_slide: Some(slide),
        kernel_page_table_root: Some(kernel_root),
        symbol_source: Some(symbol_path.display().to_string()),
        processes,
        result_limit: max_results,
        truncated,
        completed_checks: vec![
            "matched the exact in-image Darwin banner to the ISF version symbol".into(),
            "validated ISF version_major/version_minor against the in-image kernel".into(),
            "resolved BootPML4 and IdlePML4 from captured x86_64 page tables".into(),
            "walked profile-described proc.p_list entries reachable from allproc".into(),
        ],
        limitations,
    })
}

fn find_banner(bytes: &[u8]) -> Option<(usize, String)> {
    let offset = memmem::find(bytes, BANNER_PREFIX)?;
    let end = bytes[offset..]
        .iter()
        .position(|byte| *byte == 0)
        .map(|relative| offset + relative)
        .unwrap_or_else(|| (offset + 256).min(bytes.len()));
    Some((
        offset,
        String::from_utf8_lossy(&bytes[offset..end]).into_owned(),
    ))
}

fn file_offset_to_physical(image: &MemoryImage, file_offset: usize) -> Option<u64> {
    let file_offset = u64::try_from(file_offset).ok()?;
    image.memory_regions().iter().find_map(|region| {
        let region_end = region.file_offset.checked_add(region.length)?;
        (file_offset >= region.file_offset && file_offset < region_end)
            .then(|| region.physical_start + (file_offset - region.file_offset))
    })
}

fn find_symbols_path(banner: &str) -> Result<Option<PathBuf>> {
    let mut directories = Vec::new();
    if let Some(root) = std::env::var_os("MAE_SYMBOLS_DIR") {
        let root = PathBuf::from(root);
        directories.push(if root.file_name().is_some_and(|name| name == "macos") {
            root
        } else {
            root.join("macos")
        });
    }
    let user_cache = home_directory().map(|home| home.join(".local/share/mae/symbols/macos"));
    if let Some(path) = user_cache.as_ref() {
        directories.push(path.clone());
    }
    directories.push(PathBuf::from("/usr/share/mae/symbols/macos"));
    directories.sort();
    directories.dedup();

    for directory in &directories {
        if let Ok(entries) = fs::read_dir(directory) {
            let mut paths: Vec<PathBuf> = entries
                .flatten()
                .map(|entry| entry.path())
                .filter(|path| {
                    path.is_file() && path.extension().is_some_and(|extension| extension == "xz")
                })
                .collect();
            paths.sort();
            for path in paths {
                if isf_matches_banner(&path, banner)? {
                    return Ok(Some(path));
                }
            }
        }
    }

    // Synthetic unit-test images must not trigger symbol-pack scans/downloads.
    if cfg!(test) {
        return Ok(None);
    }

    for directory in &directories {
        let archive = directory.join("mac.zip");
        if archive.is_file()
            && let Some(path) = extract_matching_isf(&archive, directory, banner)?
        {
            return Ok(Some(path));
        }
    }

    let Some(cache_directory) = user_cache else {
        return Ok(None);
    };
    fs::create_dir_all(&cache_directory).with_context(|| {
        format!(
            "cannot create macOS symbol cache {}",
            cache_directory.display()
        )
    })?;
    let archive = cache_directory.join("mac.zip");
    download_symbol_pack(&archive)?;
    extract_matching_isf(&archive, &cache_directory, banner)
}

fn home_directory() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

fn isf_matches_banner(path: &Path, banner: &str) -> Result<bool> {
    let Ok(isf) = load_isf(path) else {
        return Ok(false);
    };
    let Some(encoded) = isf
        .pointer("/symbols/version/constant_data")
        .and_then(Value::as_str)
    else {
        return Ok(false);
    };
    let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(encoded) else {
        return Ok(false);
    };
    Ok(decoded.split(|byte| *byte == 0).next().unwrap_or_default() == banner.as_bytes())
}

fn extract_matching_isf(
    archive_path: &Path,
    cache_directory: &Path,
    banner: &str,
) -> Result<Option<PathBuf>> {
    let archive_file = File::open(archive_path)
        .with_context(|| format!("cannot open macOS symbol pack {}", archive_path.display()))?;
    let mut archive = ZipArchive::new(archive_file)
        .with_context(|| format!("cannot parse macOS symbol pack {}", archive_path.display()))?;
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index)?;
        if entry.is_dir()
            || !entry.name().ends_with(".json.xz")
            || entry.size() > MAX_MAC_SYMBOL_ISF_BYTES
        {
            continue;
        }
        let Some(file_name) = Path::new(entry.name()).file_name() else {
            continue;
        };
        let destination = cache_directory.join(file_name);
        let mut compressed = Vec::with_capacity(entry.size() as usize);
        entry.read_to_end(&mut compressed)?;
        let mut decoder = XzDecoder::new(compressed.as_slice());
        let mut json = Vec::new();
        if decoder.read_to_end(&mut json).is_err() {
            continue;
        }
        let Ok(isf) = serde_json::from_slice::<Value>(&json) else {
            continue;
        };
        let Some(encoded) = isf
            .pointer("/symbols/version/constant_data")
            .and_then(Value::as_str)
        else {
            continue;
        };
        let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(encoded) else {
            continue;
        };
        if decoded.split(|byte| *byte == 0).next().unwrap_or_default() != banner.as_bytes() {
            continue;
        }
        if !isf_matches_banner(&destination, banner)? {
            let temporary = destination.with_extension("xz.tmp");
            fs::write(&temporary, compressed)?;
            fs::rename(&temporary, &destination)?;
        }
        return Ok(Some(destination));
    }
    Ok(None)
}

fn download_symbol_pack(destination: &Path) -> Result<()> {
    if destination.is_file() {
        verify_symbol_pack(destination)?;
        return Ok(());
    }
    let response = ureq::get(MAC_SYMBOLS_URL)
        .timeout(Duration::from_secs(90))
        .call()
        .context("could not download the official Volatility Foundation macOS symbol pack")?;
    let mut bytes = Vec::new();
    response
        .into_reader()
        .take(MAX_MAC_SYMBOL_PACK_BYTES + 1)
        .read_to_end(&mut bytes)
        .context("could not read the downloaded macOS symbol pack")?;
    if bytes.len() as u64 > MAX_MAC_SYMBOL_PACK_BYTES {
        bail!("downloaded macOS symbol pack exceeds the 128 MiB safety bound");
    }
    let actual = format!("{:x}", Sha256::digest(&bytes));
    if actual != MAC_SYMBOLS_SHA256 {
        bail!("downloaded macOS symbol pack SHA-256 did not match the pinned official digest");
    }
    let temporary = destination.with_extension("zip.download");
    let mut file = File::create(&temporary).with_context(|| {
        format!(
            "cannot create temporary symbol pack {}",
            temporary.display()
        )
    })?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    fs::rename(&temporary, destination)?;
    Ok(())
}

fn verify_symbol_pack(path: &Path) -> Result<()> {
    let bytes = fs::read(path)
        .with_context(|| format!("cannot read macOS symbol pack {}", path.display()))?;
    if bytes.len() as u64 > MAX_MAC_SYMBOL_PACK_BYTES {
        bail!("macOS symbol pack exceeds the 128 MiB safety bound");
    }
    let actual = format!("{:x}", Sha256::digest(&bytes));
    if actual != MAC_SYMBOLS_SHA256 {
        bail!("cached macOS symbol pack SHA-256 does not match the pinned official digest");
    }
    Ok(())
}

pub(crate) fn load_isf(path: &Path) -> Result<Value> {
    let file = fs::File::open(path)
        .with_context(|| format!("cannot open macOS ISF {}", path.display()))?;
    let mut decoder = XzDecoder::new(file);
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut decoder, &mut bytes)
        .with_context(|| format!("cannot decompress macOS ISF {}", path.display()))?;
    serde_json::from_slice(&bytes)
        .with_context(|| format!("cannot parse macOS ISF {}", path.display()))
}

fn symbol_address(isf: &Value, name: &str) -> Result<u64> {
    isf.pointer(&format!("/symbols/{name}/address"))
        .and_then(Value::as_u64)
        .with_context(|| format!("ISF does not contain symbol {name}"))
}

fn adjusted_symbol(isf: &Value, name: &str, slide: u64) -> Result<u64> {
    symbol_address(isf, name)?
        .checked_add(slide)
        .with_context(|| format!("slid symbol {name} overflows"))
}

fn nested_offset(isf: &Value, structure: &str, field: &str, nested: &str) -> Result<u64> {
    let base = isf
        .pointer(&format!("/user_types/{structure}/fields/{field}/offset"))
        .and_then(Value::as_u64)
        .with_context(|| format!("ISF does not describe {structure}.{field}"))?;
    if nested.is_empty() {
        return Ok(base);
    }
    let name = isf
        .pointer(&format!("/user_types/{structure}/fields/{field}/type/name"))
        .and_then(Value::as_str)
        .with_context(|| format!("ISF does not describe the type of {structure}.{field}"))?;
    let inner = isf
        .pointer(&format!("/user_types/{name}/fields/{nested}/offset"))
        .and_then(Value::as_u64)
        .with_context(|| format!("ISF does not describe {structure}.{field}.{nested}"))?;
    Ok(base + inner)
}

fn virtual_to_physical(address: u64) -> Option<u64> {
    if address >= KERNEL_BASE {
        address.checked_sub(KERNEL_BASE)
    } else if address >= 0x0000_00ff_8000_0000 {
        address.checked_sub(0x0000_00ff_8000_0000)
    } else {
        None
    }
}

pub(crate) fn read_virtual_bytes(
    image: &MemoryImage,
    root: u64,
    address: u64,
    length: usize,
) -> Result<Vec<u8>> {
    let mut output = Vec::with_capacity(length);
    let mut cursor = address;
    while output.len() < length {
        let physical = translate_x64(image, root, cursor)?;
        let page_remaining = (0x1000 - (physical & 0xfff)) as usize;
        let chunk = page_remaining.min(length - output.len());
        output.extend(image.read_page_frame_range(physical, chunk)?);
        cursor = cursor
            .checked_add(chunk as u64)
            .context("virtual read address overflows")?;
    }
    Ok(output)
}

pub(crate) fn read_virtual_u64(image: &MemoryImage, root: u64, address: u64) -> Result<u64> {
    let bytes = read_virtual_bytes(image, root, address, 8)?;
    Ok(u64::from_le_bytes(
        bytes.try_into().expect("8-byte virtual read"),
    ))
}

pub(crate) fn read_virtual_u32(image: &MemoryImage, root: u64, address: u64) -> Result<u32> {
    let bytes = read_virtual_bytes(image, root, address, 4)?;
    Ok(u32::from_le_bytes(
        bytes.try_into().expect("4-byte virtual read"),
    ))
}

fn read_virtual_i32(image: &MemoryImage, root: u64, address: u64) -> Result<i32> {
    Ok(read_virtual_u32(image, root, address)? as i32)
}

fn read_u32_physical(image: &MemoryImage, address: u64) -> Result<u32> {
    let bytes = image.read_physical_range(address, 4)?;
    Ok(u32::from_le_bytes(
        bytes.try_into().expect("4-byte physical read"),
    ))
}

pub(crate) fn translate_x64(image: &MemoryImage, root: u64, address: u64) -> Result<u64> {
    let indexes = [
        ((address >> 39) & 0x1ff),
        ((address >> 30) & 0x1ff),
        ((address >> 21) & 0x1ff),
        ((address >> 12) & 0x1ff),
    ];
    let mut table = root & PHYSICAL_MASK;
    for (level, index) in indexes.into_iter().enumerate() {
        let entry = u64::from_le_bytes(
            image
                .read_page_frame_range(table + index * 8, 8)?
                .try_into()
                .expect("8-byte page-table entry"),
        );
        if entry & 1 == 0 {
            bail!(
                "non-present page-table entry at level {} for virtual address 0x{address:x}",
                level + 4
            );
        }
        if level == 3 {
            return Ok((entry & PHYSICAL_MASK) | (address & 0xfff));
        }
        if level == 1 && entry & 0x80 != 0 {
            return Ok((entry & 0x000f_ffff_c000_0000) | (address & 0x3fff_ffff));
        }
        if level == 2 && entry & 0x80 != 0 {
            return Ok((entry & 0x000f_ffff_ffe0_0000) | (address & 0x1f_ffff));
        }
        table = entry & PHYSICAL_MASK;
    }
    bail!("unreachable x86_64 page-table walk")
}

fn parse_darwin_version(banner: &str) -> Option<(u32, u32)> {
    let version = banner
        .strip_prefix("Darwin Kernel Version ")?
        .split(':')
        .next()?;
    let mut parts = version.split('.');
    Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
}

fn blocked_result(limit: usize, reason: &str) -> MacosProcessResult {
    MacosProcessResult {
        extractor: "macos_processes",
        status: "blocked",
        kernel_banner: None,
        kaslr_slide: None,
        kernel_page_table_root: None,
        symbol_source: None,
        processes: Vec::new(),
        result_limit: limit,
        truncated: false,
        completed_checks: Vec::new(),
        limitations: vec![reason.into()],
    }
}

fn blocked_with_banner(limit: usize, banner: &str, reason: &str) -> MacosProcessResult {
    let mut result = blocked_result(limit, reason);
    result.kernel_banner = Some(banner.into());
    result
}
