use anyhow::Result;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::windows_processes::{WindowsProcessResult, scan_windows_processes};
use crate::windows_registry::extract_windows_registry_from_hives;
use crate::windows_registry_hives::{WindowsRegistryHiveResult, extract_windows_registry_hives};
use crate::windows_threads::format_filetime;

const WINDOWS_7_X64: &str = "Windows 6.1.7601 x64";
const WINDOWS_XP_SP3_X86: &str = "Windows XP SP3 x86";
const PDB_AMD64: &str = "PDB-derived AMD64 EPROCESS";
const MAX_SHIMCACHE_ENTRIES: usize = 100_000;
const WIN7_MAGIC: u32 = 0xbadc_0fee;
const XP_MAGIC: u32 = 0xdead_beef;
const WIN7_HEADER_SIZE: usize = 0x80;
const WIN7_ENTRY_SIZE: usize = 0x30;
const XP_HEADER_SIZE: usize = 0x190;
const XP_ENTRY_SIZE: usize = 0x228;
type ParsedCache = (
    u32,
    usize,
    Vec<WindowsShimcacheEntry>,
    bool,
    &'static str,
    String,
);

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct WindowsShimcacheEntry {
    pub index: usize,
    pub path: Option<String>,
    pub last_modified_filetime: Option<u64>,
    pub last_modified: Option<String>,
    pub last_update_filetime: Option<u64>,
    pub last_update: Option<String>,
    pub file_size: Option<u64>,
    pub insert_flags: Option<u32>,
    pub shim_flags: Option<u32>,
    pub blob_size: Option<u64>,
    pub blob_offset: Option<u64>,
    pub source_virtual_address: Option<u64>,
    pub exec_flag: Option<bool>,
    pub status: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsShimcacheResult {
    pub extractor: &'static str,
    pub source: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub active_control_set: Option<String>,
    pub registry_key_path: Option<String>,
    pub registry_key_cell_index: Option<u32>,
    pub registry_hive_name: Option<String>,
    pub registry_hive_file_offset: Option<u64>,
    pub cache_value_length: Option<usize>,
    pub cache_magic: Option<u32>,
    pub declared_entry_count: Option<usize>,
    pub entries: Vec<WindowsShimcacheEntry>,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

pub fn scan_windows_shimcache(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsShimcacheResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    let hives = extract_windows_registry_hives(image, &processes, 100_000)?;
    extract_windows_shimcache_from_hives(image, &processes, &hives, max_results)
}

pub fn extract_windows_shimcache_from_hives(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    hives: &WindowsRegistryHiveResult,
    max_results: usize,
) -> Result<WindowsShimcacheResult> {
    let max_results = max_results.clamp(1, MAX_SHIMCACHE_ENTRIES);
    if processes.selected_layout == Some(PDB_AMD64)
        && image
            .windows_crash_dump_info()
            .is_some_and(|dump| dump.minor_version == 26100)
    {
        let memory = crate::windows_shimcache_mem::scan_windows_shimcache_memory(
            image,
            processes,
            max_results,
        )?;
        let entries = memory
            .entries
            .into_iter()
            .enumerate()
            .map(|(index, entry)| WindowsShimcacheEntry {
                index,
                path: entry.path,
                last_modified_filetime: entry.last_modified_filetime,
                last_modified: entry.last_modified,
                last_update_filetime: None,
                last_update: None,
                file_size: None,
                insert_flags: None,
                shim_flags: None,
                blob_size: None,
                blob_offset: None,
                source_virtual_address: Some(entry.record_virtual_address),
                exec_flag: None,
                status: entry.status,
            })
            .collect();
        return Ok(WindowsShimcacheResult {
            extractor: "windows_shimcache",
            source: "ahcache.sys memory AVL list",
            status: memory.status,
            selected_layout: processes.selected_layout,
            active_control_set: None,
            registry_key_path: None,
            registry_key_cell_index: None,
            registry_hive_name: None,
            registry_hive_file_offset: None,
            cache_value_length: None,
            cache_magic: None,
            declared_entry_count: memory.table_entry_count,
            entries,
            result_limit: max_results,
            truncated: memory.truncated,
            completed_checks: memory.completed_checks,
            limitations: memory.limitations,
        });
    }
    let layout = match processes.selected_layout {
        Some(WINDOWS_7_X64) => WINDOWS_7_X64,
        Some(WINDOWS_XP_SP3_X86) => WINDOWS_XP_SP3_X86,
        selected_layout => {
            return Ok(empty_result(
                selected_layout,
                None,
                None,
                max_results,
                "Registry Shimcache decoders support Windows 7 SP1 x64 and XP SP3 x86; the memory AVL parser supports the validated Windows 11 build 26100 only.",
                "blocked",
            ));
        }
    };

    let select = extract_windows_registry_from_hives(
        image,
        processes,
        hives,
        Some("SYSTEM"),
        Some("Select"),
        10,
        0,
    )?;
    let current = select
        .keys
        .iter()
        .flat_map(|key| &key.values)
        .find(|value| value.name.eq_ignore_ascii_case("Current"))
        .and_then(registry_dword)
        .filter(|value| (1..=999).contains(value));
    let active_control_set = current.map_or_else(
        || "ControlSet001".to_string(),
        |value| format!("ControlSet{value:03}"),
    );
    let control_set_check = current.map_or_else(
        || {
            "SYSTEM\\Select\\Current was unavailable; checked the ControlSet001 fallback used by Volatility 2 Shimcache.".to_string()
        },
        |_| format!("active ControlSet selected from SYSTEM\\Select\\Current: {active_control_set}"),
    );
    let key_path = match layout {
        WINDOWS_7_X64 => format!("{active_control_set}\\Control\\Session Manager\\AppCompatCache"),
        _ => format!("{active_control_set}\\Control\\Session Manager\\AppCompatibility"),
    };
    let registry = extract_windows_registry_from_hives(
        image,
        processes,
        hives,
        Some("SYSTEM"),
        Some(&key_path),
        1,
        0,
    )?;
    let key = registry
        .keys
        .iter()
        .find(|key| key.path.eq_ignore_ascii_case(&key_path));
    let Some(key) = key else {
        let mut result = empty_result(
            Some(layout),
            Some(active_control_set),
            Some(key_path),
            max_results,
            "Active SYSTEM hive was traversed, but the build-specific Shimcache key was not recovered.",
            if registry.status == "blocked" {
                "blocked"
            } else {
                "not_found_after_completed_checks"
            },
        );
        result.completed_checks = vec![
            control_set_check,
            format!(
                "SYSTEM hive search status={} and key traversal status={}",
                hives.status, registry.status
            ),
        ];
        return Ok(result);
    };
    let value = key
        .values
        .iter()
        .find(|value| value.name.eq_ignore_ascii_case("AppCompatCache"));
    let Some(value) = value else {
        return Ok(WindowsShimcacheResult {
            extractor: "windows_shimcache",
            source: "SYSTEM registry AppCompatCache value",
            status: "not_found_after_completed_checks",
            selected_layout: Some(layout),
            active_control_set: Some(active_control_set),
            registry_key_path: Some(key.path.clone()),
            registry_key_cell_index: Some(key.cell_index),
            registry_hive_name: key.hive_name.clone(),
            registry_hive_file_offset: Some(key.hive_file_offset),
            cache_value_length: None,
            cache_magic: None,
            declared_entry_count: None,
            entries: Vec::new(),
            result_limit: max_results,
            truncated: false,
            completed_checks: vec![
                format!("checked active ControlSet path {key_path}"),
                control_set_check,
                "the Shimcache registry key exists but has no AppCompatCache value".into(),
            ],
            limitations: limitations(),
        });
    };
    let Some(hex) = value.data_hex.as_deref() else {
        return Ok(incomplete_value_result(
            layout,
            active_control_set,
            key,
            value.data_length,
            max_results,
            "AppCompatCache value bytes were unavailable from the registry hive cell.",
        ));
    };
    let Some(bytes) = decode_hex(hex) else {
        return Ok(incomplete_value_result(
            layout,
            active_control_set,
            key,
            value.data_length,
            max_results,
            "AppCompatCache value has malformed hexadecimal evidence.",
        ));
    };
    let parsed = match layout {
        WINDOWS_7_X64 => decode_win7(&bytes, max_results),
        _ => decode_xp(&bytes, max_results),
    };
    let (magic, declared_count, entries, truncated, parse_status, diagnostic) = match parsed {
        Ok(parsed) => parsed,
        Err(error) => {
            let magic = read_u32(&bytes, 0);
            return Ok(WindowsShimcacheResult {
                extractor: "windows_shimcache",
                source: "SYSTEM registry AppCompatCache value",
                status: "incomplete",
                selected_layout: Some(layout),
                active_control_set: Some(active_control_set),
                registry_key_path: Some(key.path.clone()),
                registry_key_cell_index: Some(key.cell_index),
                registry_hive_name: key.hive_name.clone(),
                registry_hive_file_offset: Some(key.hive_file_offset),
                cache_value_length: Some(bytes.len()),
                cache_magic: magic,
                declared_entry_count: None,
                entries: Vec::new(),
                result_limit: max_results,
                truncated: false,
                completed_checks: vec![format!("Shimcache structure validation failed: {error}")],
                limitations: limitations(),
            });
        }
    };
    let partial_rows = entries
        .iter()
        .filter(|entry| entry.status != "decoded")
        .count();
    let status = if parse_status != "found" || truncated || partial_rows > 0 || current.is_none() {
        "incomplete"
    } else {
        "found"
    };
    let emitted_count = entries.len();
    Ok(WindowsShimcacheResult {
        extractor: "windows_shimcache",
        source: "SYSTEM registry AppCompatCache value",
        status,
        selected_layout: Some(layout),
        active_control_set: Some(active_control_set.clone()),
        registry_key_path: Some(key.path.clone()),
        registry_key_cell_index: Some(key.cell_index),
        registry_hive_name: key.hive_name.clone(),
        registry_hive_file_offset: Some(key.hive_file_offset),
        cache_value_length: Some(bytes.len()),
        cache_magic: Some(magic),
        declared_entry_count: Some(declared_count),
        entries,
        result_limit: max_results,
        truncated,
        completed_checks: vec![
            control_set_check,
            format!(
                "decoded {declared_count} declared {layout} Shimcache records; emitted {} rows and {partial_rows} partial rows",
                emitted_count
            ),
            format!(
                "registry key and value cells were read from hive offset 0x{:x}",
                key.hive_file_offset
            ),
            diagnostic,
        ],
        limitations: limitations(),
    })
}

fn decode_win7(bytes: &[u8], max_results: usize) -> Result<ParsedCache, String> {
    let magic = read_u32(bytes, 0).ok_or("missing Win7 header magic")?;
    if magic != WIN7_MAGIC {
        return Err(format!("unexpected Win7 magic 0x{magic:08x}"));
    }
    let count = read_u32(bytes, 4).ok_or("missing Win7 entry count")? as usize;
    if count > MAX_SHIMCACHE_ENTRIES
        || WIN7_HEADER_SIZE
            .checked_add(
                count
                    .checked_mul(WIN7_ENTRY_SIZE)
                    .ok_or("entry size overflow")?,
            )
            .is_none_or(|minimum| minimum > bytes.len())
    {
        return Err(format!("Win7 entry count {count} exceeds the value bounds"));
    }
    let emitted = count.min(max_results);
    let records_end = WIN7_HEADER_SIZE + count * WIN7_ENTRY_SIZE;
    let mut entries = Vec::with_capacity(emitted);
    for index in 0..emitted {
        let offset = WIN7_HEADER_SIZE + index * WIN7_ENTRY_SIZE;
        let length = read_u16(bytes, offset).unwrap_or(0) as usize;
        let maximum_length = read_u16(bytes, offset + 2).unwrap_or(0) as usize;
        let path_offset = read_u64(bytes, offset + 8).unwrap_or(u64::MAX);
        let last_modified_filetime = read_u64(bytes, offset + 0x10);
        let insert_flags = read_u32(bytes, offset + 0x18);
        let shim_flags = read_u32(bytes, offset + 0x1c);
        let blob_size = read_u64(bytes, offset + 0x20);
        let blob_offset = read_u64(bytes, offset + 0x28);
        let path = (length <= maximum_length && maximum_length.is_multiple_of(2))
            .then(|| usize::try_from(path_offset).ok())
            .flatten()
            .and_then(|start| start.checked_add(length).map(|end| (start, end)))
            .filter(|(start, end)| *start >= records_end && *end <= bytes.len())
            .and_then(|(start, end)| decode_utf16_path(&bytes[start..end]));
        let last_modified = last_modified_filetime
            .and_then(|filetime| valid_filetime(filetime).then(|| format_filetime(filetime)));
        let status = if path.is_some() && last_modified.is_some() {
            "decoded"
        } else {
            "partial"
        };
        entries.push(WindowsShimcacheEntry {
            index,
            path,
            last_modified_filetime,
            last_modified,
            last_update_filetime: None,
            last_update: None,
            file_size: None,
            insert_flags,
            shim_flags,
            blob_size,
            blob_offset,
            source_virtual_address: None,
            exec_flag: None,
            status,
        });
    }
    let truncated = emitted < count;
    Ok((
        magic,
        count,
        entries,
        truncated,
        "found",
        format!(
            "validated BADC0FEE header, {count} entries, and {WIN7_ENTRY_SIZE:#x}-byte records"
        ),
    ))
}

fn decode_xp(bytes: &[u8], max_results: usize) -> Result<ParsedCache, String> {
    let magic = read_u32(bytes, 0).ok_or("missing XP header magic")?;
    if magic != XP_MAGIC {
        return Err(format!("unexpected XP magic 0x{magic:08x}"));
    }
    let count = read_u16(bytes, 8).ok_or("missing XP entry count")? as usize;
    if XP_HEADER_SIZE
        .checked_add(
            count
                .checked_mul(XP_ENTRY_SIZE)
                .ok_or("entry size overflow")?,
        )
        .is_none_or(|minimum| minimum > bytes.len())
    {
        return Err(format!("XP entry count {count} exceeds the value bounds"));
    }
    let emitted = count.min(max_results);
    let mut entries = Vec::with_capacity(emitted);
    for index in 0..emitted {
        let offset = XP_HEADER_SIZE + index * XP_ENTRY_SIZE;
        let raw_path = bytes.get(offset..offset + 0x208).unwrap_or_default();
        let end = raw_path
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(raw_path.len());
        let path = std::str::from_utf8(&raw_path[..end])
            .ok()
            .filter(|path| !path.is_empty())
            .map(str::to_string);
        let last_modified_filetime = read_u64(bytes, offset + 0x210);
        let last_update_filetime = read_u64(bytes, offset + 0x220);
        let last_modified = last_modified_filetime
            .filter(|filetime| valid_filetime(*filetime))
            .map(format_filetime);
        let last_update = last_update_filetime
            .filter(|filetime| valid_filetime(*filetime))
            .map(format_filetime);
        let file_size = read_u64(bytes, offset + 0x218);
        let status = if path.is_some() && last_modified.is_some() {
            "decoded"
        } else {
            "partial"
        };
        entries.push(WindowsShimcacheEntry {
            index,
            path,
            last_modified_filetime,
            last_modified,
            last_update_filetime,
            last_update,
            file_size,
            insert_flags: None,
            shim_flags: None,
            blob_size: None,
            blob_offset: None,
            source_virtual_address: None,
            exec_flag: None,
            status,
        });
    }
    let truncated = emitted < count;
    Ok((
        magic,
        count,
        entries,
        truncated,
        "found",
        format!("validated DEADBEEF header, {count} entries, and {XP_ENTRY_SIZE:#x}-byte records"),
    ))
}

fn decode_utf16_path(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() || !bytes.len().is_multiple_of(2) {
        return None;
    }
    let units = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|chunk| u16::from_le_bytes(*chunk))
        .collect::<Vec<_>>();
    let path = String::from_utf16(&units).ok()?;
    (!path.is_empty()).then_some(path)
}

fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    (0..hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(hex.get(index..index + 2)?, 16).ok())
        .collect()
}

fn registry_dword(value: &crate::windows_registry::WindowsRegistryValue) -> Option<u32> {
    if value.value_type != 4 || value.data_length < 4 {
        return None;
    }
    let bytes = value.data_hex.as_deref()?;
    let raw = bytes.get(..8)?;
    let decoded = (0..4)
        .map(|index| u8::from_str_radix(raw.get(index * 2..index * 2 + 2)?, 16).ok())
        .collect::<Option<Vec<_>>>()?;
    Some(u32::from_le_bytes(decoded.try_into().ok()?))
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(offset..offset + 2)?.try_into().ok()?,
    ))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset + 8)?.try_into().ok()?,
    ))
}

fn valid_filetime(filetime: u64) -> bool {
    filetime > 116_444_736_000_000_000 && !format_filetime(filetime).is_empty()
}

fn incomplete_value_result(
    layout: &'static str,
    active_control_set: String,
    key: &crate::windows_registry::WindowsRegistryKey,
    value_length: usize,
    max_results: usize,
    diagnostic: &str,
) -> WindowsShimcacheResult {
    WindowsShimcacheResult {
        extractor: "windows_shimcache",
        source: "SYSTEM registry AppCompatCache value",
        status: "incomplete",
        selected_layout: Some(layout),
        active_control_set: Some(active_control_set),
        registry_key_path: Some(key.path.clone()),
        registry_key_cell_index: Some(key.cell_index),
        registry_hive_name: key.hive_name.clone(),
        registry_hive_file_offset: Some(key.hive_file_offset),
        cache_value_length: Some(value_length),
        cache_magic: None,
        declared_entry_count: None,
        entries: Vec::new(),
        result_limit: max_results,
        truncated: false,
        completed_checks: vec![diagnostic.into()],
        limitations: limitations(),
    }
}

fn empty_result(
    selected_layout: Option<&'static str>,
    active_control_set: Option<String>,
    registry_key_path: Option<String>,
    result_limit: usize,
    diagnostic: &str,
    status: &'static str,
) -> WindowsShimcacheResult {
    WindowsShimcacheResult {
        extractor: "windows_shimcache",
        source: "SYSTEM registry AppCompatCache value",
        status,
        selected_layout,
        active_control_set,
        registry_key_path,
        registry_key_cell_index: None,
        registry_hive_name: None,
        registry_hive_file_offset: None,
        cache_value_length: None,
        cache_magic: None,
        declared_entry_count: None,
        entries: Vec::new(),
        result_limit,
        truncated: false,
        completed_checks: vec![diagnostic.into()],
        limitations: limitations(),
    }
}

fn limitations() -> Vec<&'static str> {
    vec![
        "Shimcache entries show compatibility-cache records and do not, by themselves, prove successful program execution.",
        "Registry binary layouts are decoded for Windows 7 SP1 x64 and XP SP3 x86; the ahcache.sys memory path is build-gated to Windows 11 build 26100.",
        "Registry hives may contain stale or recovered cells; unreadable cells and malformed records remain explicitly incomplete.",
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_win7_entry_path_and_timestamp() {
        let path = "\\??\\C:\\Windows\\example.exe"
            .encode_utf16()
            .collect::<Vec<_>>();
        let path_bytes = path
            .iter()
            .flat_map(|unit| unit.to_le_bytes())
            .collect::<Vec<_>>();
        let path_offset = WIN7_HEADER_SIZE + WIN7_ENTRY_SIZE;
        let mut bytes = vec![0u8; path_offset + path_bytes.len()];
        bytes[..4].copy_from_slice(&WIN7_MAGIC.to_le_bytes());
        bytes[4..8].copy_from_slice(&1u32.to_le_bytes());
        let entry = WIN7_HEADER_SIZE;
        bytes[entry..entry + 2].copy_from_slice(&(path_bytes.len() as u16).to_le_bytes());
        bytes[entry + 2..entry + 4].copy_from_slice(&(path_bytes.len() as u16).to_le_bytes());
        bytes[entry + 8..entry + 16].copy_from_slice(&(path_offset as u64).to_le_bytes());
        bytes[entry + 0x10..entry + 0x18]
            .copy_from_slice(&132_106_991_948_759_148u64.to_le_bytes());
        bytes[path_offset..path_offset + path_bytes.len()].copy_from_slice(&path_bytes);

        let (_, count, entries, truncated, status, _) = decode_win7(&bytes, 10).unwrap();
        assert_eq!(count, 1);
        assert!(!truncated);
        assert_eq!(status, "found");
        assert_eq!(
            entries[0].path.as_deref(),
            Some("\\??\\C:\\Windows\\example.exe")
        );
        assert_eq!(entries[0].status, "decoded");
    }

    #[test]
    fn rejects_bad_magic_and_truncated_record_arrays() {
        assert!(decode_win7(&[0; WIN7_HEADER_SIZE], 10).is_err());
        let mut bytes = vec![0u8; WIN7_HEADER_SIZE];
        bytes[..4].copy_from_slice(&WIN7_MAGIC.to_le_bytes());
        bytes[4..8].copy_from_slice(&1u32.to_le_bytes());
        assert!(decode_win7(&bytes, 10).is_err());
    }

    #[test]
    fn xp_empty_cache_with_valid_header_is_decoded() {
        let mut bytes = vec![0u8; XP_HEADER_SIZE];
        bytes[..4].copy_from_slice(&XP_MAGIC.to_le_bytes());
        let (_, count, entries, truncated, status, _) = decode_xp(&bytes, 10).unwrap();
        assert_eq!(count, 0);
        assert!(entries.is_empty());
        assert!(!truncated);
        assert_eq!(status, "found");
    }

    #[test]
    fn decodes_xp_fixed_record_fields() {
        let mut bytes = vec![0u8; XP_HEADER_SIZE + XP_ENTRY_SIZE];
        bytes[..4].copy_from_slice(&XP_MAGIC.to_le_bytes());
        bytes[8..10].copy_from_slice(&1u16.to_le_bytes());
        let entry = XP_HEADER_SIZE;
        let path = b"C:\\Windows\\example.exe";
        bytes[entry..entry + path.len()].copy_from_slice(path);
        bytes[entry + 0x210..entry + 0x218]
            .copy_from_slice(&132_106_991_948_759_148u64.to_le_bytes());
        bytes[entry + 0x218..entry + 0x220].copy_from_slice(&1234u64.to_le_bytes());
        bytes[entry + 0x220..entry + 0x228]
            .copy_from_slice(&132_106_991_948_759_148u64.to_le_bytes());

        let (_, count, entries, truncated, status, _) = decode_xp(&bytes, 10).unwrap();
        assert_eq!(count, 1);
        assert!(!truncated);
        assert_eq!(status, "found");
        assert_eq!(entries[0].path.as_deref(), Some("C:\\Windows\\example.exe"));
        assert_eq!(entries[0].file_size, Some(1234));
        assert_eq!(entries[0].last_update, entries[0].last_modified);
        assert_eq!(entries[0].status, "decoded");
    }
}
