use anyhow::Result;
use serde::Serialize;
use std::collections::HashMap;

use crate::image::MemoryImage;
use crate::windows_processes::{WindowsProcessResult, scan_windows_processes};
use crate::windows_registry::{WindowsRegistryKey, extract_windows_registry_from_hives};
use crate::windows_registry_hives::{WindowsRegistryHiveResult, extract_windows_registry_hives};
use crate::windows_threads::format_filetime;

const WINDOWS_7_X64: &str = "Windows 6.1.7601 x64";
const WINDOWS_XP_SP3_X86: &str = "Windows XP SP3 x86";
const PDB_AMD64: &str = "PDB-derived AMD64 EPROCESS";
const MAX_SHELLBAG_ROWS: usize = 100_000;
const MAX_REGISTRY_KEYS: usize = 100_000;
const MAX_DEPTH: usize = 24;
const BAG_ROOTS: [(&str, &str); 6] = [
    ("NTUSER.DAT", "Software\\Microsoft\\Windows\\Shell"),
    ("NTUSER.DAT", "Software\\Microsoft\\Windows\\ShellNoRoam"),
    (
        "USRCLASS.DAT",
        "Local Settings\\Software\\Microsoft\\Windows\\Shell",
    ),
    (
        "USRCLASS.DAT",
        "Local Settings\\Software\\Microsoft\\Windows\\ShellNoRoam",
    ),
    (
        "USRCLASS.DAT",
        "Wow6432Node\\Local Settings\\Software\\Microsoft\\Windows\\Shell",
    ),
    (
        "USRCLASS.DAT",
        "Wow6432Node\\Local Settings\\Software\\Microsoft\\Windows\\ShellNoRoam",
    ),
];

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct WindowsShellbagEntry {
    pub hive_name: Option<String>,
    pub hive_file_offset: u64,
    pub registry_key_path: String,
    pub registry_key_cell_index: u32,
    pub registry_key_last_write: Option<String>,
    pub value_name: String,
    pub record_index: usize,
    pub record_data_offset: usize,
    pub shell_item_type: Option<u8>,
    pub file_name: String,
    pub modified: Option<String>,
    pub created: Option<String>,
    pub accessed: Option<String>,
    pub attributes: Option<String>,
    pub unicode_name: Option<String>,
    pub path: Option<String>,
    pub data_length: usize,
    pub status: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsShellbagResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub roots_checked: usize,
    pub registry_keys_read: usize,
    pub rows_examined: usize,
    pub entries: Vec<WindowsShellbagEntry>,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Debug)]
struct ParsedItem {
    file_name: String,
    component: String,
    modified: Option<String>,
    created: Option<String>,
    accessed: Option<String>,
    attributes: Option<String>,
    unicode_name: Option<String>,
    shell_item_type: Option<u8>,
    emit_row: bool,
    status: &'static str,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct HiveId {
    name: Option<String>,
    file_offset: u64,
}

pub fn scan_windows_shellbags(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsShellbagResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    let hives = extract_windows_registry_hives(image, &processes, 100_000)?;
    extract_windows_shellbags_from_hives(image, &processes, &hives, max_results)
}

pub fn extract_windows_shellbags_from_hives(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    hives: &WindowsRegistryHiveResult,
    max_results: usize,
) -> Result<WindowsShellbagResult> {
    let max_results = max_results.clamp(1, MAX_SHELLBAG_ROWS);
    let selected_layout = match processes.selected_layout {
        Some(WINDOWS_7_X64 | WINDOWS_XP_SP3_X86) => processes.selected_layout,
        Some(PDB_AMD64)
            if image
                .windows_crash_dump_info()
                .is_some_and(|dump| dump.minor_version == 26100) =>
        {
            processes.selected_layout
        }
        selected_layout => {
            return Ok(empty_result(
                selected_layout,
                max_results,
                "Shellbag decoding supports Windows 7 SP1 x64, XP SP3 x86, and the validated Windows 11 build 26100 item formats.",
                "blocked",
            ));
        }
    };
    let binary_layout = if selected_layout == Some(PDB_AMD64) {
        WINDOWS_7_X64
    } else {
        selected_layout.unwrap_or_default()
    };
    let roots = if binary_layout == WINDOWS_XP_SP3_X86 {
        &BAG_ROOTS[..2]
    } else {
        &BAG_ROOTS[..]
    };
    let mut all_keys = HashMap::<HiveId, Vec<WindowsRegistryKey>>::new();
    let mut query_checks = Vec::new();
    let mut unresolved_roots = 0usize;
    let mut registry_truncated = false;
    for (hive_filter, root) in roots.iter().copied() {
        let result = extract_windows_registry_from_hives(
            image,
            processes,
            hives,
            Some(hive_filter),
            Some(root),
            MAX_REGISTRY_KEYS,
            MAX_DEPTH,
        )?;
        let matching = result.keys.iter().filter(|key| {
            key.path
                .get(..root.len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(root))
        });
        let matching = matching.cloned().collect::<Vec<_>>();
        if matching.is_empty() && result.status == "incomplete" {
            unresolved_roots += 1;
        }
        registry_truncated |= result.truncated || result.depth_limited;
        let rows = matching.len();
        query_checks.push(format!(
            "queried {hive_filter} {root}: returned {rows} registry keys, status={}, truncated={}, depth_limited={}",
            result.status, result.truncated, result.depth_limited
        ));
        for key in matching {
            all_keys
                .entry(HiveId {
                    name: key.hive_name.clone(),
                    file_offset: key.hive_file_offset,
                })
                .or_default()
                .push(key);
        }
    }

    let mut parsed_values = HashMap::<(HiveId, String, String), ParsedItem>::new();
    let mut rows = Vec::new();
    let mut rows_examined = 0usize;
    let mut malformed_values = 0usize;
    let mut truncated = registry_truncated;
    for (hive_id, keys) in &all_keys {
        for key in keys {
            let is_itempos_key = key.path.to_ascii_lowercase().contains("\\bags\\");
            for value in &key.values {
                if value.value_type != 3 || value.data_status != "read" {
                    continue;
                }
                let Some(hex) = value.data_hex.as_deref() else {
                    continue;
                };
                let Some(bytes) = decode_hex(hex) else {
                    malformed_values += 1;
                    continue;
                };
                if is_itempos_key && value.name.to_ascii_lowercase().starts_with("itempos") {
                    let items = parse_itempos_data(&bytes, binary_layout);
                    malformed_values += usize::from(items.malformed);
                    rows_examined += items.rows.len();
                    for (record_index, record_data_offset, item) in items.rows {
                        if rows.len() >= max_results {
                            truncated = true;
                            break;
                        }
                        let mut entry = make_entry(
                            hive_id,
                            key,
                            &value.name,
                            record_index,
                            record_data_offset,
                            bytes.len(),
                            item,
                        );
                        entry.path = entry
                            .unicode_name
                            .clone()
                            .filter(|name| !name.is_empty())
                            .or_else(|| {
                                (!entry.file_name.is_empty()).then(|| entry.file_name.clone())
                            });
                        rows.push(entry);
                    }
                } else if !is_itempos_key && value.name.parse::<u32>().is_ok() {
                    match parse_shell_item(&bytes, binary_layout) {
                        Some(item) => {
                            rows_examined += 1;
                            parsed_values.insert(
                                (
                                    hive_id.clone(),
                                    key.path.to_ascii_lowercase(),
                                    value.name.to_ascii_lowercase(),
                                ),
                                item,
                            );
                        }
                        None => {
                            if bytes.len() >= 0x10 {
                                malformed_values += 1;
                            }
                        }
                    }
                }
            }
        }
    }
    for (hive_id, keys) in &all_keys {
        for key in keys {
            if key.path.to_ascii_lowercase().contains("\\bags\\") {
                continue;
            }
            for value in &key.values {
                if value.value_type != 3 || value.name.parse::<u32>().is_err() {
                    continue;
                }
                let lookup = (
                    hive_id.clone(),
                    key.path.to_ascii_lowercase(),
                    value.name.to_ascii_lowercase(),
                );
                let Some(item) = parsed_values.get(&lookup) else {
                    continue;
                };
                if !item.emit_row {
                    continue;
                }
                if rows.len() >= max_results {
                    truncated = true;
                    break;
                }
                let path = build_shellbag_path(hive_id, &key.path, &item.component, &parsed_values);
                rows.push(WindowsShellbagEntry {
                    hive_name: hive_id.name.clone(),
                    hive_file_offset: hive_id.file_offset,
                    registry_key_path: key.path.clone(),
                    registry_key_cell_index: key.cell_index,
                    registry_key_last_write: format_timestamp(key.last_write_filetime),
                    value_name: value.name.clone(),
                    record_index: 0,
                    record_data_offset: 0,
                    shell_item_type: item.shell_item_type,
                    file_name: item.file_name.clone(),
                    modified: item.modified.clone(),
                    created: item.created.clone(),
                    accessed: item.accessed.clone(),
                    attributes: item.attributes.clone(),
                    // Volatility's unified shellbags table leaves this column empty for
                    // BagMRU FILE_ENTRY rows; the decoded component is still used in Path.
                    unicode_name: None,
                    path: Some(path),
                    data_length: value.data_length,
                    status: item.status,
                });
            }
        }
    }
    let partial_rows = rows.iter().filter(|row| row.status != "decoded").count();
    let structurally_incomplete = all_keys.values().flatten().any(|key| {
        key.values_status != "complete"
            || key.subkeys_status != "complete"
            || !key.unreadable_subkey_cells.is_empty()
    });
    let status = if truncated
        || malformed_values > 0
        || partial_rows > 0
        || structurally_incomplete
        || unresolved_roots > 0
    {
        "incomplete"
    } else if rows.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    Ok(WindowsShellbagResult {
        extractor: "windows_shellbags",
        status,
        selected_layout,
        roots_checked: roots.len(),
        registry_keys_read: all_keys.values().map(Vec::len).sum(),
        rows_examined,
        entries: rows,
        result_limit: max_results,
        truncated,
        completed_checks: vec![
            format!("scanned {} supported NTUSER/UsrClass Shell and ShellNoRoam roots", roots.len()),
            format!("decoded {} candidate shell items; malformed values={malformed_values}, partial output rows={partial_rows}, unresolved roots={unresolved_roots}", rows_examined),
            "correlated BagMRU items by parent registry key and numeric child value; decoded ItemPos desktop records separately".into(),
        ]
        .into_iter()
        .chain(query_checks)
        .collect(),
        limitations: limitations(),
    })
}

struct ItemPosParse {
    rows: Vec<(usize, usize, ParsedItem)>,
    malformed: bool,
}

fn parse_itempos_data(bytes: &[u8], layout: &str) -> ItemPosParse {
    let mut rows = Vec::new();
    let mut malformed = false;
    let mut offset = 0x18usize;
    let mut guard = 0usize;
    while offset
        .checked_add(0x10)
        .is_some_and(|end| end <= bytes.len())
        && guard < 16_384
    {
        let record_index = guard;
        guard += 1;
        let Some(size) = read_u16(bytes, offset).map(usize::from) else {
            malformed = true;
            break;
        };
        if size < 0x15 {
            if size == 0 {
                malformed = true;
                break;
            }
        } else if offset.checked_add(size).is_none_or(|end| end > bytes.len()) {
            malformed = true;
            break;
        } else if let Some(item) =
            parse_file_attributes(&bytes[offset..offset + size], 8, layout, false)
        {
            rows.push((record_index, offset, item));
        } else {
            malformed = true;
        }
        let Some(next) = offset
            .checked_add(size)
            .and_then(|value| value.checked_add(8))
        else {
            malformed = true;
            break;
        };
        if next <= offset {
            malformed = true;
            break;
        }
        offset = next;
    }
    if guard >= 16_384 {
        malformed = true;
    }
    ItemPosParse { rows, malformed }
}

fn parse_shell_item(bytes: &[u8], layout: &str) -> Option<ParsedItem> {
    let size = usize::from(read_u16(bytes, 0)?);
    let item_type = *bytes.get(2)?;
    if size < 0x10 || size > bytes.len() {
        return None;
    }
    let bounded = &bytes[..size];
    match item_type {
        0x31 | 0x32 | 0xb1 => parse_file_attributes(bounded, 8, layout, true),
        0x2f => {
            let name = read_ascii_z(bounded, 3, 22)?;
            Some(ParsedItem {
                file_name: name.clone(),
                component: name,
                modified: None,
                created: None,
                accessed: None,
                attributes: None,
                unicode_name: None,
                shell_item_type: Some(item_type),
                emit_row: false,
                status: "decoded",
            })
        }
        0x1f | 0x00 | 0x71 | 0x2e | 0x01 => Some(ParsedItem {
            file_name: String::new(),
            component: String::new(),
            modified: None,
            created: None,
            accessed: None,
            attributes: None,
            unicode_name: None,
            shell_item_type: Some(item_type),
            emit_row: false,
            status: "decoded",
        }),
        0x41 | 0x42 | 0x46 | 0x47 | 0xc3 => {
            let name = read_ascii_z(bounded, 5, 255)?;
            Some(ParsedItem {
                file_name: String::new(),
                component: name,
                modified: None,
                created: None,
                accessed: None,
                attributes: None,
                unicode_name: None,
                shell_item_type: Some(item_type),
                emit_row: false,
                status: "decoded",
            })
        }
        0x74 => parse_file_attributes(bounded, 12, layout, true).map(|mut item| {
            item.emit_row = false;
            item
        }),
        _ => None,
    }
    .map(|mut item| {
        item.shell_item_type = Some(item_type);
        item
    })
}

fn parse_file_attributes(
    bytes: &[u8],
    attributes_offset: usize,
    layout: &str,
    shell_item: bool,
) -> Option<ParsedItem> {
    let modified_raw = read_u32(bytes, attributes_offset)?;
    let attr_flags = read_u16(bytes, attributes_offset.checked_add(4)?)?;
    let name_start = attributes_offset.checked_add(6)?;
    let name_end = bytes
        .get(name_start..)?
        .iter()
        .position(|byte| *byte == 0)
        .map(|length| name_start + length)?;
    let short_name = String::from_utf8_lossy(bytes.get(name_start..name_end)?)
        .trim_matches('\0')
        .to_string();
    let name_length = name_end.saturating_sub(name_start);
    let fdata_offset = name_start
        .checked_add(name_length)?
        .checked_add(if name_length % 2 == 1 { 1 } else { 2 })?;
    let eversion = read_u16(bytes, fdata_offset.checked_add(2)?)?;
    let created_raw = read_u32(bytes, fdata_offset.checked_add(8)?)?;
    let accessed_raw = read_u32(bytes, fdata_offset.checked_add(12)?)?;
    let unknown3 = fdata_offset.checked_add(16)?;
    let unicode_offset = if layout == WINDOWS_XP_SP3_X86 {
        unknown3.checked_add(4)?
    } else {
        let long_string_size = unknown3.checked_add(4)?.checked_add(8)?.checked_add(8)?;
        let _length = usize::from(read_u16(bytes, long_string_size)?);
        let base = long_string_size.checked_add(2)?;
        if layout == WINDOWS_7_X64 {
            base.checked_add(if eversion >= 8 { 4 } else { 0 })?
                .checked_add(if eversion >= 9 { 4 } else { 0 })?
        } else {
            base
        }
    };
    let unicode_name = read_utf16_z(bytes, unicode_offset, 4096);
    let component = unicode_name
        .as_ref()
        .filter(|name| !name.is_empty())
        .cloned()
        .unwrap_or_else(|| short_name.clone());
    let status = if !short_name.is_empty() && !component.is_empty() {
        "decoded"
    } else {
        "partial"
    };
    Some(ParsedItem {
        file_name: short_name,
        component,
        modified: dos_datetime(modified_raw),
        created: dos_datetime(created_raw),
        accessed: dos_datetime(accessed_raw),
        attributes: format_file_attributes(attr_flags),
        unicode_name: if shell_item { None } else { unicode_name },
        shell_item_type: None,
        emit_row: true,
        status,
    })
}

fn make_entry(
    hive: &HiveId,
    key: &WindowsRegistryKey,
    value_name: &str,
    record_index: usize,
    record_data_offset: usize,
    data_length: usize,
    item: ParsedItem,
) -> WindowsShellbagEntry {
    WindowsShellbagEntry {
        hive_name: hive.name.clone(),
        hive_file_offset: hive.file_offset,
        registry_key_path: key.path.clone(),
        registry_key_cell_index: key.cell_index,
        registry_key_last_write: format_timestamp(key.last_write_filetime),
        value_name: value_name.to_string(),
        record_index,
        record_data_offset,
        shell_item_type: item.shell_item_type,
        file_name: item.file_name,
        modified: item.modified,
        created: item.created,
        accessed: item.accessed,
        attributes: item.attributes,
        unicode_name: item.unicode_name,
        path: Some(item.component),
        data_length,
        status: item.status,
    }
}

fn build_shellbag_path(
    hive: &HiveId,
    key_path: &str,
    component: &str,
    items: &HashMap<(HiveId, String, String), ParsedItem>,
) -> String {
    let mut parents = Vec::new();
    let mut current = key_path.to_string();
    while let Some((parent, child)) = current.rsplit_once('\\') {
        let lookup = (
            hive.clone(),
            parent.to_ascii_lowercase(),
            child.to_ascii_lowercase(),
        );
        let Some(item) = items.get(&lookup) else {
            break;
        };
        if !item.component.is_empty() {
            parents.push(item.component.clone());
        }
        current = parent.to_string();
    }
    parents.reverse();
    let mut components = parents;
    if !component.is_empty() {
        components.push(component.to_string());
    }
    let mut path = String::new();
    for value in components {
        if value.ends_with(':') || value.ends_with("\\") {
            path.push_str(&value);
        } else {
            if !path.is_empty() && !path.ends_with('\\') {
                path.push('\\');
            }
            path.push_str(&value);
        }
    }
    path.replace("\\\\", "\\")
}

fn read_utf16_z(bytes: &[u8], offset: usize, max_len: usize) -> Option<String> {
    let remaining = bytes.get(offset..)?;
    let bytes_to_read = remaining.len().min(max_len).min(4096) & !1;
    let source = remaining.get(..bytes_to_read)?;
    let units = source.as_chunks::<2>().0;
    let end = units
        .iter()
        .position(|unit| *unit == [0, 0])
        .unwrap_or(units.len());
    let decoded = String::from_utf16(
        &units[..end]
            .iter()
            .map(|unit| u16::from_le_bytes(*unit))
            .collect::<Vec<_>>(),
    )
    .ok()?;
    (!decoded.is_empty()).then_some(decoded)
}

fn read_ascii_z(bytes: &[u8], offset: usize, max_len: usize) -> Option<String> {
    let remaining = bytes.get(offset..)?;
    let bounded = remaining.get(..remaining.len().min(max_len))?;
    let end = bounded
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bounded.len());
    let value = String::from_utf8_lossy(&bounded[..end])
        .trim_matches('\0')
        .to_string();
    (!value.is_empty()).then_some(value)
}

fn dos_datetime(value: u32) -> Option<String> {
    let date = value as u16;
    let time = (value >> 16) as u16;
    let day = u32::from(date & 0x1f);
    let month = u32::from((date >> 5) & 0x0f);
    let year = 1980 + u32::from((date >> 9) & 0x7f);
    let second = u32::from(time & 0x1f) * 2;
    let minute = u32::from((time >> 5) & 0x3f);
    let hour = u32::from((time >> 11) & 0x1f);
    if value == 0 {
        return Some("1970-01-01 00:00:00 UTC+0000".into());
    }
    if !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    Some(format!(
        "{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02} UTC+0000"
    ))
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year.is_multiple_of(400) || (year.is_multiple_of(4) && !year.is_multiple_of(100)) => {
            29
        }
        2 => 28,
        _ => 0,
    }
}

fn format_file_attributes(flags: u16) -> Option<String> {
    const ATTRIBUTES: [(u16, &str); 16] = [
        (0x0001, "RO"),
        (0x0002, "HID"),
        (0x0004, "SYS"),
        (0x0008, "VOL"),
        (0x0010, "DIR"),
        (0x0020, "ARC"),
        (0x0040, "DEV"),
        (0x0080, "NORM"),
        (0x0100, "TEMP"),
        (0x0200, "SPARSE"),
        (0x0400, "RP"),
        (0x0800, "COM"),
        (0x1000, "OFFLINE"),
        (0x2000, "NI"),
        (0x4000, "ENC"),
        (0x8000, "VIR"),
    ];
    let values = ATTRIBUTES
        .iter()
        .filter(|(bit, _)| flags & bit == *bit)
        .map(|(_, name)| *name)
        .collect::<Vec<_>>();
    (!values.is_empty()).then(|| values.join(", "))
}

fn format_timestamp(filetime: u64) -> Option<String> {
    let formatted = format_filetime(filetime);
    (!formatted.is_empty()).then_some(formatted)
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

fn empty_result(
    selected_layout: Option<&'static str>,
    result_limit: usize,
    diagnostic: &str,
    status: &'static str,
) -> WindowsShellbagResult {
    WindowsShellbagResult {
        extractor: "windows_shellbags",
        status,
        selected_layout,
        roots_checked: 0,
        registry_keys_read: 0,
        rows_examined: 0,
        entries: Vec::new(),
        result_limit,
        truncated: false,
        completed_checks: vec![diagnostic.into()],
        limitations: limitations(),
    }
}

fn limitations() -> Vec<&'static str> {
    vec![
        "Shellbag paths are shell-navigation evidence and do not prove that a file was opened or executed.",
        "Supported shell-item binary layouts are Windows 7 SP1 x64, XP SP3 x86, and the PDB-derived Windows 11 build 26100 path; unrecognized shell-item classes are omitted and counted as malformed when their value is structurally plausible.",
        "The extractor scans the standard NTUSER.DAT and UsrClass.dat Shell/ShellNoRoam roots; inaccessible hives, bounded traversal, and malformed values remain incomplete.",
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_dos_shellbag_timestamps_and_attributes() {
        assert_eq!(
            dos_datetime(0x65cf_4f07).as_deref(),
            Some("2019-08-07 12:46:30 UTC+0000")
        );
        assert_eq!(dos_datetime(0), Some("1970-01-01 00:00:00 UTC+0000".into()));
        assert_eq!(format_file_attributes(0x30).as_deref(), Some("DIR, ARC"));
    }

    #[test]
    fn rejects_oversized_or_incomplete_shell_items() {
        assert!(parse_shell_item(&[0; 8], WINDOWS_7_X64).is_none());
        let mut bytes = vec![0; 16];
        bytes[..2].copy_from_slice(&17u16.to_le_bytes());
        bytes[2] = 0x31;
        assert!(parse_shell_item(&bytes, WINDOWS_7_X64).is_none());
    }

    #[test]
    fn assembles_mru_parent_components_without_crossing_hives() {
        let hive = HiveId {
            name: Some("UsrClass.dat".into()),
            file_offset: 1,
        };
        let mut values = HashMap::new();
        values.insert(
            (
                hive.clone(),
                "local settings\\shell\\bagmru".into(),
                "2".into(),
            ),
            ParsedItem {
                file_name: "C:".into(),
                component: "C:\\".into(),
                modified: None,
                created: None,
                accessed: None,
                attributes: None,
                unicode_name: None,
                shell_item_type: Some(0x2f),
                emit_row: false,
                status: "decoded",
            },
        );
        values.insert(
            (
                hive.clone(),
                "local settings\\shell\\bagmru\\2".into(),
                "0".into(),
            ),
            ParsedItem {
                file_name: "Users".into(),
                component: "Users".into(),
                modified: None,
                created: None,
                accessed: None,
                attributes: None,
                unicode_name: None,
                shell_item_type: Some(0x31),
                emit_row: true,
                status: "decoded",
            },
        );
        assert_eq!(
            build_shellbag_path(
                &hive,
                "Local Settings\\Shell\\BagMRU\\2\\0",
                "Jaffa",
                &values
            ),
            "C:\\Users\\Jaffa"
        );
    }
}
