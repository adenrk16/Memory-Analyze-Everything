use anyhow::Result;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::windows_processes::{WindowsProcessResult, scan_windows_processes};
use crate::windows_registry::extract_windows_registry_from_hives;
use crate::windows_registry_hives::{WindowsRegistryHiveResult, extract_windows_registry_hives};
use crate::windows_threads::format_filetime;

const WIN7: &str = "Windows 6.1.7601 x64";
const XP: &str = "Windows XP SP3 x86";
const PDB_AMD64: &str = "PDB-derived AMD64 EPROCESS";
const USERASSIST_PATH: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist";
const MAX_USERASSIST_ENTRIES: usize = 100_000;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct WindowsUserAssistEntry {
    pub hive_name: Option<String>,
    pub hive_file_offset: u64,
    pub registry_key_path: String,
    pub registry_key_cell_index: u32,
    pub registry_key_last_write_filetime: u64,
    pub registry_key_last_write: Option<String>,
    pub value_name: String,
    pub user_assist_id: Option<u32>,
    pub run_count: Option<u32>,
    pub focus_count: Option<u32>,
    pub focused_time: Option<String>,
    pub last_updated_filetime: Option<u64>,
    pub last_updated: Option<String>,
    pub data_length: usize,
    pub data_preview_hex: Option<String>,
    pub status: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsUserAssistResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub requested_hive_name: Option<String>,
    pub hives_considered: usize,
    pub userassist_keys: usize,
    pub entries: Vec<WindowsUserAssistEntry>,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DecodedUserAssist {
    user_assist_id: Option<u32>,
    run_count: Option<u32>,
    focus_count: Option<u32>,
    focused_time: Option<String>,
    last_updated_filetime: Option<u64>,
}

pub fn scan_windows_userassist(
    image: &MemoryImage,
    hive_name_filter: Option<&str>,
    max_results: usize,
) -> Result<WindowsUserAssistResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    let hives = extract_windows_registry_hives(image, &processes, 100_000)?;
    extract_windows_userassist_from_hives(image, &processes, &hives, hive_name_filter, max_results)
}

pub fn extract_windows_userassist_from_hives(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    hives: &WindowsRegistryHiveResult,
    hive_name_filter: Option<&str>,
    max_results: usize,
) -> Result<WindowsUserAssistResult> {
    let max_results = max_results.clamp(1, MAX_USERASSIST_ENTRIES);
    let layout = processes.selected_layout;
    let supported_win11 = layout == Some(PDB_AMD64)
        && image
            .windows_crash_dump_info()
            .is_some_and(|dump| dump.minor_version == 26100);
    let supported_win10 = layout == Some(PDB_AMD64)
        && image
            .windows_crash_dump_info()
            .is_some_and(|dump| dump.minor_version == 19041);
    if !matches!(layout, Some(WIN7 | XP)) && !supported_win11 && !supported_win10 {
        return Ok(WindowsUserAssistResult {
            extractor: "windows_userassist",
            status: "blocked",
            selected_layout: layout,
            requested_hive_name: hive_name_filter.map(str::to_string),
            hives_considered: 0,
            userassist_keys: 0,
            entries: Vec::new(),
            result_limit: max_results,
            truncated: false,
            completed_checks: vec![
                "UserAssist binary layouts support Windows 7 SP1 x64, XP SP3 x86, validated Windows 10 build 19041, and Windows 11 build 26100 only.".into(),
            ],
            limitations: vec![
                "UserAssist decoding supports Windows 7 SP1 x64, XP SP3 x86, validated Windows 10 build 19041, and Windows 11 build 26100 registry value layouts only.",
            ],
        });
    }
    let binary_layout = if supported_win11 || supported_win10 {
        WIN7
    } else {
        layout.unwrap_or_default()
    };
    let registry = extract_windows_registry_from_hives(
        image,
        processes,
        hives,
        hive_name_filter,
        Some(USERASSIST_PATH),
        MAX_USERASSIST_ENTRIES,
        2,
    )?;
    let mut entries = Vec::new();
    let mut userassist_keys = 0usize;
    let mut malformed = 0usize;
    let mut invalid_timestamps = 0usize;
    for key in &registry.keys {
        if !key.path.to_ascii_lowercase().ends_with("\\count") {
            continue;
        }
        userassist_keys += 1;
        for value in &key.values {
            if value.value_type != 3 {
                continue;
            }
            if entries.len() >= max_results {
                break;
            }
            let parsed = value
                .data_hex
                .as_deref()
                .and_then(|hex| decode_userassist_value(hex, binary_layout));
            if parsed.is_none() {
                malformed += 1;
            }
            let (decoded, entry_status) = match parsed {
                Some(decoded) => (decoded, "decoded"),
                None => (
                    DecodedUserAssist {
                        user_assist_id: None,
                        run_count: None,
                        focus_count: None,
                        focused_time: None,
                        last_updated_filetime: None,
                    },
                    "unavailable",
                ),
            };
            let DecodedUserAssist {
                user_assist_id,
                run_count,
                focus_count,
                focused_time,
                last_updated_filetime,
            } = decoded;
            let last_updated = last_updated_filetime.and_then(|filetime| {
                if filetime == 0 {
                    Some("1970-01-01 00:00:00 UTC+0000".to_string())
                } else {
                    let formatted = format_filetime(filetime);
                    (!formatted.is_empty()).then_some(formatted)
                }
            });
            let entry_status = if last_updated_filetime.is_some() && last_updated.is_none() {
                invalid_timestamps += 1;
                "partial"
            } else {
                entry_status
            };
            entries.push(WindowsUserAssistEntry {
                hive_name: key.hive_name.clone(),
                hive_file_offset: key.hive_file_offset,
                registry_key_path: key.path.clone(),
                registry_key_cell_index: key.cell_index,
                registry_key_last_write_filetime: key.last_write_filetime,
                registry_key_last_write: {
                    let formatted = format_filetime(key.last_write_filetime);
                    (!formatted.is_empty()).then_some(formatted)
                },
                value_name: expand_folder_guid(&rot13(&value.name)),
                user_assist_id,
                run_count,
                focus_count,
                focused_time,
                last_updated_filetime,
                last_updated,
                data_length: value.data_length,
                data_preview_hex: value
                    .data_hex
                    .as_deref()
                    .map(|hex| hex.chars().take(128).collect()),
                status: entry_status,
            });
        }
    }
    let truncated = registry.truncated || entries.len() >= max_results;
    let structurally_incomplete = registry.keys.iter().any(|key| {
        key.subkeys_status != "complete"
            || key.values_status != "complete"
            || !key.unreadable_subkey_cells.is_empty()
    });
    let entry_count = entries.len();
    let status = if truncated || malformed > 0 || invalid_timestamps > 0 || structurally_incomplete
    {
        "incomplete"
    } else if entries.is_empty() {
        if registry.status == "blocked" {
            "blocked"
        } else {
            "not_found_after_completed_checks"
        }
    } else {
        "found"
    };
    Ok(WindowsUserAssistResult {
        extractor: "windows_userassist",
        status,
        selected_layout: layout,
        requested_hive_name: hive_name_filter.map(str::to_string),
        hives_considered: registry.hives_considered,
        userassist_keys,
        entries,
        result_limit: max_results,
        truncated,
        completed_checks: vec![
            format!(
                "registry hive discovery status={}; selected hives={}",
                hives.status, registry.hives_considered
            ),
            format!(
                "queried {} UserAssist Count keys and decoded {} REG_BINARY entries; malformed={malformed} invalid_timestamps={invalid_timestamps}",
                userassist_keys, entry_count
            ),
            format!(
                "used the {} UserAssist binary layout and ROT13-decoded value names",
                if supported_win11 {
                    "validated Windows 11 build 26100-compatible"
                } else if supported_win10 {
                    "validated Windows 10 build 19041-compatible"
                } else if layout == Some(WIN7) {
                    "Windows 7"
                } else {
                    "XP"
                }
            ),
        ],
        limitations: vec![
            "UserAssist is per-user registry history; select a hive name to scope results to one user.",
            "Only Windows 7 SP1 x64, XP SP3 x86, Windows 10 build 19041, and Windows 11 build 26100 binary layouts are decoded; unsupported value lengths remain visible with unavailable status.",
            "Run counters and timestamps are registry evidence and do not prove that a program completed successfully.",
        ],
    })
}

fn decode_userassist_value(hex: &str, layout: &'static str) -> Option<DecodedUserAssist> {
    let bytes = decode_hex(hex)?;
    match layout {
        WIN7 if bytes.len() >= 0x48 => Some(DecodedUserAssist {
            user_assist_id: None,
            run_count: read_u32(&bytes, 4),
            focus_count: read_u32(&bytes, 8),
            focused_time: read_u32(&bytes, 12).map(format_focused_time),
            last_updated_filetime: read_u64(&bytes, 0x3c),
        }),
        XP if bytes.len() >= 0x10 => {
            let count = read_u32(&bytes, 4)?;
            Some(DecodedUserAssist {
                user_assist_id: read_u32(&bytes, 0),
                run_count: Some(if count < 5 { count } else { count - 5 }),
                focus_count: None,
                focused_time: Some("N/A".into()),
                last_updated_filetime: read_u64(&bytes, 8),
            })
        }
        _ => None,
    }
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

fn rot13(value: &str) -> String {
    value
        .chars()
        .map(|character| match character {
            'a'..='z' => char::from_u32('a' as u32 + (character as u32 - 'a' as u32 + 13) % 26)
                .unwrap_or(character),
            'A'..='Z' => char::from_u32('A' as u32 + (character as u32 - 'A' as u32 + 13) % 26)
                .unwrap_or(character),
            _ => character,
        })
        .collect()
}

fn expand_folder_guid(value: &str) -> String {
    const FOLDERS: [(&str, &str); 7] = [
        (
            "{0139D44E-6AFE-49F2-8690-3DAFCAE6FFB8}",
            "%ALLUSERSPROFILE%\\Microsoft\\Windows\\Start Menu\\Programs",
        ),
        (
            "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}",
            "%windir%\\system32",
        ),
        ("{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}", "%ProgramFiles%"),
        (
            "{9E3995AB-1F9C-4F13-B827-48B24B6C7174}",
            "%APPDATA%\\Microsoft\\Internet Explorer\\Quick Launch\\User Pinned",
        ),
        (
            "{A77F5D77-2E2B-44C3-A6A2-ABA601054A51}",
            "%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs",
        ),
        (
            "{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}",
            "%windir%\\system32",
        ),
        ("{F38BF404-1D43-42F2-9305-67DE0B28FC23}", "%windir%"),
    ];
    let Some((guid, folder)) = FOLDERS.iter().find(|(guid, _)| {
        value
            .get(..guid.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(guid))
    }) else {
        return value.to_string();
    };
    format!("{}{}", folder, &value[guid.len()..])
}

fn format_focused_time(milliseconds: u32) -> String {
    let rounded_milliseconds = milliseconds.saturating_add(500);
    let total_seconds = rounded_milliseconds / 1000;
    let remainder = rounded_milliseconds % 1000;
    if remainder == 0 {
        format!(
            "{}:{:02}:{:02}",
            total_seconds / 3600,
            total_seconds % 3600 / 60,
            total_seconds % 60
        )
    } else {
        format!(
            "{}:{:02}:{:02}.{:03}000",
            total_seconds / 3600,
            total_seconds % 3600 / 60,
            total_seconds % 60,
            remainder
        )
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_windows_7_userassist_count_focus_and_last_write() {
        let mut bytes = [0; 0x48];
        bytes[4..8].copy_from_slice(&14u32.to_le_bytes());
        bytes[8..12].copy_from_slice(&21u32.to_le_bytes());
        bytes[12..16].copy_from_slice(&420_000u32.to_le_bytes());
        bytes[0x3c..0x44].copy_from_slice(&132_102_699_110_000_000u64.to_le_bytes());
        let hex = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        assert_eq!(
            decode_userassist_value(&hex, WIN7),
            Some(DecodedUserAssist {
                user_assist_id: None,
                run_count: Some(14),
                focus_count: Some(21),
                focused_time: Some("0:07:00.500000".into()),
                last_updated_filetime: Some(132_102_699_110_000_000),
            })
        );
    }

    #[test]
    fn decodes_xp_count_with_five_run_bias_and_id() {
        let mut bytes = [0; 0x10];
        bytes[0..4].copy_from_slice(&7u32.to_le_bytes());
        bytes[4..8].copy_from_slice(&12u32.to_le_bytes());
        bytes[8..16].copy_from_slice(&132_102_699_110_000_000u64.to_le_bytes());
        let hex = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let decoded = decode_userassist_value(&hex, XP).unwrap();
        assert_eq!(decoded.user_assist_id, Some(7));
        assert_eq!(decoded.run_count, Some(7));
        assert_eq!(decoded.focus_count, None);
        assert_eq!(decoded.focused_time.as_deref(), Some("N/A"));
    }

    #[test]
    fn decodes_names_and_expands_known_folder_guids() {
        let encoded = rot13("Uryyb, Jbeyq!");
        assert_eq!(rot13(&encoded), "Uryyb, Jbeyq!");
        assert_eq!(
            expand_folder_guid("{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\calc.exe"),
            "%windir%\\system32\\calc.exe"
        );
    }

    #[test]
    fn rejects_unsupported_userassist_value_sizes() {
        assert_eq!(decode_userassist_value("00000000", WIN7), None);
        assert_eq!(decode_userassist_value("00000000", XP), None);
    }
}
