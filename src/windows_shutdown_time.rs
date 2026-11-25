use anyhow::Result;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::windows_processes::{WindowsProcessResult, scan_windows_processes};
use crate::windows_registry::{
    WindowsRegistryKey, WindowsRegistryValue, extract_windows_registry_from_hives,
};
use crate::windows_registry_hives::{WindowsRegistryHiveResult, extract_windows_registry_hives};
use crate::windows_threads::format_filetime;

const WIN7: &str = "Windows 6.1.7601 x64";
const XP: &str = "Windows XP SP3 x86";
const PDB_AMD64: &str = "PDB-derived AMD64 EPROCESS";

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct WindowsShutdownTime {
    pub hive_name: Option<String>,
    pub hive_file_offset: u64,
    pub hive_virtual_address: Option<u64>,
    pub registry_key_path: String,
    pub registry_key_cell_index: u32,
    pub registry_key_last_write_filetime: u64,
    pub registry_key_last_write: String,
    pub active_control_set: String,
    pub control_set_source: &'static str,
    pub value_name: String,
    pub value_type: u32,
    pub raw_data_hex: String,
    pub shutdown_time_filetime: Option<u64>,
    pub shutdown_time: Option<String>,
    pub status: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsShutdownTimeResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub page_frame_source: &'static str,
    pub active_control_set: Option<String>,
    pub control_set_source: Option<&'static str>,
    pub registry_scan_status: &'static str,
    pub shutdown: Option<WindowsShutdownTime>,
    pub hives_considered: usize,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

pub fn scan_windows_shutdown_time(image: &MemoryImage) -> Result<WindowsShutdownTimeResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    let hives = extract_windows_registry_hives(image, &processes, 100_000)?;
    extract_windows_shutdown_time_from_hives(image, &processes, &hives)
}

pub fn extract_windows_shutdown_time_from_hives(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    hives: &WindowsRegistryHiveResult,
) -> Result<WindowsShutdownTimeResult> {
    let Some(layout) = processes.selected_layout else {
        return Ok(blocked_result(image, None, hives.hives.len()));
    };
    let supported_win11 = layout == PDB_AMD64
        && image
            .windows_crash_dump_info()
            .is_some_and(|dump| dump.minor_version == 26100);
    if layout != WIN7 && layout != XP && !supported_win11 {
        return Ok(blocked_result(image, Some(layout), hives.hives.len()));
    }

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
    let (active_control_set, control_set_source) = current.map_or_else(
        || ("ControlSet001".to_string(), "fallback"),
        |value| (format!("ControlSet{value:03}"), "SYSTEM\\Select\\Current"),
    );
    let target_path = format!("{active_control_set}\\Control\\Windows");
    let registry = extract_windows_registry_from_hives(
        image,
        processes,
        hives,
        Some("SYSTEM"),
        Some(&target_path),
        10,
        0,
    )?;
    let key = registry
        .keys
        .iter()
        .find(|key| key.path.eq_ignore_ascii_case(&target_path));
    let value = key.and_then(|key| {
        key.values
            .iter()
            .find(|value| value.name.eq_ignore_ascii_case("ShutdownTime"))
    });

    let mut shutdown = None;
    let target_status = if let (Some(key), Some(value)) = (key, value) {
        let row = decode_shutdown_time(key, value, &active_control_set, control_set_source);
        let status = row.status;
        shutdown = Some(row);
        status
    } else if let Some(key) = key {
        if key.values_status == "complete" {
            "not_found"
        } else {
            "incomplete"
        }
    } else if registry.status == "complete" && registry.hives_considered > 0 {
        "not_found"
    } else {
        "incomplete"
    };
    let status = match target_status {
        "decoded" => "found",
        "partial" => "incomplete",
        other => other,
    };
    let mut completed_checks = vec![
        "supported Windows build context was selected".to_string(),
        format!("selected {active_control_set} from {control_set_source}"),
        format!("queried SYSTEM\\{target_path} for the ShutdownTime value"),
    ];
    if let Some(result) = &shutdown {
        completed_checks.push(format!(
            "decoded the {}-byte ShutdownTime value as a Windows FILETIME",
            result.raw_data_hex.len() / 2
        ));
    }
    Ok(WindowsShutdownTimeResult {
        extractor: "windows_shutdown_time",
        status,
        selected_layout: Some(layout),
        page_frame_source: image.page_frame_source(),
        active_control_set: Some(active_control_set),
        control_set_source: Some(control_set_source),
        registry_scan_status: registry.status,
        shutdown,
        hives_considered: registry.hives_considered,
        completed_checks,
        limitations: vec![
            "ShutdownTime decoding supports Windows 7 SP1 x64, XP SP3 x86, and the validated Windows 11 build 26100 registry layout.",
            "The registry timestamp describes the stored last-shutdown value; it does not establish acquisition time or prove a clean shutdown.",
            "If SYSTEM\\Select\\Current is unavailable, ControlSet001 is queried as a disclosed fallback.",
            "The broader registry hive scan status is reported separately from target-key coverage.",
        ],
    })
}

fn decode_shutdown_time(
    key: &WindowsRegistryKey,
    value: &WindowsRegistryValue,
    active_control_set: &str,
    control_set_source: &'static str,
) -> WindowsShutdownTime {
    let raw = value
        .data_hex
        .as_deref()
        .filter(|_| value.data_status == "read")
        .and_then(decode_hex);
    let filetime = raw
        .as_deref()
        .filter(|bytes| bytes.len() == 8)
        .map(|bytes| u64::from_le_bytes(bytes.try_into().expect("eight-byte slice")));
    let timestamp = filetime
        .map(format_filetime)
        .filter(|text| !text.is_empty());
    let status = if timestamp.is_some() {
        "decoded"
    } else {
        "partial"
    };
    WindowsShutdownTime {
        hive_name: key.hive_name.clone(),
        hive_file_offset: key.hive_file_offset,
        hive_virtual_address: key.hive_virtual_address,
        registry_key_path: key.path.clone(),
        registry_key_cell_index: key.cell_index,
        registry_key_last_write_filetime: key.last_write_filetime,
        registry_key_last_write: format_filetime(key.last_write_filetime),
        active_control_set: active_control_set.to_string(),
        control_set_source,
        value_name: value.name.clone(),
        value_type: value.value_type,
        raw_data_hex: raw.as_deref().map(bytes_hex).unwrap_or_default(),
        shutdown_time_filetime: filetime,
        shutdown_time: timestamp,
        status,
    }
}

fn registry_dword(value: &WindowsRegistryValue) -> Option<u32> {
    if value.value_type != 4 || value.data_length != 4 || value.data_status != "read" {
        return None;
    }
    let bytes = decode_hex(value.data_hex.as_deref()?)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    (0..hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).ok())
        .collect()
}

fn bytes_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

fn blocked_result(
    image: &MemoryImage,
    selected_layout: Option<&'static str>,
    hives_considered: usize,
) -> WindowsShutdownTimeResult {
    WindowsShutdownTimeResult {
        extractor: "windows_shutdown_time",
        status: "blocked",
        selected_layout,
        page_frame_source: image.page_frame_source(),
        active_control_set: None,
        control_set_source: None,
        registry_scan_status: "blocked",
        shutdown: None,
        hives_considered,
        completed_checks: vec!["Windows build context was checked".to_string()],
        limitations: vec![
            "ShutdownTime decoding supports Windows 7 SP1 x64, XP SP3 x86, and the validated Windows 11 build 26100 registry layout.",
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_filetime_and_preserves_registry_bytes() {
        let (key, value) = test_key_and_value("00d9edf69b56d501");
        let decoded = decode_shutdown_time(&key, &value, "ControlSet001", "fallback");
        assert_eq!(decoded.status, "decoded");
        assert_eq!(
            decoded.shutdown_time_filetime,
            Some(132_106_991_940_000_000)
        );
        assert_eq!(
            decoded.shutdown_time.as_deref(),
            Some("2019-08-19 14:39:54 UTC+0000")
        );
        assert_eq!(decoded.raw_data_hex, "00d9edf69b56d501");
    }

    #[test]
    fn malformed_or_unavailable_shutdown_values_are_partial() {
        let (key, mut value) = test_key_and_value("0102");
        assert_eq!(
            decode_shutdown_time(&key, &value, "ControlSet001", "fallback").status,
            "partial"
        );
        value.data_status = "unavailable";
        assert_eq!(
            decode_shutdown_time(&key, &value, "ControlSet001", "fallback").status,
            "partial"
        );
    }

    fn test_key_and_value(hex: &str) -> (WindowsRegistryKey, WindowsRegistryValue) {
        (
            WindowsRegistryKey {
                hive_name: Some("SYSTEM".to_string()),
                hive_file_offset: 0x1000,
                hive_virtual_address: Some(0xfffff80000001000),
                address_space_pid: None,
                path: "ControlSet001\\Control\\Windows".to_string(),
                class_name: None,
                cell_index: 0x1234,
                last_write_filetime: 128_920_203_410_452_360,
                subkeys: Vec::new(),
                subkeys_status: "complete",
                unreadable_subkey_cells: Vec::new(),
                values: Vec::new(),
                values_status: "complete",
                diagnostics: Vec::new(),
            },
            WindowsRegistryValue {
                name: "ShutdownTime".to_string(),
                value_type: 3,
                type_name: "REG_BINARY",
                data_length: hex.len() / 2,
                data_status: "read",
                data_diagnostic: None,
                data_hex: Some(hex.to_string()),
                data_display: None,
            },
        )
    }
}
