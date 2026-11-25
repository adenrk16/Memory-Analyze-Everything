use anyhow::Result;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::windows_processes::{WindowsProcessResult, scan_windows_processes};
use crate::windows_registry::{WindowsRegistryKey, extract_windows_registry_from_hives};
use crate::windows_registry_hives::{WindowsRegistryHiveResult, extract_windows_registry_hives};

const WIN7: &str = "Windows 6.1.7601 x64";
const XP: &str = "Windows XP SP3 x86";
const POLICY_PATH: &str = "Policy\\PolAdtEv";
const VALUE_NAME: &str = "(Default)";
const VALUE_TYPE_REG_NONE: u32 = 0;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct WindowsAuditPolicySetting {
    pub name: String,
    pub code: u16,
    pub audit_mode: String,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct WindowsAuditPolicy {
    pub hive_name: Option<String>,
    pub hive_file_offset: u64,
    pub hive_virtual_address: Option<u64>,
    pub registry_key_path: String,
    pub registry_key_cell_index: u32,
    pub registry_key_last_write_filetime: u64,
    pub value_name: String,
    pub enabled: Option<bool>,
    pub settings: Vec<WindowsAuditPolicySetting>,
    pub raw_data_hex: String,
    pub trailing_data_hex: String,
    pub status: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsAuditPolicyResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub page_frame_source: &'static str,
    pub registry_scan_status: &'static str,
    pub policies: Vec<WindowsAuditPolicy>,
    pub hives_considered: usize,
    pub completed_checks: Vec<&'static str>,
    pub limitations: Vec<&'static str>,
}

pub fn scan_windows_auditpol(image: &MemoryImage) -> Result<WindowsAuditPolicyResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    let hives = extract_windows_registry_hives(image, &processes, 100_000)?;
    extract_windows_auditpol_from_hives(image, &processes, &hives)
}

pub fn extract_windows_auditpol_from_hives(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    hives: &WindowsRegistryHiveResult,
) -> Result<WindowsAuditPolicyResult> {
    let Some(layout) = processes.selected_layout else {
        return Ok(blocked_result(image, None, hives.hives.len()));
    };
    if layout != WIN7 && layout != XP {
        return Ok(blocked_result(image, Some(layout), hives.hives.len()));
    }
    let registry = extract_windows_registry_from_hives(
        image,
        processes,
        hives,
        Some("SECURITY"),
        Some(POLICY_PATH),
        10_000,
        0,
    )?;
    let mut policies = Vec::new();
    for key in &registry.keys {
        let Some(value) = key.values.iter().find(|value| {
            value.name.eq_ignore_ascii_case(VALUE_NAME) && value.value_type == VALUE_TYPE_REG_NONE
        }) else {
            continue;
        };
        let Some(raw_hex) = value
            .data_hex
            .as_deref()
            .filter(|_| value.data_status == "read")
        else {
            policies.push(unavailable_policy(key, value.data_status));
            continue;
        };
        let Ok(raw) = decode_hex(raw_hex) else {
            policies.push(unavailable_policy(key, "invalid_hex"));
            continue;
        };
        policies.push(decode_policy(key, layout, raw));
    }
    let target_incomplete = policies.iter().any(|policy| policy.status != "decoded");
    let status = if policies.is_empty() {
        if registry.status == "complete" && registry.hives_considered > 0 {
            "not_found"
        } else {
            "incomplete"
        }
    } else if target_incomplete {
        "incomplete"
    } else {
        "found"
    };
    Ok(WindowsAuditPolicyResult {
        extractor: "windows_auditpol",
        status,
        selected_layout: Some(layout),
        page_frame_source: image.page_frame_source(),
        registry_scan_status: registry.status,
        policies,
        hives_considered: registry.hives_considered,
        completed_checks: vec![
            "supported Windows build context was selected",
            "SECURITY\\Policy\\PolAdtEv was queried in discovered SECURITY hives",
            "the REG_NONE audit policy blob was decoded using the selected build layout",
        ],
        limitations: vec![
            "Audit policy binary layouts are implemented for Windows 7 SP1 x64 and XP SP3 x86 only.",
            "A decoded policy describes configured audit categories; it does not prove that corresponding events were generated or retained.",
            "The SECURITY hive is a point-in-time registry artifact and may reflect a prior or stale policy state.",
            "The broader registry hive scan status is returned separately; incomplete unrelated hive candidates do not invalidate a fully decoded target key.",
        ],
    })
}

fn decode_policy(key: &WindowsRegistryKey, layout: &str, raw: Vec<u8>) -> WindowsAuditPolicy {
    let (enabled, fields): (Option<bool>, &[&str]) = if layout == XP {
        (raw.first().map(|value| *value != 0), XP_FIELDS)
    } else {
        (None, WIN7_FIELDS)
    };
    let (start, stride) = if layout == XP { (4, 4) } else { (0x0c, 2) };
    let mut settings = Vec::with_capacity(fields.len());
    let mut complete = true;
    for (index, name) in fields.iter().enumerate() {
        let offset = start + index * stride;
        let Some(bytes) = raw.get(offset..offset + 2) else {
            complete = false;
            break;
        };
        let code = u16::from_le_bytes([bytes[0], bytes[1]]);
        let audit_mode = match code {
            0 => "Not Logged".to_string(),
            1 => "S".to_string(),
            2 => "F".to_string(),
            3 => "S/F".to_string(),
            other => {
                complete = false;
                format!("Unknown (0x{other:04x})")
            }
        };
        settings.push(WindowsAuditPolicySetting {
            name: (*name).to_string(),
            code,
            audit_mode,
        });
    }
    let expected_end = start + (fields.len() - 1) * stride + 2;
    let trailing_data_hex = raw.get(expected_end..).map_or_else(String::new, bytes_hex);
    let status = if complete && settings.len() == fields.len() {
        "decoded"
    } else {
        "partial"
    };
    WindowsAuditPolicy {
        hive_name: key.hive_name.clone(),
        hive_file_offset: key.hive_file_offset,
        hive_virtual_address: key.hive_virtual_address,
        registry_key_path: key.path.clone(),
        registry_key_cell_index: key.cell_index,
        registry_key_last_write_filetime: key.last_write_filetime,
        value_name: VALUE_NAME.to_string(),
        enabled,
        settings,
        raw_data_hex: bytes_hex(&raw),
        trailing_data_hex,
        status,
    }
}

fn unavailable_policy(key: &WindowsRegistryKey, reason: &'static str) -> WindowsAuditPolicy {
    WindowsAuditPolicy {
        hive_name: key.hive_name.clone(),
        hive_file_offset: key.hive_file_offset,
        hive_virtual_address: key.hive_virtual_address,
        registry_key_path: key.path.clone(),
        registry_key_cell_index: key.cell_index,
        registry_key_last_write_filetime: key.last_write_filetime,
        value_name: VALUE_NAME.to_string(),
        enabled: None,
        settings: Vec::new(),
        raw_data_hex: String::new(),
        trailing_data_hex: String::new(),
        status: reason,
    }
}

fn blocked_result(
    image: &MemoryImage,
    selected_layout: Option<&'static str>,
    hives_considered: usize,
) -> WindowsAuditPolicyResult {
    WindowsAuditPolicyResult {
        extractor: "windows_auditpol",
        status: "blocked",
        selected_layout,
        page_frame_source: image.page_frame_source(),
        registry_scan_status: "blocked",
        policies: Vec::new(),
        hives_considered,
        completed_checks: vec!["Windows build context was checked"],
        limitations: vec![
            "Audit policy binary layouts are implemented for Windows 7 SP1 x64 and XP SP3 x86 only.",
        ],
    }
}

fn decode_hex(hex: &str) -> std::result::Result<Vec<u8>, ()> {
    if !hex.len().is_multiple_of(2) {
        return Err(());
    }
    (0..hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).map_err(|_| ()))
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

const XP_FIELDS: &[&str] = &[
    "System",
    "Logons",
    "Files",
    "UserRights",
    "Process",
    "PolicyChange",
    "AccountManagement",
    "DirectoryAccess",
    "AccountLogon",
];

const WIN7_FIELDS: &[&str] = &[
    "SecurityState",
    "SecuritySystem",
    "SystemIntegrity",
    "IPSecDriver",
    "SystemOther",
    "Logon",
    "Logoff",
    "AccountLockout",
    "IPSecMainMode",
    "SpecialLogon",
    "IPSecQuickMode",
    "IPSecExtended",
    "LogonOther",
    "NetworkPolicyServer",
    "FileSystem",
    "Registry",
    "KernelObject",
    "SAM",
    "ObjectOther",
    "Certification",
    "Application",
    "HandleManipulation",
    "FileShare",
    "PacketDrop",
    "PlatformConnection",
    "DetailedFileShare",
    "Sensitive",
    "NonSensitive",
    "PrivilegeOther",
    "ProcessCreation",
    "ProcessTermination",
    "DPAPI",
    "RPC",
    "AuditPolicyChange",
    "AuthenticationPolicyChange",
    "AuthorizationPolicyChange",
    "MPSSVCRule",
    "FilteringPlatformPolicyChange",
    "PolicyOther",
    "UserAccount",
    "ComputerAccount",
    "SecurityGroup",
    "DistributionGroup",
    "ApplicationGroup",
    "AccountOther",
    "DirectoryServiceAccess",
    "DirectoryServiceChange",
    "DirectoryServiceReplication",
    "DetailedDirServReplication",
    "CredentialValidation",
    "KerberosOperations",
    "AccountLogonOther",
    "KerberosAuthentication",
];

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key() -> WindowsRegistryKey {
        WindowsRegistryKey {
            hive_name: Some("SECURITY".to_string()),
            hive_file_offset: 0x1000,
            hive_virtual_address: Some(0xfffff80000001000),
            address_space_pid: None,
            path: POLICY_PATH.to_string(),
            class_name: None,
            cell_index: 0x1234,
            last_write_filetime: 0,
            subkeys: Vec::new(),
            subkeys_status: "complete",
            unreadable_subkey_cells: Vec::new(),
            values: Vec::new(),
            values_status: "complete",
            diagnostics: Vec::new(),
        }
    }

    #[test]
    fn xp_layout_decodes_enabled_state_and_audit_modes() {
        let mut raw = vec![0; 44];
        raw[0] = 1;
        raw[4..6].copy_from_slice(&1u16.to_le_bytes());
        raw[8..10].copy_from_slice(&2u16.to_le_bytes());
        raw[12..14].copy_from_slice(&3u16.to_le_bytes());
        raw[10] = 0xaa;
        let decoded = decode_policy(&test_key(), XP, raw);
        assert_eq!(decoded.enabled, Some(true));
        assert_eq!(decoded.status, "decoded");
        assert_eq!(decoded.settings.len(), 9);
        assert_eq!(decoded.settings[0].audit_mode, "S");
        assert_eq!(decoded.settings[1].audit_mode, "F");
        assert_eq!(decoded.settings[2].audit_mode, "S/F");
        assert_eq!(decoded.trailing_data_hex, "000000000000");
    }

    #[test]
    fn win7_layout_covers_the_full_audit_policy_table() {
        assert_eq!(WIN7_FIELDS.len(), 53);
        assert_eq!(0x0c + (WIN7_FIELDS.len() - 1) * 2, 0x74);
        let mut raw = vec![0; 138];
        raw[0x0c..0x0e].copy_from_slice(&1u16.to_le_bytes());
        raw[0x74..0x76].copy_from_slice(&3u16.to_le_bytes());
        let decoded = decode_policy(&test_key(), WIN7, raw);
        assert_eq!(decoded.status, "decoded");
        assert_eq!(decoded.settings.len(), 53);
        assert_eq!(decoded.settings[0].name, "SecurityState");
        assert_eq!(decoded.settings[0].audit_mode, "S");
        assert_eq!(decoded.settings[52].name, "KerberosAuthentication");
        assert_eq!(decoded.settings[52].audit_mode, "S/F");
        assert_eq!(decoded.trailing_data_hex.len(), (138 - 0x76) * 2);
    }

    #[test]
    fn unknown_audit_enum_is_not_treated_as_not_logged() {
        let mut raw = vec![0; 138];
        raw[0x0c..0x0e].copy_from_slice(&4u16.to_le_bytes());
        let decoded = decode_policy(&test_key(), WIN7, raw);
        assert_eq!(decoded.status, "partial");
        assert_eq!(decoded.settings[0].audit_mode, "Unknown (0x0004)");
    }
}
