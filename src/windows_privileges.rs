use anyhow::{Context, Result};
use serde::Serialize;
use std::path::Path;

use crate::image::MemoryImage;
use crate::windows_processes::{WindowsProcessResult, scan_windows_processes};
use crate::windows_symbols::read_windows_pdb_type_layouts;
use crate::windows_x86_paging::{
    WindowsX86PagingMode, detect_xp_paging_mode, read_xp_range, translate_xp_address,
};
use crate::x86_paging::{read_virtual_range_windows_x86_64, translate_windows_x86_64};

const WIN7_X64: &str = "Windows 6.1.7601 x64";
const XP_SP3_X86: &str = "Windows XP SP3 x86";

const PRIVILEGES: &[(u8, &str, &str)] = &[
    (2, "SeCreateTokenPrivilege", "Create a token object"),
    (
        3,
        "SeAssignPrimaryTokenPrivilege",
        "Replace a process-level token",
    ),
    (4, "SeLockMemoryPrivilege", "Lock pages in memory"),
    (5, "SeIncreaseQuotaPrivilege", "Increase quotas"),
    (
        6,
        "SeMachineAccountPrivilege",
        "Add workstations to the domain",
    ),
    (7, "SeTcbPrivilege", "Act as part of the operating system"),
    (8, "SeSecurityPrivilege", "Manage auditing and security log"),
    (
        9,
        "SeTakeOwnershipPrivilege",
        "Take ownership of files/objects",
    ),
    (
        10,
        "SeLoadDriverPrivilege",
        "Load and unload device drivers",
    ),
    (11, "SeSystemProfilePrivilege", "Profile system performance"),
    (12, "SeSystemtimePrivilege", "Change the system time"),
    (
        13,
        "SeProfileSingleProcessPrivilege",
        "Profile a single process",
    ),
    (
        14,
        "SeIncreaseBasePriorityPrivilege",
        "Increase scheduling priority",
    ),
    (15, "SeCreatePagefilePrivilege", "Create a pagefile"),
    (
        16,
        "SeCreatePermanentPrivilege",
        "Create permanent shared objects",
    ),
    (17, "SeBackupPrivilege", "Backup files and directories"),
    (18, "SeRestorePrivilege", "Restore files and directories"),
    (19, "SeShutdownPrivilege", "Shut down the system"),
    (20, "SeDebugPrivilege", "Debug programs"),
    (21, "SeAuditPrivilege", "Generate security audits"),
    (
        22,
        "SeSystemEnvironmentPrivilege",
        "Edit firmware environment values",
    ),
    (
        23,
        "SeChangeNotifyPrivilege",
        "Receive notifications of changes to files or directories",
    ),
    (
        24,
        "SeRemoteShutdownPrivilege",
        "Force shutdown from a remote system",
    ),
    (
        25,
        "SeUndockPrivilege",
        "Remove computer from docking station",
    ),
    (26, "SeSyncAgentPrivilege", "Synch directory service data"),
    (
        27,
        "SeEnableDelegationPrivilege",
        "Enable user accounts to be trusted for delegation",
    ),
    (
        28,
        "SeManageVolumePrivilege",
        "Manage the files on a volume",
    ),
    (
        29,
        "SeImpersonatePrivilege",
        "Impersonate a client after authentication",
    ),
    (30, "SeCreateGlobalPrivilege", "Create global objects"),
    (
        31,
        "SeTrustedCredManAccessPrivilege",
        "Access Credential Manager as a trusted caller",
    ),
    (
        32,
        "SeRelabelPrivilege",
        "Modify the mandatory integrity level of an object",
    ),
    (
        33,
        "SeIncreaseWorkingSetPrivilege",
        "Allocate more memory for user applications",
    ),
    (
        34,
        "SeTimeZonePrivilege",
        "Adjust the time zone of the computer's internal clock",
    ),
    (
        35,
        "SeCreateSymbolicLinkPrivilege",
        "Required to create a symbolic link",
    ),
    (
        36,
        "SeDelegateSessionUserImpersonatePrivilege",
        "Obtain an impersonation token for another user in the same session.",
    ),
];

#[derive(Clone, Debug, Serialize)]
pub struct WindowsPrivilege {
    pub value: u8,
    pub name: &'static str,
    pub description: &'static str,
    pub present: bool,
    pub enabled: bool,
    pub enabled_by_default: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsPrivilegeProcess {
    pub pid: u64,
    pub image_name: String,
    pub process_kernel_address: Option<u64>,
    pub active_list_member: Option<bool>,
    pub token_kernel_address: Option<u64>,
    pub privilege_source_file_offset: Option<u64>,
    pub status: &'static str,
    pub diagnostic: Option<String>,
    pub privileges: Vec<WindowsPrivilege>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsPrivilegesResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub symbol_source: Option<String>,
    pub processes: Vec<WindowsPrivilegeProcess>,
    pub process_count: usize,
    pub complete_process_count: usize,
    pub privilege_row_count: usize,
    pub present_privilege_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Copy, Debug)]
struct TokenLayout {
    eprocess_size: u64,
    eprocess_token: u64,
    token_size: u64,
    token_privileges: u64,
    privilege_size: u64,
    storage: PrivilegeStorage,
    pointer_width: usize,
    fast_ref_count_mask: u64,
}

#[derive(Clone, Copy, Debug)]
enum PrivilegeStorage {
    Bitmasks {
        present: u64,
        enabled: u64,
        enabled_by_default: u64,
    },
    XpArray {
        count: u64,
        entries: u64,
    },
}

pub fn scan_windows_privileges(
    image: &MemoryImage,
    pid: Option<u64>,
    max_results: usize,
) -> Result<WindowsPrivilegesResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    extract_windows_privileges(image, &processes, pid, max_results)
}

pub fn extract_windows_privileges(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    pid: Option<u64>,
    max_results: usize,
) -> Result<WindowsPrivilegesResult> {
    let max_results = max_results.clamp(1, 100_000);
    let mut result = base_result(processes, max_results);
    let selected_layout = processes.selected_layout.unwrap_or_default();
    let paging_mode = if selected_layout == XP_SP3_X86 {
        let Some(system_dtb) = processes
            .processes
            .iter()
            .find(|process| process.pid == 4)
            .map(|process| process.directory_table_base)
            .filter(|dtb| *dtb != 0)
        else {
            result.status = "blocked";
            result
                .limitations
                .push("XP privilege reads require the System process paging root.");
            return Ok(result);
        };
        match detect_xp_paging_mode(image, system_dtb) {
            Ok(mode) => Some(mode),
            Err(_) => {
                result.status = "blocked";
                result.limitations.push(
                    "XP PAE or non-PAE mode could not be uniquely validated from the KPCR self pointer.",
                );
                return Ok(result);
            }
        }
    } else {
        None
    };
    let layout = if selected_layout == WIN7_X64 {
        Some(win7_x64_token_layout())
    } else if selected_layout == XP_SP3_X86 {
        Some(xp_sp3_x86_token_layout())
    } else if selected_layout == "PDB-derived AMD64 EPROCESS" {
        let Some(pdb_path) = processes.symbol_source.as_deref() else {
            result.status = "blocked";
            result.limitations.push(
                "PDB-derived AMD64 privilege reads require the verified kernel PDB used to describe EPROCESS and token fields.",
            );
            return Ok(result);
        };
        read_token_layout(Path::new(pdb_path))?
    } else {
        None
    };
    let Some(layout) = layout else {
        result.status = "blocked";
        result.limitations.push(
            "Privilege decoding supports Windows 7 SP1 x64, XP SP3 x86, or AMD64 layouts described by a matching PDB.",
        );
        return Ok(result);
    };

    let selected = processes
        .processes
        .iter()
        .filter(|process| pid.is_none_or(|wanted| process.pid == wanted));
    let mut total_privileges = 0usize;
    let mut emitted_privilege_rows = 0usize;
    let mut truncated = false;
    let mut output = Vec::new();
    for process in selected {
        if emitted_privilege_rows >= max_results {
            truncated = true;
            break;
        }
        let mut row = WindowsPrivilegeProcess {
            pid: process.pid,
            image_name: process.image_name.clone(),
            process_kernel_address: process.kernel_virtual_address,
            active_list_member: process.active_list_member,
            token_kernel_address: None,
            privilege_source_file_offset: None,
            status: "unavailable",
            diagnostic: None,
            privileges: Vec::new(),
        };
        let Some(process_address) = process.kernel_virtual_address else {
            row.diagnostic =
                Some("PDB-derived EPROCESS kernel virtual address is unavailable.".into());
            output.push(row);
            continue;
        };
        if process_address.checked_add(layout.eprocess_size).is_none()
            || layout.eprocess_token + layout.pointer_width as u64 > layout.eprocess_size
        {
            row.diagnostic = Some(
                "The process address or token field falls outside the PDB-derived EPROCESS layout."
                    .into(),
            );
            output.push(row);
            continue;
        }
        let Some(token_field_address) = process_address.checked_add(layout.eprocess_token) else {
            row.diagnostic = Some("The EPROCESS token field address overflowed.".into());
            output.push(row);
            continue;
        };
        let token_bytes = match read_process_range(
            image,
            process.directory_table_base,
            token_field_address,
            layout.pointer_width,
            paging_mode,
        ) {
            Ok(bytes) if bytes.len() == layout.pointer_width => bytes,
            Ok(_) => {
                row.diagnostic =
                    Some("The EPROCESS token field was only partially readable.".into());
                output.push(row);
                continue;
            }
            Err(error) => {
                row.diagnostic = Some(format!(
                    "Cannot read the EPROCESS token fast reference: {error:#}"
                ));
                output.push(row);
                continue;
            }
        };
        let fast_ref =
            read_pointer(&token_bytes, layout.pointer_width).expect("checked token width");
        let token_address = fast_ref & !layout.fast_ref_count_mask;
        let minimum_kernel_address = if layout.pointer_width == 8 {
            0xffff_8000_0000_0000
        } else {
            0x8000_0000
        };
        let alignment_mask = if layout.pointer_width == 8 { 0xf } else { 0x7 };
        if token_address < minimum_kernel_address || token_address & alignment_mask != 0 {
            row.diagnostic = Some("The EPROCESS token fast reference does not contain an aligned kernel token address.".into());
            output.push(row);
            continue;
        }
        row.token_kernel_address = Some(token_address);
        if token_address.checked_add(layout.token_size).is_none()
            || layout.token_privileges + layout.privilege_size > layout.token_size
        {
            row.diagnostic =
                Some("The token privilege fields fall outside the selected _TOKEN layout.".into());
            output.push(row);
            continue;
        }
        let Some(privileges_address) = token_address.checked_add(layout.token_privileges) else {
            row.diagnostic = Some("The token privilege structure address overflowed.".into());
            output.push(row);
            continue;
        };
        let (masks, privilege_data_address) = match read_privilege_masks(
            image,
            process.directory_table_base,
            token_address,
            privileges_address,
            &layout,
            paging_mode,
        ) {
            Ok(masks) => masks,
            Err(error) => {
                row.diagnostic = Some(format!("Cannot read token privileges: {error:#}"));
                output.push(row);
                continue;
            }
        };
        let (present, enabled, enabled_by_default) = masks;
        let physical = translate_process_address(
            image,
            process.directory_table_base,
            privilege_data_address,
            layout.pointer_width,
            paging_mode,
        )
        .ok()
        .flatten();
        row.privilege_source_file_offset =
            physical.and_then(|address| image.physical_to_file_offset(address));
        row.status = "read";
        for &(value, name, description) in PRIVILEGES {
            if emitted_privilege_rows >= max_results {
                truncated = true;
                row.status = "partial";
                row.diagnostic = Some("Privilege rows reached the configured result limit.".into());
                break;
            }
            let mask = 1u64 << value;
            if present & mask != 0 {
                total_privileges = total_privileges.saturating_add(1);
            }
            row.privileges.push(WindowsPrivilege {
                value,
                name,
                description,
                present: present & mask != 0,
                enabled: enabled & mask != 0,
                enabled_by_default: enabled_by_default & mask != 0,
            });
            emitted_privilege_rows = emitted_privilege_rows.saturating_add(1);
        }
        output.push(row);
        if truncated {
            break;
        }
    }
    let complete_process_count = output
        .iter()
        .filter(|process| process.status == "read")
        .count();
    let partial = complete_process_count != output.len()
        || processes.status != "found"
        || processes.active_list_status != "complete";
    result.process_count = output.len();
    result.complete_process_count = complete_process_count;
    result.privilege_row_count = emitted_privilege_rows;
    result.present_privilege_count = total_privileges;
    result.processes = output;
    result.truncated = truncated;
    result.status = if result.processes.is_empty() {
        if pid.is_some()
            && processes.status == "found"
            && processes.active_list_status == "complete"
        {
            "not_found"
        } else {
            "incomplete"
        }
    } else if partial || truncated {
        "incomplete"
    } else {
        "found"
    };
    result.completed_checks.extend([
        "Process EPROCESS candidates and active-list status recovered by the Windows process scanner.".into(),
        "Token fast-reference count bits and privilege fields were decoded from a fixed supported profile or matching PDB.".into(),
    ]);
    if let Some(mode) = paging_mode {
        result.completed_checks.push(format!(
            "XP page-table mode was uniquely validated as {} from the KPCR self pointer.",
            if mode == WindowsX86PagingMode::Pae {
                "PAE"
            } else {
                "non-PAE"
            }
        ));
    }
    Ok(result)
}

fn win7_x64_token_layout() -> TokenLayout {
    TokenLayout {
        eprocess_size: 0x210,
        eprocess_token: 0x208,
        token_size: 0x310,
        token_privileges: 0x40,
        privilege_size: 0x18,
        storage: PrivilegeStorage::Bitmasks {
            present: 0,
            enabled: 8,
            enabled_by_default: 0x10,
        },
        pointer_width: 8,
        fast_ref_count_mask: 0xf,
    }
}

fn xp_sp3_x86_token_layout() -> TokenLayout {
    TokenLayout {
        eprocess_size: 0xcc,
        eprocess_token: 0xc8,
        token_size: 0xa8,
        token_privileges: 0x74,
        privilege_size: 0,
        storage: PrivilegeStorage::XpArray {
            count: 0x54,
            entries: 0x74,
        },
        pointer_width: 4,
        fast_ref_count_mask: 0x7,
    }
}

fn read_privilege_masks(
    image: &MemoryImage,
    dtb: u64,
    token_address: u64,
    privileges_address: u64,
    layout: &TokenLayout,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<((u64, u64, u64), u64)> {
    match layout.storage {
        PrivilegeStorage::Bitmasks {
            present,
            enabled,
            enabled_by_default,
        } => {
            let size = usize::try_from(layout.privilege_size)
                .context("token privilege structure size does not fit this host")?;
            let bytes = read_process_range(image, dtb, privileges_address, size, paging_mode)?;
            anyhow::ensure!(
                bytes.len() == size,
                "token privilege structure was partially readable"
            );
            Ok((
                (
                    read_u64(&bytes, present as usize)
                        .context("Present mask falls outside the privilege structure")?,
                    read_u64(&bytes, enabled as usize)
                        .context("Enabled mask falls outside the privilege structure")?,
                    read_u64(&bytes, enabled_by_default as usize)
                        .context("EnabledByDefault mask falls outside the privilege structure")?,
                ),
                privileges_address,
            ))
        }
        PrivilegeStorage::XpArray { count, entries } => {
            let count_address = token_address
                .checked_add(count)
                .context("token privilege count address overflowed")?;
            let count_bytes = read_process_range(image, dtb, count_address, 4, paging_mode)?;
            anyhow::ensure!(
                count_bytes.len() == 4,
                "XP token privilege count was partially readable"
            );
            let entry_count = u32::from_le_bytes(count_bytes.try_into().expect("checked width"));
            anyhow::ensure!(
                entry_count <= 4096,
                "XP token privilege count exceeds the safety bound"
            );
            let entries_address = token_address
                .checked_add(entries)
                .context("token privilege array pointer address overflowed")?;
            let pointer_bytes = read_process_range(image, dtb, entries_address, 4, paging_mode)?;
            anyhow::ensure!(
                pointer_bytes.len() == 4,
                "XP token privilege array pointer was partially readable"
            );
            let array_address = u64::from(u32::from_le_bytes(
                pointer_bytes.try_into().expect("checked width"),
            ));
            if entry_count == 0 {
                return Ok(((0, 0, 0), entries_address));
            }
            anyhow::ensure!(
                array_address >= 0x8000_0000 && array_address & 3 == 0,
                "XP token privilege array pointer is not a valid kernel address"
            );
            let array_size = usize::try_from(entry_count)
                .context("XP token privilege count does not fit this host")?
                .checked_mul(12)
                .context("XP token privilege array size overflowed")?;
            let bytes = read_process_range(image, dtb, array_address, array_size, paging_mode)?;
            anyhow::ensure!(
                bytes.len() == array_size,
                "XP token privilege array was partially readable"
            );
            let mut present = 0u64;
            let mut enabled = 0u64;
            let mut enabled_by_default = 0u64;
            for entry in bytes.chunks_exact(12) {
                let low = u32::from_le_bytes(entry[0..4].try_into().expect("fixed entry width"));
                let high = i32::from_le_bytes(entry[4..8].try_into().expect("fixed entry width"));
                if high != 0 || !(2..=36).contains(&low) {
                    continue;
                }
                let mask = 1u64 << low;
                let attributes =
                    u32::from_le_bytes(entry[8..12].try_into().expect("fixed entry width"));
                if attributes & 0x4 == 0 {
                    present |= mask;
                }
                if attributes & 0x2 != 0 {
                    enabled |= mask;
                }
                if attributes & 0x1 != 0 {
                    enabled_by_default |= mask;
                }
            }
            Ok(((present, enabled, enabled_by_default), array_address))
        }
    }
}

fn read_process_range(
    image: &MemoryImage,
    dtb: u64,
    address: u64,
    length: usize,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<Vec<u8>> {
    match paging_mode {
        Some(mode) => read_xp_range(image, dtb, mode, address, length),
        None => read_virtual_range_windows_x86_64(image, dtb, address, length),
    }
}

fn translate_process_address(
    image: &MemoryImage,
    dtb: u64,
    address: u64,
    pointer_width: usize,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<Option<u64>> {
    if pointer_width == 4 {
        translate_xp_address(
            image,
            dtb,
            paging_mode.context("XP paging mode was not validated")?,
            address,
        )
    } else {
        translate_windows_x86_64(image, dtb, address)
    }
}

fn read_pointer(bytes: &[u8], pointer_width: usize) -> Option<u64> {
    match pointer_width {
        4 => Some(u64::from(u32::from_le_bytes(
            bytes.get(..4)?.try_into().ok()?,
        ))),
        8 => Some(u64::from_le_bytes(bytes.get(..8)?.try_into().ok()?)),
        _ => None,
    }
}

fn base_result(processes: &WindowsProcessResult, max_results: usize) -> WindowsPrivilegesResult {
    WindowsPrivilegesResult {
        extractor: "windows_privileges",
        status: "incomplete",
        selected_layout: processes.selected_layout,
        symbol_source: processes.symbol_source.clone(),
        processes: Vec::new(),
        process_count: 0,
        complete_process_count: 0,
        privilege_row_count: 0,
        present_privilege_count: 0,
        result_limit: max_results,
        truncated: false,
        completed_checks: processes
            .completed_checks
            .iter()
            .map(|check| (*check).to_string())
            .collect(),
        limitations: vec![
            "Privilege records describe the process primary token captured in memory; they do not establish that every privilege is usable by a particular thread or operation.",
            "Only privileges with known Windows LUID names (values 2 through 36) are emitted.",
            "Fixed layouts cover Windows 7 SP1 x64 and XP SP3 x86; other AMD64 layouts require a verified matching PDB.",
            "Candidates outside an incomplete active-process list may be stale; their active status is preserved per process.",
        ],
    }
}

fn read_token_layout(path: &Path) -> Result<Option<TokenLayout>> {
    let types = read_windows_pdb_type_layouts(
        path,
        &[
            "_EPROCESS",
            "_EX_FAST_REF",
            "_TOKEN",
            "_SEP_TOKEN_PRIVILEGES",
        ],
    )?;
    let Some(eprocess) = types.get("_EPROCESS") else {
        return Ok(None);
    };
    let Some(fast_ref) = types.get("_EX_FAST_REF") else {
        return Ok(None);
    };
    let Some(token) = types.get("_TOKEN") else {
        return Ok(None);
    };
    let Some(privileges) = types.get("_SEP_TOKEN_PRIVILEGES") else {
        return Ok(None);
    };
    let Some(&eprocess_token) = eprocess.members.get("Token") else {
        return Ok(None);
    };
    let Some(&token_privileges) = token.members.get("Privileges") else {
        return Ok(None);
    };
    let Some(&(fast_ref_offset, fast_ref_position, fast_ref_width)) =
        fast_ref.bitfields.get("RefCnt")
    else {
        return Ok(None);
    };
    let Some(&present) = privileges.members.get("Present") else {
        return Ok(None);
    };
    let Some(&enabled) = privileges.members.get("Enabled") else {
        return Ok(None);
    };
    let Some(&enabled_by_default) = privileges.members.get("EnabledByDefault") else {
        return Ok(None);
    };
    if fast_ref_offset != 0
        || fast_ref_position != 0
        || !(1..=8).contains(&fast_ref_width)
        || fast_ref.size < 8
        || eprocess_token.saturating_add(8) > eprocess.size
        || token_privileges.saturating_add(privileges.size) > token.size
        || privileges.size > 0x100
        || [present, enabled, enabled_by_default]
            .into_iter()
            .any(|offset| offset.saturating_add(8) > privileges.size)
    {
        return Ok(None);
    }
    Ok(Some(TokenLayout {
        eprocess_size: eprocess.size,
        eprocess_token,
        token_size: token.size,
        token_privileges,
        privilege_size: privileges.size,
        storage: PrivilegeStorage::Bitmasks {
            present,
            enabled,
            enabled_by_default,
        },
        pointer_width: 8,
        fast_ref_count_mask: (1u64 << fast_ref_width) - 1,
    }))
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
    fn privilege_table_covers_luids_two_through_thirty_six_in_order() {
        assert_eq!(PRIVILEGES.len(), 35);
        for (index, (value, name, description)) in PRIVILEGES.iter().enumerate() {
            assert_eq!(*value as usize, index + 2);
            assert!(name.starts_with("Se"));
            assert!(!description.is_empty());
        }
    }

    #[test]
    fn reads_privilege_masks_with_bounds_checks() {
        let mut bytes = vec![0; 24];
        bytes[0..8].copy_from_slice(&((1u64 << 20) | (1u64 << 29)).to_le_bytes());
        bytes[8..16].copy_from_slice(&(1u64 << 20).to_le_bytes());
        bytes[16..24].copy_from_slice(&(1u64 << 29).to_le_bytes());
        assert_eq!(read_u64(&bytes, 0), Some((1 << 20) | (1 << 29)));
        assert_eq!(read_u64(&bytes, 8), Some(1 << 20));
        assert_eq!(read_u64(&bytes, 16), Some(1 << 29));
        assert_eq!(read_u64(&bytes, 17), None);
    }

    #[test]
    fn fast_reference_mask_strips_only_reference_count_bits() {
        let mask = (1u64 << 4) - 1;
        let reference = 0xffff_f800_1234_5670 | 0xb;
        assert_eq!(reference & !mask, 0xffff_f800_1234_5670);
    }
}
