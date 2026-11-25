use anyhow::Result;
use serde::Serialize;
use std::collections::HashSet;
use std::path::Path;

use crate::image::MemoryImage;
use crate::windows_driver_objects::extract_windows_driver_objects;
use crate::windows_files::read_unicode_descriptor;
use crate::windows_processes::{WindowsProcessResult, scan_windows_processes};
use crate::windows_symbols::read_windows_pdb_type_layouts;
use crate::x86_paging::{map_kernel_physical_pages_x86_64, read_virtual_range_windows_x86_64};

const PDB_AMD64: &str = "PDB-derived AMD64 EPROCESS";
const MAX_DEVICE_ROWS: usize = 250_000;
const MAX_DRIVER_DEVICES: usize = 4096;
const MAX_ATTACHED_DEVICES: usize = 64;
const MAX_STRUCTURE_SIZE: usize = 0x2000;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsDeviceTreeRow {
    pub depth: usize,
    pub row_type: &'static str,
    pub driver_object_address: Option<u64>,
    pub driver_pool_file_offset: u64,
    pub driver_name: Option<String>,
    pub device_object_address: Option<u64>,
    pub device_name: Option<String>,
    pub attached_device_driver_name: Option<String>,
    pub device_type: Option<u32>,
    pub device_type_name: Option<&'static str>,
    pub device_file_offset: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsDeviceTreeResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub page_frame_source: &'static str,
    pub driver_status: Option<&'static str>,
    pub drivers_scanned: usize,
    pub devices_scanned: usize,
    pub attached_devices_scanned: usize,
    pub rows: Vec<WindowsDeviceTreeRow>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Copy)]
struct Layout {
    driver_size: usize,
    driver_device_object: usize,
    driver_name: usize,
    device_size: usize,
    device_type_field: usize,
    device_type: usize,
    device_size_field: usize,
    device_driver: usize,
    device_next: usize,
    device_attached: usize,
    object_header_size: usize,
    object_header_body: usize,
    object_header_info_mask: usize,
    name_info_size: usize,
    name_info_name: usize,
    optional_sizes: [usize; 9],
    optional_available: [bool; 9],
}

pub fn scan_windows_device_tree(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsDeviceTreeResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    extract_windows_device_tree(image, &processes, max_results)
}

pub fn extract_windows_device_tree(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    max_results: usize,
) -> Result<WindowsDeviceTreeResult> {
    let max_results = max_results.clamp(1, MAX_DEVICE_ROWS);
    let Some(pdb_path) = processes.symbol_source.as_deref() else {
        return Ok(incomplete(
            image,
            processes.selected_layout,
            max_results,
            "device-tree extraction requires an identity-matched AMD64 kernel PDB",
        ));
    };
    if processes.selected_layout != Some(PDB_AMD64)
        || !image
            .windows_crash_dump_info()
            .is_some_and(|dump| matches!(dump.minor_version, 19041 | 26100))
    {
        return Ok(incomplete(
            image,
            processes.selected_layout,
            max_results,
            "the current PDB-derived device walk supports AMD64 Windows 10 build 19041 and Windows 11 build 26100",
        ));
    }
    let Some(system_dtb) = processes
        .processes
        .iter()
        .find(|process| process.pid == 4)
        .map(|process| process.directory_table_base)
        .filter(|dtb| *dtb != 0)
    else {
        return Ok(incomplete(
            image,
            Some(PDB_AMD64),
            max_results,
            "PID 4 System page tables are unavailable",
        ));
    };
    let requested = [
        "_DRIVER_OBJECT",
        "_DEVICE_OBJECT",
        "_UNICODE_STRING",
        "_OBJECT_HEADER",
        "_OBJECT_HEADER_CREATOR_INFO",
        "_OBJECT_HEADER_NAME_INFO",
        "_OBJECT_HEADER_HANDLE_INFO",
        "_OBJECT_HEADER_QUOTA_INFO",
        "_OBJECT_HEADER_PROCESS_INFO",
        "_OBJECT_HEADER_AUDIT_INFO",
        "_OBJECT_HEADER_EXTENDED_INFO",
        "_OBJECT_HEADER_HANDLE_REVOCATION_INFO",
        "_OBJECT_HEADER_PADDING_INFO",
    ];
    let types = read_windows_pdb_type_layouts(Path::new(pdb_path), &requested)?;
    let member = |ty: &str, field: &str| -> Option<usize> {
        types
            .get(ty)?
            .members
            .get(field)
            .copied()
            .and_then(|value| usize::try_from(value).ok())
    };
    let Some(driver) = types.get("_DRIVER_OBJECT") else {
        return Ok(incomplete(
            image,
            Some(PDB_AMD64),
            max_results,
            "the matching PDB does not describe _DRIVER_OBJECT",
        ));
    };
    let Some(device) = types.get("_DEVICE_OBJECT") else {
        return Ok(incomplete(
            image,
            Some(PDB_AMD64),
            max_results,
            "the matching PDB does not describe _DEVICE_OBJECT",
        ));
    };
    let Some(header) = types.get("_OBJECT_HEADER") else {
        return Ok(incomplete(
            image,
            Some(PDB_AMD64),
            max_results,
            "the matching PDB does not describe _OBJECT_HEADER",
        ));
    };
    let Some(name_info) = types.get("_OBJECT_HEADER_NAME_INFO") else {
        return Ok(incomplete(
            image,
            Some(PDB_AMD64),
            max_results,
            "the matching PDB does not describe _OBJECT_HEADER_NAME_INFO",
        ));
    };
    let optional_names = [
        "_OBJECT_HEADER_CREATOR_INFO",
        "_OBJECT_HEADER_NAME_INFO",
        "_OBJECT_HEADER_HANDLE_INFO",
        "_OBJECT_HEADER_QUOTA_INFO",
        "_OBJECT_HEADER_PROCESS_INFO",
        "_OBJECT_HEADER_AUDIT_INFO",
        "_OBJECT_HEADER_EXTENDED_INFO",
        "_OBJECT_HEADER_HANDLE_REVOCATION_INFO",
        "_OBJECT_HEADER_PADDING_INFO",
    ];
    let optional_sizes = optional_names.map(|name| {
        types
            .get(name)
            .and_then(|value| usize::try_from(value.size).ok())
            .unwrap_or(0)
    });
    let optional_available = optional_names.map(|name| types.contains_key(name));
    let (
        Some(driver_size),
        Some(driver_device_object),
        Some(driver_name),
        Some(device_size),
        Some(device_type_field),
        Some(device_type),
        Some(device_size_field),
        Some(device_driver),
        Some(device_next),
        Some(device_attached),
        Some(header_size),
        Some(header_body),
        Some(header_info_mask),
        Some(name_info_size),
        Some(name_info_name),
        Some(unicode_size),
    ) = (
        usize::try_from(driver.size).ok(),
        member("_DRIVER_OBJECT", "DeviceObject"),
        member("_DRIVER_OBJECT", "DriverName"),
        usize::try_from(device.size).ok(),
        member("_DEVICE_OBJECT", "Type"),
        member("_DEVICE_OBJECT", "DeviceType"),
        member("_DEVICE_OBJECT", "Size"),
        member("_DEVICE_OBJECT", "DriverObject"),
        member("_DEVICE_OBJECT", "NextDevice"),
        member("_DEVICE_OBJECT", "AttachedDevice"),
        usize::try_from(header.size).ok(),
        member("_OBJECT_HEADER", "Body"),
        member("_OBJECT_HEADER", "InfoMask"),
        usize::try_from(name_info.size).ok(),
        member("_OBJECT_HEADER_NAME_INFO", "Name"),
        types
            .get("_UNICODE_STRING")
            .and_then(|value| usize::try_from(value.size).ok()),
    )
    else {
        return Ok(incomplete(
            image,
            Some(PDB_AMD64),
            max_results,
            "required PDB device, driver, object-header, or Unicode fields are incomplete",
        ));
    };
    if driver_size == 0
        || driver_size > MAX_STRUCTURE_SIZE
        || driver_device_object
            .checked_add(8)
            .is_none_or(|end| end > driver_size)
        || driver_name
            .checked_add(16)
            .is_none_or(|end| end > driver_size)
        || device_size == 0
        || device_size > MAX_STRUCTURE_SIZE
        || device_type_field
            .checked_add(2)
            .is_none_or(|end| end > device_size)
        || device_type
            .checked_add(4)
            .is_none_or(|end| end > device_size)
        || device_size_field
            .checked_add(2)
            .is_none_or(|end| end > device_size)
        || device_driver
            .checked_add(8)
            .is_none_or(|end| end > device_size)
        || device_next
            .checked_add(8)
            .is_none_or(|end| end > device_size)
        || device_attached
            .checked_add(8)
            .is_none_or(|end| end > device_size)
        || header_size == 0
        || header_size > 0x200
        || header_info_mask >= header_size
        || name_info_size > MAX_STRUCTURE_SIZE
        || unicode_size != 16
        || header_body.saturating_add(device_size) > MAX_STRUCTURE_SIZE
        || name_info_name.saturating_add(16) > name_info_size
        || optional_sizes.iter().sum::<usize>() > 0x400
    {
        return Ok(incomplete(
            image,
            Some(PDB_AMD64),
            max_results,
            "PDB-derived structure sizes exceed the validated AMD64 bounds",
        ));
    }
    let layout = Layout {
        driver_size,
        driver_device_object,
        driver_name,
        device_size,
        device_type_field,
        device_type,
        device_size_field,
        device_driver,
        device_next,
        device_attached,
        object_header_size: header_size,
        object_header_body: header_body,
        object_header_info_mask: header_info_mask,
        name_info_size,
        name_info_name,
        optional_sizes,
        optional_available,
    };
    let driver_result = extract_windows_driver_objects(image, processes, 100_000)?;
    let physical_pages = driver_result
        .drivers
        .iter()
        .filter_map(|driver| driver.physical_address)
        .map(|address| address & !0xfff)
        .collect::<Vec<_>>();
    let mappings =
        map_kernel_physical_pages_x86_64(image, system_dtb, &physical_pages).unwrap_or_default();
    let mut rows = Vec::new();
    let mut diagnostics = Vec::new();
    let mut seen_devices = HashSet::new();
    let mut devices_scanned = 0usize;
    let mut attached_devices_scanned = 0usize;
    let mut truncated = driver_result.truncated;
    for candidate in &driver_result.drivers {
        if rows.len() >= max_results {
            truncated = true;
            break;
        }
        let driver_offset = usize::try_from(candidate.file_offset).ok();
        let Some(driver_bytes) = driver_offset.and_then(|offset| {
            image
                .bytes()
                .get(offset..offset.saturating_add(layout.driver_size))
        }) else {
            diagnostics.push(format!(
                "driver at file offset 0x{:x} has unreadable PDB-sized bytes",
                candidate.file_offset
            ));
            continue;
        };
        let driver_va = candidate.physical_address.and_then(|physical| {
            mappings.get(&(physical & !0xfff)).and_then(|aliases| {
                aliases
                    .iter()
                    .map(|alias| alias + (physical & 0xfff))
                    .filter(|address| *address >= 0xffff_8000_0000_0000)
                    .min_by_key(|address| {
                        (*address & 0xffff_f000_0000_0000) != 0xffff_e000_0000_0000
                    })
            })
        });
        let driver_name = candidate.driver_name.clone();
        rows.push(WindowsDeviceTreeRow {
            depth: 0,
            row_type: "DRV",
            driver_object_address: driver_va,
            driver_pool_file_offset: candidate.file_offset,
            driver_name: driver_name.clone(),
            device_object_address: None,
            device_name: None,
            attached_device_driver_name: None,
            device_type: None,
            device_type_name: None,
            device_file_offset: None,
        });
        let Some(driver_va) = driver_va else {
            diagnostics.push(format!(
                "driver candidate at file offset 0x{:x} has no validated kernel virtual alias",
                candidate.file_offset
            ));
            continue;
        };
        let Some(device_head) = read_pointer(driver_bytes, layout.driver_device_object) else {
            diagnostics.push(format!(
                "driver object at file offset 0x{:x} has an unreadable DeviceObject field",
                candidate.file_offset
            ));
            continue;
        };
        if device_head == 0 {
            continue;
        }
        if !kernel_pointer(device_head) {
            diagnostics.push(format!(
                "driver 0x{driver_va:x} has a noncanonical DeviceObject 0x{device_head:x}"
            ));
            continue;
        }
        let mut current = device_head;
        let mut visited_driver_devices = HashSet::new();
        for device_index in 0..MAX_DRIVER_DEVICES {
            if !visited_driver_devices.insert(current) {
                diagnostics.push(format!(
                    "driver 0x{driver_va:x} has a cycle in its NextDevice list at 0x{current:x}"
                ));
                break;
            }
            if rows.len() >= max_results {
                truncated = true;
                break;
            }
            let Some((bytes, file_offset)) = read_device(image, system_dtb, current, &layout)?
            else {
                diagnostics.push(format!("device object 0x{current:x} linked from driver 0x{driver_va:x} is unreadable or invalid"));
                break;
            };
            if read_pointer(&bytes, layout.device_driver) != Some(driver_va) {
                diagnostics.push(format!(
                    "device 0x{current:x} points to a different driver than its NextDevice chain"
                ));
                break;
            }
            devices_scanned = devices_scanned.saturating_add(1);
            append_device_row(
                image,
                system_dtb,
                current,
                file_offset,
                &bytes,
                &layout,
                driver_va,
                candidate.file_offset,
                driver_name.clone(),
                1,
                &mut rows,
                &mut seen_devices,
                max_results,
                &mut truncated,
            )?;
            let mut attached = read_pointer(&bytes, layout.device_attached).unwrap_or(0);
            let mut visited_attached = HashSet::new();
            for attached_index in 0..MAX_ATTACHED_DEVICES {
                if attached == 0 {
                    break;
                }
                if !kernel_pointer(attached) {
                    diagnostics.push(format!(
                        "device 0x{current:x} has a noncanonical AttachedDevice pointer 0x{attached:x}"
                    ));
                    break;
                }
                if !visited_attached.insert(attached) {
                    diagnostics.push(format!(
                        "device 0x{current:x} has a cycle in its AttachedDevice stack at 0x{attached:x}"
                    ));
                    break;
                }
                if rows.len() >= max_results {
                    truncated = true;
                    break;
                }
                let Some((attached_bytes, attached_file_offset)) =
                    read_device(image, system_dtb, attached, &layout)?
                else {
                    diagnostics.push(format!("attached device 0x{attached:x} above 0x{current:x} is unreadable or invalid"));
                    break;
                };
                attached_devices_scanned = attached_devices_scanned.saturating_add(1);
                let attached_driver = read_driver_name(image, system_dtb, &attached_bytes, &layout);
                append_device_row(
                    image,
                    system_dtb,
                    attached,
                    attached_file_offset,
                    &attached_bytes,
                    &layout,
                    driver_va,
                    candidate.file_offset,
                    driver_name.clone(),
                    2,
                    &mut rows,
                    &mut seen_devices,
                    max_results,
                    &mut truncated,
                )?;
                if let Some(row) = rows
                    .last_mut()
                    .filter(|row| row.device_object_address == Some(attached))
                {
                    row.row_type = "ATT";
                    row.attached_device_driver_name = attached_driver;
                }
                let Some(next_attached) = read_pointer(&attached_bytes, layout.device_attached)
                else {
                    diagnostics.push(format!(
                        "attached device 0x{attached:x} has an unreadable AttachedDevice field"
                    ));
                    break;
                };
                attached = next_attached;
                if attached_index + 1 == MAX_ATTACHED_DEVICES && attached != 0 {
                    truncated = true;
                    diagnostics.push(format!(
                        "device 0x{current:x} attachment walk reached its {MAX_ATTACHED_DEVICES}-object bound"
                    ));
                }
            }
            let Some(next_device) = read_pointer(&bytes, layout.device_next) else {
                diagnostics.push(format!(
                    "device 0x{current:x} has an unreadable NextDevice field"
                ));
                break;
            };
            current = next_device;
            if current == 0 {
                break;
            }
            if !kernel_pointer(current) {
                diagnostics.push(format!(
                    "NextDevice from driver 0x{driver_va:x} resolved to noncanonical pointer 0x{current:x}"
                ));
                break;
            }
            if device_index + 1 == MAX_DRIVER_DEVICES {
                truncated = true;
                diagnostics.push(format!(
                    "driver 0x{driver_va:x} NextDevice walk reached its {MAX_DRIVER_DEVICES}-object bound"
                ));
            }
        }
    }
    if driver_result.status == "incomplete" || driver_result.truncated {
        diagnostics.push(
            "the underlying driver pool scan is incomplete; the device tree may omit nodes".into(),
        );
    }
    let status = if truncated || !diagnostics.is_empty() || driver_result.status == "incomplete" {
        "incomplete"
    } else if devices_scanned == 0 {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    Ok(WindowsDeviceTreeResult {
        extractor: "windows_device_tree", status, selected_layout: Some(PDB_AMD64),
        page_frame_source: image.page_frame_source(), driver_status: Some(driver_result.status),
        drivers_scanned: driver_result.drivers.len(), devices_scanned, attached_devices_scanned,
        rows, result_limit: max_results, truncated, diagnostics,
        completed_checks: vec![
            "reused MAE's protected Driver-object pool scan and matched kernel PDB for driver fields".into(),
            "walked each DriverObject.DeviceObject/NextDevice chain and each DEVICE_OBJECT.AttachedDevice stack with cycle/count bounds".into(),
            "validated device Type/Size, canonical pointers, and DriverObject ownership; decoded object names where optional name metadata was readable".into(),
        ],
        limitations: vec![
            "Currently supports PDB-derived AMD64 layouts validated on Windows 10 build 19041 and Windows 11 build 26100; Windows 7, XP, other Windows builds, and image comparison remain pending.".into(),
            "Pool-scanned drivers and device objects may be stale or freed; absent names or unreadable chains remain incomplete, and a recovered device tree does not prove a device is currently operational.".into(),
        ],
    })
}

fn append_device_row(
    image: &MemoryImage,
    dtb: u64,
    device_va: u64,
    file_offset: Option<u64>,
    bytes: &[u8],
    layout: &Layout,
    driver_va: u64,
    driver_file_offset: u64,
    driver_name: Option<String>,
    depth: usize,
    rows: &mut Vec<WindowsDeviceTreeRow>,
    seen: &mut HashSet<u64>,
    result_limit: usize,
    truncated: &mut bool,
) -> Result<()> {
    if !seen.insert(device_va) {
        return Ok(());
    }
    if rows.len() >= result_limit {
        *truncated = true;
        return Ok(());
    }
    let device_type = read_u32(bytes, layout.device_type);
    rows.push(WindowsDeviceTreeRow {
        depth,
        row_type: "DEV",
        driver_object_address: Some(driver_va),
        driver_pool_file_offset: driver_file_offset,
        driver_name,
        device_object_address: Some(device_va),
        device_name: object_name(image, dtb, device_va, layout),
        attached_device_driver_name: None,
        device_type,
        device_type_name: device_type.map(device_type_name),
        device_file_offset: file_offset,
    });
    Ok(())
}

fn read_device(
    image: &MemoryImage,
    dtb: u64,
    address: u64,
    layout: &Layout,
) -> Result<Option<(Vec<u8>, Option<u64>)>> {
    if !kernel_pointer(address) {
        return Ok(None);
    }
    let Ok(bytes) = read_virtual_range_windows_x86_64(image, dtb, address, layout.device_size)
    else {
        return Ok(None);
    };
    if read_u16(&bytes, layout.device_type_field) != Some(3)
        || usize::try_from(read_u16(&bytes, layout.device_size_field).unwrap_or(0))
            .ok()
            .is_none_or(|size| size < layout.device_size)
    {
        return Ok(None);
    }
    let file_offset = crate::x86_paging::translate_windows_x86_64(image, dtb, address)
        .ok()
        .flatten()
        .and_then(|physical| image.physical_to_file_offset(physical));
    Ok(Some((bytes, file_offset)))
}

fn object_name(image: &MemoryImage, dtb: u64, body: u64, layout: &Layout) -> Option<String> {
    let header_address = body.checked_sub(layout.object_header_body as u64)?;
    let header =
        read_virtual_range_windows_x86_64(image, dtb, header_address, layout.object_header_size)
            .ok()?;
    let info_mask = *header.get(layout.object_header_info_mask)?;
    if info_mask & (1 << 1) == 0 {
        return None;
    }
    let mut optional_offset = 0usize;
    for index in 0..1 {
        if info_mask & (1 << index) != 0 {
            if !layout.optional_available[index] {
                return None;
            }
            optional_offset = optional_offset.checked_add(layout.optional_sizes[index])?;
        }
    }
    let name_info_address =
        header_address.checked_sub((layout.name_info_size + optional_offset) as u64)?;
    let descriptor_address = name_info_address.checked_add(layout.name_info_name as u64)?;
    let descriptor = read_virtual_range_windows_x86_64(image, dtb, descriptor_address, 16).ok()?;
    read_unicode_descriptor(image, dtb, &descriptor, 8, PDB_AMD64)
}

fn read_driver_name(
    image: &MemoryImage,
    dtb: u64,
    device: &[u8],
    layout: &Layout,
) -> Option<String> {
    let driver_address = read_pointer(device, layout.device_driver)?;
    if !kernel_pointer(driver_address) {
        return None;
    }
    let descriptor_address = driver_address.checked_add(layout.driver_name as u64)?;
    let descriptor = read_virtual_range_windows_x86_64(image, dtb, descriptor_address, 16).ok()?;
    read_unicode_descriptor(image, dtb, &descriptor, 8, PDB_AMD64)
}

fn read_pointer(bytes: &[u8], offset: usize) -> Option<u64> {
    read_u64(bytes, offset)
}
fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?,
    ))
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
fn kernel_pointer(address: u64) -> bool {
    address >= 0xffff_8000_0000_0000 && address < 0xffff_ffff_ffff_f000 && address & 7 == 0
}

fn device_type_name(value: u32) -> &'static str {
    match value {
        1 => "FILE_DEVICE_BEEP",
        2 => "FILE_DEVICE_CD_ROM",
        3 => "FILE_DEVICE_CD_ROM_FILE_SYSTEM",
        4 => "FILE_DEVICE_CONTROLLER",
        5 => "FILE_DEVICE_DATALINK",
        6 => "FILE_DEVICE_DFS",
        7 => "FILE_DEVICE_DISK",
        8 => "FILE_DEVICE_DISK_FILE_SYSTEM",
        9 => "FILE_DEVICE_FILE_SYSTEM",
        10 => "FILE_DEVICE_INPORT_PORT",
        11 => "FILE_DEVICE_KEYBOARD",
        12 => "FILE_DEVICE_MAILSLOT",
        13 => "FILE_DEVICE_MIDI_IN",
        14 => "FILE_DEVICE_MIDI_OUT",
        15 => "FILE_DEVICE_MOUSE",
        16 => "FILE_DEVICE_MULTI_UNC_PROVIDER",
        17 => "FILE_DEVICE_NAMED_PIPE",
        18 => "FILE_DEVICE_NETWORK",
        19 => "FILE_DEVICE_NETWORK_BROWSER",
        20 => "FILE_DEVICE_NETWORK_FILE_SYSTEM",
        21 => "FILE_DEVICE_TRANSPORT",
        22 => "FILE_DEVICE_UNKNOWN",
        23 => "FILE_DEVICE_VIDEO",
        24 => "FILE_DEVICE_VIRTUAL_DISK",
        25 => "FILE_DEVICE_WAVE_IN",
        26 => "FILE_DEVICE_WAVE_OUT",
        39 => "FILE_DEVICE_8042_PORT",
        40 => "FILE_DEVICE_NETWORK_REDIRECTOR",
        41 => "FILE_DEVICE_BATTERY",
        42 => "FILE_DEVICE_BUS_EXTENDER",
        43 => "FILE_DEVICE_MODEM",
        44 => "FILE_DEVICE_VDM",
        45 => "FILE_DEVICE_MASS_STORAGE",
        46 => "FILE_DEVICE_SMB",
        47 => "FILE_DEVICE_KS",
        48 => "FILE_DEVICE_ACPI",
        49 => "FILE_DEVICE_SMARTCARD",
        50 => "FILE_DEVICE_CHANGER",
        51 => "FILE_DEVICE_DVD",
        52 => "FILE_DEVICE_FULLSCREEN_VIDEO",
        53 => "FILE_DEVICE_DFS_FILE_SYSTEM",
        54 => "FILE_DEVICE_DFS_VOLUME",
        55 => "FILE_DEVICE_SERENUM",
        56 => "FILE_DEVICE_TERMSRV",
        57 => "FILE_DEVICE_KSEC",
        58 => "FILE_DEVICE_FIPS",
        _ => "UNKNOWN",
    }
}

fn incomplete(
    image: &MemoryImage,
    layout: Option<&'static str>,
    limit: usize,
    diagnostic: &str,
) -> WindowsDeviceTreeResult {
    WindowsDeviceTreeResult {
        extractor: "windows_device_tree",
        status: "incomplete",
        selected_layout: layout,
        page_frame_source: image.page_frame_source(),
        driver_status: None,
        drivers_scanned: 0,
        devices_scanned: 0,
        attached_devices_scanned: 0,
        rows: Vec::new(),
        result_limit: limit,
        truncated: false,
        diagnostics: vec![diagnostic.to_string()],
        completed_checks: Vec::new(),
        limitations: vec![
            "Device-tree rows require validated AMD64 PDB layouts and readable kernel page tables."
                .into(),
        ],
    }
}
