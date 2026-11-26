use anyhow::Result;
use memchr::memmem;
use serde::Serialize;
use std::collections::HashSet;
use std::path::Path;

use crate::image::MemoryImage;
use crate::windows_processes::{
    WindowsProcess, WindowsProcessResult, scan_windows_processes, scan_windows_processes_with_pdb,
};
use crate::windows_registry::{WindowsRegistryValue, extract_windows_registry_from_hives};
use crate::windows_registry_hives::{WindowsRegistryHiveResult, extract_windows_registry_hives};
use crate::windows_x86_paging::{
    WindowsX86PagingMode, detect_xp_paging_mode, read_xp_range, translate_xp_address,
};
use crate::x86_paging::{
    map_user_physical_addresses_windows_x86_64, map_user_physical_addresses_x86_64,
    map_user_physical_addresses_x86_non_pae, map_user_physical_addresses_x86_pae,
    translate_windows_x86_64,
};

const WINDOWS_7_X64: &str = "Windows 6.1.7601 x64";
const WINDOWS_XP_SP3_X86: &str = "Windows XP SP3 x86";
const PDB_AMD64: &str = "PDB-derived AMD64 EPROCESS";
const WIN7_SERVICE_HEADER_TAG: &[u8; 4] = b"serH";
const XP_SERVICE_RECORD_TAG: &[u8; 4] = b"sErv";
const SERVICE_TYPES: [(u32, &str); 5] = [
    (0x1, "SERVICE_KERNEL_DRIVER"),
    (0x2, "SERVICE_FILE_SYSTEM_DRIVER"),
    (0x100, "SERVICE_INTERACTIVE_PROCESS"),
    (0x10, "SERVICE_WIN32_OWN_PROCESS"),
    (0x20, "SERVICE_WIN32_SHARE_PROCESS"),
];
const SERVICE_STATES: [&str; 7] = [
    "SERVICE_STOPPED",
    "SERVICE_START_PENDING",
    "SERVICE_STOP_PENDING",
    "SERVICE_RUNNING",
    "SERVICE_CONTINUE_PENDING",
    "SERVICE_PAUSE_PENDING",
    "SERVICE_PAUSED",
];
const SERVICE_STARTS: [&str; 5] = [
    "SERVICE_BOOT_START",
    "SERVICE_SYSTEM_START",
    "SERVICE_AUTO_START",
    "SERVICE_DEMAND_START",
    "SERVICE_DISABLED",
];
const MAX_SERVICES: usize = 100_000;
const MAX_SERVICE_STRING_BYTES: usize = 1024;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct WindowsService {
    /// Process virtual address of the _SERVICE_RECORD, matching Volatility's Offset.
    pub virtual_address: u64,
    /// Source-file offset, when it can be translated from the service process page tables.
    pub file_offset: Option<u64>,
    pub physical_address: Option<u64>,
    pub process_id: Option<u32>,
    pub order: u32,
    pub start_type: u32,
    pub start_type_name: String,
    pub service_type: u32,
    pub service_type_name: String,
    pub state: u32,
    pub state_name: String,
    pub service_name: String,
    pub display_name: String,
    pub binary_path: Option<String>,
    pub metadata_status: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsServiceResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub strategy: &'static str,
    pub selected_layout: Option<&'static str>,
    pub service_process_id: Option<u64>,
    pub page_frame_source: &'static str,
    pub services: Vec<WindowsService>,
    pub registry_service_status: &'static str,
    pub active_control_set: Option<String>,
    pub registry_services: Vec<WindowsServiceConfiguration>,
    pub registry_service_checks: Vec<String>,
    pub scanned_tags: usize,
    pub candidate_records: usize,
    pub rejected_candidates: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct WindowsServiceConfiguration {
    pub service_name: String,
    pub registry_path: String,
    pub display_name: Option<String>,
    pub image_path: Option<String>,
    pub service_dll: Option<String>,
    pub object_name: Option<String>,
    pub start_type: Option<u32>,
    pub service_type: Option<u32>,
}

#[derive(Clone, Copy)]
struct ServiceLayout {
    pointer_width: usize,
    service_name_offset: usize,
    display_name_offset: usize,
    order_offset: usize,
    driver_name_offset: usize,
    service_process_offset: usize,
    process_binary_path_offset: usize,
    process_id_offset: usize,
    type_offset: usize,
    state_offset: usize,
    start_offset: usize,
    prev_entry_offset: Option<usize>,
    record_tag_offset: Option<usize>,
    header_record_pointer_offset: Option<usize>,
}

const WIN7_LAYOUT: ServiceLayout = ServiceLayout {
    pointer_width: 8,
    service_name_offset: 0x8,
    display_name_offset: 0x10,
    order_offset: 0x18,
    driver_name_offset: 0x28,
    service_process_offset: 0x28,
    process_binary_path_offset: 0x10,
    process_id_offset: 0x18,
    type_offset: 0x30,
    state_offset: 0x34,
    start_offset: 0x4c,
    prev_entry_offset: Some(0),
    record_tag_offset: None,
    header_record_pointer_offset: Some(0x10),
};

const XP_LAYOUT: ServiceLayout = ServiceLayout {
    pointer_width: 4,
    service_name_offset: 0x8,
    display_name_offset: 0xc,
    order_offset: 0x10,
    driver_name_offset: 0x24,
    service_process_offset: 0x24,
    process_binary_path_offset: 0x8,
    process_id_offset: 0xc,
    type_offset: 0x28,
    state_offset: 0x2c,
    start_offset: 0x44,
    prev_entry_offset: None,
    record_tag_offset: Some(0x18),
    header_record_pointer_offset: None,
};

// Windows 11 build 26100 layout selected from Volatility's
// services-win10-25398-x64 ISF and validated against the local svcscan corpus.
const WINDOWS_11_LAYOUT: ServiceLayout = ServiceLayout {
    pointer_width: 8,
    service_name_offset: 56,
    display_name_offset: 64,
    order_offset: 32,
    driver_name_offset: 296,
    service_process_offset: 336,
    process_binary_path_offset: 24,
    process_id_offset: 40,
    type_offset: 80,
    state_offset: 84,
    start_offset: 36,
    prev_entry_offset: Some(16),
    record_tag_offset: None,
    header_record_pointer_offset: Some(16),
};

// The Windows 10 19041 record layout follows Volatility's exact-build
// services-win10-19041-x64 ISF; the 25398/26100 layout has moved fields.
const WINDOWS_10_19041_LAYOUT: ServiceLayout = ServiceLayout {
    pointer_width: 8,
    service_name_offset: 56,
    display_name_offset: 64,
    order_offset: 32,
    driver_name_offset: 296,
    service_process_offset: 296,
    process_binary_path_offset: 24,
    process_id_offset: 40,
    type_offset: 72,
    state_offset: 76,
    start_offset: 36,
    prev_entry_offset: Some(16),
    record_tag_offset: None,
    header_record_pointer_offset: Some(16),
};

#[derive(Clone)]
struct ScannedTag {
    file_offset: u64,
    mapping_address: u64,
}

pub fn scan_windows_services(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsServiceResult> {
    scan_windows_services_with_pdb(image, max_results, None)
}

pub fn scan_windows_services_with_pdb(
    image: &MemoryImage,
    max_results: usize,
    pdb_path: Option<&Path>,
) -> Result<WindowsServiceResult> {
    let processes = if let Some(path) = pdb_path {
        scan_windows_processes_with_pdb(image, 100_000, path)?
    } else {
        scan_windows_processes(image, 100_000)?
    };
    extract_windows_services(image, &processes, max_results)
}

pub fn extract_windows_services(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    max_results: usize,
) -> Result<WindowsServiceResult> {
    let registry_hives = extract_windows_registry_hives(image, processes, 100_000)?;
    extract_windows_services_with_hives(image, processes, &registry_hives, max_results)
}

pub fn extract_windows_services_with_hives(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    registry_hives: &WindowsRegistryHiveResult,
    max_results: usize,
) -> Result<WindowsServiceResult> {
    let max_results = max_results.clamp(1, MAX_SERVICES);
    let (layout_name, layout, tag) = match processes.selected_layout {
        Some(WINDOWS_7_X64) => (WINDOWS_7_X64, WIN7_LAYOUT, WIN7_SERVICE_HEADER_TAG),
        Some(WINDOWS_XP_SP3_X86) => (WINDOWS_XP_SP3_X86, XP_LAYOUT, XP_SERVICE_RECORD_TAG),
        Some(PDB_AMD64)
            if image
                .windows_crash_dump_info()
                .is_some_and(|dump| dump.minor_version == 19041) =>
        {
            (PDB_AMD64, WINDOWS_10_19041_LAYOUT, WIN7_SERVICE_HEADER_TAG)
        }
        Some(PDB_AMD64)
            if image
                .windows_crash_dump_info()
                .is_some_and(|dump| dump.minor_version == 26100) =>
        {
            (PDB_AMD64, WINDOWS_11_LAYOUT, WIN7_SERVICE_HEADER_TAG)
        }
        selected_layout => {
            return Ok(incomplete_result(
                image,
                selected_layout,
                max_results,
                "Windows service scanning supports Windows 7 SP1 x64, XP SP3 x86, Windows 10 build 19041, and Windows 11 build 26100 service-header paths.",
            ));
        }
    };
    let Some(service_process) = processes
        .processes
        .iter()
        .find(|process| process.image_name.eq_ignore_ascii_case("services.exe"))
    else {
        return Ok(incomplete_result(
            image,
            Some(layout_name),
            max_results,
            "Service Control Manager process (services.exe) was not recovered.",
        ));
    };
    if service_process.directory_table_base == 0 {
        return Ok(incomplete_result(
            image,
            Some(layout_name),
            max_results,
            "Service Control Manager directory-table base is unavailable.",
        ));
    }
    let paging_mode = if layout_name == WINDOWS_XP_SP3_X86 {
        let Some(system_dtb) = processes
            .processes
            .iter()
            .find(|process| process.pid == 4)
            .map(|process| process.directory_table_base)
            .filter(|dtb| *dtb != 0)
        else {
            return Ok(incomplete_result(
                image,
                Some(layout_name),
                max_results,
                "System process directory-table base is unavailable for XP paging-mode validation.",
            ));
        };
        match detect_xp_paging_mode(image, system_dtb) {
            Ok(mode) => Some(mode),
            Err(error) => {
                return Ok(incomplete_result(
                    image,
                    Some(layout_name),
                    max_results,
                    &format!("XP KPCR did not validate under one paging mode: {error:#}"),
                ));
            }
        }
    } else {
        None
    };

    let mut scanned_tags = 0usize;
    let mut rejected_candidates = 0usize;
    let mut tags = Vec::new();
    image.scan_image_chunks_while(0x2000, |physical_start, file_start, owned_len, bytes| {
        for tag_offset in memmem::find_iter(bytes, tag) {
            if tag_offset >= owned_len {
                continue;
            }
            scanned_tags = scanned_tags.saturating_add(1);
            let object_offset = if let Some(record_tag_offset) = layout.record_tag_offset {
                let Some(record) = tag_offset.checked_sub(record_tag_offset) else {
                    rejected_candidates = rejected_candidates.saturating_add(1);
                    continue;
                };
                record
            } else {
                tag_offset
            };
            let file_offset = file_start + object_offset as u64;
            let mapping_address = physical_start
                .map(|start| start + object_offset as u64)
                .unwrap_or(file_offset);
            tags.push(ScannedTag {
                file_offset,
                mapping_address,
            });
        }
        Ok(true)
    })?;

    let mut candidate_records = 0usize;
    let mut services = Vec::new();
    let mut visited_records = HashSet::new();
    if layout.header_record_pointer_offset.is_some() {
        let addresses = tags
            .iter()
            .map(|candidate| candidate.mapping_address)
            .collect::<Vec<_>>();
        let mappings = if layout_name == PDB_AMD64 {
            map_user_physical_addresses_windows_x86_64(
                image,
                service_process.directory_table_base,
                &addresses,
            )?
        } else {
            map_user_physical_addresses_x86_64(
                image,
                service_process.directory_table_base,
                &addresses,
            )?
        };
        for tag_candidate in &tags {
            let aliases = mappings
                .get(&tag_candidate.mapping_address)
                .into_iter()
                .flatten();
            for header_address in aliases {
                let Ok(header) = read_process_virtual(
                    image,
                    service_process.directory_table_base,
                    *header_address,
                    0x18,
                    layout_name,
                    paging_mode,
                ) else {
                    continue;
                };
                if header.get(..4) != Some(WIN7_SERVICE_HEADER_TAG.as_slice()) {
                    continue;
                }
                let Some(record_address) = read_pointer(
                    &header,
                    layout.header_record_pointer_offset.unwrap_or(0),
                    layout.pointer_width,
                ) else {
                    continue;
                };
                candidate_records = candidate_records.saturating_add(1);
                let mut current = record_address;
                for _ in 0..MAX_SERVICES {
                    if current == 0 || !visited_records.insert(current) {
                        break;
                    }
                    if services.len() >= max_results {
                        break;
                    }
                    match parse_service(
                        image,
                        service_process,
                        current,
                        None,
                        layout_name,
                        layout,
                        paging_mode,
                    ) {
                        Some(service) => {
                            current = read_record_prev(
                                image,
                                service_process,
                                current,
                                layout_name,
                                layout,
                                paging_mode,
                            )
                            .unwrap_or(0);
                            services.push(service);
                        }
                        None => {
                            rejected_candidates = rejected_candidates.saturating_add(1);
                            break;
                        }
                    }
                }
            }
        }
    } else {
        let addresses = tags
            .iter()
            .map(|candidate| candidate.mapping_address)
            .collect::<Vec<_>>();
        let mappings =
            match paging_mode.ok_or_else(|| anyhow::anyhow!("XP paging mode was not validated"))? {
                WindowsX86PagingMode::Pae => map_user_physical_addresses_x86_pae(
                    image,
                    service_process.directory_table_base,
                    &addresses,
                )?,
                WindowsX86PagingMode::NonPae => map_user_physical_addresses_x86_non_pae(
                    image,
                    service_process.directory_table_base,
                    &addresses,
                )?,
            };
        for tag_candidate in &tags {
            let aliases = mappings
                .get(&tag_candidate.mapping_address)
                .into_iter()
                .flatten();
            let mut recovered = false;
            for record_address in aliases {
                let Ok(record) = read_process_virtual(
                    image,
                    service_process.directory_table_base,
                    *record_address,
                    0x48,
                    layout_name,
                    paging_mode,
                ) else {
                    continue;
                };
                if record
                    .get(layout.record_tag_offset.unwrap_or(0)..)
                    .and_then(|bytes| bytes.get(..4))
                    != Some(XP_SERVICE_RECORD_TAG.as_slice())
                {
                    continue;
                }
                candidate_records = candidate_records.saturating_add(1);
                if !visited_records.insert(*record_address) {
                    recovered = true;
                    break;
                }
                if services.len() >= max_results {
                    break;
                }
                if let Some(service) = parse_service(
                    image,
                    service_process,
                    *record_address,
                    Some(tag_candidate.file_offset),
                    layout_name,
                    layout,
                    paging_mode,
                ) {
                    services.push(service);
                    let mut current =
                        read_xp_service_blink(image, service_process, *record_address, paging_mode)
                            .unwrap_or(0);
                    for _ in 0..MAX_SERVICES {
                        if current == 0 || !visited_records.insert(current) {
                            break;
                        }
                        if services.len() >= max_results {
                            break;
                        }
                        let Some(service) = parse_service(
                            image,
                            service_process,
                            current,
                            None,
                            layout_name,
                            layout,
                            paging_mode,
                        ) else {
                            rejected_candidates = rejected_candidates.saturating_add(1);
                            break;
                        };
                        current =
                            read_xp_service_blink(image, service_process, current, paging_mode)
                                .unwrap_or(0);
                        services.push(service);
                    }
                    recovered = true;
                    break;
                }
                rejected_candidates = rejected_candidates.saturating_add(1);
            }
            if !recovered {
                rejected_candidates = rejected_candidates.saturating_add(1);
            }
        }
    }
    let truncated = services.len() >= max_results;
    services.sort_unstable_by_key(|service| (service.order, service.virtual_address));
    let status = if truncated {
        "incomplete"
    } else if services.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    let (registry_service_status, active_control_set, registry_services, registry_service_checks) =
        service_registry_configurations(image, processes, registry_hives);
    let mut completed_checks = vec![
        format!(
            "selected services.exe PID {} from the recovered process records",
            service_process.pid
        ),
        format!("scanned mapped memory for the {tag:?} service marker"),
        format!("validated service order, type, state, start mode and strings using {layout_name}"),
    ];
    if let Some(mode) = paging_mode {
        completed_checks.push(format!(
            "validated XP paging mode: {}",
            if mode == WindowsX86PagingMode::Pae {
                "PAE"
            } else {
                "non-PAE"
            }
        ));
    }
    Ok(WindowsServiceResult {
        extractor: "windows_services",
        status,
        strategy: "service-process memory signature scan with validated service-record layouts",
        selected_layout: Some(layout_name),
        service_process_id: Some(service_process.pid),
        page_frame_source: image.page_frame_source(),
        services,
        registry_service_status,
        active_control_set,
        registry_services,
        registry_service_checks,
        scanned_tags,
        candidate_records,
        rejected_candidates,
        result_limit: max_results,
        truncated,
        completed_checks,
        limitations: vec![
            "Service scanning supports Windows 7 SP1 x64, XP SP3 x86, and the validated PDB-derived Windows 10 build 19041 and Windows 11 24H2 build 26100 layouts; recovered records may be stale and absent pages remain unavailable.",
            "Registry service configuration is reported separately from SCM memory records; unsupported or unreadable SYSTEM hives leave it incomplete, and service DLL values are present only when Parameters\\ServiceDll is readable.",
            "XP flat VMware page-frame reads are a disclosed hypothesis when no snapshot map exists; physical addresses remain unknown in that case.",
        ],
    })
}

fn service_registry_configurations(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    hives: &WindowsRegistryHiveResult,
) -> (
    &'static str,
    Option<String>,
    Vec<WindowsServiceConfiguration>,
    Vec<String>,
) {
    let select = extract_windows_registry_from_hives(
        image,
        processes,
        hives,
        Some("SYSTEM"),
        Some("Select"),
        1,
        0,
    );
    let select = match select {
        Ok(result) => result,
        Err(error) => {
            return (
                "incomplete",
                None,
                Vec::new(),
                vec![format!("SYSTEM Select key read failed: {error:#}")],
            );
        }
    };
    let current = select
        .keys
        .iter()
        .flat_map(|key| &key.values)
        .find(|value| value.name.eq_ignore_ascii_case("Current"))
        .and_then(registry_dword);
    let Some(current) = current.filter(|value| (1..=999).contains(value)) else {
        return (
            "incomplete",
            None,
            Vec::new(),
            vec![format!(
                "active control set unavailable from SYSTEM Select; registry query status={}",
                select.status
            )],
        );
    };
    let control_set = format!("ControlSet{current:03}");
    let service_root = format!("{control_set}\\Services");
    let service_keys = match extract_windows_registry_from_hives(
        image,
        processes,
        hives,
        Some("SYSTEM"),
        Some(&service_root),
        MAX_SERVICES,
        2,
    ) {
        Ok(result) => result,
        Err(error) => {
            return (
                "incomplete",
                Some(control_set),
                Vec::new(),
                vec![format!(
                    "active service registry tree read failed: {error:#}"
                )],
            );
        }
    };
    let prefix = format!("{service_root}\\");
    let mut configurations = Vec::new();
    for key in &service_keys.keys {
        let Some(relative) = strip_prefix_case_insensitive(&key.path, &prefix) else {
            continue;
        };
        let mut path_parts = relative.split('\\');
        let Some(service_name) = path_parts.next().filter(|part| !part.is_empty()) else {
            continue;
        };
        if path_parts.next().is_some() {
            continue;
        }
        let parameters_path = format!("{service_root}\\{service_name}\\Parameters");
        let service_dll = service_keys
            .keys
            .iter()
            .find(|candidate| candidate.path.eq_ignore_ascii_case(&parameters_path))
            .and_then(|parameters| registry_value(&parameters.values, "ServiceDll"))
            .and_then(registry_text);
        configurations.push(WindowsServiceConfiguration {
            service_name: service_name.to_string(),
            registry_path: key.path.clone(),
            display_name: registry_value(&key.values, "DisplayName").and_then(registry_text),
            image_path: registry_value(&key.values, "ImagePath").and_then(registry_text),
            service_dll,
            object_name: registry_value(&key.values, "ObjectName").and_then(registry_text),
            start_type: registry_value(&key.values, "Start").and_then(registry_dword),
            service_type: registry_value(&key.values, "Type").and_then(registry_dword),
        });
    }
    configurations.sort_unstable_by(|left, right| {
        left.service_name
            .to_ascii_lowercase()
            .cmp(&right.service_name.to_ascii_lowercase())
    });
    let root_complete = service_keys.keys.iter().any(|key| {
        key.path.eq_ignore_ascii_case(&service_root) && key.subkeys_status == "complete"
    });
    let service_nodes = service_keys
        .keys
        .iter()
        .filter(|key| {
            strip_prefix_case_insensitive(&key.path, &prefix)
                .is_some_and(|relative| !relative.contains('\\'))
        })
        .collect::<Vec<_>>();
    let status = if !service_keys.truncated
        && root_complete
        && !service_nodes.is_empty()
        && service_nodes
            .iter()
            .all(|key| key.subkeys_status == "complete" && key.values_status == "complete")
    {
        "found"
    } else {
        "incomplete"
    };
    let configuration_count = configurations.len();
    (
        status,
        Some(control_set.clone()),
        configurations,
        vec![
            format!("active control set selected from SYSTEM\\Select\\Current: {control_set}"),
            format!(
                "read {} registry service keys from {}; traversal status={} depth_limited={} truncated={}",
                configuration_count,
                service_root,
                service_keys.status,
                service_keys.depth_limited,
                service_keys.truncated
            ),
        ],
    )
}

fn strip_prefix_case_insensitive<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    let value_prefix = value.get(..prefix.len())?;
    if value_prefix.eq_ignore_ascii_case(prefix) {
        value.get(prefix.len()..)
    } else {
        None
    }
}

fn registry_value<'a>(
    values: &'a [WindowsRegistryValue],
    name: &str,
) -> Option<&'a WindowsRegistryValue> {
    values
        .iter()
        .find(|value| value.name.eq_ignore_ascii_case(name) && value.data_status == "read")
}

fn registry_text(value: &WindowsRegistryValue) -> Option<String> {
    value.data_display.clone()
}

fn registry_dword(value: &WindowsRegistryValue) -> Option<u32> {
    if value.value_type != 4 || value.data_length < 4 {
        return None;
    }
    let bytes = value.data_hex.as_deref()?;
    let raw = bytes.get(..8)?;
    let mut decoded = [0u8; 4];
    for (index, byte) in decoded.iter_mut().enumerate() {
        *byte = u8::from_str_radix(raw.get(index * 2..index * 2 + 2)?, 16).ok()?;
    }
    Some(u32::from_le_bytes(decoded))
}

fn parse_service(
    image: &MemoryImage,
    process: &WindowsProcess,
    address: u64,
    source_file_offset: Option<u64>,
    layout_name: &str,
    layout: ServiceLayout,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Option<WindowsService> {
    let record_length = [
        layout.service_name_offset + layout.pointer_width,
        layout.display_name_offset + layout.pointer_width,
        layout.order_offset + 4,
        layout.type_offset + 4,
        layout.state_offset + 4,
        layout.start_offset + 4,
        layout.driver_name_offset + layout.pointer_width,
        layout.service_process_offset + layout.pointer_width,
    ]
    .into_iter()
    .max()?;
    let record = read_process_virtual(
        image,
        process.directory_table_base,
        address,
        record_length,
        layout_name,
        paging_mode,
    )
    .ok()?;
    let order = read_u32(&record, layout.order_offset)?;
    let service_type = read_u32(&record, layout.type_offset)?;
    let state = read_u32(&record, layout.state_offset)?;
    let start_type = read_u32(&record, layout.start_offset)?;
    if order == 0
        || order >= 0xffff
        || service_type >= 307
        || state == 0
        || state as usize > SERVICE_STATES.len()
        || start_type as usize >= SERVICE_STARTS.len()
    {
        return None;
    }
    let service_name_address =
        read_pointer(&record, layout.service_name_offset, layout.pointer_width)?;
    let display_name_address =
        read_pointer(&record, layout.display_name_offset, layout.pointer_width)?;
    let service_name = read_user_string(
        image,
        process.directory_table_base,
        service_name_address,
        layout_name,
        paging_mode,
    )?;
    if service_name.is_empty() {
        return None;
    }
    let display_name = read_user_string(
        image,
        process.directory_table_base,
        display_name_address,
        layout_name,
        paging_mode,
    )
    .unwrap_or_default();
    let running = state == 4;
    let process_service = service_type & (0x10 | 0x20) != 0;
    let (process_id, binary_path) = if running && process_service {
        let service_process_address =
            read_pointer(&record, layout.service_process_offset, layout.pointer_width)?;
        let process_fields = read_process_virtual(
            image,
            process.directory_table_base,
            service_process_address,
            layout.process_id_offset + 4,
            layout_name,
            paging_mode,
        )
        .ok()?;
        let binary_address = read_pointer(
            &process_fields,
            layout.process_binary_path_offset,
            layout.pointer_width,
        )?;
        let pid = read_u32(&process_fields, layout.process_id_offset)?;
        (
            (pid != 0).then_some(pid),
            read_user_string(
                image,
                process.directory_table_base,
                binary_address,
                layout_name,
                paging_mode,
            ),
        )
    } else if running {
        let binary_address =
            read_pointer(&record, layout.driver_name_offset, layout.pointer_width)?;
        (
            None,
            read_user_string(
                image,
                process.directory_table_base,
                binary_address,
                layout_name,
                paging_mode,
            ),
        )
    } else {
        (None, None)
    };
    let translated = translate_service_address(
        image,
        process.directory_table_base,
        address,
        layout_name,
        paging_mode,
    )
    .ok()
    .flatten();
    let file_offset = source_file_offset
        .or_else(|| translated.and_then(|physical| image.page_frame_to_file_offset(physical)));
    let metadata_status = if display_name.is_empty() {
        "partial"
    } else {
        "complete"
    };
    Some(WindowsService {
        virtual_address: address,
        file_offset,
        physical_address: translated
            .filter(|physical| image.physical_to_file_offset(*physical).is_some()),
        process_id,
        order,
        start_type,
        start_type_name: SERVICE_STARTS[start_type as usize].to_string(),
        service_type,
        service_type_name: service_type_name(service_type),
        state,
        state_name: SERVICE_STATES[state as usize - 1].to_string(),
        service_name,
        display_name,
        binary_path,
        metadata_status,
    })
}

fn read_record_prev(
    image: &MemoryImage,
    process: &WindowsProcess,
    address: u64,
    layout_name: &str,
    layout: ServiceLayout,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Option<u64> {
    let offset = layout.prev_entry_offset?;
    let record = read_process_virtual(
        image,
        process.directory_table_base,
        address,
        offset + layout.pointer_width,
        layout_name,
        paging_mode,
    )
    .ok()?;
    read_pointer(&record, offset, layout.pointer_width)
}

fn read_xp_service_blink(
    image: &MemoryImage,
    process: &WindowsProcess,
    address: u64,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Option<u64> {
    let entry = read_process_virtual(
        image,
        process.directory_table_base,
        address,
        4,
        WINDOWS_XP_SP3_X86,
        paging_mode,
    )
    .ok()?;
    read_pointer(&entry, 0, 4)
}

fn read_user_string(
    image: &MemoryImage,
    dtb: u64,
    address: u64,
    layout_name: &str,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Option<String> {
    if !is_user_pointer(address, layout_name) {
        return None;
    }
    let mut bytes = Vec::new();
    let mut current = address;
    while bytes.len() < MAX_SERVICE_STRING_BYTES {
        let page_remaining = 0x1000 - (current as usize & 0xfff);
        let read_len = page_remaining.min(MAX_SERVICE_STRING_BYTES - bytes.len());
        let Ok(chunk) =
            read_process_virtual(image, dtb, current, read_len, layout_name, paging_mode)
        else {
            break;
        };
        let end = chunk
            .as_chunks::<2>()
            .0
            .iter()
            .position(|word| *word == [0, 0])
            .map(|index| index * 2)
            .unwrap_or(chunk.len() & !1);
        bytes.extend_from_slice(&chunk[..end]);
        if end < chunk.len() || chunk.len() < read_len {
            break;
        }
        current = current.checked_add(read_len as u64)?;
    }
    if bytes.is_empty() {
        return None;
    }
    let words = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|word| u16::from_le_bytes(*word))
        .collect::<Vec<_>>();
    Some(String::from_utf16_lossy(&words))
}

fn read_process_virtual(
    image: &MemoryImage,
    dtb: u64,
    address: u64,
    length: usize,
    layout_name: &str,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<Vec<u8>> {
    if layout_name != WINDOWS_XP_SP3_X86 {
        crate::x86_paging::read_virtual_range_windows_x86_64(image, dtb, address, length)
    } else {
        read_xp_range(
            image,
            dtb,
            paging_mode.ok_or_else(|| anyhow::anyhow!("XP paging mode was not validated"))?,
            address,
            length,
        )
    }
}

fn translate_service_address(
    image: &MemoryImage,
    dtb: u64,
    address: u64,
    layout_name: &str,
    paging_mode: Option<WindowsX86PagingMode>,
) -> Result<Option<u64>> {
    if layout_name != WINDOWS_XP_SP3_X86 {
        translate_windows_x86_64(image, dtb, address)
    } else {
        translate_xp_address(
            image,
            dtb,
            paging_mode.ok_or_else(|| anyhow::anyhow!("XP paging mode was not validated"))?,
            address,
        )
    }
}

fn service_type_name(service_type: u32) -> String {
    let names = SERVICE_TYPES
        .iter()
        .filter_map(|(mask, name)| (service_type & mask != 0).then_some(*name))
        .collect::<Vec<_>>();
    if names.is_empty() {
        format!("unknown(0x{service_type:x})")
    } else {
        names.join(", ")
    }
}

fn is_user_pointer(pointer: u64, layout_name: &str) -> bool {
    if layout_name != WINDOWS_XP_SP3_X86 {
        (0x1_0000..0x0000_8000_0000_0000).contains(&pointer)
    } else {
        (0x1_0000..0x8000_0000).contains(&pointer)
    }
}

fn read_pointer(bytes: &[u8], offset: usize, width: usize) -> Option<u64> {
    if width == 8 {
        read_u64(bytes, offset)
    } else {
        read_u32(bytes, offset).map(u64::from)
    }
}

fn incomplete_result(
    image: &MemoryImage,
    selected_layout: Option<&'static str>,
    result_limit: usize,
    diagnostic: &str,
) -> WindowsServiceResult {
    WindowsServiceResult {
        extractor: "windows_services",
        status: "incomplete",
        strategy: "service-process memory signature scan with validated service-record layouts",
        selected_layout,
        service_process_id: None,
        page_frame_source: image.page_frame_source(),
        services: Vec::new(),
        registry_service_status: "blocked",
        active_control_set: None,
        registry_services: Vec::new(),
        registry_service_checks: Vec::new(),
        scanned_tags: 0,
        candidate_records: 0,
        rejected_candidates: 0,
        result_limit,
        truncated: false,
        completed_checks: vec![diagnostic.to_string()],
        limitations: vec![
            "Service scanning supports Windows 7 SP1 x64, XP SP3 x86, and the validated PDB-derived Windows 10 build 19041 and Windows 11 24H2 build 26100 layouts.",
            "XP flat VMware page-frame reads are a disclosed hypothesis without snapshot metadata.",
        ],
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

    fn registry_value(value_type: u32, data_length: usize, data_hex: &str) -> WindowsRegistryValue {
        WindowsRegistryValue {
            name: "Current".into(),
            value_type,
            type_name: "REG_DWORD",
            data_length,
            data_status: "read",
            data_diagnostic: None,
            data_hex: Some(data_hex.into()),
            data_display: None,
        }
    }

    #[test]
    fn decodes_registry_dword_as_little_endian() {
        assert_eq!(registry_dword(&registry_value(4, 4, "01000000")), Some(1));
        assert_eq!(registry_dword(&registry_value(4, 4, "2a000000")), Some(42));
    }

    #[test]
    fn rejects_non_dword_and_short_registry_data() {
        assert_eq!(registry_dword(&registry_value(1, 4, "01000000")), None);
        assert_eq!(registry_dword(&registry_value(4, 3, "010000")), None);
        assert_eq!(registry_dword(&registry_value(4, 4, "0100")), None);
    }

    #[test]
    fn matches_registry_paths_without_case_sensitivity() {
        assert_eq!(
            strip_prefix_case_insensitive(
                "ControlSet001\\services\\Schedule",
                "controlset001\\Services\\"
            ),
            Some("Schedule")
        );
        assert_eq!(
            strip_prefix_case_insensitive("ControlSet002\\Services", "ControlSet001\\Services\\"),
            None
        );
    }
}
