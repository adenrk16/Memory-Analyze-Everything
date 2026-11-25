use anyhow::Result;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};

use crate::image::MemoryImage;
use crate::windows_processes::{WindowsProcessResult, scan_windows_processes};
use crate::windows_registry::{WindowsRegistryKey, extract_windows_registry_from_hives};
use crate::windows_registry_hives::{WindowsRegistryHiveResult, extract_windows_registry_hives};

const MAX_AMCACHE_ENTRIES: usize = 100_000;
const AMCACHE_BRANCHES: [(&str, usize); 5] = [
    ("Root\\InventoryDriverBinary", 1),
    ("Root\\Programs", 1),
    ("Root\\File", 2),
    ("Root\\InventoryApplication", 1),
    ("Root\\InventoryApplicationFile", 1),
];

#[derive(Clone, Debug, Serialize)]
pub struct WindowsAmcacheEntry {
    pub entry_type: &'static str,
    pub key_path: String,
    pub program_id: Option<String>,
    pub path: Option<String>,
    pub company: Option<String>,
    pub last_modify_filetime: Option<u64>,
    pub last_modify_time: Option<String>,
    pub create_time_filetime: Option<u64>,
    pub create_time: Option<String>,
    pub install_time: Option<String>,
    pub compile_time_raw: Option<String>,
    pub sha1_hash: Option<String>,
    pub service: Option<String>,
    pub product_name: Option<String>,
    pub product_version: Option<String>,
    pub registry_last_write_filetime: u64,
    pub hive_name: Option<String>,
    pub hive_file_offset: u64,
    pub registry_values: Vec<WindowsAmcacheValue>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsAmcacheValue {
    pub name: String,
    pub value_type: u32,
    pub type_name: &'static str,
    pub data_status: &'static str,
    pub data_display: Option<String>,
    pub data_hex: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsAmcacheResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub page_frame_source: &'static str,
    pub amcache_hives_found: usize,
    pub registry_status: &'static str,
    pub registry_branches_checked: Vec<String>,
    pub entries: Vec<WindowsAmcacheEntry>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Default)]
struct EntryFields {
    entry_type: &'static str,
    program_id: Option<String>,
    path: Option<String>,
    company: Option<String>,
    last_modify_filetime: Option<u64>,
    create_time_filetime: Option<u64>,
    install_time: Option<String>,
    compile_time_raw: Option<String>,
    sha1_hash: Option<String>,
    service: Option<String>,
    product_name: Option<String>,
    product_version: Option<String>,
}

pub fn scan_windows_amcache(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsAmcacheResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    let hives = extract_windows_registry_hives(image, &processes, 100_000)?;
    extract_windows_amcache(image, &processes, &hives, max_results)
}

pub fn extract_windows_amcache(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    hives: &WindowsRegistryHiveResult,
    max_results: usize,
) -> Result<WindowsAmcacheResult> {
    let max_results = max_results.clamp(1, MAX_AMCACHE_ENTRIES);
    let mut selected_hives = hives.clone();
    let active_hive_list_complete = hives.active_list_status == "complete";
    let mut diagnostics = Vec::new();
    if active_hive_list_complete {
        let before = selected_hives
            .hives
            .iter()
            .filter(|hive| {
                hive.name
                    .as_deref()
                    .is_some_and(|name| name.to_ascii_lowercase().contains("amcache"))
            })
            .count();
        selected_hives
            .hives
            .retain(|hive| hive.active_list_member == Some(true));
        let after = selected_hives
            .hives
            .iter()
            .filter(|hive| {
                hive.name
                    .as_deref()
                    .is_some_and(|name| name.to_ascii_lowercase().contains("amcache"))
            })
            .count();
        if after < before {
            diagnostics.push(format!(
                "excluded {} named Amcache hive candidates outside the completely validated active HiveList",
                before - after
            ));
        }
    } else {
        diagnostics.push(format!(
            "active HiveList membership is {}; stale or unlinked Amcache candidates cannot be excluded",
            hives.active_list_status
        ));
    }
    let amcache_hives_found = selected_hives
        .hives
        .iter()
        .filter(|hive| {
            hive.name
                .as_deref()
                .is_some_and(|name| name.to_ascii_lowercase().contains("amcache"))
        })
        .count();
    let mut entry_keys = BTreeMap::<(u64, String), WindowsRegistryKey>::new();
    let mut branches_checked = Vec::new();
    let mut selected_layout = None;
    let mut registry_incomplete = hives.status != "found" || !active_hive_list_complete;
    let mut truncated = false;
    for (branch, depth) in AMCACHE_BRANCHES {
        let registry = extract_windows_registry_from_hives(
            image,
            processes,
            &selected_hives,
            Some("amcache"),
            Some(branch),
            MAX_AMCACHE_ENTRIES,
            depth,
        )?;
        selected_layout = selected_layout.or(registry.selected_layout);
        branches_checked.push(branch.to_string());
        registry_incomplete |= registry.status == "incomplete" || registry.status == "blocked";
        truncated |= registry.truncated;
        diagnostics.extend(registry.hive_diagnostics.iter().cloned());
        if registry.status == "not_found" {
            continue;
        }
        for key in registry.keys {
            if !key.path.is_empty() {
                entry_keys.insert((key.hive_file_offset, key.path.to_ascii_lowercase()), key);
            }
        }
    }
    if amcache_hives_found == 0 {
        diagnostics.push("no hive with a recovered name containing 'amcache' was found".into());
        if hives
            .hives
            .iter()
            .any(|hive| hive.active_list_member == Some(true) && hive.name.is_none())
        {
            registry_incomplete = true;
            diagnostics.push(
                "one or more active registry hives have no recovered name, so an Amcache hive may be among them".into(),
            );
        }
    }
    let program_names = entry_keys
        .values()
        .filter(|key| {
            key.path
                .to_ascii_lowercase()
                .starts_with("root\\inventoryapplication\\")
                || key
                    .path
                    .to_ascii_lowercase()
                    .starts_with("root\\programs\\")
        })
        .filter_map(|key| {
            let values = value_map(key);
            let name = text(&values, "name")
                .or_else(|| text(&values, "0"))
                .or_else(|| text(&values, "product"))?;
            let program_id = text(&values, "programid")
                .or_else(|| text(&values, "100"))
                .or_else(|| key.path.rsplit('\\').next().map(str::to_string))?;
            Some((
                (
                    key.hive_file_offset,
                    program_id.trim_matches('\0').to_ascii_lowercase(),
                ),
                name,
            ))
        })
        .collect::<HashMap<_, _>>();
    let mut entries = Vec::new();
    let mut seen = HashSet::new();
    for key in entry_keys.values() {
        if entries.len() >= max_results {
            truncated = true;
            break;
        }
        let path_key = key.path.to_ascii_lowercase();
        let Some((branch, entry_type)) = entry_branch(&path_key) else {
            continue;
        };
        let Some(name) = path_key.strip_prefix(branch) else {
            continue;
        };
        if name.is_empty() || !seen.insert((key.hive_file_offset, path_key.clone())) {
            continue;
        }
        let values = value_map(key);
        let fields = parse_entry_fields(
            entry_type,
            &values,
            &key.path,
            key.hive_file_offset,
            &program_names,
        );
        let last_modify_time = fields
            .last_modify_filetime
            .map(crate::windows_threads::format_filetime)
            .filter(|value| !value.is_empty());
        let create_time = fields
            .create_time_filetime
            .map(crate::windows_threads::format_filetime)
            .filter(|value| !value.is_empty());
        entries.push(WindowsAmcacheEntry {
            entry_type: fields.entry_type,
            key_path: key.path.clone(),
            program_id: fields.program_id,
            path: fields.path,
            company: fields.company,
            last_modify_filetime: fields.last_modify_filetime,
            last_modify_time,
            create_time_filetime: fields.create_time_filetime,
            create_time,
            install_time: fields.install_time,
            compile_time_raw: fields.compile_time_raw,
            sha1_hash: fields.sha1_hash,
            service: fields.service,
            product_name: fields.product_name,
            product_version: fields.product_version,
            registry_last_write_filetime: key.last_write_filetime,
            hive_name: key.hive_name.clone(),
            hive_file_offset: key.hive_file_offset,
            registry_values: key
                .values
                .iter()
                .map(|value| WindowsAmcacheValue {
                    name: value.name.clone(),
                    value_type: value.value_type,
                    type_name: value.type_name,
                    data_status: value.data_status,
                    data_display: value.data_display.clone(),
                    data_hex: value.data_hex.clone(),
                })
                .collect(),
        });
    }
    let registry_status = if registry_incomplete || truncated {
        "incomplete"
    } else if amcache_hives_found == 0 {
        "not_found"
    } else {
        "complete"
    };
    let status = if registry_status == "incomplete" {
        "incomplete"
    } else if entries.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    Ok(WindowsAmcacheResult {
        extractor: "windows_amcache",
        status,
        selected_layout,
        page_frame_source: image.page_frame_source(),
        amcache_hives_found,
        registry_status,
        registry_branches_checked: branches_checked,
        entries,
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks: vec![
            "used MAE registry hive discovery and its supported Windows 7/XP or PDB-derived AMD64 hive-map traversal".into(),
            "checked Windows 8 File/Programs and Windows 10 InventoryApplication/InventoryDriverBinary branches when present".into(),
            "preserved hive offsets, key paths, raw FILETIME values, and decoded selected registry values".into(),
        ],
        limitations: vec![
            "The Amcache branch schemas are partial and image comparison with Volatility is pending; not every legacy schema or value field is decoded.".into(),
            "A missing Amcache hive, unsupported registry layout, unreadable cell, branch depth limit, or result cap is reported as incomplete; no recovered entry is proof that a program executed.".into(),
        ],
    })
}

fn entry_branch(path: &str) -> Option<(&'static str, &'static str)> {
    [
        ("root\\inventorydriverbinary\\", "Driver"),
        ("root\\inventoryapplicationfile\\", "File"),
        ("root\\inventoryapplication\\", "Program"),
        ("root\\programs\\", "Program"),
        ("root\\file\\", "File"),
    ]
    .into_iter()
    .find(|(prefix, _)| path.starts_with(prefix))
}

fn value_map(
    key: &WindowsRegistryKey,
) -> HashMap<String, &crate::windows_registry::WindowsRegistryValue> {
    key.values
        .iter()
        .map(|value| (value.name.to_ascii_lowercase(), value))
        .collect()
}

fn text(
    values: &HashMap<String, &crate::windows_registry::WindowsRegistryValue>,
    name: &str,
) -> Option<String> {
    values
        .get(&name.to_ascii_lowercase())
        .filter(|value| value.data_status == "read")
        .and_then(|value| value.data_display.clone())
        .filter(|value| !value.is_empty())
}

fn qword(
    values: &HashMap<String, &crate::windows_registry::WindowsRegistryValue>,
    name: &str,
) -> Option<u64> {
    let value = values.get(&name.to_ascii_lowercase())?;
    if value.data_status != "read" || value.data_length < 8 {
        return None;
    }
    let bytes = value.data_hex.as_deref()?;
    let mut raw = [0u8; 8];
    for (index, byte) in raw.iter_mut().enumerate() {
        *byte = u8::from_str_radix(bytes.get(index * 2..index * 2 + 2)?, 16).ok()?;
    }
    Some(u64::from_le_bytes(raw))
}

fn parse_entry_fields(
    entry_type: &'static str,
    values: &HashMap<String, &crate::windows_registry::WindowsRegistryValue>,
    key_path: &str,
    hive_file_offset: u64,
    programs: &HashMap<(u64, String), String>,
) -> EntryFields {
    let (
        path_name,
        company_name,
        time_name,
        create_name,
        install_name,
        compile_name,
        hash_name,
        product_name,
        version_name,
        program_id_name,
    ) = if key_path
        .to_ascii_lowercase()
        .contains("inventoryapplicationfile")
    {
        (
            "lowercaselongpath",
            "publisher",
            "",
            "",
            "",
            "linkdate",
            "fileid",
            "productname",
            "productversion",
            "programid",
        )
    } else if key_path
        .to_ascii_lowercase()
        .contains("inventoryapplication\\")
    {
        (
            "rootdirpath",
            "publisher",
            "",
            "",
            "installdate",
            "",
            "",
            "name",
            "version",
            "",
        )
    } else if key_path
        .to_ascii_lowercase()
        .contains("inventorydriverbinary")
    {
        (
            "drivername",
            "drivercompany",
            "",
            "",
            "",
            "drivertimestamp",
            "driverid",
            "product",
            "",
            "",
        )
    } else if key_path.to_ascii_lowercase().contains("\\programs\\") {
        ("", "2", "", "", "a", "", "", "0", "1", "")
    } else {
        ("15", "1", "11", "17", "12", "f", "101", "0", "d", "100")
    };
    let program_id = if program_id_name.is_empty() {
        key_path.rsplit('\\').next().map(str::to_string)
    } else {
        text(values, program_id_name)
    }
    .map(|value| value.trim_matches('\0').to_string());
    let product_name = text(values, product_name).or_else(|| {
        program_id.as_ref().and_then(|id| {
            programs
                .get(&(hive_file_offset, id.to_ascii_lowercase()))
                .cloned()
        })
    });
    let mut parsed = EntryFields {
        entry_type,
        program_id,
        path: text(values, path_name),
        company: text(values, company_name),
        last_modify_filetime: if time_name.is_empty() {
            None
        } else {
            qword(values, time_name)
        },
        create_time_filetime: if create_name.is_empty() {
            None
        } else {
            qword(values, create_name)
        },
        install_time: decode_install_time(values, install_name, key_path),
        compile_time_raw: decode_compile_time(values, compile_name, key_path),
        sha1_hash: text(values, hash_name)
            .map(|value| value.trim_start_matches("0000").to_string()),
        service: text(values, "service"),
        product_name,
        product_version: text(values, version_name),
    };
    if parsed.path.as_deref() == Some("") {
        parsed.path = None;
    }
    parsed
}

fn decode_install_time(
    values: &HashMap<String, &crate::windows_registry::WindowsRegistryValue>,
    name: &str,
    key_path: &str,
) -> Option<String> {
    if name.is_empty() {
        return None;
    }
    if key_path
        .to_ascii_lowercase()
        .contains("inventoryapplication\\")
    {
        return text(values, name);
    }
    let raw = qword(values, name)?;
    if key_path.to_ascii_lowercase().contains("\\programs\\") {
        format_unix_time(raw)
    } else {
        let formatted = crate::windows_threads::format_filetime(raw);
        (!formatted.is_empty()).then_some(formatted)
    }
}

fn decode_compile_time(
    values: &HashMap<String, &crate::windows_registry::WindowsRegistryValue>,
    name: &str,
    key_path: &str,
) -> Option<String> {
    if name.is_empty() {
        return None;
    }
    if key_path.to_ascii_lowercase().contains("root\\file\\") {
        return qword(values, name).and_then(format_unix_time);
    }
    text(values, name).or_else(|| qword(values, name).map(|value| value.to_string()))
}

fn format_unix_time(seconds: u64) -> Option<String> {
    let filetime = seconds
        .checked_add(11_644_473_600)?
        .checked_mul(10_000_000)?;
    let formatted = crate::windows_threads::format_filetime(filetime);
    (!formatted.is_empty()).then_some(formatted)
}
