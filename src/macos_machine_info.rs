use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_processes::{
    load_isf, read_virtual_u32, read_virtual_u64, scan_macos_processes, translate_x64,
};

#[derive(Clone, Debug, Serialize)]
pub struct MacosMachineInfo {
    pub major_version: i32,
    pub minor_version: i32,
    pub memory_size_bytes: u64,
    pub max_cpus: i32,
    pub physical_cpus: u32,
    pub logical_cpus: u32,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosMachineInfoResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub profile_source: Option<String>,
    pub machine_info_virtual_address: Option<u64>,
    pub machine_info_physical_address: Option<u64>,
    pub machine: Option<MacosMachineInfo>,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

/// Read the profile-described XNU `machine_info` record from a supported x86_64 image.
pub fn scan_macos_machine_info(
    image: &MemoryImage,
    symbols_path: Option<&Path>,
) -> Result<MacosMachineInfoResult> {
    let process_scan = scan_macos_processes(image, 1, symbols_path)?;
    let (Some(profile_source), Some(kernel_root), Some(slide)) = (
        process_scan.symbol_source.clone(),
        process_scan.kernel_page_table_root,
        process_scan.kaslr_slide,
    ) else {
        return Ok(MacosMachineInfoResult {
            extractor: "macos-machine-info",
            status: "incomplete",
            kernel_banner: process_scan.kernel_banner,
            profile_source: process_scan.symbol_source,
            machine_info_virtual_address: None,
            machine_info_physical_address: None,
            machine: None,
            diagnostics: process_scan
                .limitations
                .into_iter()
                .chain(std::iter::once(
                    "matching ISF, kernel page-table root, or KASLR slide is unavailable".into(),
                ))
                .collect(),
            completed_checks: process_scan.completed_checks,
            limitations: vec![
                "Requires an exact-banner macOS ISF and a captured x86_64 kernel page table.",
                "Only fields described by the matched machine_info type are read.",
                "The initial validated profile path covers Mavericks 10.9.3 x64; broader releases and image comparison remain pending.",
            ]
            .into_iter()
            .map(str::to_string)
            .collect(),
        });
    };

    let isf = load_isf(Path::new(&profile_source))?;
    let info = isf
        .get("user_types")
        .and_then(|types| types.get("machine_info"))
        .context("ISF does not describe machine_info")?;
    let symbol_type = isf
        .pointer("/symbols/machine_info/type")
        .context("ISF machine_info symbol has no type description")?;
    if symbol_type.get("kind").and_then(Value::as_str) != Some("struct")
        || symbol_type.get("name").and_then(Value::as_str) != Some("machine_info")
    {
        anyhow::bail!("ISF machine_info symbol does not reference the machine_info structure");
    }
    let type_size = info
        .get("size")
        .and_then(Value::as_u64)
        .context("ISF machine_info has no valid size")?;
    let fields = info
        .get("fields")
        .and_then(Value::as_object)
        .context("ISF machine_info has no fields object")?;
    let symbol = isf
        .pointer("/symbols/machine_info/address")
        .and_then(Value::as_u64)
        .context("ISF does not contain the machine_info symbol")?;
    let virtual_address = symbol
        .checked_add(slide)
        .context("slid machine_info symbol address overflows")?;

    let mut diagnostics = Vec::new();
    let mut offsets = Vec::new();
    for (name, width, is_signed) in [
        ("major_version", 4u64, true),
        ("minor_version", 4, true),
        ("max_mem", 8, false),
        ("max_cpus", 4, true),
        ("physical_cpu", 4, false),
        ("logical_cpu", 4, false),
    ] {
        let Some(field) = fields.get(name) else {
            diagnostics.push(format!("ISF machine_info.{name} field is missing"));
            continue;
        };
        let Some(offset) = field.get("offset").and_then(Value::as_u64) else {
            diagnostics.push(format!("ISF machine_info.{name} field offset is missing"));
            continue;
        };
        let base_name = field.pointer("/type/name").and_then(Value::as_str);
        let base = base_name.and_then(|base_name| {
            isf.get("base_types")
                .and_then(|base_types| base_types.get(base_name))
        });
        if field.pointer("/type/kind").and_then(Value::as_str) != Some("base")
            || base
                .and_then(|base| base.get("size"))
                .and_then(Value::as_u64)
                != Some(width)
            || base
                .and_then(|base| base.get("signed"))
                .and_then(Value::as_bool)
                != Some(is_signed)
        {
            diagnostics.push(format!(
                "ISF machine_info.{name} field does not have the expected {width}-byte base type"
            ));
            continue;
        }
        if offset.checked_add(width).is_none_or(|end| end > type_size) {
            diagnostics.push(format!(
                "ISF machine_info.{name} field exceeds the declared type size"
            ));
            continue;
        }
        offsets.push((name, offset));
    }

    let offset = |name: &str| {
        offsets
            .iter()
            .find_map(|(field, value)| (*field == name).then_some(*value))
    };
    let values = (
        offset("major_version")
            .map(|value| read_virtual_u32(image, kernel_root, virtual_address + value)),
        offset("minor_version")
            .map(|value| read_virtual_u32(image, kernel_root, virtual_address + value)),
        offset("max_mem")
            .map(|value| read_virtual_u64(image, kernel_root, virtual_address + value)),
        offset("max_cpus")
            .map(|value| read_virtual_u32(image, kernel_root, virtual_address + value)),
        offset("physical_cpu")
            .map(|value| read_virtual_u32(image, kernel_root, virtual_address + value)),
        offset("logical_cpu")
            .map(|value| read_virtual_u32(image, kernel_root, virtual_address + value)),
    );
    let major =
        read_u32_field("major_version", values.0, &mut diagnostics).map(|value| value as i32);
    let minor =
        read_u32_field("minor_version", values.1, &mut diagnostics).map(|value| value as i32);
    let read_u64 = read_u64_field("max_mem", values.2, &mut diagnostics);
    let max_cpus = read_u32_field("max_cpus", values.3, &mut diagnostics).map(|value| value as i32);
    let physical_cpus = read_u32_field("physical_cpu", values.4, &mut diagnostics);
    let logical_cpus = read_u32_field("logical_cpu", values.5, &mut diagnostics);

    let plausible = match (
        major,
        minor,
        read_u64,
        max_cpus,
        physical_cpus,
        logical_cpus,
    ) {
        (
            Some(major),
            Some(minor),
            Some(memory_size),
            Some(maximum),
            Some(physical),
            Some(logical),
        ) => {
            let valid = (1..=100).contains(&major)
                && (0..=100).contains(&minor)
                && memory_size > 0
                && (1..=4096).contains(&maximum)
                && physical <= maximum as u32
                && logical <= maximum as u32;
            if !valid {
                diagnostics.push("machine_info values failed plausibility checks".into());
                None
            } else {
                Some(MacosMachineInfo {
                    major_version: major,
                    minor_version: minor,
                    memory_size_bytes: memory_size,
                    max_cpus: maximum,
                    physical_cpus: physical,
                    logical_cpus: logical,
                })
            }
        }
        _ => None,
    };
    let physical_address = translate_x64(image, kernel_root, virtual_address).ok();
    Ok(MacosMachineInfoResult {
        extractor: "macos-machine-info",
        status: if plausible.is_some() { "found" } else { "incomplete" },
        kernel_banner: process_scan.kernel_banner,
        profile_source: Some(profile_source),
        machine_info_virtual_address: Some(virtual_address),
        machine_info_physical_address: physical_address,
        machine: plausible,
        diagnostics,
        completed_checks: vec![
            "the exact-banner ISF supplied the machine_info symbol and structure field offsets".into(),
            "the relocated machine_info record was read through captured x86_64 kernel page tables".into(),
        ],
        limitations: vec![
            "Requires an exact-banner macOS ISF and a captured x86_64 kernel page table.".into(),
            "The initial validated profile path covers Mavericks 10.9.3 x64; broader releases and image comparison remain pending.".into(),
        ],
    })
}

fn read_u32_field(
    name: &str,
    result: Option<anyhow::Result<u32>>,
    diagnostics: &mut Vec<String>,
) -> Option<u32> {
    match result {
        Some(Ok(value)) => Some(value),
        Some(Err(error)) => {
            diagnostics.push(format!("could not read machine_info.{name}: {error:#}"));
            None
        }
        None => None,
    }
}

fn read_u64_field(
    name: &str,
    result: Option<anyhow::Result<u64>>,
    diagnostics: &mut Vec<String>,
) -> Option<u64> {
    match result {
        Some(Ok(value)) => Some(value),
        Some(Err(error)) => {
            diagnostics.push(format!("could not read machine_info.{name}: {error:#}"));
            None
        }
        None => None,
    }
}
