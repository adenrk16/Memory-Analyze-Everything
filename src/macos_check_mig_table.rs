use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashMap;
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_processes::{load_isf, read_virtual_bytes, scan_macos_processes};

const MAX_MIG_ENTRIES: usize = 1024;
const MAX_ENTRY_SIZE: usize = 4096;

#[derive(Clone, Debug, Serialize)]
pub struct MacosMigRoutine {
    pub index: i32,
    pub routine_address: u64,
    pub routine_name: Option<String>,
    pub classification: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosCheckMigTableResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub symbol_source: Option<String>,
    pub kaslr_slide: Option<u64>,
    pub table_address: Option<u64>,
    pub declared_entries: usize,
    pub routines: Vec<MacosMigRoutine>,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

/// Enumerate non-null MIG routines and compare their handlers with exact kernel symbols.
pub fn scan_macos_check_mig_table(
    image: &MemoryImage,
    symbols_path: Option<&Path>,
) -> Result<MacosCheckMigTableResult> {
    let process_scan = scan_macos_processes(image, 100_000, symbols_path)?;
    let (Some(symbol_source), Some(kernel_root), Some(slide)) = (
        process_scan.symbol_source.as_deref(),
        process_scan.kernel_page_table_root,
        process_scan.kaslr_slide,
    ) else {
        return Ok(blocked_result(process_scan));
    };
    let isf = load_isf(Path::new(symbol_source))?;
    let table_symbol = isf
        .pointer("/symbols/mig_buckets")
        .context("matched ISF has no mig_buckets symbol")?;
    let table_address = table_symbol
        .pointer("/address")
        .and_then(Value::as_u64)
        .and_then(|address| address.checked_add(slide))
        .context("ISF mig_buckets address is invalid")?;
    let declared_entries = table_symbol
        .pointer("/type/count")
        .and_then(Value::as_u64)
        .and_then(|count| usize::try_from(count).ok())
        .filter(|count| (1..=MAX_MIG_ENTRIES).contains(count))
        .context("ISF mig_buckets array count is invalid")?;
    let entry_name = table_symbol
        .pointer("/type/subtype/name")
        .and_then(Value::as_str)
        .context("ISF mig_buckets has no entry structure type")?;
    let entry_type = isf
        .pointer(&format!("/user_types/{entry_name}"))
        .with_context(|| format!("ISF does not describe MIG entry type {entry_name}"))?;
    let entry_size = entry_type
        .get("size")
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .filter(|size| (16..=MAX_ENTRY_SIZE).contains(size))
        .context("MIG entry size is invalid")?;
    let entry_size_u64 = u64::try_from(entry_size).context("MIG entry size does not fit u64")?;
    let num_offset = field_offset(entry_type, "num")?;
    let routine_offset = field_offset(entry_type, "routine")?;
    anyhow::ensure!(
        num_offset
            .checked_add(4)
            .is_some_and(|end| end <= entry_size_u64),
        "MIG num field exceeds entry"
    );
    anyhow::ensure!(
        routine_offset
            .checked_add(8)
            .is_some_and(|end| end <= entry_size_u64),
        "MIG routine field exceeds entry"
    );
    let symbols = exact_symbols(&isf, slide);
    let mut routines = Vec::new();
    let mut diagnostics = Vec::new();
    for slot in 0..declared_entries {
        let entry_address = table_address
            .checked_add((slot * entry_size) as u64)
            .context("MIG entry address overflows")?;
        let bytes = match read_virtual_bytes(image, kernel_root, entry_address, entry_size) {
            Ok(bytes) => bytes,
            Err(error) => {
                diagnostics.push(format!("mig_buckets[{slot}] is unreadable: {error:#}"));
                continue;
            }
        };
        let index = i32::from_le_bytes(
            bytes[num_offset as usize..num_offset as usize + 4]
                .try_into()
                .expect("validated 4-byte MIG index"),
        );
        let routine_address = u64::from_le_bytes(
            bytes[routine_offset as usize..routine_offset as usize + 8]
                .try_into()
                .expect("validated 8-byte MIG routine"),
        );
        if routine_address == 0 {
            continue;
        }
        let routine_name = symbols.get(&routine_address).cloned();
        routines.push(MacosMigRoutine {
            index,
            routine_address,
            classification: if routine_name.is_some() {
                "kernel_symbol"
            } else {
                "unresolved_handler"
            },
            routine_name,
        });
    }
    let status = if !diagnostics.is_empty() || process_scan.status != "complete" {
        "incomplete"
    } else if routines.is_empty() {
        "not_found"
    } else {
        "complete"
    };
    let mut limitations = process_scan.limitations;
    limitations.push("Reports non-null MIG routines and exact kernel symbol matches. A handler without an exact symbol is unresolved, not proof of a hook. Kext attribution, profiles without a described mig_buckets element type, broader releases, and image comparison remain pending.".into());
    Ok(MacosCheckMigTableResult {
        extractor: "macos_check_mig_table",
        status,
        kernel_banner: process_scan.kernel_banner,
        symbol_source: Some(symbol_source.to_string()),
        kaslr_slide: Some(slide),
        table_address: Some(table_address),
        declared_entries,
        routines,
        diagnostics,
        completed_checks: vec![
            "validated the exact-banner ISF, kernel version fields, KASLR slide, and BootPML4"
                .into(),
            format!("walked the {declared_entries}-entry ISF-described mig_buckets array"),
            "matched routine addresses against exact slid kernel symbols".into(),
        ],
        limitations,
    })
}

fn field_offset(entry: &Value, name: &str) -> Result<u64> {
    entry
        .pointer(&format!("/fields/{name}/offset"))
        .and_then(Value::as_u64)
        .with_context(|| format!("ISF MIG entry has no {name} offset"))
}

fn exact_symbols(isf: &Value, slide: u64) -> HashMap<u64, String> {
    isf.pointer("/symbols")
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(|symbols| symbols.iter())
        .filter_map(|(name, value)| {
            value
                .get("address")
                .and_then(Value::as_u64)
                .and_then(|address| address.checked_add(slide))
                .map(|address| (address, name.clone()))
        })
        .collect()
}

fn blocked_result(scan: crate::macos_processes::MacosProcessResult) -> MacosCheckMigTableResult {
    MacosCheckMigTableResult {
        extractor: "macos_check_mig_table",
        status: scan.status,
        kernel_banner: scan.kernel_banner,
        symbol_source: scan.symbol_source,
        kaslr_slide: scan.kaslr_slide,
        table_address: None,
        declared_entries: 0,
        routines: Vec::new(),
        diagnostics: scan.limitations.clone(),
        completed_checks: Vec::new(),
        limitations: scan.limitations,
    }
}
