use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::Value;
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_processes::{load_isf, read_virtual_bytes, scan_macos_processes};

const MAX_COMMAND_LINE_BYTES: usize = 4096;

#[derive(Clone, Debug, Serialize)]
pub struct MacosBootArgsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub profile_source: Option<String>,
    pub pe_state_address: Option<u64>,
    pub boot_args_address: Option<u64>,
    pub command_line: Option<String>,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

/// Recover XNU's boot command line through the profile-described `_PE_state` and `boot_args`.
pub fn scan_macos_boot_args(
    image: &MemoryImage,
    symbols_path: Option<&Path>,
) -> Result<MacosBootArgsResult> {
    let process_scan = scan_macos_processes(image, 1, symbols_path)?;
    let mut output = MacosBootArgsResult {
        extractor: "macos_boot_args",
        status: "incomplete",
        kernel_banner: process_scan.kernel_banner.clone(),
        profile_source: process_scan.symbol_source.clone(),
        pe_state_address: None,
        boot_args_address: None,
        command_line: None,
        diagnostics: Vec::new(),
        completed_checks: process_scan.completed_checks.clone(),
        limitations: vec![
            "Requires an exact-banner macOS ISF, captured x86_64 kernel page tables, and KASLR slide.",
            "Reads only the profile-described `_PE_state.bootArgs` pointer and `boot_args.CommandLine` array; additional boot arguments and image comparison are pending.",
        ]
        .into_iter()
        .map(str::to_string)
        .collect(),
    };
    let (Some(profile_source), Some(kernel_root), Some(slide)) = (
        process_scan.symbol_source.as_deref(),
        process_scan.kernel_page_table_root,
        process_scan.kaslr_slide,
    ) else {
        output.diagnostics.extend(process_scan.limitations);
        output
            .diagnostics
            .push("Matching ISF, kernel page-table root, or KASLR slide is unavailable.".into());
        return Ok(output);
    };
    let isf = load_isf(Path::new(profile_source))?;
    let Some((symbol_name, symbol)) = ["_PE_state", "PE_state"].iter().find_map(|name| {
        isf.pointer(&format!("/symbols/{name}"))
            .and_then(|symbol| symbol.get("address").and_then(Value::as_u64))
            .map(|address| (*name, address))
    }) else {
        output
            .diagnostics
            .push("Matched ISF does not contain the `_PE_state` symbol.".into());
        return Ok(output);
    };
    let pe_state = symbol
        .checked_add(slide)
        .context("slid _PE_state address overflows")?;
    output.pe_state_address = Some(pe_state);

    let pe_type = symbol_type_name(&isf, symbol_name)?;
    let pe_layout = structure(&isf, pe_type)?;
    let (boot_offset, boot_type) = field(pe_layout, "bootArgs")?;
    if type_kind(boot_type) != Some("pointer") {
        bail!("ISF {pe_type}.bootArgs is not a pointer");
    }
    let pointer_width = pointer_width(&isf, boot_type)?;
    if pointer_width != 8 {
        bail!("macOS boot-argument extraction requires an 8-byte bootArgs pointer");
    }
    let boot_field_end = boot_offset
        .checked_add(pointer_width as u64)
        .context("PE_state.bootArgs field range overflows")?;
    if boot_field_end > structure_size(pe_layout)? {
        bail!("ISF {pe_type}.bootArgs field exceeds the described structure size");
    }
    let boot_pointer_bytes = read_virtual_bytes(
        image,
        kernel_root,
        pe_state
            .checked_add(boot_offset)
            .context("bootArgs address overflows")?,
        pointer_width,
    )?;
    let boot_args = u64::from_le_bytes(
        boot_pointer_bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("bootArgs pointer read was not eight bytes"))?,
    );
    if !is_kernel_pointer(boot_args) {
        output.diagnostics.push(format!(
            "{pe_type}.bootArgs points to invalid address 0x{boot_args:x}."
        ));
        return Ok(output);
    }
    output.boot_args_address = Some(boot_args);

    let boot_type_name = pointer_subtype(boot_type)?;
    let boot_layout = structure(&isf, boot_type_name)?;
    let (command_offset, command_type) = field(boot_layout, "CommandLine")?;
    let command_length = array_length(command_type)?;
    let command_width = array_element_width(&isf, command_type)?;
    if command_width != 1 || command_length == 0 || command_length > MAX_COMMAND_LINE_BYTES {
        bail!("ISF boot_args.CommandLine is not a bounded one-byte character array");
    }
    let command_end = command_offset
        .checked_add(command_length as u64)
        .context("boot_args.CommandLine range overflows")?;
    if command_end > structure_size(boot_layout)? {
        bail!("ISF boot_args.CommandLine exceeds the described structure size");
    }
    let command_address = boot_args
        .checked_add(command_offset)
        .context("boot command-line address overflows")?;
    let command_bytes = read_virtual_bytes(image, kernel_root, command_address, command_length)?;
    let command_line = String::from_utf8_lossy(
        command_bytes
            .split(|byte| *byte == 0)
            .next()
            .unwrap_or_default(),
    )
    .into_owned();
    output.command_line = Some(command_line);
    output.status = "found";
    output.completed_checks.extend([
        format!("read slid {symbol_name} from the exact-banner ISF"),
        format!("dereferenced {pe_type}.bootArgs through captured kernel page tables"),
        "read the bounded profile-described boot_args.CommandLine array".into(),
    ]);
    Ok(output)
}

fn symbol_type_name<'a>(isf: &'a Value, symbol: &str) -> Result<&'a str> {
    isf.pointer(&format!("/symbols/{symbol}/type/name"))
        .and_then(Value::as_str)
        .with_context(|| format!("ISF symbol {symbol} has no structure type"))
}

fn structure<'a>(isf: &'a Value, name: &str) -> Result<&'a Value> {
    let layout = isf
        .pointer(&format!("/user_types/{name}"))
        .with_context(|| format!("ISF does not describe structure {name}"))?;
    if layout.pointer("/kind").and_then(Value::as_str) != Some("struct") {
        bail!("ISF type {name} is not a structure");
    }
    Ok(layout)
}

fn structure_size(layout: &Value) -> Result<u64> {
    layout
        .get("size")
        .and_then(Value::as_u64)
        .context("ISF structure has no valid size")
}

fn field<'a>(layout: &'a Value, name: &str) -> Result<(u64, &'a Value)> {
    let entry = layout
        .pointer(&format!("/fields/{name}"))
        .with_context(|| format!("ISF structure has no {name} field"))?;
    let offset = entry
        .get("offset")
        .and_then(Value::as_u64)
        .with_context(|| format!("ISF field {name} has no valid offset"))?;
    let field_type = entry
        .get("type")
        .with_context(|| format!("ISF field {name} has no type"))?;
    Ok((offset, field_type))
}

fn type_kind(value: &Value) -> Option<&str> {
    value.get("kind").and_then(Value::as_str)
}

fn pointer_width(isf: &Value, pointer_type: &Value) -> Result<usize> {
    let pointer_name = pointer_type
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("pointer");
    isf.pointer(&format!("/base_types/{pointer_name}/size"))
        .and_then(Value::as_u64)
        .and_then(|width| usize::try_from(width).ok())
        .context("ISF pointer width is unavailable")
}

fn pointer_subtype(pointer_type: &Value) -> Result<&str> {
    pointer_type
        .pointer("/subtype/name")
        .and_then(Value::as_str)
        .context("ISF bootArgs pointer has no named subtype")
}

fn array_length(array_type: &Value) -> Result<usize> {
    if type_kind(array_type) != Some("array") {
        bail!("ISF boot_args.CommandLine is not an array");
    }
    array_type
        .get("count")
        .and_then(Value::as_u64)
        .and_then(|count| usize::try_from(count).ok())
        .context("ISF CommandLine array has no valid element count")
}

fn array_element_width(isf: &Value, array_type: &Value) -> Result<usize> {
    let subtype = array_type
        .get("subtype")
        .context("ISF CommandLine array has no element subtype")?;
    if type_kind(subtype) != Some("base") {
        bail!("ISF CommandLine array elements are not base characters");
    }
    let name = subtype
        .get("name")
        .and_then(Value::as_str)
        .context("ISF CommandLine array element has no base type name")?;
    isf.pointer(&format!("/base_types/{name}/size"))
        .and_then(Value::as_u64)
        .and_then(|width| usize::try_from(width).ok())
        .context("ISF CommandLine character width is unavailable")
}

fn is_kernel_pointer(address: u64) -> bool {
    address >= 0xffff_ff80_0000_0000 && address < 0xffff_ffff_ffff_f000
}
