use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashSet;
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_processes::{
    load_isf, read_virtual_bytes, read_virtual_u64, scan_macos_processes,
};

const MAX_SYSCTLS: usize = 100_000;
const MAX_LISTS: usize = 4096;
const MAX_DEPTH: usize = 32;
const MAX_STRUCTURE_SIZE: usize = 4096;
const MAX_STRING_LENGTH: usize = 256;
const KERNEL_BASE: u64 = 0xffff_ff80_0000_0000;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct MacosSysctl {
    pub kernel_virtual_address: u64,
    pub name: String,
    pub number: i32,
    pub permissions: String,
    pub control_type: String,
    pub handler_address: Option<u64>,
    pub value: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosSysctlResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub kaslr_slide: Option<u64>,
    pub kernel_page_table_root: Option<u64>,
    pub symbol_source: Option<String>,
    pub list_status: &'static str,
    pub sysctls: Vec<MacosSysctl>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Walk the ISF-described sysctl OID tree and recover its handler/value fields.
pub fn scan_macos_sysctl(
    image: &MemoryImage,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosSysctlResult> {
    let max_results = max_results.clamp(1, MAX_SYSCTLS);
    let process_scan = scan_macos_processes(image, 100_000, symbols_path)?;
    let (Some(symbol_source), Some(kernel_root), Some(slide)) = (
        process_scan.symbol_source.as_deref(),
        process_scan.kernel_page_table_root,
        process_scan.kaslr_slide,
    ) else {
        return Ok(blocked_result(
            process_scan.kernel_banner,
            process_scan.kaslr_slide,
            process_scan.kernel_page_table_root,
            process_scan.symbol_source,
            max_results,
            process_scan.status,
            process_scan.limitations.join("; "),
        ));
    };

    let isf = load_isf(Path::new(symbol_source))?;
    let sysctl_type = type_info(&isf, "sysctl_oid")?;
    let sysctl_size = structure_size(sysctl_type, "sysctl_oid")?;
    let link_offset = field_offset(sysctl_type, "oid_link")?;
    let link_type = field_type(sysctl_type, "oid_link")?
        .get("name")
        .and_then(Value::as_str)
        .context("ISF sysctl_oid.oid_link does not identify its structure type")?;
    let next_offset = link_offset
        .checked_add(field_offset(type_info(&isf, link_type)?, "sle_next")?)
        .context("ISF sysctl next link offset overflows")?;
    let oid_name_offset = field_offset(sysctl_type, "oid_name")?;
    let number_offset = field_offset(sysctl_type, "oid_number")?;
    let kind_offset = field_offset(sysctl_type, "oid_kind")?;
    let arg1_offset = field_offset(sysctl_type, "oid_arg1")?;
    let handler_offset = field_offset(sysctl_type, "oid_handler")?;
    for (offset, size, field) in [
        (next_offset, 8usize, "oid_link.sle_next"),
        (oid_name_offset, 8, "oid_name"),
        (number_offset, 4, "oid_number"),
        (kind_offset, 4, "oid_kind"),
        (arg1_offset, 8, "oid_arg1"),
        (handler_offset, 8, "oid_handler"),
    ] {
        if offset.checked_add(size).is_none_or(|end| end > sysctl_size) {
            bail!("ISF field sysctl_oid.{field} exceeds its declared structure size");
        }
    }
    let list_symbol = isf
        .pointer("/symbols/sysctl__children/address")
        .and_then(Value::as_u64)
        .and_then(|address| address.checked_add(slide))
        .context("ISF sysctl__children symbol is missing or overflows after KASLR slide")?;
    let list_first_offset = field_offset(type_info(&isf, "sysctl_oid_list")?, "slh_first")?;
    let mut walker = SysctlWalker {
        image,
        kernel_root,
        isf: &isf,
        slide,
        sysctl_size,
        next_offset,
        oid_name_offset,
        number_offset,
        kind_offset,
        arg1_offset,
        handler_offset,
        list_first_offset,
        sysctls: Vec::new(),
        diagnostics: Vec::new(),
        seen_oids: HashSet::new(),
        seen_lists: HashSet::new(),
        max_results,
        truncated: process_scan.status != "complete",
    };
    walker.walk_list(list_symbol, 0)?;
    let status = if walker.truncated || !walker.diagnostics.is_empty() {
        "incomplete"
    } else if walker.sysctls.is_empty() {
        "not_found"
    } else {
        "found"
    };
    Ok(MacosSysctlResult {
        extractor: "macos_sysctl",
        status,
        kernel_banner: process_scan.kernel_banner,
        kaslr_slide: Some(slide),
        kernel_page_table_root: Some(kernel_root),
        symbol_source: Some(symbol_source.to_string()),
        list_status: if walker.truncated || !walker.diagnostics.is_empty() {
            "incomplete"
        } else {
            "complete"
        },
        sysctls: walker.sysctls,
        result_limit: max_results,
        truncated: walker.truncated,
        diagnostics: walker.diagnostics,
        limitations: vec![
            "Walks the profile-described sysctl OID tree and reports handler addresses, permission bits, and Volatility-compatible basic values for INT, STRING, QUAD, OPAQUE, and NODE entries.",
            "Requires exact-banner macOS symbols and captured x86_64 kernel page tables. The initial profile path covers Mavericks 10.9.3 x64; additional releases and image comparison remain pending.",
            "Handler module/symbol attribution and value decoding for types outside the supported basic cases are not included. Dynamic sysctl values may change after capture-time conditions or require invoking a handler, which MAE does not do.",
        ],
    })
}

struct SysctlWalker<'a> {
    image: &'a MemoryImage,
    kernel_root: u64,
    isf: &'a Value,
    slide: u64,
    sysctl_size: usize,
    next_offset: usize,
    oid_name_offset: usize,
    number_offset: usize,
    kind_offset: usize,
    arg1_offset: usize,
    handler_offset: usize,
    list_first_offset: usize,
    sysctls: Vec<MacosSysctl>,
    diagnostics: Vec<String>,
    seen_oids: HashSet<u64>,
    seen_lists: HashSet<u64>,
    max_results: usize,
    truncated: bool,
}

impl SysctlWalker<'_> {
    fn walk_list(&mut self, list_address: u64, depth: usize) -> Result<()> {
        if depth > MAX_DEPTH {
            self.diagnostics
                .push("sysctl child-tree recursion exceeded the 32-level safety bound".into());
            self.truncated = true;
            return Ok(());
        }
        if list_address == 0 {
            return Ok(());
        }
        if !is_kernel_pointer(list_address) || list_address % 8 != 0 {
            self.diagnostics.push(format!(
                "sysctl list head has an invalid address 0x{list_address:x}"
            ));
            return Ok(());
        }
        if !self.seen_lists.insert(list_address) {
            self.diagnostics.push(format!(
                "sysctl child-list cycle repeated at 0x{list_address:x}"
            ));
            return Ok(());
        }
        if self.seen_lists.len() > MAX_LISTS {
            self.diagnostics
                .push("sysctl tree exceeded the 4,096-list safety bound".into());
            self.truncated = true;
            return Ok(());
        }

        let mut current = match list_address.checked_add(self.list_first_offset as u64) {
            Some(address) => match read_virtual_u64(self.image, self.kernel_root, address) {
                Ok(first) => first,
                Err(error) => {
                    self.diagnostics.push(format!(
                        "unreadable sysctl list head at 0x{list_address:x}: {error:#}"
                    ));
                    return Ok(());
                }
            },
            None => {
                self.diagnostics
                    .push("sysctl list head first-pointer address overflows".into());
                return Ok(());
            }
        };
        let mut local_seen = HashSet::new();
        while current != 0 {
            if self.sysctls.len() >= self.max_results {
                self.truncated = true;
                break;
            }
            if !is_kernel_pointer(current) || current % 8 != 0 {
                self.diagnostics.push(format!(
                    "sysctl list contains invalid OID pointer 0x{current:x}"
                ));
                break;
            }
            if !local_seen.insert(current) || !self.seen_oids.insert(current) {
                self.diagnostics.push(format!(
                    "sysctl OID list cycle or duplicate at 0x{current:x}"
                ));
                break;
            }
            if self.seen_oids.len() > MAX_SYSCTLS {
                self.diagnostics
                    .push("sysctl tree exceeded the 100,000-OID safety bound".into());
                self.truncated = true;
                break;
            }
            let record =
                match read_virtual_bytes(self.image, self.kernel_root, current, self.sysctl_size) {
                    Ok(bytes) => bytes,
                    Err(error) => {
                        self.diagnostics
                            .push(format!("unreadable sysctl_oid at 0x{current:x}: {error:#}"));
                        break;
                    }
                };
            let name_pointer = read_u64(&record, self.oid_name_offset)?;
            let name = if is_kernel_pointer(name_pointer) {
                match read_c_string(self.image, self.kernel_root, name_pointer, 128) {
                    Ok(name) => name,
                    Err(error) => {
                        self.diagnostics.push(format!(
                            "unreadable sysctl name at OID 0x{current:x}: {error:#}"
                        ));
                        String::new()
                    }
                }
            } else {
                String::new()
            };
            if name.is_empty() {
                self.diagnostics
                    .push(format!("sysctl OID at 0x{current:x} has an empty name"));
                break;
            }

            let number = read_u32(&record, self.number_offset)? as i32;
            let kind = read_u32(&record, self.kind_offset)?;
            let arg1 = read_u64(&record, self.arg1_offset)?;
            let handler = read_u64(&record, self.handler_offset)?;
            let ctl_type = kind & 0x0f;
            if ctl_type == 1 && handler == 0 && arg1 != 0 {
                self.walk_list(arg1, depth + 1)?;
            }
            if self.sysctls.len() >= self.max_results {
                self.truncated = true;
                break;
            }
            let value = match self.value_for(&name, ctl_type, arg1) {
                Ok(value) => value,
                Err(error) => {
                    self.diagnostics.push(format!(
                        "sysctl value for {name} at 0x{current:x} is unavailable: {error:#}"
                    ));
                    "<unavailable>".to_string()
                }
            };
            self.sysctls.push(MacosSysctl {
                kernel_virtual_address: current,
                name,
                number,
                permissions: permissions(kind),
                control_type: ctl_type_name(ctl_type).to_string(),
                handler_address: (handler != 0).then_some(handler),
                value,
            });
            current = read_u64(&record, self.next_offset)?;
        }
        Ok(())
    }

    fn value_for(&mut self, name: &str, ctl_type: u32, arg1: u64) -> Result<String> {
        if arg1 == 0 {
            let symbol_name = match name {
                "hostname" => Some("hostname"),
                "nisdomainname" => Some("domainname"),
                _ => None,
            };
            if let Some(symbol_name) = symbol_name {
                return self.read_char_array_symbol(symbol_name);
            }
        }
        match ctl_type {
            1 => Ok("Node".to_string()),
            2 | 4 | 5 => {
                if !is_kernel_pointer(arg1) {
                    return Ok("-1".to_string());
                }
                let value = read_virtual_bytes(self.image, self.kernel_root, arg1, 4)?;
                Ok((read_u32(&value, 0)? as i32).to_string())
            }
            3 => {
                if !is_kernel_pointer(arg1) {
                    return Ok(String::new());
                }
                Ok(read_c_string(
                    self.image,
                    self.kernel_root,
                    arg1,
                    MAX_STRING_LENGTH,
                )?)
            }
            _ => Ok(ctl_type_name(ctl_type).to_string()),
        }
    }

    fn read_char_array_symbol(&self, name: &str) -> Result<String> {
        let symbol = self
            .isf
            .pointer(&format!("/symbols/{name}"))
            .with_context(|| format!("ISF does not contain sysctl value symbol {name}"))?;
        let address = symbol
            .get("address")
            .and_then(Value::as_u64)
            .and_then(|address| address.checked_add(self.slide))
            .with_context(|| format!("ISF sysctl value symbol {name} address is invalid"))?;
        let count = symbol
            .pointer("/type/count")
            .and_then(Value::as_u64)
            .and_then(|count| usize::try_from(count).ok())
            .filter(|count| (1..=MAX_STRING_LENGTH).contains(count))
            .with_context(|| {
                format!("ISF sysctl value symbol {name} is not a bounded char array")
            })?;
        read_c_string(self.image, self.kernel_root, address, count)
    }
}

fn type_info<'a>(isf: &'a Value, name: &str) -> Result<&'a Value> {
    isf.pointer(&format!("/user_types/{name}"))
        .with_context(|| format!("ISF does not describe {name}"))
}

fn structure_size(info: &Value, name: &str) -> Result<usize> {
    info.get("size")
        .and_then(Value::as_u64)
        .and_then(|size| usize::try_from(size).ok())
        .filter(|size| (8..=MAX_STRUCTURE_SIZE).contains(size))
        .with_context(|| format!("ISF {name} structure size is invalid"))
}

fn field_type<'a>(info: &'a Value, name: &str) -> Result<&'a Value> {
    info.pointer(&format!("/fields/{name}/type"))
        .with_context(|| format!("ISF does not provide {name} field type"))
}

fn field_offset(info: &Value, name: &str) -> Result<usize> {
    info.pointer(&format!("/fields/{name}/offset"))
        .and_then(Value::as_u64)
        .and_then(|offset| usize::try_from(offset).ok())
        .with_context(|| format!("ISF does not provide {name} field offset"))
}

fn read_c_string(
    image: &MemoryImage,
    root: u64,
    address: u64,
    max_length: usize,
) -> Result<String> {
    if max_length == 0 || max_length > MAX_STRING_LENGTH {
        bail!("sysctl string length exceeds the safety bound");
    }
    let bytes = read_virtual_bytes(image, root, address, max_length)?;
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    Ok(String::from_utf8_lossy(&bytes[..end]).trim().to_string())
}

fn read_u64(record: &[u8], offset: usize) -> Result<u64> {
    let bytes = record
        .get(offset..offset + 8)
        .context("sysctl pointer field is truncated")?;
    Ok(u64::from_le_bytes(bytes.try_into().expect("8-byte slice")))
}

fn read_u32(record: &[u8], offset: usize) -> Result<u32> {
    let bytes = record
        .get(offset..offset + 4)
        .context("sysctl integer field is truncated")?;
    Ok(u32::from_le_bytes(bytes.try_into().expect("4-byte slice")))
}

fn permissions(kind: u32) -> String {
    [0x8000_0000, 0x4000_0000, 0x0080_0000]
        .into_iter()
        .zip(['R', 'W', 'L'])
        .map(|(mask, label)| if kind & mask != 0 { label } else { '-' })
        .collect()
}

fn ctl_type_name(ctl_type: u32) -> &'static str {
    match ctl_type {
        1 => "CTLTYPE_NODE",
        2 => "CTLTYPE_INT",
        3 => "CTLTYPE_STRING",
        4 => "CTLTYPE_QUAD",
        5 => "CTLTYPE_OPAQUE",
        _ => "",
    }
}

fn is_kernel_pointer(address: u64) -> bool {
    address >= KERNEL_BASE || address >= 0x0000_00ff_8000_0000
}

fn blocked_result(
    banner: Option<String>,
    slide: Option<u64>,
    kernel_root: Option<u64>,
    symbol_source: Option<String>,
    max_results: usize,
    process_status: &'static str,
    diagnostic: String,
) -> MacosSysctlResult {
    MacosSysctlResult {
        extractor: "macos_sysctl",
        status: "blocked",
        kernel_banner: banner,
        kaslr_slide: slide,
        kernel_page_table_root: kernel_root,
        symbol_source,
        list_status: process_status,
        sysctls: Vec::new(),
        result_limit: max_results,
        truncated: false,
        diagnostics: vec![diagnostic],
        limitations: vec![
            "Requires exact-banner macOS symbols and captured x86_64 kernel page tables.",
            "The initial profile path covers Mavericks 10.9.3 x64; additional releases and image comparison remain pending.",
        ],
    }
}
