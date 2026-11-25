use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_lsmod::scan_macos_lsmod_with_process_scan;
use crate::macos_processes::{
    MacosProcessResult, load_isf, read_virtual_bytes, read_virtual_u64, scan_macos_processes,
};

const MAX_RESULTS: usize = 16_384;
const MAX_DICT_ENTRIES: usize = 16_384;
const MAX_REGISTRY_NODES: usize = 100_000;
const MAX_NOTIFIERS: usize = 16_384;
const MAX_CHILDREN: usize = 16_384;
const MAX_STRING: usize = 4096;
const KERNEL_BASE: u64 = 0xffff_ff80_0000_0000;
const BANNER: &str = "Darwin Kernel Version 13.3.0";

#[derive(Clone, Debug, Serialize)]
pub struct MacosInterestHandler {
    pub service_name: String,
    pub interest: String,
    pub notifier_address: u64,
    pub handler_address: u64,
    pub handler_symbol: Option<String>,
    pub module: Option<String>,
    pub status: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosInterestHandlersResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub symbol_source: Option<String>,
    pub registry_root: Option<u64>,
    pub registry_entries: usize,
    pub handlers: Vec<MacosInterestHandler>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

pub fn scan_macos_interest_handlers(
    image: &MemoryImage,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosInterestHandlersResult> {
    let limit = max_results.clamp(1, MAX_RESULTS);
    let process_scan = scan_macos_processes(image, 100_000, symbols_path)?;
    let (Some(source), Some(root), Some(slide)) = (
        process_scan.symbol_source.as_deref(),
        process_scan.kernel_page_table_root,
        process_scan.kaslr_slide,
    ) else {
        return Ok(blocked(
            &process_scan,
            limit,
            "Exact-banner macOS symbols and captured kernel page tables are required.",
        ));
    };
    if !process_scan
        .kernel_banner
        .as_deref()
        .is_some_and(|banner| banner.contains(BANNER))
    {
        return Ok(blocked(
            &process_scan,
            limit,
            "The recovered IOKit class offsets currently support Darwin 13.3.0 (Mavericks 10.9.3) x64.",
        ));
    }
    let isf = load_isf(Path::new(source))?;
    let symbol = isf
        .pointer("/symbols/_ZL13gRegistryRoot/address")
        .or_else(|| isf.pointer("/symbols/gRegistryRoot/address"))
        .and_then(Value::as_u64)
        .context("matched ISF does not contain gRegistryRoot")?;
    let global = symbol
        .checked_add(slide)
        .context("gRegistryRoot address overflows")?;
    let registry_root = read_virtual_u64(image, root, global)?;
    if !kernel_ptr(registry_root) || registry_root % 8 != 0 {
        return Ok(incomplete(
            &process_scan,
            limit,
            global,
            0,
            format!("gRegistryRoot resolved to invalid pointer 0x{registry_root:x}"),
        ));
    }
    let module_list = scan_macos_lsmod_with_process_scan(image, &process_scan, 16_384)?;
    let modules = module_list.modules;
    let symbols = isf
        .pointer("/symbols")
        .and_then(Value::as_object)
        .context("ISF symbol table is invalid")?
        .iter()
        .filter_map(|(name, value)| {
            value
                .get("address")
                .and_then(Value::as_u64)
                .and_then(|address| address.checked_add(slide))
                .map(|address| (address, name.clone()))
        })
        .collect::<HashMap<_, _>>();

    let mut walker = RegistryWalker {
        image,
        root,
        symbols: &symbols,
        modules: &modules,
        seen_registry: HashSet::new(),
        handlers: Vec::new(),
        diagnostics: Vec::new(),
        registry_entries: 0,
        limit,
        truncated: process_scan.truncated,
    };
    walker.walk(registry_root, 0)?;
    let status = if walker.truncated
        || !walker.diagnostics.is_empty()
        || process_scan.status != "complete"
    {
        "incomplete"
    } else if walker.handlers.is_empty() {
        "not_found"
    } else {
        "found"
    };
    Ok(MacosInterestHandlersResult {
        extractor: "macos_interest_handlers",
        status,
        kernel_banner: process_scan.kernel_banner,
        symbol_source: Some(source.to_owned()),
        registry_root: Some(registry_root),
        registry_entries: walker.registry_entries,
        handlers: walker.handlers,
        result_limit: limit,
        truncated: walker.truncated,
        diagnostics: walker.diagnostics,
        limitations: vec![
            "Uses IORegistryEntry, IOCommand, OSCollection, and notifier offsets from the Volatility 2 Mavericks 10.9.3 x64 profile because those class layouts are absent from the local ISF.",
            "Handler attribution uses exact kernel symbol addresses and linked kext address ranges; UNKNOWN callbacks are not proof of hooking.",
            "Other macOS releases, power-management fallback service names, and image comparison remain pending.",
        ],
    })
}

struct RegistryWalker<'a> {
    image: &'a MemoryImage,
    root: u64,
    symbols: &'a HashMap<u64, String>,
    modules: &'a [crate::macos_lsmod::MacosKernelModule],
    seen_registry: HashSet<u64>,
    handlers: Vec<MacosInterestHandler>,
    diagnostics: Vec<String>,
    registry_entries: usize,
    limit: usize,
    truncated: bool,
}

impl RegistryWalker<'_> {
    fn walk(&mut self, address: u64, depth: usize) -> Result<()> {
        if self.handlers.len() >= self.limit {
            self.truncated = true;
            return Ok(());
        }
        if depth > 128 || !kernel_ptr(address) || address % 8 != 0 {
            self.diagnostics.push(format!(
                "IORegistry child pointer/depth invalid at 0x{address:x}"
            ));
            return Ok(());
        }
        if !self.seen_registry.insert(address) {
            return Ok(());
        }
        if self.seen_registry.len() > MAX_REGISTRY_NODES {
            self.truncated = true;
            self.diagnostics
                .push("IORegistry tree exceeded the 100,000-entry bound".into());
            return Ok(());
        }
        self.registry_entries += 1;
        let entry = match read_virtual_bytes(self.image, self.root, address, 40) {
            Ok(bytes) => bytes,
            Err(error) => {
                self.diagnostics.push(format!(
                    "IORegistryEntry 0x{address:x} unreadable: {error:#}"
                ));
                return Ok(());
            }
        };
        let registry = u64_at(&entry, 24)?;
        let properties = u64_at(&entry, 32)?;
        let registry_entries = match dictionary(self.image, self.root, registry) {
            Ok(value) => value,
            Err(error) => {
                self.diagnostics.push(format!(
                    "IORegistry table at 0x{registry:x} unreadable: {error:#}"
                ));
                return Ok(());
            }
        };
        let mut service_name = String::new();
        let mut children = Vec::new();
        for (key_ptr, value_ptr) in registry_entries {
            let key = read_osstring(self.image, self.root, key_ptr).unwrap_or_default();
            match key.as_str() {
                "IODeviceMemory" => {
                    if let Ok(name) = read_osstring(self.image, self.root, value_ptr) {
                        service_name = name;
                    }
                }
                "IOName" if service_name.is_empty() => {
                    if let Ok(name) = read_osstring(self.image, self.root, value_ptr) {
                        service_name = name;
                    }
                }
                "IOServiceChildLinks" => children.push(value_ptr),
                _ => {}
            }
        }
        let property_entries = match dictionary(self.image, self.root, properties) {
            Ok(value) => value,
            Err(error) => {
                self.diagnostics.push(format!(
                    "IORegistry properties at 0x{properties:x} unreadable: {error:#}"
                ));
                Vec::new()
            }
        };
        let mut property_map = HashMap::new();
        for (key_ptr, value_ptr) in &property_entries {
            if let Ok(key) = read_osstring(self.image, self.root, *key_ptr) {
                property_map.insert(key, *value_ptr);
            }
        }
        if service_name.is_empty() {
            if let Some(class) = property_map.get("IOClass") {
                service_name = read_osstring(self.image, self.root, *class)
                    .map(|name| format!("IOClass: {name}"))
                    .unwrap_or_default();
            }
        }
        if service_name.is_empty() {
            service_name = format!("IORegistryEntry@0x{address:x}");
        }
        for (key, command) in property_map
            .iter()
            .filter(|(key, _)| key.contains("nterest"))
        {
            self.walk_interest(&service_name, key, *command)?;
        }
        for child_array in children {
            if self.handlers.len() >= self.limit {
                self.truncated = true;
                break;
            }
            match read_array(self.image, self.root, child_array) {
                Ok(children) => {
                    for child in children {
                        self.walk(child, depth + 1)?;
                    }
                }
                Err(error) => self.diagnostics.push(format!(
                    "IOServiceChildLinks array at 0x{child_array:x} unreadable: {error:#}"
                )),
            }
        }
        Ok(())
    }

    fn walk_interest(&mut self, service: &str, interest: &str, command: u64) -> Result<()> {
        if !kernel_ptr(command) || command % 8 != 0 {
            self.diagnostics.push(format!(
                "interest property {interest} has invalid IOCommand pointer 0x{command:x}"
            ));
            return Ok(());
        }
        let command_bytes = match read_virtual_bytes(self.image, self.root, command, 32) {
            Ok(bytes) => bytes,
            Err(error) => {
                self.diagnostics
                    .push(format!("IOCommand 0x{command:x} unreadable: {error:#}"));
                return Ok(());
            }
        };
        let mut link = u64_at(&command_bytes, 16)?;
        let mut seen = HashSet::new();
        while link != 0 {
            if !kernel_ptr(link) || !seen.insert(link) {
                self.diagnostics.push(format!(
                    "interest chain {interest} stopped at invalid/repeated link 0x{link:x}"
                ));
                break;
            }
            if seen.len() > MAX_NOTIFIERS {
                self.truncated = true;
                self.diagnostics.push(format!(
                    "interest chain {interest} exceeded its notifier bound"
                ));
                break;
            }
            let notifier = match link.checked_sub(16) {
                Some(address) => address,
                None => {
                    self.diagnostics
                        .push(format!("interest chain {interest} link underflow"));
                    break;
                }
            };
            let bytes = match read_virtual_bytes(self.image, self.root, notifier, 80) {
                Ok(bytes) => bytes,
                Err(error) => {
                    self.diagnostics.push(format!(
                        "IOServiceInterestNotifier 0x{notifier:x} unreadable: {error:#}"
                    ));
                    break;
                }
            };
            let next = u64_at(&bytes, 16)?;
            let handler = u64_at(&bytes, 32)?;
            if handler != 0 {
                let symbol = self.symbols.get(&handler).cloned();
                let module = self
                    .modules
                    .iter()
                    .find(|module| {
                        module.module_address.is_some_and(|base| {
                            module.size > 0
                                && handler >= base
                                && handler < base.saturating_add(module.size)
                        })
                    })
                    .map(|module| module.name.clone());
                self.handlers.push(MacosInterestHandler {
                    service_name: service.to_owned(),
                    interest: interest.to_owned(),
                    notifier_address: notifier,
                    handler_address: handler,
                    handler_symbol: symbol,
                    module: module.clone(),
                    status: if module.is_some() || self.symbols.contains_key(&handler) {
                        "OK"
                    } else {
                        "UNKNOWN"
                    },
                });
                if self.handlers.len() >= self.limit {
                    self.truncated = true;
                    break;
                }
            }
            link = next;
        }
        Ok(())
    }
}

fn dictionary(image: &MemoryImage, root: u64, object: u64) -> Result<Vec<(u64, u64)>> {
    if !kernel_ptr(object) || object % 8 != 0 {
        anyhow::bail!("invalid OSDictionary pointer 0x{object:x}");
    }
    let bytes = read_virtual_bytes(image, root, object, 56)?;
    let entries = u64_at(&bytes, 24)?;
    let count = u32_at(&bytes, 32)? as usize;
    let capacity = u32_at(&bytes, 36)? as usize;
    if count > capacity || capacity > MAX_DICT_ENTRIES || (count > 0 && !kernel_ptr(entries)) {
        anyhow::bail!("invalid OSDictionary bounds ({count}/{capacity})");
    }
    let mut result = Vec::with_capacity(count);
    for index in 0..count {
        let entry_address = entries
            .checked_add((index * 16) as u64)
            .context("dictionary entry address overflow")?;
        let entry = read_virtual_bytes(image, root, entry_address, 16)?;
        let key = u64_at(&entry, 0)?;
        let value = u64_at(&entry, 8)?;
        if kernel_ptr(key) && kernel_ptr(value) {
            result.push((key, value));
        }
    }
    Ok(result)
}

fn read_array(image: &MemoryImage, root: u64, object: u64) -> Result<Vec<u64>> {
    if !kernel_ptr(object) || object % 8 != 0 {
        anyhow::bail!("invalid OSArray pointer 0x{object:x}");
    }
    let bytes = read_virtual_bytes(image, root, object, 56)?;
    let array = u64_at(&bytes, 24)?;
    let count = u32_at(&bytes, 32)? as usize;
    let capacity = u32_at(&bytes, 36)? as usize;
    if count > capacity || capacity > MAX_CHILDREN || (count > 0 && !kernel_ptr(array)) {
        anyhow::bail!("invalid OSArray bounds ({count}/{capacity})");
    }
    let mut result = Vec::with_capacity(count);
    for index in 0..count {
        let slot = array
            .checked_add((index * 8) as u64)
            .context("OSArray element address overflow")?;
        let child = read_virtual_u64(image, root, slot)?;
        if kernel_ptr(child) {
            result.push(child);
        }
    }
    Ok(result)
}

fn read_osstring(image: &MemoryImage, root: u64, object: u64) -> Result<String> {
    if !kernel_ptr(object) || object % 8 != 0 {
        anyhow::bail!("invalid OSString pointer 0x{object:x}");
    }
    let bytes = read_virtual_bytes(image, root, object, 32)?;
    let length = (u32_at(&bytes, 16)? as usize).min(MAX_STRING);
    let string = u64_at(&bytes, 24)?;
    if length == 0 || !kernel_ptr(string) {
        anyhow::bail!("invalid OSString fields");
    }
    let bytes = read_virtual_bytes(image, root, string, length)?;
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    Ok(String::from_utf8_lossy(&bytes[..end]).into_owned())
}

fn u32_at(bytes: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        bytes
            .get(offset..offset + 4)
            .context("truncated 32-bit field")?
            .try_into()?,
    ))
}
fn u64_at(bytes: &[u8], offset: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(
        bytes
            .get(offset..offset + 8)
            .context("truncated 64-bit field")?
            .try_into()?,
    ))
}
fn kernel_ptr(value: u64) -> bool {
    value >= KERNEL_BASE || value >= 0x0000_00ff_8000_0000
}
fn blocked(
    scan: &MacosProcessResult,
    limit: usize,
    diagnostic: &str,
) -> MacosInterestHandlersResult {
    MacosInterestHandlersResult {
        extractor: "macos_interest_handlers",
        status: "blocked",
        kernel_banner: scan.kernel_banner.clone(),
        symbol_source: scan.symbol_source.clone(),
        registry_root: None,
        registry_entries: 0,
        handlers: Vec::new(),
        result_limit: limit,
        truncated: false,
        diagnostics: vec![diagnostic.into()],
        limitations: vec!["Only the Mavericks 10.9.3 x64 class layout is currently supported."],
    }
}
fn incomplete(
    scan: &MacosProcessResult,
    limit: usize,
    global: u64,
    count: usize,
    diagnostic: String,
) -> MacosInterestHandlersResult {
    let mut result = blocked(
        scan,
        limit,
        "IORegistry traversal could not be completed safely.",
    );
    result.status = "incomplete";
    result.registry_root = Some(global);
    result.registry_entries = count;
    result.diagnostics = vec![diagnostic];
    result
}
