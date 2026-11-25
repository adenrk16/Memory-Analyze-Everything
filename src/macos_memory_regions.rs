use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashSet;
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_processes::{
    MacosProcess, MacosProcessResult, load_isf, read_virtual_u32, read_virtual_u64,
    scan_macos_processes,
};

const MAX_PROCESSES: usize = 100_000;
const MAX_REGIONS_PER_PROCESS: usize = 100_000;

#[derive(Clone, Debug, Serialize)]
pub struct MacosMemoryRegion {
    pub entry_address: u64,
    pub start: u64,
    pub end: u64,
    pub size: u64,
    pub protection: u32,
    pub protection_text: String,
    pub max_protection: u32,
    pub max_protection_text: String,
    pub object_offset: u64,
    pub shared: bool,
    pub sub_map: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosProcessMemoryRegions {
    pub pid: i32,
    pub name: String,
    pub kernel_virtual_address: u64,
    pub vm_map_address: Option<u64>,
    pub regions: Vec<MacosMemoryRegion>,
    pub status: &'static str,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosMemoryRegionsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub symbol_source: Option<String>,
    pub kernel_page_table_root: Option<u64>,
    pub kaslr_slide: Option<u64>,
    pub processes: Vec<MacosProcessMemoryRegions>,
    pub process_count: usize,
    pub region_count: usize,
    pub partial_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

/// Enumerate profile-described Darwin vm_map entries for the selected active processes.
pub fn scan_macos_memory_regions(
    image: &MemoryImage,
    pid_filter: Option<i32>,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosMemoryRegionsResult> {
    let process_scan = scan_macos_processes(image, MAX_PROCESSES, symbols_path)?;
    scan_macos_memory_regions_with_process_scan(image, &process_scan, pid_filter, max_results)
}

pub(crate) fn scan_macos_memory_regions_with_process_scan(
    image: &MemoryImage,
    process_scan: &MacosProcessResult,
    pid_filter: Option<i32>,
    max_results: usize,
) -> Result<MacosMemoryRegionsResult> {
    let max_results = max_results.clamp(1, MAX_PROCESSES);
    let Some(symbol_source) = process_scan.symbol_source.clone() else {
        return Ok(empty_result(
            process_scan.status,
            process_scan.kernel_banner.clone(),
            max_results,
            process_scan.limitations.clone(),
        ));
    };
    let Some(kernel_root) = process_scan.kernel_page_table_root else {
        return Ok(empty_result(
            process_scan.status,
            process_scan.kernel_banner.clone(),
            max_results,
            process_scan.limitations.clone(),
        ));
    };
    let isf = load_isf(Path::new(&symbol_source))?;
    let proc_fields = fields(&isf, "proc")?;
    let task_offset = field_offset(proc_fields, "task")?;
    let task_fields = fields(&isf, "task")?;
    let task_map_offset = field_offset(task_fields, "map")?;
    let map_type = pointer_subtype_name(task_fields, "map")?;
    let map_fields = fields(&isf, &map_type)?;
    let header_offset = field_offset(map_fields, "hdr")?;
    let header_type = aggregate_subtype_name(map_fields, "hdr")?;
    let header_fields = fields(&isf, &header_type)?;
    let links_offset = field_offset(header_fields, "links")?;
    let links_type = aggregate_subtype_name(header_fields, "links")?;
    let links_fields = fields(&isf, &links_type)?;
    let next_offset = field_offset(links_fields, "next")?;
    let previous_offset = field_offset(links_fields, "prev")?;
    let entry_start_offset = field_offset(links_fields, "start")?;
    let entry_end_offset = field_offset(links_fields, "end")?;
    let entry_type = pointer_subtype_name(links_fields, "next")?;
    let entry_fields = fields(&isf, &entry_type)?;
    let protection_offset = field_offset(entry_fields, "protection")?;
    let max_protection_offset = field_offset(entry_fields, "max_protection")?;
    let shared_offset = field_offset(entry_fields, "is_shared")?;
    let sub_map_offset = field_offset(entry_fields, "is_sub_map")?;
    let object_offset = field_offset(entry_fields, "offset")?;
    let protection_bits = bitfield(&isf, &entry_type, "protection")?;
    let max_protection_bits = bitfield(&isf, &entry_type, "max_protection")?;
    let shared_bit = bitfield(&isf, &entry_type, "is_shared")?;
    let sub_map_bit = bitfield(&isf, &entry_type, "is_sub_map")?;
    let entries_count_offset = field_offset(header_fields, "nentries")?;

    let selected: Vec<&MacosProcess> = process_scan
        .processes
        .iter()
        .filter(|process| pid_filter.is_none_or(|pid| process.pid == pid))
        .collect();
    let truncated = selected.len() > max_results;
    let mut processes = Vec::with_capacity(selected.len().min(max_results));
    for process in selected.into_iter().take(max_results) {
        processes.push(recover_process_regions(
            image,
            kernel_root,
            process,
            task_offset,
            task_map_offset,
            header_offset,
            links_offset,
            next_offset,
            previous_offset,
            entry_start_offset,
            entry_end_offset,
            protection_offset,
            max_protection_offset,
            shared_offset,
            sub_map_offset,
            object_offset,
            entries_count_offset,
            protection_bits,
            max_protection_bits,
            shared_bit,
            sub_map_bit,
        ));
    }
    let region_count = processes.iter().map(|process| process.regions.len()).sum();
    let partial_count = processes
        .iter()
        .filter(|process| process.status != "complete")
        .count();
    let mut limitations = process_scan.limitations.clone();
    if partial_count > 0 {
        limitations.push(format!(
            "vm_map entries were unavailable or inconsistent for {partial_count} of {} selected processes",
            processes.len()
        ));
    }
    if truncated {
        limitations.push(format!(
            "result limit {max_results} truncated the process list"
        ));
    }
    limitations.push(
        "The extractor reports vm_map metadata only; it does not imply that every mapped page is resident in the capture or recover backing-file paths.".into(),
    );
    let status = if process_scan.status == "complete" && partial_count == 0 && !truncated {
        "complete"
    } else {
        "incomplete"
    };
    Ok(MacosMemoryRegionsResult {
        extractor: "macos_memory_regions",
        status,
        kernel_banner: process_scan.kernel_banner.clone(),
        symbol_source: Some(symbol_source),
        kernel_page_table_root: process_scan.kernel_page_table_root,
        kaslr_slide: process_scan.kaslr_slide,
        process_count: processes.len(),
        region_count,
        partial_count,
        processes,
        result_limit: max_results,
        truncated,
        completed_checks: vec![
            "selected the ISF whose embedded Darwin banner exactly matches the image".into(),
            "resolved proc.task, task.map, vm_map header, and vm_map entry fields from the ISF"
                .into(),
            "validated entry bounds, list links, protection metadata, and the reported entry count"
                .into(),
        ],
        limitations,
    })
}

#[allow(clippy::too_many_arguments)]
fn recover_process_regions(
    image: &MemoryImage,
    kernel_root: u64,
    process: &MacosProcess,
    task_offset: u64,
    task_map_offset: u64,
    header_offset: u64,
    links_offset: u64,
    next_offset: u64,
    previous_offset: u64,
    start_offset: u64,
    end_offset: u64,
    protection_offset: u64,
    max_protection_offset: u64,
    shared_offset: u64,
    sub_map_offset: u64,
    object_offset: u64,
    entries_count_offset: u64,
    protection_bits: (u32, u32),
    max_protection_bits: (u32, u32),
    shared_bit: (u32, u32),
    sub_map_bit: (u32, u32),
) -> MacosProcessMemoryRegions {
    let failed = |map, message: String| MacosProcessMemoryRegions {
        pid: process.pid,
        name: process.name.clone(),
        kernel_virtual_address: process.kernel_virtual_address,
        vm_map_address: map,
        regions: Vec::new(),
        status: "incomplete",
        diagnostic: Some(message),
    };
    let read_kernel = |address| read_virtual_u64(image, kernel_root, address);
    let task = match read_kernel(process.kernel_virtual_address + task_offset) {
        Ok(value) if value != 0 => value,
        Ok(_) => return failed(None, "proc.task is null".into()),
        Err(error) => return failed(None, format!("cannot read proc.task: {error:#}")),
    };
    let map = match read_kernel(task + task_map_offset) {
        Ok(value) if value != 0 => value,
        Ok(_) => return failed(None, "task.map is null".into()),
        Err(error) => return failed(None, format!("cannot read task.map: {error:#}")),
    };
    let header = map + header_offset;
    let sentinel = header + links_offset;
    let expected_count = match read_virtual_u32(image, kernel_root, header + entries_count_offset) {
        Ok(count) if count <= MAX_REGIONS_PER_PROCESS as u32 => count as usize,
        Ok(count) => return failed(Some(map), format!("implausible vm_map.nentries={count}")),
        Err(error) => return failed(Some(map), format!("cannot read vm_map.nentries: {error:#}")),
    };
    let mut entry = match read_kernel(sentinel + next_offset) {
        Ok(value) => value,
        Err(error) => {
            return failed(
                Some(map),
                format!("cannot read vm_map header link: {error:#}"),
            );
        }
    };
    let mut previous = sentinel;
    let mut visited = HashSet::new();
    let mut regions = Vec::with_capacity(expected_count.min(4096));
    let mut diagnostic = None;
    while entry != sentinel {
        if !visited.insert(entry) {
            diagnostic = Some(format!("vm_map list repeated entry 0x{entry:x}"));
            break;
        }
        if visited.len() > MAX_REGIONS_PER_PROCESS {
            diagnostic = Some("vm_map exceeded the 100,000 entry safety bound".into());
            break;
        }
        let link = entry + links_offset;
        let Ok(back_link) = read_kernel(link + previous_offset) else {
            diagnostic = Some(format!("unreadable vm_map_entry.prev at 0x{entry:x}"));
            break;
        };
        if back_link != previous && diagnostic.is_none() {
            diagnostic = Some(format!(
                "vm_map entry 0x{entry:x} has prev link 0x{back_link:x}, expected 0x{previous:x}"
            ));
        }
        let (start, end, flags, max_flags, offset) = match (
            read_kernel(link + start_offset),
            read_kernel(link + end_offset),
            read_virtual_u32(image, kernel_root, entry + protection_offset),
            read_virtual_u32(image, kernel_root, entry + max_protection_offset),
            read_kernel(entry + object_offset),
        ) {
            (Ok(start), Ok(end), Ok(flags), Ok(max_flags), Ok(offset)) => {
                (start, end, flags, max_flags, offset)
            }
            _ => {
                diagnostic = Some(format!("unreadable vm_map entry fields at 0x{entry:x}"));
                break;
            }
        };
        if start >= end {
            if diagnostic.is_none() {
                diagnostic = Some(format!("invalid vm_map range 0x{start:x}..0x{end:x}"));
            }
            previous = link;
            entry = match read_kernel(link + next_offset) {
                Ok(value) => value,
                Err(error) => {
                    diagnostic = Some(format!("cannot read vm_map_entry.next: {error:#}"));
                    break;
                }
            };
            continue;
        }
        if regions
            .last()
            .is_some_and(|last: &MacosMemoryRegion| last.end > start)
            && diagnostic.is_none()
        {
            diagnostic = Some(format!(
                "vm_map entry range 0x{start:x}..0x{end:x} overlaps its predecessor"
            ));
        }
        let Ok(shared_flags) = read_virtual_u32(image, kernel_root, entry + shared_offset) else {
            diagnostic = Some(format!("unreadable vm_map_entry.is_shared at 0x{entry:x}"));
            break;
        };
        let Ok(sub_map_flags) = read_virtual_u32(image, kernel_root, entry + sub_map_offset) else {
            diagnostic = Some(format!("unreadable vm_map_entry.is_sub_map at 0x{entry:x}"));
            break;
        };
        let protection = extract_bits(flags, protection_bits);
        let max_protection = extract_bits(max_flags, max_protection_bits);
        regions.push(MacosMemoryRegion {
            entry_address: entry,
            start,
            end,
            size: end - start,
            protection,
            protection_text: protection_text(protection),
            max_protection,
            max_protection_text: protection_text(max_protection),
            object_offset: offset,
            shared: extract_bits(shared_flags, shared_bit) != 0,
            sub_map: extract_bits(sub_map_flags, sub_map_bit) != 0,
        });
        previous = link;
        entry = match read_kernel(link + next_offset) {
            Ok(value) => value,
            Err(error) => {
                diagnostic = Some(format!("cannot read vm_map_entry.next: {error:#}"));
                break;
            }
        };
    }
    if diagnostic.is_none() {
        let tail = match read_kernel(sentinel + previous_offset) {
            Ok(value) => value,
            Err(error) => {
                diagnostic = Some(format!("cannot read vm_map tail link: {error:#}"));
                0
            }
        };
        if diagnostic.is_none() && (tail != previous || regions.len() != expected_count) {
            diagnostic = Some(format!(
                "vm_map header reports {expected_count} entries, walked {}, tail_link_valid={}",
                regions.len(),
                tail == previous
            ));
        }
    }
    MacosProcessMemoryRegions {
        pid: process.pid,
        name: process.name.clone(),
        kernel_virtual_address: process.kernel_virtual_address,
        vm_map_address: Some(map),
        regions,
        status: if diagnostic.is_none() {
            "complete"
        } else {
            "incomplete"
        },
        diagnostic,
    }
}

fn protection_text(flags: u32) -> String {
    let mut text = String::with_capacity(3);
    text.push(if flags & 1 == 1 { 'r' } else { '-' });
    text.push(if flags & 3 == 3 { 'w' } else { '-' });
    text.push(if flags & 5 == 5 { 'x' } else { '-' });
    text
}

fn extract_bits(word: u32, (position, length): (u32, u32)) -> u32 {
    let shift = 32 - position - length;
    (word >> shift) & ((1u32 << length) - 1)
}

fn empty_result(
    status: &'static str,
    kernel_banner: Option<String>,
    result_limit: usize,
    limitations: Vec<String>,
) -> MacosMemoryRegionsResult {
    MacosMemoryRegionsResult {
        extractor: "macos_memory_regions",
        status,
        kernel_banner,
        symbol_source: None,
        kernel_page_table_root: None,
        kaslr_slide: None,
        processes: Vec::new(),
        process_count: 0,
        region_count: 0,
        partial_count: 0,
        result_limit,
        truncated: false,
        completed_checks: Vec::new(),
        limitations,
    }
}

fn fields<'a>(isf: &'a Value, name: &str) -> Result<&'a Value> {
    isf.pointer(&format!("/user_types/{name}/fields"))
        .with_context(|| format!("ISF does not describe {name} fields"))
}

fn field_offset(fields: &Value, name: &str) -> Result<u64> {
    fields
        .get(name)
        .and_then(|field| field.get("offset"))
        .and_then(Value::as_u64)
        .with_context(|| format!("ISF does not describe field {name}"))
}

fn member_type<'a>(fields: &'a Value, name: &str) -> Result<&'a Value> {
    fields
        .pointer(&format!("/{name}/type"))
        .with_context(|| format!("ISF does not describe field {name} type"))
}

fn pointer_subtype_name(fields: &Value, name: &str) -> Result<String> {
    member_type(fields, name)?
        .pointer("/subtype/name")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .with_context(|| format!("ISF field {name} has no pointer subtype"))
}

fn aggregate_subtype_name(fields: &Value, name: &str) -> Result<String> {
    member_type(fields, name)?
        .get("name")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .with_context(|| format!("ISF field {name} has no aggregate type"))
}

fn bitfield(isf: &Value, structure: &str, member: &str) -> Result<(u32, u32)> {
    let field = fields(isf, structure)?
        .get(member)
        .with_context(|| format!("ISF does not describe {structure}.{member}"))?;
    let ty = field.get("type").context("ISF member has no type")?;
    let position = ty
        .get("bit_position")
        .and_then(Value::as_u64)
        .context("ISF bitfield lacks bit_position")? as u32;
    let length = ty
        .get("bit_length")
        .and_then(Value::as_u64)
        .context("ISF bitfield lacks bit_length")? as u32;
    anyhow::ensure!(
        length > 0 && length <= 32 && position + length <= 32,
        "ISF bitfield is outside a 32-bit word"
    );
    Ok((position, length))
}

#[cfg(test)]
mod tests {
    use super::{extract_bits, protection_text};

    #[test]
    fn decodes_vm_protection_flags() {
        assert_eq!(protection_text(0), "---");
        assert_eq!(protection_text(1), "r--");
        assert_eq!(protection_text(3), "rw-");
        assert_eq!(protection_text(5), "r-x");
        assert_eq!(protection_text(7), "rwx");
        assert_eq!(protection_text(2), "---");
        assert_eq!(extract_bits(0b011 << 7, (22, 3)), 0b011);
    }
}
