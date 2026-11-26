use anyhow::{Context, Result, bail};
use iced_x86::{Decoder, DecoderOptions, Formatter, IntelFormatter};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::image::MemoryImage;
use crate::macos_memory_regions::{MacosMemoryRegion, scan_macos_memory_regions};
use crate::macos_processes::{load_isf, read_virtual_bytes, read_virtual_u32, read_virtual_u64};
use crate::x86_paging::read_virtual_range_x86_64;

const MAX_PROCESSES: usize = 100_000;
const SAMPLE_BYTES: usize = 64;
const MAX_DUMP_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Clone, Debug, Serialize)]
pub struct MacosMalfindCandidate {
    pub process_id: i32,
    pub process_name: String,
    pub start: u64,
    pub end: u64,
    pub protection: String,
    pub classification: &'static str,
    pub backing_path: Option<String>,
    pub backing_status: &'static str,
    pub sample_hex: Option<String>,
    pub disassembly: Vec<String>,
    pub sample_length: usize,
    pub sample_status: &'static str,
    pub diagnostic: Option<String>,
    pub dump: Option<MacosMalfindDump>,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosMalfindDump {
    pub output_path: PathBuf,
    pub bytes_written: u64,
    pub sha256: Option<String>,
    pub status: &'static str,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosMalfindProcess {
    pub process_id: i32,
    pub process_name: String,
    pub address_space_status: &'static str,
    pub diagnostic: Option<String>,
    pub candidate_count: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosMalfindResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub symbol_source: Option<String>,
    pub process_count: usize,
    pub candidates: Vec<MacosMalfindCandidate>,
    pub processes: Vec<MacosMalfindProcess>,
    pub candidate_count: usize,
    pub dump_requested: bool,
    pub dump_count: usize,
    pub dump_errors: usize,
    pub result_limit: usize,
    pub pid_filter: Option<i32>,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

/// Find writable-executable mappings and anonymous executable ranges, with a
/// bounded sample read through each task's CR3 and vnode backing paths.
pub fn scan_macos_malfind(
    image: &MemoryImage,
    pid_filter: Option<i32>,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosMalfindResult> {
    scan_macos_malfind_with_dump(image, pid_filter, max_results, symbols_path, None)
}

pub fn scan_macos_malfind_with_dump(
    image: &MemoryImage,
    pid_filter: Option<i32>,
    max_results: usize,
    symbols_path: Option<&Path>,
    dump_directory: Option<&Path>,
) -> Result<MacosMalfindResult> {
    let max_results = max_results.clamp(1, MAX_PROCESSES);
    let regions = scan_macos_memory_regions(image, pid_filter, MAX_PROCESSES, symbols_path)?;
    let Some(symbol_source) = regions.symbol_source.as_deref() else {
        return Ok(blocked_result(
            regions,
            max_results,
            pid_filter,
            dump_directory.is_some(),
        ));
    };
    let Some(kernel_root) = regions.kernel_page_table_root else {
        return Ok(blocked_result(
            regions,
            max_results,
            pid_filter,
            dump_directory.is_some(),
        ));
    };
    let Some(slide) = regions.kaslr_slide else {
        return Ok(blocked_result(
            regions,
            max_results,
            pid_filter,
            dump_directory.is_some(),
        ));
    };
    let isf = load_isf(Path::new(symbol_source))?;
    let map_entry_fields = type_fields(&isf, "vm_map_entry")?;
    let object_union_offset = field_offset(map_entry_fields, "object")?;
    let object_union_type = map_entry_fields
        .pointer("/object/type/name")
        .and_then(Value::as_str)
        .context("ISF vm_map_entry.object has no union type")?;
    let object_union_fields = type_fields(&isf, object_union_type)?;
    let vm_object_pointer_offset = field_offset(object_union_fields, "vm_object")?;
    let vm_object_fields = type_fields(&isf, "vm_object")?;
    let vm_object_size = type_size(&isf, "vm_object")?;
    let vm_object_shadow = field_offset(vm_object_fields, "shadow")?;
    let vm_object_pager = field_offset(vm_object_fields, "pager")?;
    let memory_object_fields = type_fields(&isf, "memory_object")?;
    let memory_object_size = type_size(&isf, "memory_object")?;
    let pager_ops = field_offset(memory_object_fields, "mo_pager_ops")?;
    let vnode_pager_fields = type_fields(&isf, "vnode_pager")?;
    let vnode_pager_size = type_size(&isf, "vnode_pager")?;
    let vnode_handle = field_offset(vnode_pager_fields, "vnode_handle")?;
    let vnode_fields = type_fields(&isf, "vnode")?;
    let vnode_size = type_size(&isf, "vnode")?;
    let vnode_name = field_offset(vnode_fields, "v_name")?;
    let vnode_parent = field_offset(vnode_fields, "v_parent")?;
    let vnode_pager_ops = isf
        .pointer("/symbols/vnode_pager_ops/address")
        .and_then(Value::as_u64)
        .and_then(|address| address.checked_add(slide))
        .context("ISF vnode_pager_ops symbol is missing or overflows after KASLR slide")?;
    let proc_fields = type_fields(&isf, "proc")?;
    let task_offset = field_offset(proc_fields, "task")?;
    let task_fields = type_fields(&isf, "task")?;
    let task_map_offset = field_offset(task_fields, "map")?;
    let map_type = pointer_subtype_name(task_fields, "map")?;
    let map_fields = type_fields(&isf, &map_type)?;
    let map_pmap_offset = field_offset(map_fields, "pmap")?;
    let pmap_type = pointer_subtype_name(map_fields, "pmap")?;
    let pmap_fields = type_fields(&isf, &pmap_type)?;
    let cr3_offset = field_offset(pmap_fields, "pm_cr3")?;
    let task_map_mode_offset = field_offset(pmap_fields, "pm_task_map")?;
    let mode_enum = pmap_fields
        .pointer("/pm_task_map/type/name")
        .and_then(Value::as_str)
        .context("ISF does not define pmap.pm_task_map enum")?;
    let mode_64 = isf
        .pointer(&format!("/enums/{mode_enum}/constants/TASK_MAP_64BIT"))
        .and_then(Value::as_u64)
        .context("ISF has no TASK_MAP_64BIT value")? as u32;

    let selected = &regions.processes;
    let mut results = Vec::new();
    let mut candidate_count = 0usize;
    let mut process_results = Vec::new();
    let mut truncated = regions.truncated || selected.len() > max_results;
    let mut saw_partial = regions.status != "complete";
    'processes: for region_process in selected.iter().take(max_results) {
        let process = region_process;
        let user_root = match process_cr3(
            image,
            kernel_root,
            process.kernel_virtual_address,
            task_offset,
            task_map_offset,
            map_pmap_offset,
            cr3_offset,
            task_map_mode_offset,
            mode_64,
        ) {
            Ok(root) => root,
            Err(error) => {
                process_results.push(MacosMalfindProcess {
                    process_id: process.pid,
                    process_name: process.name.clone(),
                    address_space_status: "unavailable",
                    diagnostic: Some(format!("cannot establish process page tables: {error:#}")),
                    candidate_count: 0,
                });
                saw_partial = true;
                continue;
            }
        };
        let mut per_process_count = 0;
        let mut stop_after_process = false;
        for region in &region_process.regions {
            if !region.protection_text.contains('x') {
                continue;
            }
            let backing = match resolve_backing(
                image,
                kernel_root,
                region.entry_address,
                region.sub_map,
                object_union_offset,
                vm_object_pointer_offset,
                vm_object_size,
                vm_object_shadow,
                vm_object_pager,
                memory_object_size,
                pager_ops,
                vnode_pager_size,
                vnode_handle,
                vnode_pager_ops,
                vnode_size,
                vnode_name,
                vnode_parent,
            ) {
                Ok(backing) => backing,
                Err(error) => {
                    saw_partial = true;
                    BackingInfo {
                        path: None,
                        status: "unknown",
                        diagnostic: Some(format!("backing lookup failed: {error:#}")),
                    }
                }
            };
            let Some(classification) = classify(region, backing.path.is_some(), backing.status)
            else {
                continue;
            };
            if results.len() >= max_results {
                truncated = true;
                stop_after_process = true;
                break;
            }
            let sample_length = region
                .end
                .saturating_sub(region.start)
                .min(SAMPLE_BYTES as u64) as usize;
            let (sample_hex, sample_status, sample_diagnostic) =
                match read_virtual_range_x86_64(image, user_root, region.start, sample_length) {
                    Ok(bytes) => (Some(hex(&bytes)), "readable", None),
                    Err(error) => (
                        None,
                        "unreadable",
                        Some(format!(
                            "process sample at 0x{:x} unavailable: {error:#}",
                            region.start
                        )),
                    ),
                };
            let diagnostic = match (backing.diagnostic.clone(), sample_diagnostic) {
                (Some(backing), Some(sample)) => Some(format!("{backing}; {sample}")),
                (Some(message), None) | (None, Some(message)) => Some(message),
                (None, None) => None,
            };
            let dump = dump_directory.map(|directory| {
                dump_candidate_region(image, user_root, process.pid, region, directory)
            });
            if dump.as_ref().is_some_and(|dump| dump.status != "complete") {
                saw_partial = true;
            }
            if backing.status == "unknown" {
                saw_partial = true;
            }
            if sample_status != "readable" {
                saw_partial = true;
            }
            results.push(MacosMalfindCandidate {
                process_id: process.pid,
                process_name: process.name.clone(),
                start: region.start,
                end: region.end,
                protection: region.protection_text.clone(),
                classification,
                backing_path: backing.path,
                backing_status: backing.status,
                disassembly: sample_hex
                    .as_deref()
                    .map(|sample| disassemble_sample(sample, region.start))
                    .unwrap_or_default(),
                sample_hex,
                sample_length,
                sample_status,
                diagnostic,
                dump,
            });
            per_process_count += 1;
            candidate_count += 1;
        }
        process_results.push(MacosMalfindProcess {
            process_id: process.pid,
            process_name: process.name.clone(),
            address_space_status: region_process.status,
            diagnostic: region_process.diagnostic.clone(),
            candidate_count: per_process_count,
        });
        if region_process.status != "complete" {
            saw_partial = true;
        }
        if stop_after_process {
            break 'processes;
        }
    }
    let status = if saw_partial || truncated {
        "partial"
    } else {
        "complete"
    };
    let mut limitations = vec![
        "The initial exact-symbol path supports the validated macOS Mavericks 10.9.3 x86_64 profile; other releases are not validated.".to_string(),
        "Only vnode-pager file backing is resolved; other pager types remain classified as executable mappings without a vnode path.".to_string(),
        "Samples are limited to 64 bytes and disassembly to 12 x86_64 instructions; decoding is illustrative, not control-flow validation.".to_string(),
        "Optional candidate dumps are capped at 256 MiB, require all bytes to be readable, and never overwrite an existing output file.".to_string(),
        "Image-backed comparison against Volatility Malfind remains pending.".to_string(),
    ];
    if truncated {
        limitations.push(format!(
            "result limit {max_results} truncated candidate output"
        ));
    }
    let dump_count = results
        .iter()
        .filter(|candidate| {
            candidate
                .dump
                .as_ref()
                .is_some_and(|dump| dump.status == "complete")
        })
        .count();
    let dump_errors = results
        .iter()
        .filter(|candidate| {
            candidate
                .dump
                .as_ref()
                .is_some_and(|dump| dump.status != "complete")
        })
        .count();
    Ok(MacosMalfindResult {
        extractor: "macos-malfind",
        status,
        kernel_banner: regions.kernel_banner,
        symbol_source: Some(symbol_source.to_string()),
        process_count: process_results.len(),
        candidates: results,
        processes: process_results,
        candidate_count,
        dump_requested: dump_directory.is_some(),
        dump_count,
        dump_errors,
        result_limit: max_results,
        pid_filter,
        truncated,
        completed_checks: vec![
            "selected active processes from the ISF-validated allproc list".into(),
            "used the ISF-described vm_map protections and region bounds".into(),
            "followed vm_object shadow chains and vnode pager operations to resolve file-backed executable mappings".into(),
            "verified x86_64 process map mode and read samples through each process CR3".into(),
            "decoded bounded samples as x86_64 instructions".into(),
        ],
        limitations,
    })
}

fn dump_candidate_region(
    image: &MemoryImage,
    user_root: u64,
    pid: i32,
    region: &MacosMemoryRegion,
    output_directory: &Path,
) -> MacosMalfindDump {
    let output_path = output_directory.join(format!(
        "pid.{pid}.vma.{:x}-{:x}.dmp",
        region.start, region.end
    ));
    let fail = |diagnostic: String| MacosMalfindDump {
        output_path: output_path.clone(),
        bytes_written: 0,
        sha256: None,
        status: "unavailable",
        diagnostic: Some(diagnostic),
    };
    if !output_directory.is_dir() {
        return fail(format!(
            "output directory does not exist: {}",
            output_directory.display()
        ));
    }
    let Some(length) = region
        .end
        .checked_sub(region.start)
        .filter(|length| *length > 0 && *length <= MAX_DUMP_BYTES)
        .and_then(|length| usize::try_from(length).ok())
    else {
        return fail("candidate mapping is invalid or exceeds the 256 MiB dump limit".into());
    };
    let bytes = match read_virtual_range_x86_64(image, user_root, region.start, length) {
        Ok(bytes) => bytes,
        Err(error) => {
            return fail(format!(
                "candidate mapping is not fully readable: {error:#}"
            ));
        }
    };
    let mut output = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&output_path)
    {
        Ok(output) => output,
        Err(error) => return fail(format!("cannot create dump without overwriting: {error}")),
    };
    if let Err(error) = output.write_all(&bytes).and_then(|_| output.sync_all()) {
        let _ = std::fs::remove_file(&output_path);
        return MacosMalfindDump {
            output_path,
            bytes_written: 0,
            sha256: None,
            status: "unavailable",
            diagnostic: Some(format!("failed to write candidate dump: {error}")),
        };
    }
    MacosMalfindDump {
        output_path,
        bytes_written: bytes.len() as u64,
        sha256: Some(format!("{:x}", Sha256::digest(&bytes))),
        status: "complete",
        diagnostic: None,
    }
}

fn disassemble_sample(hex: &str, address: u64) -> Vec<String> {
    if hex.len() % 2 != 0 {
        return Vec::new();
    }
    let Some(bytes) = hex
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            std::str::from_utf8(pair)
                .ok()
                .and_then(|value| u8::from_str_radix(value, 16).ok())
        })
        .collect::<Option<Vec<_>>>()
    else {
        return Vec::new();
    };
    let mut decoder = Decoder::with_ip(64, &bytes, address, DecoderOptions::NONE);
    let mut formatter = IntelFormatter::new();
    let mut output = Vec::new();
    while decoder.can_decode() && output.len() < 12 {
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            break;
        }
        let mut text = String::new();
        formatter.format(&instruction, &mut text);
        output.push(format!("{:#x}: {text}", instruction.ip()));
    }
    output
}

fn classify(
    region: &MacosMemoryRegion,
    has_vnode_path: bool,
    backing_status: &str,
) -> Option<&'static str> {
    match region.protection_text.as_str() {
        "rwx" => Some("writable_executable"),
        "r-x" if has_vnode_path => None,
        "r-x" if backing_status == "unknown" => Some("executable_backing_unresolved"),
        "r-x" if backing_status == "anonymous" => Some("anonymous_executable"),
        "r-x" => Some("executable_without_vnode_path"),
        "--x" if backing_status == "unknown" => Some("execute_only_backing_unresolved"),
        "--x" if backing_status == "anonymous" => Some("anonymous_execute_only"),
        "--x" if !has_vnode_path => Some("execute_only_without_vnode_path"),
        _ => None,
    }
}

pub(crate) struct BackingInfo {
    pub(crate) path: Option<String>,
    pub(crate) status: &'static str,
    pub(crate) diagnostic: Option<String>,
}

/// Resolve a vm_map entry's vnode pager when its vm_object chain is readable.
pub(crate) fn resolve_region_backing(
    image: &MemoryImage,
    kernel_root: u64,
    entry: u64,
    is_sub_map: bool,
    isf: &Value,
    slide: u64,
) -> Result<BackingInfo> {
    let entry_fields = type_fields(isf, "vm_map_entry")?;
    let object_union_offset = field_offset(entry_fields, "object")?;
    let union_name = entry_fields
        .pointer("/object/type/name")
        .and_then(Value::as_str)
        .context("ISF vm_map_entry.object has no union type")?;
    let object_union = type_fields(isf, union_name)?;
    let vm_object_pointer_offset = field_offset(object_union, "vm_object")?;
    let vm_object = type_fields(isf, "vm_object")?;
    let vm_object_size = type_size(isf, "vm_object")?;
    let shadow_offset = field_offset(vm_object, "shadow")?;
    let pager_offset = field_offset(vm_object, "pager")?;
    let memory_object = type_fields(isf, "memory_object")?;
    let memory_object_size = type_size(isf, "memory_object")?;
    let pager_ops_offset = field_offset(memory_object, "mo_pager_ops")?;
    let vnode_pager = type_fields(isf, "vnode_pager")?;
    let vnode_pager_size = type_size(isf, "vnode_pager")?;
    let vnode_handle_offset = field_offset(vnode_pager, "vnode_handle")?;
    let vnode = type_fields(isf, "vnode")?;
    let vnode_size = type_size(isf, "vnode")?;
    let vnode_name_offset = field_offset(vnode, "v_name")?;
    let vnode_parent_offset = field_offset(vnode, "v_parent")?;
    let expected_pager_ops = isf
        .pointer("/symbols/vnode_pager_ops/address")
        .and_then(Value::as_u64)
        .and_then(|address| address.checked_add(slide))
        .context("ISF vnode_pager_ops symbol is missing or overflows after KASLR slide")?;
    resolve_backing(
        image,
        kernel_root,
        entry,
        is_sub_map,
        object_union_offset,
        vm_object_pointer_offset,
        vm_object_size,
        shadow_offset,
        pager_offset,
        memory_object_size,
        pager_ops_offset,
        vnode_pager_size,
        vnode_handle_offset,
        expected_pager_ops,
        vnode_size,
        vnode_name_offset,
        vnode_parent_offset,
    )
}

#[allow(clippy::too_many_arguments)]
fn resolve_backing(
    image: &MemoryImage,
    kernel_root: u64,
    entry: u64,
    is_sub_map: bool,
    object_union_offset: u64,
    vm_object_pointer_offset: u64,
    vm_object_size: usize,
    shadow_offset: u64,
    pager_offset: u64,
    memory_object_size: usize,
    pager_ops_offset: u64,
    vnode_pager_size: usize,
    vnode_handle_offset: u64,
    expected_pager_ops: u64,
    vnode_size: usize,
    vnode_name_offset: u64,
    vnode_parent_offset: u64,
) -> Result<BackingInfo> {
    if is_sub_map {
        return Ok(BackingInfo {
            path: Some("sub_map".into()),
            status: "sub_map",
            diagnostic: None,
        });
    }
    let union = entry
        .checked_add(object_union_offset)
        .context("vm_map_entry.object address overflows")?;
    let mut object = read_virtual_u64(
        image,
        kernel_root,
        union
            .checked_add(vm_object_pointer_offset)
            .context("vm_map_object.vm_object address overflows")?,
    )?;
    if object == 0 {
        return Ok(BackingInfo {
            path: None,
            status: "anonymous",
            diagnostic: None,
        });
    }
    let mut seen = std::collections::HashSet::new();
    let mut reached_base_object = false;
    for _ in 0..256 {
        if !is_kernel_pointer(object) || !seen.insert(object) {
            bail!("invalid or cyclic vm_object shadow chain at 0x{object:x}");
        }
        let bytes = read_virtual_bytes(image, kernel_root, object, vm_object_size)?;
        let shadow = read_u64(&bytes, shadow_offset as usize)?;
        if shadow == 0 {
            reached_base_object = true;
            break;
        }
        object = shadow;
    }
    if !reached_base_object {
        bail!("vm_object shadow chain exceeds 256 entries");
    }
    let vm_object = read_virtual_bytes(image, kernel_root, object, vm_object_size)?;
    let pager = read_u64(&vm_object, pager_offset as usize)?;
    if pager == 0 || !is_kernel_pointer(pager) {
        return Ok(BackingInfo {
            path: None,
            status: "non_vnode",
            diagnostic: None,
        });
    }
    let memory_object = read_virtual_bytes(image, kernel_root, pager, memory_object_size)?;
    let ops = read_u64(&memory_object, pager_ops_offset as usize)?;
    if ops != expected_pager_ops {
        return Ok(BackingInfo {
            path: None,
            status: "non_vnode",
            diagnostic: None,
        });
    }
    let vnode_pager = read_virtual_bytes(image, kernel_root, pager, vnode_pager_size)?;
    let vnode_address = read_u64(&vnode_pager, vnode_handle_offset as usize)?;
    if vnode_address == 0 || !is_kernel_pointer(vnode_address) {
        return Ok(BackingInfo {
            path: None,
            status: "unknown",
            diagnostic: Some("vnode pager has an invalid vnode_handle".into()),
        });
    }
    let path = vnode_path(
        image,
        kernel_root,
        vnode_address,
        vnode_size,
        vnode_name_offset,
        vnode_parent_offset,
    )?;
    if path.is_empty() {
        Ok(BackingInfo {
            path: None,
            status: "unknown",
            diagnostic: Some("vnode pager resolved but vnode path is empty".into()),
        })
    } else {
        Ok(BackingInfo {
            path: Some(path),
            status: "file_backed",
            diagnostic: None,
        })
    }
}

fn vnode_path(
    image: &MemoryImage,
    root: u64,
    mut vnode: u64,
    vnode_size: usize,
    name_offset: u64,
    parent_offset: u64,
) -> Result<String> {
    let mut seen = std::collections::HashSet::new();
    let mut components = Vec::new();
    while vnode != 0 && components.len() < 1024 {
        if !is_kernel_pointer(vnode) || !seen.insert(vnode) {
            bail!("invalid or cyclic vnode parent chain at 0x{vnode:x}");
        }
        let bytes = read_virtual_bytes(image, root, vnode, vnode_size)?;
        let name = read_u64(&bytes, name_offset as usize)?;
        if name != 0 {
            let component = read_kernel_c_string(image, root, name, 255)?;
            if !component.is_empty() {
                components.push(component);
            }
        }
        vnode = read_u64(&bytes, parent_offset as usize)?;
    }
    if vnode != 0 {
        bail!("vnode parent chain exceeds 1,024 entries");
    }
    components.reverse();
    Ok(if components.is_empty() {
        String::new()
    } else {
        format!("/{}", components.join("/"))
    })
}

fn read_kernel_c_string(
    image: &MemoryImage,
    root: u64,
    mut address: u64,
    max: usize,
) -> Result<String> {
    let mut result = Vec::new();
    while result.len() < max {
        let page_remaining = (0x1000 - (address & 0xfff)) as usize;
        let count = (max - result.len()).min(page_remaining);
        let bytes = read_virtual_bytes(image, root, address, count)?;
        if let Some(end) = bytes.iter().position(|byte| *byte == 0) {
            result.extend_from_slice(&bytes[..end]);
            return Ok(String::from_utf8_lossy(&result).into_owned());
        }
        result.extend_from_slice(&bytes);
        address = address
            .checked_add(count as u64)
            .context("kernel string address overflows")?;
    }
    Ok(String::from_utf8_lossy(&result).into_owned())
}

fn is_kernel_pointer(address: u64) -> bool {
    address >= 0xffff_ff80_0000_0000 && address < 0xffff_ffff_ffff_f000 && address & 7 == 0
}

fn process_cr3(
    image: &MemoryImage,
    kernel_root: u64,
    process_address: u64,
    task_offset: u64,
    task_map_offset: u64,
    map_pmap_offset: u64,
    cr3_offset: u64,
    mode_offset: u64,
    mode_64: u32,
) -> Result<u64> {
    let task = read_virtual_u64(
        image,
        kernel_root,
        process_address
            .checked_add(task_offset)
            .context("proc.task address overflows")?,
    )?;
    if task == 0 {
        bail!("proc.task is null");
    }
    let map = read_virtual_u64(
        image,
        kernel_root,
        task.checked_add(task_map_offset)
            .context("task.map address overflows")?,
    )?;
    if map == 0 {
        bail!("task.map is null");
    }
    let pmap = read_virtual_u64(
        image,
        kernel_root,
        map.checked_add(map_pmap_offset)
            .context("vm_map.pmap address overflows")?,
    )?;
    if pmap == 0 {
        bail!("vm_map.pmap is null");
    }
    let map_mode = read_virtual_u32(
        image,
        kernel_root,
        pmap.checked_add(mode_offset)
            .context("pmap.pm_task_map address overflows")?,
    )?;
    if map_mode != mode_64 {
        bail!("unsupported process page-table mode {map_mode}");
    }
    let cr3 = read_virtual_u64(
        image,
        kernel_root,
        pmap.checked_add(cr3_offset)
            .context("pmap.pm_cr3 address overflows")?,
    )? & 0xffff_ffff_ffff_ffe0;
    if cr3 == 0 {
        bail!("pmap.pm_cr3 is zero");
    }
    Ok(cr3)
}

fn type_fields<'a>(isf: &'a Value, name: &str) -> Result<&'a Value> {
    isf.pointer(&format!("/user_types/{name}/fields"))
        .with_context(|| format!("ISF does not describe {name} fields"))
}
fn type_size(isf: &Value, name: &str) -> Result<usize> {
    isf.pointer(&format!("/user_types/{name}/size"))
        .and_then(Value::as_u64)
        .and_then(|size| usize::try_from(size).ok())
        .filter(|size| *size > 0 && *size <= 16 * 1024)
        .with_context(|| format!("ISF does not define a valid size for {name}"))
}
fn field_offset(fields: &Value, name: &str) -> Result<u64> {
    fields
        .pointer(&format!("/{name}/offset"))
        .and_then(Value::as_u64)
        .with_context(|| format!("ISF does not describe {name} offset"))
}
fn pointer_subtype_name(fields: &Value, name: &str) -> Result<String> {
    fields
        .pointer(&format!("/{name}/type/subtype/name"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .with_context(|| format!("ISF does not describe {name} pointer subtype"))
}
fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}
fn read_u64(bytes: &[u8], offset: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(
        bytes
            .get(offset..offset + 8)
            .context("truncated ISF-described macOS structure")?
            .try_into()?,
    ))
}
fn blocked_result(
    regions: crate::macos_memory_regions::MacosMemoryRegionsResult,
    max: usize,
    pid: Option<i32>,
    dump_requested: bool,
) -> MacosMalfindResult {
    MacosMalfindResult {
        extractor: "macos-malfind",
        status: regions.status,
        kernel_banner: regions.kernel_banner,
        symbol_source: regions.symbol_source,
        process_count: 0,
        candidates: Vec::new(),
        processes: Vec::new(),
        candidate_count: 0,
        dump_requested,
        dump_count: 0,
        dump_errors: 0,
        result_limit: max,
        pid_filter: pid,
        truncated: regions.truncated,
        completed_checks: Vec::new(),
        limitations: regions.limitations,
    }
}
