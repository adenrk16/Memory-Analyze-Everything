use anyhow::Result;
use memchr::memmem;
use serde::Serialize;
use std::collections::HashSet;
use std::path::Path;

use crate::image::MemoryImage;
use crate::windows_files::read_pdb_bitfield;
use crate::windows_kernel_modules::{
    discover_pdb_kernel_base_for_symbol, scan_windows_kernel_modules,
};
use crate::windows_processes::{WindowsProcessResult, scan_windows_processes};
use crate::windows_symbols::{
    read_windows_pdb_function_names, read_windows_pdb_symbol_rvas, read_windows_pdb_type_layouts,
};
use crate::x86_paging::read_virtual_range_windows_x86_64;

const MAX_CALLBACKS: usize = 100_000;
const MAX_LIST_ENTRIES: usize = 16_384;
const FAST_REF_MASK: u64 = 0xf;
const CALLBACK_FUNCTION_OFFSET: u64 = 8;
const BUGCHECK_ROUTINE_OFFSET: u64 = 16;
const BUGCHECK_COMPONENT_OFFSET: u64 = 40;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsCallback {
    pub callback_type: String,
    pub callback_address: u64,
    pub module: Option<String>,
    pub symbol: Option<String>,
    pub detail: Option<String>,
    pub source_address: Option<u64>,
    pub source_physical_address: Option<u64>,
    pub source_file_offset: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsCallbacksResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub symbol_source: Option<String>,
    pub kernel_base: Option<u64>,
    pub page_frame_source: &'static str,
    pub callbacks: Vec<WindowsCallback>,
    pub scanned_pool_tags: usize,
    pub pool_candidates: usize,
    pub rejected_pool_candidates: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Copy)]
struct CallbackSymbol {
    name: &'static str,
    entries: usize,
}

#[derive(Clone, Copy)]
struct PoolLayout {
    header_size: usize,
    tag_offset: usize,
    pool_index_bits: (u64, u64, u64),
    block_size_bits: (u64, u64, u64),
    pool_type_bits: (u64, u64, u64),
    pool_alignment: usize,
    device_size: Option<usize>,
    device_driver: Option<usize>,
    driver_size: Option<usize>,
    driver_major_functions: Option<usize>,
}

pub fn scan_windows_callbacks(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsCallbacksResult> {
    scan_windows_callbacks_with_pdb(image, max_results, None)
}

pub fn scan_windows_callbacks_with_pdb(
    image: &MemoryImage,
    max_results: usize,
    pdb_path: Option<&Path>,
) -> Result<WindowsCallbacksResult> {
    let processes = if let Some(path) = pdb_path {
        crate::windows_processes::scan_windows_processes_with_pdb(image, 100_000, path)?
    } else {
        scan_windows_processes(image, 100_000)?
    };
    extract_windows_callbacks(image, &processes, max_results)
}

pub fn extract_windows_callbacks(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    max_results: usize,
) -> Result<WindowsCallbacksResult> {
    let max_results = max_results.clamp(1, MAX_CALLBACKS);
    let Some(system) = processes.processes.iter().find(|process| process.pid == 4) else {
        return Ok(blocked(
            image,
            max_results,
            None,
            "PID 4 System is unavailable for kernel callback reads",
        ));
    };
    if system.directory_table_base == 0 {
        return Ok(blocked(
            image,
            max_results,
            None,
            "PID 4 System has no usable directory-table base",
        ));
    }
    let Some(pdb_path) = processes.symbol_source.as_deref() else {
        return Ok(blocked(
            image,
            max_results,
            None,
            "callback extraction requires an identity-matched AMD64 kernel PDB",
        ));
    };
    if !Path::new(pdb_path).is_file() {
        return Ok(blocked(
            image,
            max_results,
            Some(pdb_path.to_string()),
            "the matched kernel PDB is no longer available in the symbol cache",
        ));
    }
    let kernel_base = match discover_pdb_kernel_base_for_symbol(
        image,
        pdb_path,
        system.directory_table_base,
    )? {
        Some(base) => base,
        None => {
            return Ok(blocked(
                image,
                max_results,
                Some(pdb_path.to_string()),
                "the kernel base could not be validated against the matched PDB and page tables",
            ));
        }
    };

    let mut diagnostics = Vec::new();
    let mut callbacks = Vec::new();
    let mut truncated = false;
    let symbol_names = [
        "PspLoadImageNotifyRoutine",
        "PspCreateThreadNotifyRoutine",
        "PspCreateProcessNotifyRoutine",
        "KeBugCheckCallbackListHead",
        "KeBugCheckReasonCallbackListHead",
        "CmpCallBackVector",
        "CmpCallBackCount",
        "CallbackListHead",
    ];
    let symbol_rvas = read_windows_pdb_symbol_rvas(Path::new(pdb_path), &symbol_names)?;
    let notify_symbols = [
        CallbackSymbol {
            name: "PspLoadImageNotifyRoutine",
            entries: 8,
        },
        CallbackSymbol {
            name: "PspCreateThreadNotifyRoutine",
            entries: 64,
        },
        CallbackSymbol {
            name: "PspCreateProcessNotifyRoutine",
            entries: 64,
        },
    ];
    for spec in notify_symbols {
        let Some(rva) = symbol_rvas.get(spec.name).copied().flatten() else {
            diagnostics.push(format!("matched kernel PDB does not expose {}", spec.name));
            continue;
        };
        let Some(array_address) = kernel_base.checked_add(u64::from(rva)) else {
            diagnostics.push(format!("{} address overflowed the kernel base", spec.name));
            continue;
        };
        let byte_len = spec.entries * 8;
        let Ok(bytes) = read_virtual_range_windows_x86_64(
            image,
            system.directory_table_base,
            array_address,
            byte_len,
        ) else {
            diagnostics.push(format!(
                "{} array is unreadable at 0x{array_address:x}",
                spec.name
            ));
            continue;
        };
        for index in 0..spec.entries {
            let Some(raw_ref) = read_u64(&bytes, index * 8) else {
                diagnostics.push(format!("{} array entry {index} is truncated", spec.name));
                break;
            };
            let callback_block = raw_ref & !FAST_REF_MASK;
            if callback_block == 0 {
                continue;
            }
            if !is_kernel_pointer(callback_block) {
                diagnostics.push(format!(
                    "{} entry {index} contains noncanonical callback pointer 0x{callback_block:x}",
                    spec.name
                ));
                continue;
            }
            let Some(function_address) = callback_block
                .checked_add(CALLBACK_FUNCTION_OFFSET)
                .and_then(|address| read_virtual_u64(image, system.directory_table_base, address))
            else {
                diagnostics.push(format!(
                    "{} callback block 0x{callback_block:x} is unreadable",
                    spec.name
                ));
                continue;
            };
            if function_address == 0 || !is_kernel_pointer(function_address) {
                diagnostics.push(format!(
                    "{} callback block 0x{callback_block:x} has invalid function address 0x{function_address:x}",
                    spec.name
                ));
                continue;
            }
            if callbacks.len() >= max_results {
                truncated = true;
                break;
            }
            callbacks.push(WindowsCallback {
                callback_type: spec.name.to_string(),
                callback_address: function_address,
                module: None,
                symbol: None,
                detail: None,
                source_address: Some(callback_block),
                source_physical_address: None,
                source_file_offset: None,
            });
        }
        if truncated {
            break;
        }
    }

    if !truncated {
        append_bugcheck_callbacks(
            image,
            system.directory_table_base,
            kernel_base,
            symbol_rvas
                .get("KeBugCheckCallbackListHead")
                .copied()
                .flatten(),
            "KeBugCheckCallbackListHead",
            "KeBugCheckCallbackListHead",
            false,
            &mut callbacks,
            &mut diagnostics,
            max_results,
            &mut truncated,
        )?;
    }
    if !truncated {
        append_bugcheck_callbacks(
            image,
            system.directory_table_base,
            kernel_base,
            symbol_rvas
                .get("KeBugCheckReasonCallbackListHead")
                .copied()
                .flatten(),
            "KeBugCheckReasonCallbackListHead",
            "KeBugCheckReasonCallbackListHead",
            true,
            &mut callbacks,
            &mut diagnostics,
            max_results,
            &mut truncated,
        )?;
    }
    if !truncated {
        append_registry_callbacks(
            image,
            system.directory_table_base,
            kernel_base,
            &symbol_rvas,
            &mut callbacks,
            &mut diagnostics,
            max_results,
            &mut truncated,
        )?;
    }
    let (scanned_pool_tags, pool_candidates, rejected_pool_candidates) = if !truncated {
        scan_pool_callbacks(
            image,
            system.directory_table_base,
            pdb_path,
            max_results,
            &mut callbacks,
            &mut diagnostics,
            &mut truncated,
        )?
    } else {
        (0, 0, 0)
    };

    let modules = scan_windows_kernel_modules(image, 16_384)?;
    let mut requested_rvas = Vec::new();
    for callback in &mut callbacks {
        callback.module = modules
            .modules
            .iter()
            .find(|module| {
                module.active_list_member
                    && module
                        .dll_base
                        .checked_add(u64::from(module.size_of_image))
                        .is_some_and(|end| {
                            module.dll_base <= callback.callback_address
                                && callback.callback_address < end
                        })
            })
            .and_then(|module| module.base_name.clone());
        if callback
            .module
            .as_deref()
            .is_some_and(is_kernel_module_name)
            && let Some(rva) = callback
                .callback_address
                .checked_sub(kernel_base)
                .and_then(|rva| u32::try_from(rva).ok())
        {
            requested_rvas.push(rva);
        }
    }
    requested_rvas.sort_unstable();
    requested_rvas.dedup();
    let (function_names, symbols_truncated) =
        read_windows_pdb_function_names(Path::new(pdb_path), &requested_rvas)?;
    for callback in &mut callbacks {
        if callback
            .module
            .as_deref()
            .is_some_and(is_kernel_module_name)
            && let Some(rva) = callback
                .callback_address
                .checked_sub(kernel_base)
                .and_then(|rva| u32::try_from(rva).ok())
        {
            callback.symbol = function_names.get(&rva).cloned();
        }
    }
    if symbols_truncated {
        diagnostics.push("kernel PDB symbol scan reached its bound before resolving all requested callback addresses".into());
    }
    if modules.list_status != "complete" || modules.truncated {
        diagnostics.push("loaded kernel module list is incomplete; callback module attribution may be unavailable".into());
    }
    let status = if truncated || !diagnostics.is_empty() {
        "incomplete"
    } else if callbacks.is_empty() {
        "not_found"
    } else {
        "found"
    };
    Ok(WindowsCallbacksResult {
        extractor: "windows-callbacks",
        status,
        symbol_source: Some(pdb_path.to_string()),
        kernel_base: Some(kernel_base),
        page_frame_source: image.page_frame_source(),
        callbacks,
        scanned_pool_tags,
        pool_candidates,
        rejected_pool_candidates,
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks: vec![
            "kernel base was validated against the identity-matched PDB and PID 4 page tables".into(),
            "Psp image/thread/process notification arrays were read with Volatility-compatible capacities and fast-reference masking".into(),
            "bugcheck callback lists were traversed with reciprocal-link, pointer, cycle, and member bounds".into(),
            "legacy registry callback vectors or modern registry callback lists were read when their PDB symbols were available".into(),
            format!("scanned {scanned_pool_tags} callback pool tags; bounded candidates={pool_candidates}; rejected={rejected_pool_candidates}"),
            "callback owners and exact kernel PDB function symbols were resolved where available".into(),
        ],
        limitations: vec![
            "AMD64 PDB-backed notification arrays, bugcheck and registry callback lists, and IoFs/IoSh/Cbrb/DbCb/Pnp pool tags are covered. Pool rows use bounded structural checks and may include stale or freed allocations.",
            "x86 layouts, Pnp driver-object name/type validation, and image comparison are pending.",
            "A callback registration identifies a routine pointer and does not establish what the routine does or whether it ran.",
        ],
    })
}

#[allow(clippy::too_many_arguments)]
fn append_bugcheck_callbacks(
    image: &MemoryImage,
    dtb: u64,
    kernel_base: u64,
    symbol_rva: Option<u32>,
    symbol_name: &str,
    callback_type: &str,
    reason_callback: bool,
    callbacks: &mut Vec<WindowsCallback>,
    diagnostics: &mut Vec<String>,
    max_results: usize,
    truncated: &mut bool,
) -> Result<()> {
    let Some(rva) = symbol_rva else {
        diagnostics.push(format!("matched kernel PDB does not expose {symbol_name}"));
        return Ok(());
    };
    let Some(head) = kernel_base.checked_add(u64::from(rva)) else {
        diagnostics.push(format!("{symbol_name} address overflowed the kernel base"));
        return Ok(());
    };
    let Some(head_bytes) = read_virtual(image, dtb, head, 16) else {
        diagnostics.push(format!("{symbol_name} head is unreadable at 0x{head:x}"));
        return Ok(());
    };
    let Some(mut next) = read_u64(&head_bytes, 0) else {
        diagnostics.push(format!("{symbol_name} head is truncated"));
        return Ok(());
    };
    let Some(tail) = read_u64(&head_bytes, 8) else {
        diagnostics.push(format!("{symbol_name} tail is truncated"));
        return Ok(());
    };
    let mut previous = head;
    let mut visited = HashSet::new();
    let mut count = 0usize;
    while next != head {
        if count >= MAX_LIST_ENTRIES {
            diagnostics.push(format!("{symbol_name} reached the list-entry bound"));
            *truncated = true;
            return Ok(());
        }
        if !is_kernel_pointer(next) || !visited.insert(next) {
            diagnostics.push(format!(
                "{symbol_name} contains invalid or repeated entry 0x{next:x}"
            ));
            return Ok(());
        }
        let Some(entry) = read_virtual(image, dtb, next, 16) else {
            diagnostics.push(format!("{symbol_name} entry 0x{next:x} is unreadable"));
            return Ok(());
        };
        let Some(flink) = read_u64(&entry, 0) else {
            diagnostics.push(format!("{symbol_name} entry forward link is truncated"));
            return Ok(());
        };
        let Some(blink) = read_u64(&entry, 8) else {
            diagnostics.push(format!("{symbol_name} entry backward link is truncated"));
            return Ok(());
        };
        if blink != previous || (!is_kernel_pointer(flink) && flink != head) {
            diagnostics.push(format!(
                "{symbol_name} reciprocal links are inconsistent at 0x{next:x}"
            ));
            return Ok(());
        }
        let routine_offset = next.checked_add(BUGCHECK_ROUTINE_OFFSET);
        let routine = routine_offset.and_then(|address| read_virtual_u64(image, dtb, address));
        let Some(routine) = routine.filter(|address| is_kernel_pointer(*address)) else {
            diagnostics.push(format!(
                "{symbol_name} callback routine is unreadable or invalid at 0x{next:x}"
            ));
            previous = next;
            next = flink;
            count += 1;
            continue;
        };
        let component_ptr = next
            .checked_add(BUGCHECK_COMPONENT_OFFSET)
            .and_then(|address| read_virtual_u64(image, dtb, address));
        let detail = component_ptr
            .filter(|pointer| is_kernel_pointer(*pointer))
            .and_then(|pointer| read_ascii_string(image, dtb, pointer, 64));
        if callbacks.len() >= max_results {
            *truncated = true;
            return Ok(());
        }
        callbacks.push(WindowsCallback {
            callback_type: callback_type.to_string(),
            callback_address: routine,
            module: None,
            symbol: None,
            detail: detail.map(|component| {
                if reason_callback {
                    format!("Component: {component}")
                } else {
                    component
                }
            }),
            source_address: Some(next),
            source_physical_address: None,
            source_file_offset: None,
        });
        count += 1;
        previous = next;
        next = flink;
    }
    if tail != previous {
        diagnostics.push(format!(
            "{symbol_name} head backlink does not match the final entry"
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn append_registry_callbacks(
    image: &MemoryImage,
    dtb: u64,
    kernel_base: u64,
    symbols: &std::collections::HashMap<String, Option<u32>>,
    callbacks: &mut Vec<WindowsCallback>,
    diagnostics: &mut Vec<String>,
    max_results: usize,
    truncated: &mut bool,
) -> Result<()> {
    let callback_count_rva = symbols.get("CmpCallBackCount").copied().flatten();
    let callback_count_address =
        callback_count_rva.and_then(|rva| kernel_base.checked_add(u64::from(rva)));
    let callback_count =
        callback_count_address.and_then(|address| read_virtual_u32(image, dtb, address));
    if callback_count.is_none() {
        diagnostics.push(
            "registry callback count is unavailable from the matched PDB or PID 4 page tables"
                .into(),
        );
        return Ok(());
    }
    let callback_count = callback_count.unwrap_or_default() as usize;
    if callback_count == 0 {
        return Ok(());
    }
    let bounded_count = callback_count.min(MAX_LIST_ENTRIES);
    if callback_count > MAX_LIST_ENTRIES {
        diagnostics.push(format!(
            "registry callback count {callback_count} exceeds the {MAX_LIST_ENTRIES}-entry bound"
        ));
        *truncated = true;
    }

    if let Some(vector_rva) = symbols.get("CmpCallBackVector").copied().flatten() {
        let Some(vector_address) = kernel_base.checked_add(u64::from(vector_rva)) else {
            diagnostics.push("CmpCallBackVector address overflowed the kernel base".into());
            return Ok(());
        };
        let byte_len = bounded_count.saturating_mul(8);
        let Ok(entries) = read_virtual_range_windows_x86_64(image, dtb, vector_address, byte_len)
        else {
            diagnostics.push(format!(
                "CmpCallBackVector is unreadable at 0x{vector_address:x}"
            ));
            return Ok(());
        };
        for index in 0..bounded_count {
            let Some(raw_ref) = read_u64(&entries, index * 8) else {
                diagnostics.push(format!("CmpCallBackVector entry {index} is truncated"));
                break;
            };
            let callback_block = raw_ref & !FAST_REF_MASK;
            if callback_block == 0 {
                continue;
            }
            if !is_kernel_pointer(callback_block) {
                diagnostics.push(format!(
                    "CmpCallBackVector entry {index} has invalid pointer 0x{callback_block:x}"
                ));
                continue;
            }
            let function_address = callback_block
                .checked_add(CALLBACK_FUNCTION_OFFSET)
                .and_then(|address| read_virtual_u64(image, dtb, address));
            let Some(function_address) =
                function_address.filter(|address| is_kernel_pointer(*address))
            else {
                diagnostics.push(format!("registry callback block 0x{callback_block:x} has an unreadable or invalid function pointer"));
                continue;
            };
            if callbacks.len() >= max_results {
                *truncated = true;
                return Ok(());
            }
            callbacks.push(WindowsCallback {
                callback_type: "CmRegisterCallback".into(),
                callback_address: function_address,
                module: None,
                symbol: None,
                detail: None,
                source_address: Some(callback_block),
                source_physical_address: None,
                source_file_offset: None,
            });
        }
        return Ok(());
    }

    let Some(list_rva) = symbols.get("CallbackListHead").copied().flatten() else {
        diagnostics.push(
            "neither legacy CmpCallBackVector nor modern CallbackListHead is available".into(),
        );
        return Ok(());
    };
    let Some(head) = kernel_base.checked_add(u64::from(list_rva)) else {
        diagnostics.push("CallbackListHead address overflowed the kernel base".into());
        return Ok(());
    };
    let Some(head_bytes) = read_virtual(image, dtb, head, 16) else {
        diagnostics.push(format!("CallbackListHead is unreadable at 0x{head:x}"));
        return Ok(());
    };
    let Some(mut next) = read_u64(&head_bytes, 0) else {
        diagnostics.push("CallbackListHead forward link is truncated".into());
        return Ok(());
    };
    let Some(tail) = read_u64(&head_bytes, 8) else {
        diagnostics.push("CallbackListHead backward link is truncated".into());
        return Ok(());
    };
    let mut previous = head;
    let mut visited = HashSet::new();
    let mut seen = 0usize;
    while next != head {
        if seen >= bounded_count || seen >= MAX_LIST_ENTRIES {
            diagnostics.push(format!(
                "CallbackListHead contains more entries than the reported count {callback_count}"
            ));
            *truncated = true;
            return Ok(());
        }
        if !is_kernel_pointer(next) || !visited.insert(next) {
            diagnostics.push(format!(
                "CallbackListHead has an invalid or repeated link 0x{next:x}"
            ));
            return Ok(());
        }
        let Some(entry) = read_virtual(image, dtb, next, 64) else {
            diagnostics.push(format!("registry callback entry 0x{next:x} is unreadable"));
            return Ok(());
        };
        let Some(flink) = read_u64(&entry, 0) else {
            diagnostics.push("registry callback forward link is truncated".into());
            return Ok(());
        };
        let Some(blink) = read_u64(&entry, 8) else {
            diagnostics.push("registry callback backward link is truncated".into());
            return Ok(());
        };
        if blink != previous || (!is_kernel_pointer(flink) && flink != head) {
            diagnostics.push(format!(
                "registry callback reciprocal links are inconsistent at 0x{next:x}"
            ));
            return Ok(());
        }
        let Some(function_address) =
            read_u64(&entry, 40).filter(|address| is_kernel_pointer(*address))
        else {
            diagnostics.push(format!(
                "registry callback entry 0x{next:x} has invalid function address"
            ));
            previous = next;
            next = flink;
            seen += 1;
            continue;
        };
        if callbacks.len() >= max_results {
            *truncated = true;
            return Ok(());
        }
        let altitude = read_unicode_string(image, dtb, next.saturating_add(48));
        callbacks.push(WindowsCallback {
            callback_type: "CmRegisterCallbackEx".into(),
            callback_address: function_address,
            module: None,
            symbol: None,
            detail: altitude.map(|value| format!("Altitude: {value}")),
            source_address: Some(next),
            source_physical_address: None,
            source_file_offset: None,
        });
        previous = next;
        next = flink;
        seen += 1;
    }
    if tail != previous {
        diagnostics.push(
            "CallbackListHead backlink does not match the final registry callback entry".into(),
        );
    }
    if seen != callback_count {
        diagnostics.push(format!("CmpCallBackCount reports {callback_count} entries, but {seen} modern registry callback entries were traversed"));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn scan_pool_callbacks(
    image: &MemoryImage,
    dtb: u64,
    pdb_path: &str,
    max_results: usize,
    callbacks: &mut Vec<WindowsCallback>,
    diagnostics: &mut Vec<String>,
    truncated: &mut bool,
) -> Result<(usize, usize, usize)> {
    let types = match read_windows_pdb_type_layouts(
        Path::new(pdb_path),
        &["_POOL_HEADER", "_DEVICE_OBJECT", "_DRIVER_OBJECT"],
    ) {
        Ok(types) => types,
        Err(error) => {
            diagnostics.push(format!(
                "could not read PDB pool/device/driver layouts: {error:#}"
            ));
            return Ok((0, 0, 0));
        }
    };
    let Some(pool) = types.get("_POOL_HEADER") else {
        diagnostics
            .push("matched PDB does not provide _POOL_HEADER for callback pool scans".into());
        return Ok((0, 0, 0));
    };
    let member = |type_name: &str, name: &str| -> Option<usize> {
        types
            .get(type_name)?
            .members
            .get(name)
            .copied()
            .and_then(|offset| usize::try_from(offset).ok())
    };
    let Some(pool_header_size) = usize::try_from(pool.size).ok() else {
        diagnostics.push("PDB _POOL_HEADER size is invalid".into());
        return Ok((0, 0, 0));
    };
    let Some(pool_tag_offset) = member("_POOL_HEADER", "PoolTag") else {
        diagnostics.push("PDB _POOL_HEADER has no PoolTag offset".into());
        return Ok((0, 0, 0));
    };
    let (Some(pool_index_bits), Some(block_size_bits), Some(pool_type_bits)) = (
        pool.bitfields.get("PoolIndex").copied(),
        pool.bitfields.get("BlockSize").copied(),
        pool.bitfields.get("PoolType").copied(),
    ) else {
        diagnostics
            .push("PDB _POOL_HEADER is missing PoolIndex, BlockSize, or PoolType bitfields".into());
        return Ok((0, 0, 0));
    };
    let device_size = types
        .get("_DEVICE_OBJECT")
        .and_then(|layout| usize::try_from(layout.size).ok());
    let device_driver = member("_DEVICE_OBJECT", "DriverObject");
    let driver_size = types
        .get("_DRIVER_OBJECT")
        .and_then(|layout| usize::try_from(layout.size).ok());
    let driver_major_functions = member("_DRIVER_OBJECT", "MajorFunction");
    if pool_header_size != 0x10 || pool_tag_offset != 4 {
        diagnostics.push(
            "PDB _POOL_HEADER layout does not match the bounded AMD64 callback scanner".into(),
        );
        return Ok((0, 0, 0));
    }
    let layout = PoolLayout {
        header_size: pool_header_size,
        tag_offset: pool_tag_offset,
        pool_index_bits,
        block_size_bits,
        pool_type_bits,
        pool_alignment: 16,
        device_size,
        device_driver,
        driver_size,
        driver_major_functions,
    };
    let shutdown_layout_available = layout
        .device_driver
        .zip(layout.device_size)
        .is_some_and(|(offset, size)| offset.checked_add(8).is_some_and(|end| end <= size))
        && layout
            .driver_major_functions
            .zip(layout.driver_size)
            .is_some_and(|(offset, size)| {
                offset.checked_add(28 * 8).is_some_and(|end| end <= size)
            });
    let tags: [(&[u8; 4], &str, usize, usize, Option<usize>); 7] = [
        (
            b"IoFs",
            "IoRegisterFsRegistrationChange",
            48,
            usize::MAX,
            None,
        ),
        (
            b"IoSh",
            "IoRegisterShutdownNotification",
            24,
            usize::MAX,
            None,
        ),
        (b"Cbrb", "GenericKernelCallback", 24, usize::MAX, None),
        (b"DbCb", "DbgSetDebugPrintCallback", 0x20, 0x40, None),
        (
            b"Pnp9",
            "IoRegisterPlugPlayNotification",
            0x30,
            usize::MAX,
            Some(1),
        ),
        (
            b"PnpD",
            "IoRegisterPlugPlayNotification",
            0x40,
            usize::MAX,
            Some(1),
        ),
        (
            b"PnpC",
            "IoRegisterPlugPlayNotification",
            0x38,
            usize::MAX,
            Some(1),
        ),
    ];
    let mut scanned_tags = 0usize;
    let mut pool_candidates = 0usize;
    let mut rejected = 0usize;
    let mut seen = HashSet::new();
    image.scan_image_chunks_while(0x1000, |physical_start, file_start, owned_len, bytes| {
        for (tag, callback_type, minimum_object_size, maximum_allocation_size, expected_pool_index) in tags {
            for tag_offset in memmem::find_iter(bytes, tag) {
                if tag_offset >= owned_len || tag_offset < layout.tag_offset {
                    continue;
                }
                scanned_tags = scanned_tags.saturating_add(1);
                let pool_offset = tag_offset - layout.tag_offset;
                let Some(header_end) = pool_offset.checked_add(layout.header_size) else {
                    rejected = rejected.saturating_add(1);
                    continue;
                };
                let Some(header) = bytes.get(pool_offset..header_end) else {
                    rejected = rejected.saturating_add(1);
                    continue;
                };
                let pool_index = read_pdb_bitfield(header, layout.pool_index_bits)
                    .unwrap_or(u64::MAX) as usize;
                let block_size = read_pdb_bitfield(header, layout.block_size_bits)
                    .unwrap_or(0) as usize;
                let pool_type = read_pdb_bitfield(header, layout.pool_type_bits)
                    .unwrap_or(u64::MAX) as u8;
                let pool_kind = if pool_type == 0 {
                    "free"
                } else if pool_type.is_multiple_of(2) {
                    "nonpaged"
                } else {
                    "paged"
                };
                let allocation_size = block_size.saturating_mul(layout.pool_alignment);
                let object_size = match tag {
                    b"IoFs" => 48,
                    b"IoSh" => 24,
                    b"Cbrb" => 24,
                    b"DbCb" => 0x18,
                    b"Pnp9" => 0x30,
                    b"PnpD" => 0x40,
                    b"PnpC" => 0x38,
                    _ => 0,
                };
                if block_size == 0
                    || expected_pool_index.is_some_and(|expected| pool_index != expected)
                    || allocation_size < minimum_object_size
                    || allocation_size > maximum_allocation_size
                    || allocation_size > 1024 * 1024
                    || allocation_size < layout.header_size.saturating_add(object_size)
                {
                    rejected = rejected.saturating_add(1);
                    continue;
                }
                pool_candidates = pool_candidates.saturating_add(1);
                let Some(object_offset) = pool_offset.checked_add(layout.header_size) else {
                    rejected = rejected.saturating_add(1);
                    continue;
                };
                let Some(object_end) = object_offset.checked_add(object_size) else {
                    rejected = rejected.saturating_add(1);
                    continue;
                };
                let Some(object) = bytes.get(object_offset..object_end) else {
                    rejected = rejected.saturating_add(1);
                    continue;
                };
                let (callback_address, detail) = match tag {
                    b"IoFs" => (read_u64(object, 24), None),
                    b"Cbrb" => (read_u64(object, 8), None),
                    b"DbCb" => (read_u64(object, 16), None),
                    b"Pnp9" | b"PnpD" | b"PnpC" => {
                        let category = read_u32(object, 16).unwrap_or(0);
                        let name = match category {
                            0 => "EventCategoryReserved",
                            1 => "EventCategoryHardwareProfileChange",
                            2 => "EventCategoryDeviceInterfaceChange",
                            3 => "EventCategoryTargetDeviceChange",
                            4 => "EventCategoryKernelSoftRestart",
                            _ => {
                                rejected = rejected.saturating_add(1);
                                continue;
                            }
                        };
                        (read_u64(object, 32), Some(name.to_string()))
                    }
                    b"IoSh" => {
                        if !shutdown_layout_available {
                            rejected = rejected.saturating_add(1);
                            continue;
                        }
                        let Some(device) = read_u64(object, 16).filter(|value| is_kernel_pointer(*value)) else {
                            rejected = rejected.saturating_add(1);
                            continue;
                        };
                        let driver_offset = layout.device_driver.unwrap_or(usize::MAX);
                        let Some(driver) = device
                            .checked_add(driver_offset as u64)
                            .and_then(|address| read_virtual_u64(image, dtb, address))
                            .filter(|value| is_kernel_pointer(*value))
                        else {
                            rejected = rejected.saturating_add(1);
                            continue;
                        };
                        let major_offset = layout.driver_major_functions.unwrap_or(usize::MAX)
                            .saturating_add(16 * 8);
                        if major_offset.saturating_add(8) > layout.driver_size.unwrap_or(0) {
                            rejected = rejected.saturating_add(1);
                            continue;
                        }
                        (driver.checked_add(major_offset as u64).and_then(|address| read_virtual_u64(image, dtb, address)), None)
                    }
                    _ => (None, None),
                };
                let Some(callback_address) = callback_address.filter(|address| is_kernel_pointer(*address)) else {
                    rejected = rejected.saturating_add(1);
                    continue;
                };
                let file_offset = file_start.saturating_add(object_offset as u64);
                if !seen.insert(file_offset) {
                    continue;
                }
                if callbacks.len() >= max_results {
                    *truncated = true;
                    return Ok(false);
                }
                let pool_tag = std::str::from_utf8(tag).unwrap_or("????");
                callbacks.push(WindowsCallback {
                    callback_type: callback_type.to_string(),
                    callback_address,
                    module: None,
                    symbol: None,
                    detail: Some(match detail {
                        Some(value) => format!("{value}; pool tag {pool_tag}; pool kind {pool_kind}; allocation size {allocation_size:#x}"),
                        None => format!("pool tag {pool_tag}; pool kind {pool_kind}; allocation size {allocation_size:#x}"),
                    }),
                    source_address: None,
                    source_physical_address: physical_start.and_then(|base| base.checked_add(object_offset as u64)),
                    source_file_offset: Some(file_offset),
                });
            }
        }
        Ok(true)
    })?;
    if scanned_tags > 0 && rejected > 0 {
        diagnostics.push(format!(
            "callback pool scan rejected {rejected} malformed or unsupported candidates"
        ));
    }
    Ok((scanned_tags, pool_candidates, rejected))
}

fn read_virtual(image: &MemoryImage, dtb: u64, address: u64, length: usize) -> Option<Vec<u8>> {
    read_virtual_range_windows_x86_64(image, dtb, address, length).ok()
}

fn read_virtual_u64(image: &MemoryImage, dtb: u64, address: u64) -> Option<u64> {
    let bytes = read_virtual(image, dtb, address, 8)?;
    read_u64(&bytes, 0)
}

fn read_virtual_u32(image: &MemoryImage, dtb: u64, address: u64) -> Option<u32> {
    let bytes = read_virtual(image, dtb, address, 4)?;
    Some(u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn read_virtual_u16(image: &MemoryImage, dtb: u64, address: u64) -> Option<u16> {
    let bytes = read_virtual(image, dtb, address, 2)?;
    Some(u16::from_le_bytes(bytes.get(..2)?.try_into().ok()?))
}

fn read_unicode_string(image: &MemoryImage, dtb: u64, structure: u64) -> Option<String> {
    let length = usize::from(read_virtual_u16(image, dtb, structure)?);
    let maximum_length = usize::from(read_virtual_u16(image, dtb, structure.checked_add(2)?)?);
    let buffer = read_virtual_u64(image, dtb, structure.checked_add(8)?)?;
    if length == 0
        || length % 2 != 0
        || length > 512
        || maximum_length < length
        || !is_kernel_pointer(buffer)
    {
        return None;
    }
    let bytes = read_virtual(image, dtb, buffer, length)?;
    let units = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect::<Vec<_>>();
    Some(String::from_utf16_lossy(&units))
}

fn read_ascii_string(image: &MemoryImage, dtb: u64, address: u64, limit: usize) -> Option<String> {
    let bytes = read_virtual(image, dtb, address, limit)?;
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    if end == 0 || !bytes[..end].iter().all(|byte| (b' '..=b'~').contains(byte)) {
        return None;
    }
    Some(String::from_utf8_lossy(&bytes[..end]).into_owned())
}

fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset + 8)?.try_into().ok()?,
    ))
}

fn is_kernel_pointer(pointer: u64) -> bool {
    pointer >= 0xffff_8000_0000_0000 && pointer & 7 == 0
}

fn is_kernel_module_name(name: &str) -> bool {
    [
        "ntoskrnl.exe",
        "ntkrnlmp.exe",
        "ntkrnlpa.exe",
        "ntkrpamp.exe",
    ]
    .iter()
    .any(|candidate| name.eq_ignore_ascii_case(candidate))
}

fn blocked(
    image: &MemoryImage,
    max_results: usize,
    symbol_source: Option<String>,
    diagnostic: &str,
) -> WindowsCallbacksResult {
    WindowsCallbacksResult {
        extractor: "windows-callbacks",
        status: "blocked",
        symbol_source,
        kernel_base: None,
        page_frame_source: image.page_frame_source(),
        callbacks: Vec::new(),
        scanned_pool_tags: 0,
        pool_candidates: 0,
        rejected_pool_candidates: 0,
        result_limit: max_results,
        truncated: false,
        diagnostics: vec![diagnostic.into()],
        completed_checks: vec!["Windows process scan completed".into()],
        limitations: vec![
            "Requires an identity-matched AMD64 kernel PDB and readable PID 4 page tables.",
        ],
    }
}
