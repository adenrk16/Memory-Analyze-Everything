use anyhow::Result;
use memchr::memmem;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::image::MemoryImage;
use crate::windows_pool_scan::scan_windows_pool_for_modscan_from_process_result;
use crate::windows_processes::{
    WindowsProcessResult, scan_windows_processes, scan_windows_processes_with_pdb,
};
use crate::windows_x86_paging::{
    WindowsX86PagingMode as XpPagingMode, XP_KPCR_ADDRESS, detect_xp_paging_mode, read_xp_range,
    read_xp_u32, translate_xp_address,
};
use crate::x86_paging::{
    map_kernel_physical_addresses_x86_64, map_kernel_physical_addresses_x86_non_pae,
    map_kernel_physical_addresses_x86_pae, map_kernel_physical_pages_x86_64,
    read_virtual_range_windows_x86_64, read_virtual_range_x86_64, translate_x86_64,
};

const WINDOWS_7_X64: &str = "Windows 6.1.7601 x64";
const WINDOWS_XP_SP2_X86: &str = "Windows XP SP2 x86";
const WINDOWS_XP_SP3_X86: &str = "Windows XP SP3 x86";
const KDBG_OWNER_TAG: u32 = u32::from_le_bytes(*b"KDBG");
pub(crate) const KDBG_SIZE: usize = 0x340;
pub(crate) const KDBG_SCAN_LIMIT: usize = 4096;
const MODULE_LIMIT: usize = 16_384;
const MODULE_ENTRY_SIZE: usize = 0xe0;
const MAX_NAME_BYTES: usize = 4096;
const MAX_IMAGE_SIZE: u32 = 1024 * 1024 * 1024;
const MAX_MODULE_DUMP_SIZE: u32 = 256 * 1024 * 1024;
const DUMP_CHUNK_SIZE: usize = 4096;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct WindowsKernelModule {
    pub list_entry_virtual_address: u64,
    pub file_offset: Option<u64>,
    pub physical_address: Option<u64>,
    pub dll_base: u64,
    pub entry_point: u64,
    pub size_of_image: u32,
    pub full_name: Option<String>,
    pub base_name: Option<String>,
    pub active_list_member: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsKernelModuleResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub page_frame_source: &'static str,
    pub system_process_file_offset: Option<u64>,
    pub kdbg_kernel_virtual_address: Option<u64>,
    pub kdbg_physical_address: Option<u64>,
    pub loaded_module_list: Option<u64>,
    pub list_status: &'static str,
    pub modules: Vec<WindowsKernelModule>,
    pub result_limit: usize,
    pub truncated: bool,
    pub kdbg_scan_truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsKernelModuleDumpResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub module_base: u64,
    pub module_name: Option<String>,
    pub image_size: u32,
    pub bytes_written: u64,
    pub destination: PathBuf,
    pub manifest_path: PathBuf,
    pub sha256: String,
    pub missing_ranges: Vec<WindowsModuleMissingRange>,
    pub module_list_status: &'static str,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsModuleMissingRange {
    pub output_offset: u64,
    pub length: u64,
}

#[derive(Serialize)]
struct WindowsKernelModuleDumpManifest<'a> {
    format: &'static str,
    module_base: u64,
    module_name: Option<&'a str>,
    image_size: u32,
    bytes_written: u64,
    sha256: &'a str,
    missing_ranges: &'a [WindowsModuleMissingRange],
    status: &'static str,
    note: &'static str,
}

/// Find a supported Windows KDBG and follow its kernel driver list.
pub fn scan_windows_kernel_modules(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsKernelModuleResult> {
    scan_windows_kernel_modules_with_pdb(image, max_results, None)
}

pub fn scan_windows_kernel_modules_with_pdb(
    image: &MemoryImage,
    max_results: usize,
    pdb_path: Option<&Path>,
) -> Result<WindowsKernelModuleResult> {
    let processes = if let Some(path) = pdb_path {
        scan_windows_processes_with_pdb(image, 100_000, path)?
    } else {
        scan_windows_processes(image, 100_000)?
    };
    extract_windows_kernel_modules(image, &processes, max_results)
}

/// Scan MmLd-tagged AMD64 pool allocations for validated loader entries.
pub fn scan_windows_modscan(
    image: &MemoryImage,
    max_results: usize,
    pdb_path: Option<&Path>,
) -> Result<WindowsKernelModuleResult> {
    let processes = if let Some(path) = pdb_path {
        scan_windows_processes_with_pdb(image, 100_000, path)?
    } else {
        scan_windows_processes(image, 100_000)?
    };
    let max_results = max_results.clamp(1, MODULE_LIMIT);
    if matches!(
        processes.selected_layout,
        Some(WINDOWS_XP_SP2_X86 | WINDOWS_XP_SP3_X86)
    ) {
        let Some(system) = processes.processes.iter().find(|process| process.pid == 4) else {
            let mut report = incomplete_result(
                max_results,
                processes.selected_layout,
                None,
                "XP System process and page-table context were not recovered",
            );
            report.extractor = "windows_modscan";
            return Ok(report);
        };
        return scan_xp_modscan(image, &processes, system, max_results);
    }
    let layout = match processes.selected_layout {
        Some("PDB-derived AMD64 EPROCESS") => processes
            .kernel_module_layout
            .as_ref()
            .and_then(ModuleEntryLayout::from_pdb),
        Some(WINDOWS_7_X64) => Some(ModuleEntryLayout::windows_7()),
        _ => None,
    };
    let Some(layout) = layout else {
        let mut report = incomplete_result(
            max_results,
            processes.selected_layout,
            None,
            "pool-based module scanning supports Windows 7 SP1 x64 fixed layouts or PDB-derived AMD64 _KLDR_DATA_TABLE_ENTRY fields",
        );
        report.extractor = "windows_modscan";
        return Ok(report);
    };
    let Some(system) = processes.processes.iter().find(|process| process.pid == 4) else {
        let mut report = incomplete_result(
            max_results,
            processes.selected_layout,
            None,
            "the System process and kernel page-table context were not recovered",
        );
        report.extractor = "windows_modscan";
        return Ok(report);
    };
    let active = if processes.selected_layout == Some("PDB-derived AMD64 EPROCESS") {
        extract_pdb_kernel_modules(image, &processes, MODULE_LIMIT)?
    } else {
        extract_windows_kernel_modules(image, &processes, MODULE_LIMIT)?
    };
    let pool = scan_windows_pool_for_modscan_from_process_result(image, MODULE_LIMIT, &processes)?;
    let Some(dtb) = processes
        .processes
        .iter()
        .find(|process| process.pid == 4)
        .map(|process| process.directory_table_base)
    else {
        unreachable!("System process checked above")
    };
    let physical_addresses = pool
        .candidates
        .iter()
        .filter_map(|candidate| candidate.object_physical_address)
        .collect::<Vec<_>>();
    let aliases = map_kernel_physical_addresses_x86_64(image, dtb, &physical_addresses)?;
    let active_bases = active
        .modules
        .iter()
        .map(|module| module.dll_base)
        .collect::<HashSet<_>>();
    let mut modules = Vec::new();
    let mut seen = HashSet::new();
    let mut rejected = pool.rejected_candidates;
    for candidate in &pool.candidates {
        if (candidate.allocation_size as usize) < layout.structure_size {
            rejected = rejected.saturating_add(1);
            continue;
        }
        let Some(physical) = candidate.object_physical_address else {
            rejected = rejected.saturating_add(1);
            continue;
        };
        let Some(virtual_addresses) = aliases.get(&physical) else {
            rejected = rejected.saturating_add(1);
            continue;
        };
        let mut recovered = None;
        for &structure in virtual_addresses {
            if !is_kernel_pointer(structure) || structure & 7 != 0 {
                continue;
            }
            let Ok(entry) = read_virtual_range_x86_64(image, dtb, structure, layout.structure_size)
            else {
                continue;
            };
            let (Some(dll_base), Some(size_of_image)) = (
                read_u64(&entry, layout.dll_base),
                read_u32(&entry, layout.size_of_image),
            ) else {
                continue;
            };
            if !is_kernel_pointer(dll_base)
                || size_of_image < 0x1000
                || size_of_image > MAX_IMAGE_SIZE
            {
                continue;
            }
            let entry_point = read_u64(&entry, layout.entry_point).unwrap_or(0);
            if entry_point != 0
                && (entry_point < dll_base
                    || entry_point >= dll_base.saturating_add(u64::from(size_of_image)))
            {
                continue;
            }
            let list_entry = structure.saturating_add(layout.links as u64);
            let module = WindowsKernelModule {
                list_entry_virtual_address: list_entry,
                file_offset: Some(candidate.object_file_offset),
                physical_address: Some(physical),
                dll_base,
                entry_point,
                size_of_image,
                full_name: read_unicode_string(image, dtb, &entry, layout.full_name),
                base_name: read_unicode_string(image, dtb, &entry, layout.base_name),
                active_list_member: active_bases.contains(&dll_base),
            };
            recovered = Some((structure, module));
            break;
        }
        let Some((structure, module)) = recovered else {
            rejected = rejected.saturating_add(1);
            continue;
        };
        if !seen.insert((structure, module.dll_base)) {
            continue;
        }
        if modules.len() >= max_results {
            break;
        }
        modules.push(module);
    }
    modules.sort_unstable_by_key(|module| (module.dll_base, module.list_entry_virtual_address));
    let truncated = pool.truncated || modules.len() >= max_results;
    let recovered_count = modules.len();
    let status =
        if active.status != "found" || !matches!(pool.status, "found" | "not_found") || truncated {
            "incomplete"
        } else if modules.is_empty() {
            "not_found_after_completed_checks"
        } else {
            "found"
        };
    let mut completed_checks = vec![
        format!(
            "scanned MmLd allocations with size >= 0x4c and nonpaged/free PoolType constraints; XP x86 also enforced PoolIndex < 5; accepted={}; status={}",
            pool.accepted_candidates, pool.status
        ),
        format!(
            "validated mapped _KLDR_DATA_TABLE_ENTRY candidates; recovered={recovered_count}; rejected={rejected}"
        ),
        format!(
            "cross-checked candidate DllBase values against PsLoadedModuleList; active entries={}",
            active_bases.len()
        ),
    ];
    completed_checks.extend(pool.diagnostics.iter().cloned());
    Ok(WindowsKernelModuleResult {
        extractor: "windows_modscan",
        status,
        selected_layout: processes.selected_layout,
        page_frame_source: image.page_frame_source(),
        system_process_file_offset: Some(system.file_offset),
        kdbg_kernel_virtual_address: active.kdbg_kernel_virtual_address,
        kdbg_physical_address: active.kdbg_physical_address,
        loaded_module_list: active.loaded_module_list,
        list_status: if matches!(pool.status, "found" | "not_found") && !pool.truncated {
            "pool_scan_complete"
        } else {
            "pool_scan_incomplete"
        },
        modules,
        result_limit: max_results,
        truncated,
        kdbg_scan_truncated: active.kdbg_scan_truncated,
        completed_checks,
        limitations: vec![
            "Pool-scanned module candidates are AMD64-only and require a matching kernel PDB; stale or freed pool allocations can remain.",
            "Active-list membership is cross-checked by DllBase; a candidate absent from the list is not by itself proof of a malicious or currently loaded driver.",
            "Module image dumping and image comparison remain pending.",
        ],
    })
}

fn scan_xp_modscan(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    system: &crate::windows_processes::WindowsProcess,
    max_results: usize,
) -> Result<WindowsKernelModuleResult> {
    let paging_mode = match detect_xp_paging_mode(image, system.directory_table_base) {
        Ok(mode) => mode,
        Err(error) => {
            let mut report = incomplete_result(
                max_results,
                processes.selected_layout,
                Some(system.file_offset),
                &format!("XP KPCR did not validate under one paging mode: {error:#}"),
            );
            report.extractor = "windows_modscan";
            return Ok(report);
        }
    };
    let active = extract_xp_kernel_modules(image, processes, system, MODULE_LIMIT)?;
    let pool = scan_windows_pool_for_modscan_from_process_result(image, MODULE_LIMIT, processes)?;
    let physical_addresses = pool
        .candidates
        .iter()
        .filter_map(|candidate| candidate.object_physical_address)
        .collect::<Vec<_>>();
    let aliases = match paging_mode {
        XpPagingMode::Pae => map_kernel_physical_addresses_x86_pae(
            image,
            system.directory_table_base,
            &physical_addresses,
        )?,
        XpPagingMode::NonPae => map_kernel_physical_addresses_x86_non_pae(
            image,
            system.directory_table_base,
            &physical_addresses,
        )?,
    };
    let active_bases = active
        .modules
        .iter()
        .map(|module| module.dll_base)
        .collect::<HashSet<_>>();
    let mut modules = Vec::new();
    let mut seen = HashSet::new();
    let mut rejected = pool.rejected_candidates;
    for candidate in &pool.candidates {
        if (candidate.allocation_size as usize) < 0x50 {
            rejected = rejected.saturating_add(1);
            continue;
        }
        let Some(physical) = candidate.object_physical_address else {
            rejected = rejected.saturating_add(1);
            continue;
        };
        let Some(virtual_addresses) = aliases.get(&physical) else {
            rejected = rejected.saturating_add(1);
            continue;
        };
        let mut recovered = None;
        for &structure in virtual_addresses {
            if !is_xp_kernel_pointer(structure) || structure & 3 != 0 {
                continue;
            }
            let Ok(entry) = read_xp_range(
                image,
                system.directory_table_base,
                paging_mode,
                structure,
                0x50,
            ) else {
                continue;
            };
            let (Some(base), Some(size_of_image)) =
                (read_u32(&entry, 0x18), read_u32(&entry, 0x20))
            else {
                continue;
            };
            let dll_base = u64::from(base);
            if !is_xp_kernel_pointer(dll_base)
                || size_of_image < 0x1000
                || size_of_image > MAX_IMAGE_SIZE
            {
                continue;
            }
            let entry_point = u64::from(read_u32(&entry, 0x1c).unwrap_or(0));
            if entry_point != 0
                && (entry_point < dll_base
                    || entry_point >= dll_base.saturating_add(u64::from(size_of_image)))
            {
                continue;
            }
            let module = WindowsKernelModule {
                list_entry_virtual_address: structure,
                file_offset: Some(candidate.object_file_offset),
                physical_address: Some(physical),
                dll_base,
                entry_point,
                size_of_image,
                full_name: read_xp_unicode_string(
                    image,
                    system.directory_table_base,
                    paging_mode,
                    &entry,
                    0x24,
                ),
                base_name: read_xp_unicode_string(
                    image,
                    system.directory_table_base,
                    paging_mode,
                    &entry,
                    0x2c,
                ),
                active_list_member: active_bases.contains(&dll_base),
            };
            recovered = Some((structure, module));
            break;
        }
        let Some((structure, module)) = recovered else {
            rejected = rejected.saturating_add(1);
            continue;
        };
        if !seen.insert((structure, module.dll_base)) {
            continue;
        }
        if modules.len() >= max_results {
            break;
        }
        modules.push(module);
    }
    modules.sort_unstable_by_key(|module| (module.dll_base, module.list_entry_virtual_address));
    let truncated = pool.truncated || modules.len() >= max_results;
    let recovered_count = modules.len();
    let status =
        if active.status != "found" || !matches!(pool.status, "found" | "not_found") || truncated {
            "incomplete"
        } else if modules.is_empty() {
            "not_found_after_completed_checks"
        } else {
            "found"
        };
    let mut completed_checks = vec![
        format!("validated XP paging mode: {paging_mode:?}"),
        format!(
            "scanned MmLd allocations with size >= 0x4c and nonpaged/free PoolType constraints; enforced XP PoolIndex < 5; accepted={}; status={}",
            pool.accepted_candidates, pool.status
        ),
        format!(
            "validated XP _LDR_DATA_TABLE_ENTRY candidates; recovered={recovered_count}; rejected={rejected}"
        ),
        format!(
            "cross-checked DllBase values against the XP loaded-module list; active entries={}",
            active_bases.len()
        ),
    ];
    completed_checks.extend(pool.diagnostics.iter().cloned());
    Ok(WindowsKernelModuleResult {
        extractor: "windows_modscan",
        status,
        selected_layout: processes.selected_layout,
        page_frame_source: image.page_frame_source(),
        system_process_file_offset: Some(system.file_offset),
        kdbg_kernel_virtual_address: active.kdbg_kernel_virtual_address,
        kdbg_physical_address: active.kdbg_physical_address,
        loaded_module_list: active.loaded_module_list,
        list_status: if matches!(pool.status, "found" | "not_found") && !pool.truncated {
            "pool_scan_complete"
        } else {
            "pool_scan_incomplete"
        },
        modules,
        result_limit: max_results,
        truncated,
        kdbg_scan_truncated: active.kdbg_scan_truncated,
        completed_checks,
        limitations: vec![
            "XP SP2/SP3 x86 pool-scanned entries may be stale or freed; active-list membership is cross-checked by DllBase.",
            "XP flat VMware page-frame reads are a disclosed hypothesis when snapshot metadata is unavailable.",
            "Other x86 builds and image comparison remain pending.",
        ],
    })
}

/// Export a loaded AMD64 Windows kernel module's virtual image to a new file.
/// Unreadable pages are zero-filled and recorded in an adjacent manifest.
pub fn dump_windows_kernel_module(
    image: &MemoryImage,
    module_base: u64,
    destination: impl AsRef<Path>,
) -> Result<WindowsKernelModuleDumpResult> {
    let destination = destination.as_ref().to_path_buf();
    let manifest_path = destination.with_extension("mae.json");
    if destination.exists() || manifest_path.exists() {
        anyhow::bail!("output path or adjacent manifest already exists");
    }
    let processes = scan_windows_processes(image, 100_000)?;
    if !matches!(
        processes.selected_layout,
        Some("Windows 6.1.7601 x64" | "PDB-derived AMD64 EPROCESS")
    ) {
        anyhow::bail!(
            "kernel module dumping currently requires a supported AMD64 Windows process layout"
        );
    }
    let Some(system) = processes.processes.iter().find(|process| process.pid == 4) else {
        anyhow::bail!("System process page tables were not recovered");
    };
    let modules = extract_windows_kernel_modules(image, &processes, MODULE_LIMIT)?;
    let Some(module) = modules
        .modules
        .iter()
        .find(|module| module.dll_base == module_base)
    else {
        anyhow::bail!("no validated loaded kernel module was found at 0x{module_base:x}");
    };
    if module.size_of_image == 0 || module.size_of_image > MAX_MODULE_DUMP_SIZE {
        anyhow::bail!("module image size is invalid or exceeds the 256 MiB dump limit");
    }
    module_base
        .checked_add(u64::from(module.size_of_image))
        .ok_or_else(|| anyhow::anyhow!("module virtual image range overflows"))?;
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&destination)?;
    let mut hasher = Sha256::new();
    let mut missing_ranges = Vec::<WindowsModuleMissingRange>::new();
    let mut offset = 0u64;
    let mut pending_missing: Option<WindowsModuleMissingRange> = None;
    while offset < u64::from(module.size_of_image) {
        let length =
            (u64::from(module.size_of_image) - offset).min(DUMP_CHUNK_SIZE as u64) as usize;
        let virtual_address = module_base
            .checked_add(offset)
            .ok_or_else(|| anyhow::anyhow!("module virtual address overflows"))?;
        let read = read_virtual_range_windows_x86_64(
            image,
            system.directory_table_base,
            virtual_address,
            length,
        );
        let bytes = match read {
            Ok(bytes) if bytes.len() == length => {
                if let Some(range) = pending_missing.take() {
                    missing_ranges.push(range);
                }
                bytes
            }
            Ok(_) | Err(_) => {
                let range = pending_missing.get_or_insert(WindowsModuleMissingRange {
                    output_offset: offset,
                    length: 0,
                });
                range.length = range.length.saturating_add(length as u64);
                vec![0; length]
            }
        };
        if let Err(error) = output.write_all(&bytes) {
            let _ = std::fs::remove_file(&destination);
            anyhow::bail!("failed writing module dump: {error}");
        }
        hasher.update(&bytes);
        offset += length as u64;
    }
    if let Some(range) = pending_missing {
        missing_ranges.push(range);
    }
    if let Err(error) = output.flush() {
        let _ = std::fs::remove_file(&destination);
        anyhow::bail!("failed flushing module dump: {error}");
    }
    let sha256 = format!("{:x}", hasher.finalize());
    let status = if missing_ranges.is_empty() {
        "complete"
    } else {
        "partial"
    };
    let manifest = WindowsKernelModuleDumpManifest {
        format: "mae.windows_kernel_module_dump.v1",
        module_base,
        module_name: module.base_name.as_deref(),
        image_size: module.size_of_image,
        bytes_written: offset,
        sha256: &sha256,
        missing_ranges: &missing_ranges,
        status,
        note: "Bytes are laid out by virtual image offset. Missing ranges list output_offset and length in bytes and are zero-filled. This is not a disk-layout PE reconstruction.",
    };
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
    let mut manifest_file = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&manifest_path)
    {
        Ok(file) => file,
        Err(error) => {
            let _ = std::fs::remove_file(&destination);
            return Err(error.into());
        }
    };
    if let Err(error) = manifest_file
        .write_all(&manifest_bytes)
        .and_then(|_| manifest_file.flush())
    {
        let _ = std::fs::remove_file(&destination);
        let _ = std::fs::remove_file(&manifest_path);
        anyhow::bail!("failed writing module dump manifest: {error}");
    }
    Ok(WindowsKernelModuleDumpResult {
        extractor: "windows_kernel_module_dump",
        status,
        module_base,
        module_name: module.base_name.clone(),
        image_size: module.size_of_image,
        bytes_written: offset,
        destination,
        manifest_path,
        sha256,
        missing_ranges,
        module_list_status: modules.list_status,
        completed_checks: vec![
            "selected the module from the validated loaded-kernel-module list".into(),
            "read or zero-filled each bounded virtual image page".into(),
            "wrote a manifest recording image layout, missing ranges, and SHA-256".into(),
        ],
        limitations: vec![
            "The output uses in-memory virtual image offsets, not PE disk-file section offsets or relocations.".into(),
            "Unreadable pages are zero-filled and listed in the adjacent manifest; a partial dump is not a complete module.".into(),
            "Only supported AMD64 Windows layouts are handled. Image comparison with Volatility is pending.".into(),
        ],
    })
}

/// Extract kernel modules from an existing Windows process scan.
pub fn extract_windows_kernel_modules(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    max_results: usize,
) -> Result<WindowsKernelModuleResult> {
    let max_results = max_results.clamp(1, MODULE_LIMIT);
    if processes.selected_layout == Some("PDB-derived AMD64 EPROCESS") {
        return extract_pdb_kernel_modules(image, processes, max_results);
    }
    if !matches!(
        processes.selected_layout,
        Some(WINDOWS_7_X64 | WINDOWS_XP_SP3_X86)
    ) {
        return Ok(incomplete_result(
            max_results,
            processes.selected_layout,
            None,
            "Windows kernel module enumeration supports Windows 6.1.7601 x64 and Windows XP SP3 x86.",
        ));
    }
    let Some(system) = processes.processes.iter().find(|process| process.pid == 4) else {
        return Ok(incomplete_result(
            max_results,
            processes.selected_layout,
            None,
            "the System EPROCESS candidate and its directory table base were not recovered",
        ));
    };

    if processes.selected_layout == Some(WINDOWS_XP_SP3_X86) {
        return extract_xp_kernel_modules(image, processes, system, max_results);
    }

    let (candidates, kdbg_scan_truncated) = find_kdbg_candidates(image)?;
    let kdbg_physical_addresses = candidates
        .iter()
        .map(|candidate| candidate.physical_address)
        .collect::<Vec<_>>();
    let aliases = map_kernel_physical_addresses_x86_64(
        image,
        system.directory_table_base,
        &kdbg_physical_addresses,
    )?;
    let mut validated_kdbg = Vec::new();
    for candidate in candidates {
        let Some(kernel_addresses) = aliases.get(&candidate.physical_address) else {
            continue;
        };
        for &kernel_address in kernel_addresses {
            let Ok(bytes) = read_virtual_range_x86_64(
                image,
                system.directory_table_base,
                kernel_address,
                KDBG_SIZE,
            ) else {
                continue;
            };
            if validate_kdbg(&bytes)
                && read_u64(&bytes, 0x18) == Some(candidate.kernel_base)
                && read_u64(&bytes, 0x48) == Some(candidate.module_list)
            {
                validated_kdbg.push((kernel_address, candidate));
            }
        }
    }
    validated_kdbg
        .sort_unstable_by_key(|(address, candidate)| (*address, candidate.physical_address));
    validated_kdbg.dedup_by_key(|(address, _)| *address);
    if validated_kdbg.len() != 1 {
        return Ok(incomplete_result(
            max_results,
            processes.selected_layout,
            Some(system.file_offset),
            if validated_kdbg.is_empty() {
                "no KDBG candidate passed owner-tag, size, kernel-base, module-list, and System page-table checks"
            } else {
                "multiple KDBG candidates passed validation; the module-list root is ambiguous"
            },
        ));
    }
    let (kdbg_virtual, candidate) = validated_kdbg.pop().expect("one KDBG candidate validated");
    let walk = walk_module_list(
        image,
        system.directory_table_base,
        candidate.module_list,
        ModuleEntryLayout::windows_7(),
        max_results,
    )?;
    let module_count = walk.modules.len();
    Ok(WindowsKernelModuleResult {
        extractor: "windows_kernel_modules",
        status: if walk.status == "complete" && !walk.truncated && !kdbg_scan_truncated {
            "found"
        } else {
            "incomplete"
        },
        selected_layout: processes.selected_layout,
        page_frame_source: image.page_frame_source(),
        system_process_file_offset: Some(system.file_offset),
        kdbg_kernel_virtual_address: Some(kdbg_virtual),
        kdbg_physical_address: Some(candidate.physical_address),
        loaded_module_list: Some(candidate.module_list),
        list_status: walk.status,
        modules: walk.modules,
        result_limit: max_results,
        truncated: walk.truncated || kdbg_scan_truncated,
        kdbg_scan_truncated,
        completed_checks: vec![
            "Windows 6.1.7601 x64 EPROCESS scan recovered the System process directory table base"
                .into(),
            format!(
                "scanned mapped memory for KDBG candidates and validated exactly one through the System page tables at 0x{kdbg_virtual:x}"
            ),
            format!(
                "walked PsLoadedModuleList at 0x{:x}; status={} modules={}{}",
                candidate.module_list,
                walk.status,
                module_count,
                walk.diagnostic
                    .as_deref()
                    .map_or_else(String::new, |detail| format!("; {detail}"))
            ),
            if kdbg_scan_truncated {
                format!(
                    "KDBG candidate scan stopped at the {} candidate bound",
                    KDBG_SCAN_LIMIT
                )
            } else {
                "KDBG candidate scan completed within its candidate bound".into()
            },
        ],
        limitations: vec![
            "Windows 7 kernel driver enumeration depends on a valid KDBG in captured memory.",
            "This reports entries linked from PsLoadedModuleList; unlinked or unloaded drivers are outside this check.",
            "Module names and image metadata are read through the System process page tables; missing pages leave an incomplete list.",
        ],
    })
}

/// Locate an AMD64 kernel image by matching its in-memory PE CodeView identity
/// to the already selected image-specific PDB. The result is cached per image.
pub(crate) fn discover_pdb_kernel_base(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    system_dtb: u64,
) -> Result<Option<u64>> {
    let Some(symbol_source) = processes.symbol_source.as_deref() else {
        return Ok(None);
    };
    discover_pdb_kernel_base_for_symbol(image, symbol_source, system_dtb)
}

pub(crate) fn discover_pdb_kernel_base_for_symbol(
    image: &MemoryImage,
    symbol_source: &str,
    system_dtb: u64,
) -> Result<Option<u64>> {
    let value = image
        .windows_kernel_base
        .get_or_init(|| {
            discover_pdb_kernel_base_uncached(image, symbol_source, system_dtb)
                .map_err(|error| format!("{error:#}"))
        })
        .clone();
    value.map_err(anyhow::Error::msg)
}

fn discover_pdb_kernel_base_uncached(
    image: &MemoryImage,
    symbol_source: &str,
    system_dtb: u64,
) -> Result<Option<u64>> {
    const PE_CANDIDATE_LIMIT: usize = 65_536;
    let Some(symbol_key) = Path::new(symbol_source).parent().and_then(Path::file_name) else {
        return Ok(None);
    };
    let symbol_key = symbol_key.to_string_lossy();
    let symbols = crate::windows_symbols::inspect_windows_symbols(image, None)?;
    let identities = symbols
        .records
        .iter()
        .filter(|record| record.symbol_server_key.eq_ignore_ascii_case(&symbol_key))
        .filter_map(|record| uuid::Uuid::parse_str(&record.guid).ok())
        .collect::<HashSet<_>>();
    if identities.len() != 1 {
        return Ok(None);
    }
    let expected_guid = *identities.iter().next().unwrap();
    let image_sha256 = image.sha256()?;
    let cache_path = kernel_base_cache_path(&image_sha256, &symbol_key);
    if let Some(cache_path) = cache_path.as_deref()
        && let Some(base) = read_kernel_base_cache(
            cache_path,
            &image_sha256,
            &symbol_key,
            image,
            system_dtb,
            expected_guid,
        )
    {
        return Ok(Some(base));
    }
    let mut physical_headers = Vec::new();
    let mut truncated = false;
    image.scan_image_chunks_while(0x2000, |physical_start, _file_start, owned_len, bytes| {
        let Some(physical_start) = physical_start else {
            return Ok(true);
        };
        for offset in memmem::find_iter(bytes, b"MZ") {
            if offset >= owned_len || !looks_like_amd64_pe_header(bytes, offset) {
                continue;
            }
            let Some(address) = physical_start.checked_add(offset as u64) else {
                continue;
            };
            physical_headers.push(address);
            if physical_headers.len() >= PE_CANDIDATE_LIMIT {
                truncated = true;
                return Ok(false);
            }
        }
        Ok(true)
    })?;
    if truncated || physical_headers.is_empty() {
        return Ok(None);
    }
    physical_headers.sort_unstable();
    physical_headers.dedup();
    let aliases = map_kernel_physical_pages_x86_64(image, system_dtb, &physical_headers)?;
    let mut bases = HashSet::new();
    for physical in physical_headers {
        let page = physical & !0xfff;
        let offset = physical & 0xfff;
        for &page_alias in aliases.get(&page).into_iter().flatten() {
            let Some(base) = page_alias.checked_add(offset) else {
                continue;
            };
            if is_kernel_pointer(base)
                && pe_codeview_matches(image, system_dtb, base, expected_guid)
            {
                bases.insert(base);
            }
        }
    }
    let base = (bases.len() == 1).then(|| *bases.iter().next().unwrap());
    if let (Some(base), Some(cache_path)) = (base, cache_path.as_deref()) {
        write_kernel_base_cache(cache_path, &image_sha256, &symbol_key, base);
    }
    Ok(base)
}

#[derive(Deserialize, Serialize)]
struct KernelBaseCacheEntry {
    version: u32,
    image_sha256: String,
    pdb_symbol_key: String,
    kernel_base: u64,
}

fn kernel_base_cache_path(image_sha256: &str, symbol_key: &str) -> Option<std::path::PathBuf> {
    let cache_root = std::env::var_os("XDG_CACHE_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME").map(|home| std::path::PathBuf::from(home).join(".cache"))
        })?;
    Some(cache_root.join("mae").join("kernel-bases").join(format!(
        "{image_sha256}-{}.json",
        symbol_key.to_ascii_lowercase()
    )))
}

fn read_kernel_base_cache(
    path: &Path,
    image_sha256: &str,
    symbol_key: &str,
    image: &MemoryImage,
    system_dtb: u64,
    expected_guid: uuid::Uuid,
) -> Option<u64> {
    let entry: KernelBaseCacheEntry = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
    (entry.version == 1
        && entry.image_sha256 == image_sha256
        && entry.pdb_symbol_key.eq_ignore_ascii_case(symbol_key)
        && is_kernel_pointer(entry.kernel_base)
        && pe_codeview_matches(image, system_dtb, entry.kernel_base, expected_guid))
    .then_some(entry.kernel_base)
}

fn write_kernel_base_cache(path: &Path, image_sha256: &str, symbol_key: &str, kernel_base: u64) {
    let Some(parent) = path.parent() else {
        return;
    };
    if std::fs::create_dir_all(parent).is_err() {
        return;
    }
    let entry = KernelBaseCacheEntry {
        version: 1,
        image_sha256: image_sha256.to_string(),
        pdb_symbol_key: symbol_key.to_string(),
        kernel_base,
    };
    let Ok(encoded) = serde_json::to_vec(&entry) else {
        return;
    };
    let mut temporary = path.to_path_buf();
    temporary.set_extension(format!("{}.tmp", std::process::id()));
    let Ok(mut file) = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
    else {
        return;
    };
    if file.write_all(&encoded).is_err() || file.sync_all().is_err() {
        let _ = std::fs::remove_file(&temporary);
        return;
    }
    drop(file);
    if std::fs::rename(&temporary, path).is_err() {
        let _ = std::fs::remove_file(temporary);
    }
}

fn looks_like_amd64_pe_header(bytes: &[u8], offset: usize) -> bool {
    let Some(pe_offset) = read_u32(bytes, offset.saturating_add(0x3c)) else {
        return false;
    };
    if pe_offset > 0x1000 {
        return false;
    }
    let Some(pe) = offset.checked_add(pe_offset as usize) else {
        return false;
    };
    let Some(header) = bytes.get(pe..pe.saturating_add(24)) else {
        return false;
    };
    if header.get(..4) != Some(b"PE\0\0") || read_u16(header, 4) != Some(0x8664) {
        return false;
    }
    let optional_size = read_u16(header, 20).unwrap_or(0) as usize;
    let optional_start = pe.saturating_add(24);
    let Some(optional) = bytes.get(optional_start..optional_start.saturating_add(optional_size))
    else {
        return false;
    };
    read_u16(optional, 0) == Some(0x20b)
        && read_u32(optional, 108).is_some_and(|count| count > 6)
        && read_u32(optional, 112 + 6 * 8).is_some_and(|rva| rva != 0)
}

fn pe_codeview_matches(
    image: &MemoryImage,
    dtb: u64,
    base: u64,
    expected_guid: uuid::Uuid,
) -> bool {
    let Ok(headers) = read_virtual_range_windows_x86_64(image, dtb, base, 0x1000) else {
        return false;
    };
    let Some(pe_offset) = read_u32(&headers, 0x3c).map(|value| value as usize) else {
        return false;
    };
    let Some(pe) = headers.get(pe_offset..pe_offset.saturating_add(24)) else {
        return false;
    };
    if pe.get(..4) != Some(b"PE\0\0") || read_u16(pe, 4) != Some(0x8664) {
        return false;
    }
    let optional_size = read_u16(pe, 20).unwrap_or(0) as usize;
    let optional_start = pe_offset.saturating_add(24);
    let Some(optional) = headers.get(optional_start..optional_start.saturating_add(optional_size))
    else {
        return false;
    };
    if read_u16(optional, 0) != Some(0x20b) {
        return false;
    }
    let Some(debug_rva) = read_u32(optional, 112 + 6 * 8).map(u64::from) else {
        return false;
    };
    let debug_size = read_u32(optional, 112 + 6 * 8 + 4).unwrap_or(0);
    if debug_rva == 0 || !(28..=1024 * 1024).contains(&debug_size) {
        return false;
    }
    let Some(debug_address) = base.checked_add(debug_rva) else {
        return false;
    };
    let Ok(debug) =
        read_virtual_range_windows_x86_64(image, dtb, debug_address, debug_size as usize)
    else {
        return false;
    };
    for entry in debug.as_chunks::<28>().0 {
        if read_u32(entry, 12) != Some(2) || read_u32(entry, 16).unwrap_or(0) < 24 {
            continue;
        }
        let Some(codeview_rva) = read_u32(entry, 20).map(u64::from) else {
            continue;
        };
        let Some(codeview_address) = base.checked_add(codeview_rva) else {
            continue;
        };
        let Ok(record) = read_virtual_range_windows_x86_64(image, dtb, codeview_address, 24) else {
            continue;
        };
        if record.get(..4) == Some(b"RSDS") && guid_from_rsds(&record[4..20]) == Some(expected_guid)
        {
            return true;
        }
    }
    false
}

fn guid_from_rsds(bytes: &[u8]) -> Option<uuid::Uuid> {
    if bytes.len() < 16 {
        return None;
    }
    Some(uuid::Uuid::from_fields(
        u32::from_le_bytes(bytes[0..4].try_into().ok()?),
        u16::from_le_bytes(bytes[4..6].try_into().ok()?),
        u16::from_le_bytes(bytes[6..8].try_into().ok()?),
        bytes[8..16].try_into().ok()?,
    ))
}

fn extract_pdb_kernel_modules(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    max_results: usize,
) -> Result<WindowsKernelModuleResult> {
    let Some(system) = processes.processes.iter().find(|process| process.pid == 4) else {
        return Ok(incomplete_result(
            max_results,
            processes.selected_layout,
            None,
            "the PDB-derived System process and directory table base were not recovered",
        ));
    };
    let Some(layout) = processes
        .kernel_module_layout
        .as_ref()
        .and_then(ModuleEntryLayout::from_pdb)
    else {
        return Ok(incomplete_result(
            max_results,
            processes.selected_layout,
            Some(system.file_offset),
            "the verified PDB does not provide a bounded _KLDR_DATA_TABLE_ENTRY layout",
        ));
    };
    let Some(list_rva) = processes.ps_loaded_module_list_rva else {
        return Ok(incomplete_result(
            max_results,
            processes.selected_layout,
            Some(system.file_offset),
            "the verified PDB does not provide a unique PsLoadedModuleList symbol",
        ));
    };
    let Some(dump) = image
        .windows_crash_dump_info()
        .filter(|dump| dump.architecture == "x64")
    else {
        return Ok(incomplete_result(
            max_results,
            processes.selected_layout,
            Some(system.file_offset),
            "PDB kernel-module traversal requires an AMD64 Windows crash dump",
        ));
    };
    let kdbg_virtual = dump.debugger_data_block;
    let kdbg = match read_virtual_range_x86_64(
        image,
        dump.directory_table_base,
        kdbg_virtual,
        KDBG_SIZE,
    ) {
        Ok(bytes) => bytes,
        Err(error) => {
            return Ok(incomplete_result(
                max_results,
                processes.selected_layout,
                Some(system.file_offset),
                &format!("crash-header KDBG is unreadable through the dump DTB: {error:#}"),
            ));
        }
    };
    if !validate_kdbg(&kdbg) {
        return Ok(incomplete_result(
            max_results,
            processes.selected_layout,
            Some(system.file_offset),
            "crash-header KDBG failed owner-tag, size, or pointer validation",
        ));
    }
    let kernel_base = read_u64(&kdbg, 0x18).expect("validated KDBG kernel base");
    if !validate_amd64_kernel_image(image, dump.directory_table_base, kernel_base) {
        return Ok(incomplete_result(
            max_results,
            processes.selected_layout,
            Some(system.file_offset),
            "KDBG kernel base does not point to a readable AMD64 PE image",
        ));
    }
    let Some(module_list) = kernel_base.checked_add(u64::from(list_rva)) else {
        return Ok(incomplete_result(
            max_results,
            processes.selected_layout,
            Some(system.file_offset),
            "PDB PsLoadedModuleList RVA overflows the kernel base",
        ));
    };
    if !is_kernel_pointer(module_list) || module_list & 7 != 0 {
        return Ok(incomplete_result(
            max_results,
            processes.selected_layout,
            Some(system.file_offset),
            "PDB PsLoadedModuleList address is not an aligned canonical kernel pointer",
        ));
    }
    let kdbg_physical = translate_x86_64(image, dump.directory_table_base, kdbg_virtual)
        .ok()
        .flatten();
    let walk = walk_module_list(
        image,
        system.directory_table_base,
        module_list,
        layout,
        max_results,
    )?;
    let count = walk.modules.len();
    Ok(WindowsKernelModuleResult {
        extractor: "windows_kernel_modules",
        status: if walk.status == "complete" && !walk.truncated { "found" } else { "incomplete" },
        selected_layout: processes.selected_layout,
        page_frame_source: image.page_frame_source(),
        system_process_file_offset: Some(system.file_offset),
        kdbg_kernel_virtual_address: Some(kdbg_virtual),
        kdbg_physical_address: kdbg_physical,
        loaded_module_list: Some(module_list),
        list_status: walk.status,
        modules: walk.modules,
        result_limit: max_results,
        truncated: walk.truncated,
        kdbg_scan_truncated: false,
        completed_checks: vec![
            "matching AMD64 kernel PDB supplied _KLDR_DATA_TABLE_ENTRY offsets and PsLoadedModuleList RVA".into(),
            format!("validated crash-header KDBG and AMD64 kernel PE image at 0x{kernel_base:x}"),
            format!("walked PDB-derived PsLoadedModuleList at 0x{module_list:x}; status={walk_status}; modules={count}{detail}",
                walk_status = walk.status,
                detail = walk.diagnostic.as_deref().map_or_else(String::new, |d| format!("; {d}"))),
        ],
        limitations: vec![
            "PDB-derived kernel driver enumeration requires a matching AMD64 kernel PDB and valid crash-header KDBG.",
            "Only entries linked from PsLoadedModuleList are returned; unlinked, unloaded, or manually mapped drivers are outside this check.",
            "Module names and image metadata are read through the System process page tables; missing pages leave an incomplete list.",
        ],
    })
}

fn validate_amd64_kernel_image(image: &MemoryImage, dtb: u64, base: u64) -> bool {
    let Ok(dos) = read_virtual_range_x86_64(image, dtb, base, 0x40) else {
        return false;
    };
    if &dos[..2] != b"MZ" {
        return false;
    }
    let Some(pe_offset) = read_u32(&dos, 0x3c).map(|offset| offset as u64) else {
        return false;
    };
    if pe_offset > 0x1000 {
        return false;
    }
    let Some(pe_address) = base.checked_add(pe_offset) else {
        return false;
    };
    let Ok(pe) = read_virtual_range_x86_64(image, dtb, pe_address, 6) else {
        return false;
    };
    &pe[..4] == b"PE\0\0" && read_u16(&pe, 4) == Some(0x8664)
}

fn extract_xp_kernel_modules(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    system: &crate::windows_processes::WindowsProcess,
    max_results: usize,
) -> Result<WindowsKernelModuleResult> {
    let paging_mode = match detect_xp_paging_mode(image, system.directory_table_base) {
        Ok(mode) => mode,
        Err(error) => {
            return Ok(incomplete_result(
                max_results,
                processes.selected_layout,
                Some(system.file_offset),
                &format!("XP KPCR did not validate under one paging mode: {error:#}"),
            ));
        }
    };
    let kpcr_self = match read_xp_u32(
        image,
        system.directory_table_base,
        paging_mode,
        XP_KPCR_ADDRESS + 0x1c,
    ) {
        Ok(pointer) => pointer,
        Err(error) => {
            return Ok(incomplete_result(
                max_results,
                processes.selected_layout,
                Some(system.file_offset),
                &format!(
                    "XP KPCR is unreadable through the System {paging_mode:?} page tables: {error:#}"
                ),
            ));
        }
    };
    if u64::from(kpcr_self) != XP_KPCR_ADDRESS {
        return Ok(incomplete_result(
            max_results,
            processes.selected_layout,
            Some(system.file_offset),
            "XP KPCR self pointer is invalid through the selected System page tables",
        ));
    }
    let kd_version_block = match read_xp_u32(
        image,
        system.directory_table_base,
        paging_mode,
        XP_KPCR_ADDRESS + 0x34,
    ) {
        Ok(pointer) => u64::from(pointer),
        Err(error) => {
            return Ok(incomplete_result(
                max_results,
                processes.selected_layout,
                Some(system.file_offset),
                &format!("XP KPCR KdVersionBlock pointer is unreadable: {error:#}"),
            ));
        }
    };
    if !is_xp_kernel_pointer(kd_version_block) {
        return Ok(incomplete_result(
            max_results,
            processes.selected_layout,
            Some(system.file_offset),
            "XP KPCR has no valid KdVersionBlock pointer",
        ));
    }
    let debugger_data_pointer = match read_xp_u32(
        image,
        system.directory_table_base,
        paging_mode,
        kd_version_block + 0x20,
    ) {
        Ok(pointer) => u64::from(pointer),
        Err(error) => {
            return Ok(incomplete_result(
                max_results,
                processes.selected_layout,
                Some(system.file_offset),
                &format!("XP KdVersionBlock debugger-data pointer is unreadable: {error:#}"),
            ));
        }
    };
    if !is_xp_kernel_pointer(debugger_data_pointer) {
        return Ok(incomplete_result(
            max_results,
            processes.selected_layout,
            Some(system.file_offset),
            "XP KdVersionBlock has no valid debugger-data pointer",
        ));
    }
    let kdbg = match read_xp_u32(
        image,
        system.directory_table_base,
        paging_mode,
        debugger_data_pointer,
    ) {
        Ok(pointer) => u64::from(pointer),
        Err(error) => {
            return Ok(incomplete_result(
                max_results,
                processes.selected_layout,
                Some(system.file_offset),
                &format!("XP debugger-data KDBG pointer is unreadable: {error:#}"),
            ));
        }
    };
    if !is_xp_kernel_pointer(kdbg) {
        return Ok(incomplete_result(
            max_results,
            processes.selected_layout,
            Some(system.file_offset),
            "XP debugger-data pointer does not resolve to a kernel KDBG",
        ));
    }
    let header = match read_xp_range(image, system.directory_table_base, paging_mode, kdbg, 0x50) {
        Ok(header) => header,
        Err(error) => {
            return Ok(incomplete_result(
                max_results,
                processes.selected_layout,
                Some(system.file_offset),
                &format!(
                    "XP KDBG is unreadable through the System {paging_mode:?} page tables: {error:#}"
                ),
            ));
        }
    };
    if read_u32(&header, 0x10) != Some(KDBG_OWNER_TAG)
        || !read_u32(&header, 0x14).is_some_and(|size| (0x100..=0x1000).contains(&size))
    {
        return Ok(incomplete_result(
            max_results,
            processes.selected_layout,
            Some(system.file_offset),
            "XP KDBG owner tag or structure size is invalid",
        ));
    }
    let module_list = u64::from(read_u32(&header, 0x48).unwrap_or(0));
    if !is_xp_kernel_pointer(module_list) || module_list & 3 != 0 {
        return Ok(incomplete_result(
            max_results,
            processes.selected_layout,
            Some(system.file_offset),
            "XP KDBG PsLoadedModuleList pointer is invalid",
        ));
    }
    let kdbg_physical = translate_xp_address(image, system.directory_table_base, paging_mode, kdbg)
        .ok()
        .flatten()
        .filter(|address| image.physical_to_file_offset(*address).is_some());
    let walk = walk_xp_module_list(
        image,
        system.directory_table_base,
        paging_mode,
        module_list,
        max_results,
    )?;
    let count = walk.modules.len();
    Ok(WindowsKernelModuleResult {
        extractor: "windows_kernel_modules",
        status: if walk.status == "complete" && !walk.truncated {
            "found"
        } else {
            "incomplete"
        },
        selected_layout: processes.selected_layout,
        page_frame_source: image.page_frame_source(),
        system_process_file_offset: Some(system.file_offset),
        kdbg_kernel_virtual_address: Some(kdbg),
        kdbg_physical_address: kdbg_physical,
        loaded_module_list: Some(module_list),
        list_status: walk.status,
        modules: walk.modules,
        result_limit: max_results,
        truncated: walk.truncated,
        kdbg_scan_truncated: false,
        completed_checks: vec![
            format!("validated the XP System page-table mode as {paging_mode:?}"),
            format!("validated XP KPCR, KdVersionBlock, KDBG owner tag and size at 0x{kdbg:x}"),
            format!(
                "walked XP PsLoadedModuleList at 0x{module_list:x}; status={}; modules={count}{}",
                walk.status,
                walk.diagnostic
                    .as_deref()
                    .map_or_else(String::new, |detail| format!("; {detail}"))
            ),
        ],
        limitations: vec![
            "XP SP3 x86 linked module enumeration uses the captured KPCR/KDBG and the mode validated through the KPCR self pointer; other Windows builds are not covered by this path.",
            "Only entries linked from PsLoadedModuleList are returned; unlinked, unloaded, or manually mapped drivers are outside this check.",
            "Flat VMware page-frame reads are a disclosed hypothesis when no snapshot map exists; physical addresses remain unknown in that case.",
        ],
    })
}

struct XpModuleListWalk {
    status: &'static str,
    modules: Vec<WindowsKernelModule>,
    truncated: bool,
    diagnostic: Option<String>,
}

fn walk_xp_module_list(
    image: &MemoryImage,
    dtb: u64,
    paging_mode: XpPagingMode,
    head: u64,
    max_results: usize,
) -> Result<XpModuleListWalk> {
    let incomplete = |modules, diagnostic| XpModuleListWalk {
        status: "incomplete",
        modules,
        truncated: false,
        diagnostic: Some(diagnostic),
    };
    let head_bytes = match read_xp_range(image, dtb, paging_mode, head, 8) {
        Ok(bytes) => bytes,
        Err(error) => {
            return Ok(incomplete(
                Vec::new(),
                format!("XP module-list head is unreadable: {error:#}"),
            ));
        }
    };
    let mut current = u64::from(read_u32(&head_bytes, 0).unwrap_or(0));
    let head_previous = u64::from(read_u32(&head_bytes, 4).unwrap_or(0));
    if !is_xp_kernel_pointer(current) || !is_xp_kernel_pointer(head_previous) {
        return Ok(incomplete(
            Vec::new(),
            "XP module-list head links are invalid".into(),
        ));
    }
    let mut previous = head;
    let mut modules = Vec::new();
    let mut visited = HashSet::new();
    while current != head {
        if modules.len() >= max_results {
            return Ok(XpModuleListWalk {
                status: "incomplete",
                modules,
                truncated: true,
                diagnostic: Some("XP module result limit reached before list closure".into()),
            });
        }
        if !is_xp_kernel_pointer(current) || current & 3 != 0 || !visited.insert(current) {
            return Ok(incomplete(
                modules,
                format!("XP module list repeated or contained an invalid link at 0x{current:x}"),
            ));
        }
        let entry = match read_xp_range(image, dtb, paging_mode, current, 0x50) {
            Ok(entry) => entry,
            Err(error) => {
                return Ok(incomplete(
                    modules,
                    format!("XP module entry at 0x{current:x} is unreadable: {error:#}"),
                ));
            }
        };
        let next = u64::from(read_u32(&entry, 0).unwrap_or(0));
        let back = u64::from(read_u32(&entry, 4).unwrap_or(0));
        if back != previous || !is_xp_kernel_pointer(next) || next & 3 != 0 {
            return Ok(incomplete(
                modules,
                format!("XP module-list links at 0x{current:x} are inconsistent"),
            ));
        }
        let base = u64::from(read_u32(&entry, 0x18).unwrap_or(0));
        let entry_point = u64::from(read_u32(&entry, 0x1c).unwrap_or(0));
        let size = read_u32(&entry, 0x20).unwrap_or(0);
        if !is_xp_kernel_pointer(base) || size == 0 || size > MAX_IMAGE_SIZE {
            return Ok(incomplete(
                modules,
                format!("XP module image metadata at 0x{current:x} is implausible"),
            ));
        }
        let full_name = read_xp_unicode_string(image, dtb, paging_mode, &entry, 0x24);
        let base_name = read_xp_unicode_string(image, dtb, paging_mode, &entry, 0x2c);
        let physical = translate_xp_address(image, dtb, paging_mode, current)
            .ok()
            .flatten();
        modules.push(WindowsKernelModule {
            list_entry_virtual_address: current,
            file_offset: physical.and_then(|address| image.page_frame_to_file_offset(address)),
            physical_address: physical
                .filter(|address| image.physical_to_file_offset(*address).is_some()),
            dll_base: base,
            entry_point,
            size_of_image: size,
            full_name,
            base_name,
            active_list_member: true,
        });
        previous = current;
        current = next;
    }
    if previous != head_previous {
        return Ok(incomplete(
            modules,
            "XP module list returned to its head with an inconsistent tail pointer".into(),
        ));
    }
    Ok(XpModuleListWalk {
        status: "complete",
        modules,
        truncated: false,
        diagnostic: None,
    })
}

fn read_xp_unicode_string(
    image: &MemoryImage,
    dtb: u64,
    paging_mode: XpPagingMode,
    entry: &[u8],
    offset: usize,
) -> Option<String> {
    let length = read_u16(entry, offset)? as usize;
    let maximum_length = read_u16(entry, offset + 2)? as usize;
    let buffer = u64::from(read_u32(entry, offset + 4)?);
    if length == 0
        || !length.is_multiple_of(2)
        || length > maximum_length
        || length > MAX_NAME_BYTES
        || !is_xp_kernel_pointer(buffer)
    {
        return None;
    }
    let bytes = read_xp_range(image, dtb, paging_mode, buffer, length).ok()?;
    Some(String::from_utf16_lossy(
        &bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect::<Vec<_>>(),
    ))
}

fn is_xp_kernel_pointer(value: u64) -> bool {
    (0x8000_0000..=u32::MAX as u64).contains(&value)
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct KdbgCandidate {
    pub(crate) physical_address: u64,
    pub(crate) kernel_base: u64,
    pub(crate) module_list: u64,
}

pub(crate) fn find_kdbg_candidates(image: &MemoryImage) -> Result<(Vec<KdbgCandidate>, bool)> {
    let mut candidates = Vec::new();
    let mut scan_truncated = false;
    image.scan_image_chunks_while(3, |physical_start, _file_start, owned_len, bytes| {
        for found in memmem::find_iter(bytes, b"KDBG") {
            if found >= owned_len || candidates.len() >= KDBG_SCAN_LIMIT {
                if candidates.len() >= KDBG_SCAN_LIMIT {
                    scan_truncated = true;
                    return Ok(false);
                }
                continue;
            }
            let Some(kdbg_physical) = physical_start
                .and_then(|start| start.checked_add(found as u64))
                .and_then(|tag| tag.checked_sub(0x10))
            else {
                continue;
            };
            let Ok(kdbg) = image.read_physical_range(kdbg_physical, KDBG_SIZE) else {
                continue;
            };
            if !validate_kdbg(&kdbg) {
                continue;
            }
            let Some(kernel_base) = read_u64(&kdbg, 0x18) else {
                continue;
            };
            let Some(module_list) = read_u64(&kdbg, 0x48) else {
                continue;
            };
            if is_kernel_pointer(kernel_base) && is_kernel_pointer(module_list) {
                candidates.push(KdbgCandidate {
                    physical_address: kdbg_physical,
                    kernel_base,
                    module_list,
                });
            }
        }
        Ok(true)
    })?;
    candidates.sort_unstable_by_key(|candidate| candidate.physical_address);
    candidates.dedup_by_key(|candidate| candidate.physical_address);
    Ok((candidates, scan_truncated))
}

fn validate_kdbg(bytes: &[u8]) -> bool {
    bytes.len() >= KDBG_SIZE
        && read_u32(bytes, 0x10) == Some(KDBG_OWNER_TAG)
        && read_u32(bytes, 0x14).is_some_and(|size| (KDBG_SIZE as u32..=0x1000).contains(&size))
        && read_u64(bytes, 0x18).is_some_and(is_kernel_pointer)
        && read_u64(bytes, 0x48).is_some_and(is_kernel_pointer)
}

struct ModuleListWalk {
    status: &'static str,
    modules: Vec<WindowsKernelModule>,
    truncated: bool,
    diagnostic: Option<String>,
}

#[derive(Clone, Copy)]
struct ModuleEntryLayout {
    structure_size: usize,
    links: usize,
    dll_base: usize,
    entry_point: usize,
    size_of_image: usize,
    full_name: usize,
    base_name: usize,
}

impl ModuleEntryLayout {
    fn windows_7() -> Self {
        Self {
            structure_size: MODULE_ENTRY_SIZE,
            links: 0,
            dll_base: 0x30,
            entry_point: 0x38,
            size_of_image: 0x40,
            full_name: 0x48,
            base_name: 0x58,
        }
    }

    fn from_pdb(layout: &crate::windows_symbols::WindowsPdbKernelModuleLayout) -> Option<Self> {
        let layout = Self {
            structure_size: usize::try_from(layout.structure_size).ok()?,
            links: usize::try_from(layout.load_order_links?).ok()?,
            dll_base: usize::try_from(layout.dll_base?).ok()?,
            entry_point: usize::try_from(layout.entry_point?).ok()?,
            size_of_image: usize::try_from(layout.size_of_image?).ok()?,
            full_name: usize::try_from(layout.full_name?).ok()?,
            base_name: usize::try_from(layout.base_name?).ok()?,
        };
        let fits = |offset: usize, size: usize| {
            offset
                .checked_add(size)
                .is_some_and(|end| end <= layout.structure_size)
        };
        (layout.structure_size >= 0x60
            && layout.structure_size <= 0x1000
            && fits(layout.links, 16)
            && fits(layout.dll_base, 8)
            && fits(layout.entry_point, 8)
            && fits(layout.size_of_image, 4)
            && fits(layout.full_name, 16)
            && fits(layout.base_name, 16))
        .then_some(layout)
    }
}

fn walk_module_list(
    image: &MemoryImage,
    directory_table_base: u64,
    head: u64,
    layout: ModuleEntryLayout,
    max_results: usize,
) -> Result<ModuleListWalk> {
    let Ok(head_bytes) = read_virtual_range_x86_64(image, directory_table_base, head, 16) else {
        return Ok(ModuleListWalk {
            status: "incomplete",
            modules: Vec::new(),
            truncated: false,
            diagnostic: Some("PsLoadedModuleList head is unreadable".into()),
        });
    };
    let Some(mut current) = read_u64(&head_bytes, 0) else {
        unreachable!("16-byte list head read");
    };
    let Some(head_previous) = read_u64(&head_bytes, 8) else {
        unreachable!("16-byte list head read");
    };
    if !is_kernel_pointer(current) || !is_kernel_pointer(head_previous) {
        return Ok(ModuleListWalk {
            status: "incomplete",
            modules: Vec::new(),
            truncated: false,
            diagnostic: Some(
                "PsLoadedModuleList head links are not canonical kernel pointers".into(),
            ),
        });
    }
    let mut modules = Vec::new();
    let mut visited = HashSet::new();
    let mut previous = head;
    while current != head {
        if modules.len() >= max_results {
            return Ok(ModuleListWalk {
                status: "incomplete",
                modules,
                truncated: true,
                diagnostic: Some(
                    "kernel module result limit reached before closing the list".into(),
                ),
            });
        }
        if !visited.insert(current) || !is_kernel_pointer(current) || current & 7 != 0 {
            return Ok(ModuleListWalk {
                status: "incomplete",
                modules,
                truncated: false,
                diagnostic: Some(format!(
                    "module list cycled or had an invalid link at 0x{current:x}"
                )),
            });
        }
        let structure = current.saturating_sub(layout.links as u64);
        if !is_kernel_pointer(structure) {
            return Ok(ModuleListWalk {
                status: "incomplete",
                modules,
                truncated: false,
                diagnostic: Some(format!("module entry base before 0x{current:x} is invalid")),
            });
        }
        let entry = match read_virtual_range_x86_64(
            image,
            directory_table_base,
            structure,
            layout.structure_size,
        ) {
            Ok(entry) => entry,
            Err(error) => {
                return Ok(ModuleListWalk {
                    status: "incomplete",
                    modules,
                    truncated: false,
                    diagnostic: Some(format!(
                        "module entry at 0x{current:x} is unreadable: {error:#}"
                    )),
                });
            }
        };
        let (Some(flink), Some(blink)) = (
            read_u64(&entry, layout.links),
            read_u64(&entry, layout.links + 8),
        ) else {
            return Ok(ModuleListWalk {
                status: "incomplete",
                modules,
                truncated: false,
                diagnostic: Some(format!("module links at 0x{current:x} are unreadable")),
            });
        };
        if blink != previous || !is_kernel_pointer(flink) {
            return Ok(ModuleListWalk {
                status: "incomplete",
                modules,
                truncated: false,
                diagnostic: Some(format!("module links at 0x{current:x} are inconsistent")),
            });
        }
        let (Some(dll_base), Some(size_of_image)) = (
            read_u64(&entry, layout.dll_base),
            read_u32(&entry, layout.size_of_image),
        ) else {
            return Ok(ModuleListWalk {
                status: "incomplete",
                modules,
                truncated: false,
                diagnostic: Some(format!(
                    "module image metadata at 0x{current:x} is unreadable"
                )),
            });
        };
        if !is_kernel_pointer(dll_base) || size_of_image == 0 || size_of_image > MAX_IMAGE_SIZE {
            return Ok(ModuleListWalk {
                status: "incomplete",
                modules,
                truncated: false,
                diagnostic: Some(format!(
                    "module image metadata at 0x{current:x} is implausible"
                )),
            });
        }
        let entry_point = read_u64(&entry, layout.entry_point).unwrap_or(0);
        let full_name = read_unicode_string(image, directory_table_base, &entry, layout.full_name);
        let base_name = read_unicode_string(image, directory_table_base, &entry, layout.base_name);
        let translated = translate_x86_64(image, directory_table_base, structure)
            .ok()
            .flatten();
        modules.push(WindowsKernelModule {
            list_entry_virtual_address: current,
            file_offset: translated.and_then(|physical| image.physical_to_file_offset(physical)),
            physical_address: translated,
            dll_base,
            entry_point,
            size_of_image,
            full_name,
            base_name,
            active_list_member: true,
        });
        previous = current;
        current = flink;
    }
    if previous != head_previous {
        return Ok(ModuleListWalk {
            status: "incomplete",
            modules,
            truncated: false,
            diagnostic: Some(
                "module list returned to its head with an inconsistent tail pointer".into(),
            ),
        });
    }
    Ok(ModuleListWalk {
        status: "complete",
        modules,
        truncated: false,
        diagnostic: None,
    })
}

fn read_unicode_string(
    image: &MemoryImage,
    directory_table_base: u64,
    entry: &[u8],
    offset: usize,
) -> Option<String> {
    let length = read_u16(entry, offset)?;
    let maximum_length = read_u16(entry, offset + 2)?;
    let buffer = read_u64(entry, offset + 8)?;
    if length == 0 || length % 2 != 0 || length > maximum_length || length as usize > MAX_NAME_BYTES
    {
        return None;
    }
    if !is_kernel_pointer(buffer) {
        return None;
    }
    let data =
        read_virtual_range_x86_64(image, directory_table_base, buffer, length as usize).ok()?;
    let words = data
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect::<Vec<_>>();
    Some(String::from_utf16_lossy(&words))
}

fn incomplete_result(
    max_results: usize,
    selected_layout: Option<&'static str>,
    system_process_file_offset: Option<u64>,
    diagnostic: &str,
) -> WindowsKernelModuleResult {
    WindowsKernelModuleResult {
        extractor: "windows_kernel_modules",
        status: "incomplete",
        selected_layout,
        page_frame_source: "not available",
        system_process_file_offset,
        kdbg_kernel_virtual_address: None,
        kdbg_physical_address: None,
        loaded_module_list: None,
        list_status: "not_attempted",
        modules: Vec::new(),
        result_limit: max_results,
        truncated: false,
        kdbg_scan_truncated: false,
        completed_checks: vec![diagnostic.to_string()],
        limitations: vec![
            "Kernel driver enumeration supports Windows 6.1.7601 x64 and XP SP3 x86; both paths depend on valid KDBG state in captured memory.",
            "This reports entries linked from PsLoadedModuleList; unlinked or unloaded drivers are outside this check.",
        ],
    }
}

fn is_kernel_pointer(value: u64) -> bool {
    (0xffff_8000_0000_0000..=0xffff_ffff_ffff_ffff).contains(&value)
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?,
    ))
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

    fn image_from(bytes: &[u8]) -> (tempfile::TempDir, MemoryImage) {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("xp-page-tables.raw");
        std::fs::write(&path, bytes).unwrap();
        (directory, MemoryImage::open(path).unwrap())
    }

    #[test]
    fn kernel_base_cache_records_fingerprints_and_rejects_other_images_or_symbols() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("kernel-base.json");
        let image_sha256 = "a".repeat(64);
        let symbol_key = "1E158A6041094205BE17F93E54DD5E511";
        let kernel_base = 0xffff_f800_0000_0000;

        write_kernel_base_cache(&path, &image_sha256, symbol_key, kernel_base);

        let entry: KernelBaseCacheEntry =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(entry.version, 1);
        assert_eq!(entry.image_sha256, image_sha256);
        assert_eq!(entry.pdb_symbol_key, symbol_key);
        assert_eq!(entry.kernel_base, kernel_base);

        let (_image_dir, image) = image_from(&[0; 16]);
        let guid = uuid::Uuid::nil();
        assert!(
            read_kernel_base_cache(&path, &"b".repeat(64), symbol_key, &image, 0, guid,).is_none()
        );
        assert!(
            read_kernel_base_cache(
                &path,
                &image_sha256,
                "different-symbol-key",
                &image,
                0,
                guid,
            )
            .is_none()
        );
    }

    fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
        bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
        bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn xp_kpcr_page_tables(pae: bool) -> Vec<u8> {
        let mut bytes = vec![0; 0x9000];
        if pae {
            let pdpt_index = ((XP_KPCR_ADDRESS >> 30) & 3) as usize;
            let directory_index = ((XP_KPCR_ADDRESS >> 21) & 0x1ff) as usize;
            let table_index = ((XP_KPCR_ADDRESS >> 12) & 0x1ff) as usize;
            put_u64(&mut bytes, 0x1000 + pdpt_index * 8, 0x2001);
            put_u64(&mut bytes, 0x2000 + directory_index * 8, 0x3003);
            put_u64(&mut bytes, 0x3000 + table_index * 8, 0x7003);
            put_u32(&mut bytes, 0x7000 + 0x1c, XP_KPCR_ADDRESS as u32);
        } else {
            let directory_index = ((XP_KPCR_ADDRESS >> 22) & 0x3ff) as usize;
            let table_index = ((XP_KPCR_ADDRESS >> 12) & 0x3ff) as usize;
            put_u32(&mut bytes, 0x1000 + directory_index * 4, 0x2003);
            put_u32(&mut bytes, 0x2000 + table_index * 4, 0x7003);
            put_u32(&mut bytes, 0x7000 + 0x1c, XP_KPCR_ADDRESS as u32);
        }
        bytes
    }

    fn kdbg_fixture() -> Vec<u8> {
        let mut bytes = vec![0; KDBG_SIZE];
        bytes[0x10..0x14].copy_from_slice(&KDBG_OWNER_TAG.to_le_bytes());
        bytes[0x14..0x18].copy_from_slice(&(KDBG_SIZE as u32).to_le_bytes());
        bytes[0x18..0x20].copy_from_slice(&0xffff_f800_0000_0000u64.to_le_bytes());
        bytes[0x48..0x50].copy_from_slice(&0xffff_f800_0010_0000u64.to_le_bytes());
        bytes
    }

    #[test]
    fn identifies_only_bounded_amd64_pe_headers_with_debug_identity() {
        let mut bytes = vec![0; 0x300];
        bytes[..2].copy_from_slice(b"MZ");
        put_u32(&mut bytes, 0x3c, 0x80);
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        put_u16(&mut bytes, 0x84, 0x8664);
        put_u16(&mut bytes, 0x94, 0xf0);
        put_u16(&mut bytes, 0x98, 0x20b);
        put_u32(&mut bytes, 0x98 + 108, 16);
        put_u32(&mut bytes, 0x98 + 112 + 6 * 8, 0x1000);
        assert!(looks_like_amd64_pe_header(&bytes, 0));

        put_u16(&mut bytes, 0x84, 0x14c);
        assert!(!looks_like_amd64_pe_header(&bytes, 0));
        put_u16(&mut bytes, 0x84, 0x8664);
        put_u32(&mut bytes, 0x98 + 112 + 6 * 8, 0);
        assert!(!looks_like_amd64_pe_header(&bytes, 0));
        assert!(!looks_like_amd64_pe_header(&bytes[..0x90], 0));
    }

    #[test]
    fn decodes_rsds_guid_using_windows_byte_order() {
        let bytes = [
            0x60, 0x8a, 0x15, 0x1e, 0x09, 0x41, 0x05, 0x42, 0xbe, 0x17, 0xf9, 0x3e, 0x54, 0xdd,
            0x5e, 0x51,
        ];
        assert_eq!(
            guid_from_rsds(&bytes),
            uuid::Uuid::parse_str("1e158a60-4109-4205-be17-f93e54dd5e51").ok()
        );
        assert_eq!(guid_from_rsds(&bytes[..15]), None);
    }

    #[test]
    fn validates_the_profiled_kdbg_header_and_pointer_fields() {
        let bytes = kdbg_fixture();
        assert!(validate_kdbg(&bytes));

        let mut short = bytes.clone();
        short[0x14..0x18].copy_from_slice(&((KDBG_SIZE - 1) as u32).to_le_bytes());
        assert!(!validate_kdbg(&short));

        let mut wrong_owner = bytes.clone();
        wrong_owner[0x10..0x14].copy_from_slice(&u32::from_le_bytes(*b"NOPE").to_le_bytes());
        assert!(!validate_kdbg(&wrong_owner));

        let mut user_pointer = bytes;
        user_pointer[0x48..0x50].copy_from_slice(&0x1000u64.to_le_bytes());
        assert!(!validate_kdbg(&user_pointer));
    }

    #[test]
    fn selects_xp_paging_mode_from_the_validated_kpcr_self_pointer() {
        let pae_bytes = xp_kpcr_page_tables(true);
        let (_directory, pae_image) = image_from(&pae_bytes);
        assert_eq!(
            detect_xp_paging_mode(&pae_image, 0x1000).unwrap(),
            XpPagingMode::Pae
        );

        let non_pae_bytes = xp_kpcr_page_tables(false);
        let (_directory, non_pae_image) = image_from(&non_pae_bytes);
        assert_eq!(
            detect_xp_paging_mode(&non_pae_image, 0x1000).unwrap(),
            XpPagingMode::NonPae
        );
    }

    #[test]
    fn refuses_xp_paging_mode_when_both_walks_validate_kpcr() {
        let mut bytes = xp_kpcr_page_tables(true);
        let directory_index = ((XP_KPCR_ADDRESS >> 22) & 0x3ff) as usize;
        let table_index = ((XP_KPCR_ADDRESS >> 12) & 0x3ff) as usize;
        put_u32(&mut bytes, 0x1000 + directory_index * 4, 0x4003);
        put_u32(&mut bytes, 0x4000 + table_index * 4, 0x8003);
        put_u32(&mut bytes, 0x8000 + 0x1c, XP_KPCR_ADDRESS as u32);
        let (_directory, image) = image_from(&bytes);

        let error = detect_xp_paging_mode(&image, 0x1000).unwrap_err();
        assert!(error.to_string().contains("matched both PAE and non-PAE"));
    }
}
