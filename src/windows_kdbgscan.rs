use anyhow::Result;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::windows_kernel_modules::{KDBG_SCAN_LIMIT, KDBG_SIZE, find_kdbg_candidates};
use crate::windows_processes::scan_windows_processes;
use crate::windows_x86_paging::{
    XP_KPCR_ADDRESS, detect_xp_paging_mode, read_xp_range, read_xp_u32, translate_xp_address,
};
use crate::x86_paging::{map_kernel_physical_addresses_x86_64, read_virtual_range_windows_x86_64};

const MAX_RESULTS: usize = KDBG_SCAN_LIMIT;
const SYSTEM_POINTER_INDEX: usize = 0x18;
const MODULE_LIST_INDEX: usize = 0x48;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsKdbgCandidate {
    pub physical_address: Option<u64>,
    pub file_offset: Option<u64>,
    pub virtual_addresses: Vec<u64>,
    pub kernel_base: u64,
    pub loaded_module_list: u64,
    pub system_page_table_validated: bool,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsKdbgScanResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub system_directory_table_base: Option<u64>,
    pub candidates_scanned: usize,
    pub candidates_validated: usize,
    pub candidates: Vec<WindowsKdbgCandidate>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Find plausible AMD64 KDBG structures and validate physical candidates through
/// the recovered System process page tables.
pub fn scan_windows_kdbgscan(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsKdbgScanResult> {
    let max_results = max_results.clamp(1, MAX_RESULTS);
    let processes = scan_windows_processes(image, 100_000)?;
    let Some(system) = processes.processes.iter().find(|process| process.pid == 4) else {
        return Ok(blocked(
            processes.selected_layout,
            max_results,
            "the System process and its page tables were not recovered",
        ));
    };
    if system.directory_table_base == 0 {
        return Ok(blocked(
            processes.selected_layout,
            max_results,
            "the System process directory-table base is unavailable",
        ));
    }
    if processes.selected_layout == Some("Windows XP SP3 x86") {
        return Ok(scan_xp_kdbg(
            image,
            processes.selected_layout,
            system.directory_table_base,
            max_results,
        ));
    }
    if processes
        .selected_layout
        .is_some_and(|layout| layout.contains("x86") || layout.contains("XP"))
    {
        return Ok(blocked(
            processes.selected_layout,
            max_results,
            "KDBG scanning supports AMD64 and the Windows XP SP3 x86 KPCR-to-KDBG path; other x86 layouts are not covered",
        ));
    }

    let (raw_candidates, scan_truncated) = find_kdbg_candidates(image)?;
    let candidate_count = raw_candidates.len();
    let addresses = raw_candidates
        .iter()
        .map(|candidate| candidate.physical_address)
        .collect::<Vec<_>>();
    let aliases = match map_kernel_physical_addresses_x86_64(
        image,
        system.directory_table_base,
        &addresses,
    ) {
        Ok(aliases) => aliases,
        Err(error) => {
            return Ok(WindowsKdbgScanResult {
                extractor: "windows_kdbgscan",
                status: "incomplete",
                selected_layout: processes.selected_layout,
                system_directory_table_base: Some(system.directory_table_base),
                candidates_scanned: candidate_count,
                candidates_validated: 0,
                candidates: raw_candidates
                    .into_iter()
                    .take(max_results)
                    .map(|candidate| WindowsKdbgCandidate {
                        physical_address: Some(candidate.physical_address),
                        file_offset: image.physical_to_file_offset(candidate.physical_address),
                        virtual_addresses: Vec::new(),
                        kernel_base: candidate.kernel_base,
                        loaded_module_list: candidate.module_list,
                        system_page_table_validated: false,
                        diagnostic: Some(format!(
                            "could not map candidates through PID 4 page tables: {error:#}"
                        )),
                    })
                    .collect(),
                result_limit: max_results,
                truncated: scan_truncated || candidate_count > max_results,
                diagnostics: vec![format!("KDBG virtual-address mapping failed: {error:#}")],
                completed_checks: vec![
                    "scanned physical image bytes for KDBG owner tags and bounded AMD64 fields"
                        .into(),
                ],
                limitations: limitations(),
            });
        }
    };

    let mut candidates = Vec::new();
    let mut diagnostics = Vec::new();
    for candidate in raw_candidates.iter().take(max_results) {
        let virtual_addresses = aliases
            .get(&candidate.physical_address)
            .cloned()
            .unwrap_or_default();
        let mut validated = false;
        for address in &virtual_addresses {
            let Ok(bytes) = read_virtual_range_windows_x86_64(
                image,
                system.directory_table_base,
                *address,
                KDBG_SIZE,
            ) else {
                continue;
            };
            if valid_kdbg(&bytes)
                && read_u64(&bytes, SYSTEM_POINTER_INDEX) == Some(candidate.kernel_base)
                && read_u64(&bytes, MODULE_LIST_INDEX) == Some(candidate.module_list)
            {
                validated = true;
                break;
            }
        }
        let diagnostic = if virtual_addresses.is_empty() {
            Some("candidate has no canonical kernel virtual mapping in PID 4".to_string())
        } else if !validated {
            Some("mapped bytes did not match the physical candidate fields".to_string())
        } else {
            None
        };
        if let Some(diagnostic) = &diagnostic {
            diagnostics.push(format!(
                "KDBG physical address 0x{:x}: {diagnostic}",
                candidate.physical_address
            ));
        }
        candidates.push(WindowsKdbgCandidate {
            physical_address: Some(candidate.physical_address),
            file_offset: image.physical_to_file_offset(candidate.physical_address),
            virtual_addresses,
            kernel_base: candidate.kernel_base,
            loaded_module_list: candidate.module_list,
            system_page_table_validated: validated,
            diagnostic,
        });
    }
    let truncated = scan_truncated || raw_candidates.len() > max_results;
    if scan_truncated {
        diagnostics.push(format!(
            "KDBG scan reached the {KDBG_SCAN_LIMIT} candidate bound"
        ));
    }
    if raw_candidates.len() > max_results {
        diagnostics.push(format!("results were limited to {max_results} candidates"));
    }
    let candidates_validated = candidates
        .iter()
        .filter(|candidate| candidate.system_page_table_validated)
        .count();
    let status = if truncated || !diagnostics.is_empty() {
        "incomplete"
    } else if candidates_validated > 0 {
        "found"
    } else if candidates.is_empty() {
        "not_found"
    } else {
        "incomplete"
    };
    Ok(WindowsKdbgScanResult {
        extractor: "windows_kdbgscan",
        status,
        selected_layout: processes.selected_layout,
        system_directory_table_base: Some(system.directory_table_base),
        candidates_scanned: raw_candidates.len(),
        candidates_validated,
        candidates,
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks: vec![
            "scanned for KDBG owner tags and validated structure size, kernel base, and module-list pointers".into(),
            "mapped each candidate through PID 4 and compared its virtual bytes with the physical candidate".into(),
        ],
        limitations: limitations(),
    })
}

fn valid_kdbg(bytes: &[u8]) -> bool {
    bytes.len() >= KDBG_SIZE
        && read_u32(bytes, 0x10) == Some(u32::from_le_bytes(*b"KDBG"))
        && read_u32(bytes, 0x14).is_some_and(|size| (KDBG_SIZE as u32..=0x1000).contains(&size))
        && read_u64(bytes, SYSTEM_POINTER_INDEX).is_some_and(is_kernel_pointer)
        && read_u64(bytes, MODULE_LIST_INDEX).is_some_and(is_kernel_pointer)
}

fn scan_xp_kdbg(
    image: &MemoryImage,
    selected_layout: Option<&'static str>,
    system_dtb: u64,
    result_limit: usize,
) -> WindowsKdbgScanResult {
    let result = (|| -> anyhow::Result<(WindowsKdbgCandidate, Vec<String>)> {
        let paging_mode = detect_xp_paging_mode(image, system_dtb)?;
        let kpcr_self = u64::from(read_xp_u32(
            image,
            system_dtb,
            paging_mode,
            XP_KPCR_ADDRESS + 0x1c,
        )?);
        if kpcr_self != XP_KPCR_ADDRESS {
            anyhow::bail!("XP KPCR self pointer failed validation");
        }
        let kd_version_block = u64::from(read_xp_u32(
            image,
            system_dtb,
            paging_mode,
            XP_KPCR_ADDRESS + 0x34,
        )?);
        if !is_x86_kernel_pointer(kd_version_block) {
            anyhow::bail!("XP KPCR KdVersionBlock pointer is invalid");
        }
        let debugger_data_pointer = u64::from(read_xp_u32(
            image,
            system_dtb,
            paging_mode,
            kd_version_block + 0x20,
        )?);
        if !is_x86_kernel_pointer(debugger_data_pointer) {
            anyhow::bail!("XP KdVersionBlock debugger-data pointer is invalid");
        }
        let kdbg_address = u64::from(read_xp_u32(
            image,
            system_dtb,
            paging_mode,
            debugger_data_pointer,
        )?);
        if !is_x86_kernel_pointer(kdbg_address) {
            anyhow::bail!("XP debugger-data pointer is not a kernel address");
        }
        let kdbg = read_xp_range(image, system_dtb, paging_mode, kdbg_address, 0x50)?;
        if read_u32(&kdbg, 0x10) != Some(u32::from_le_bytes(*b"KDBG"))
            || !read_u32(&kdbg, 0x14).is_some_and(|size| (0x100..=0x1000).contains(&size))
        {
            anyhow::bail!("XP KDBG owner tag or structure size is invalid");
        }
        let kernel_base = u64::from(
            read_u32(&kdbg, 0x18)
                .ok_or_else(|| anyhow::anyhow!("XP KDBG KernelBase is unreadable"))?,
        );
        let loaded_module_list = u64::from(
            read_u32(&kdbg, 0x48)
                .ok_or_else(|| anyhow::anyhow!("XP KDBG PsLoadedModuleList is unreadable"))?,
        );
        if !is_x86_kernel_pointer(kernel_base) || !is_x86_kernel_pointer(loaded_module_list) {
            anyhow::bail!("XP KDBG KernelBase or PsLoadedModuleList is invalid");
        }
        let physical_address = translate_xp_address(image, system_dtb, paging_mode, kdbg_address)
            .ok()
            .flatten();
        let file_offset =
            physical_address.and_then(|address| image.physical_to_file_offset(address));
        let mut diagnostics = Vec::new();
        if physical_address.is_none() {
            diagnostics.push(
                "KDBG was read virtually but its physical address could not be recovered".into(),
            );
        }
        Ok((
            WindowsKdbgCandidate {
                physical_address,
                file_offset,
                virtual_addresses: vec![kdbg_address],
                kernel_base,
                loaded_module_list,
                system_page_table_validated: true,
                diagnostic: None,
            },
            diagnostics,
        ))
    })();
    match result {
        Ok((candidate, diagnostics)) => WindowsKdbgScanResult {
            extractor: "windows_kdbgscan",
            status: if diagnostics.is_empty() { "found" } else { "incomplete" },
            selected_layout,
            system_directory_table_base: Some(system_dtb),
            candidates_scanned: 1,
            candidates_validated: 1,
            candidates: vec![candidate],
            result_limit,
            truncated: false,
            diagnostics,
            completed_checks: vec![
                "validated the XP KPCR self pointer and PAE/non-PAE mode".into(),
                "followed KPCR.KdVersionBlock to the debugger-data pointer and KDBG".into(),
                "validated KDBG owner tag, size, KernelBase, and PsLoadedModuleList through PID 4 page tables".into(),
            ],
            limitations: limitations(),
        },
        Err(error) => WindowsKdbgScanResult {
            extractor: "windows_kdbgscan",
            status: "incomplete",
            selected_layout,
            system_directory_table_base: Some(system_dtb),
            candidates_scanned: 0,
            candidates_validated: 0,
            candidates: Vec::new(),
            result_limit,
            truncated: false,
            diagnostics: vec![format!("XP KPCR-to-KDBG recovery failed: {error:#}")],
            completed_checks: vec!["selected the XP SP3 x86 layout and System page tables".into()],
            limitations: limitations(),
        },
    }
}

fn is_x86_kernel_pointer(value: u64) -> bool {
    (0x8000_0000..=u32::MAX as u64).contains(&value)
}

fn is_kernel_pointer(value: u64) -> bool {
    value >= 0xffff_8000_0000_0000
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

fn limitations() -> Vec<&'static str> {
    vec![
        "AMD64 uses a bounded physical scan; XP SP3 x86 recovers the active KDBG through KPCR.KdVersionBlock rather than exhaustively scanning all physical candidates.",
        "Other x86 Windows builds and Windows 8+ encoded KdCopyDataBlock signatures are not implemented.",
        "A physically plausible KDBG is not proof of active kernel state; PID 4 mapping validation is reported separately.",
        "The scan stops after 4,096 valid physical candidates and image comparison with Volatility 2 is pending.",
    ]
}

fn blocked(
    selected_layout: Option<&'static str>,
    result_limit: usize,
    diagnostic: &'static str,
) -> WindowsKdbgScanResult {
    WindowsKdbgScanResult {
        extractor: "windows_kdbgscan",
        status: "blocked",
        selected_layout,
        system_directory_table_base: None,
        candidates_scanned: 0,
        candidates_validated: 0,
        candidates: Vec::new(),
        result_limit,
        truncated: false,
        diagnostics: vec![diagnostic.into()],
        completed_checks: Vec::new(),
        limitations: limitations(),
    }
}
