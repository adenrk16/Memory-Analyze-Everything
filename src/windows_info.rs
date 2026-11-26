use anyhow::Result;
use serde::Serialize;
use std::path::{Path, PathBuf};

use crate::image::{ImageFormat, MemoryImage};
use crate::windows_kernel_modules::extract_windows_kernel_modules;
use crate::windows_kpcrs::extract_windows_kpcrs;
use crate::windows_processes::{
    WindowsProcessResult, scan_windows_processes, scan_windows_processes_with_pdb,
};
use crate::windows_symbols::{
    read_windows_pdb_symbol_rva, read_windows_pdb_type_layouts, resolve_windows_kernel_pdb,
};
use crate::x86_paging::read_virtual_range_windows_x86_64;

const KUSER_SHARED_DATA_X64: u64 = 0xffff_f780_0000_0000;
const KUSER_SYSTEM_TIME_SIZE: usize = 12;
const KUSER_ROOT_CHARS: usize = 260;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsInfoResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub architecture: Option<String>,
    pub is_64_bit: Option<bool>,
    pub is_pae: Option<bool>,
    pub kernel_base: Option<u64>,
    pub directory_table_base: Option<u64>,
    pub symbol_source: Option<PathBuf>,
    pub kdbg_address: Option<u64>,
    pub nt_build_lab: Option<String>,
    pub csd_version: Option<u32>,
    pub kd_version_block: Option<u64>,
    pub major_version: Option<u32>,
    pub minor_version: Option<u32>,
    pub nt_major_version: Option<u32>,
    pub nt_minor_version: Option<u32>,
    pub build_number: Option<u32>,
    pub product_type: Option<String>,
    pub system_root: Option<String>,
    pub system_time_filetime: Option<u64>,
    pub processor_count: Option<u32>,
    pub machine_type: Option<u16>,
    pub pe_major_os_version: Option<u16>,
    pub pe_minor_os_version: Option<u16>,
    pub pe_time_date_stamp: Option<u32>,
    pub kdbg_loaded_module_list: Option<u64>,
    pub image_format: ImageFormat,
    pub physical_ranges: usize,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Recover symbol-backed Windows kernel and operating-system metadata.
pub fn scan_windows_info(
    image: &MemoryImage,
    pdb_path: Option<&Path>,
) -> Result<WindowsInfoResult> {
    let processes = process_scan(image, pdb_path)?;
    let pdb_path = match processes.symbol_source.as_deref() {
        Some(path) => Some(PathBuf::from(path)),
        None => resolve_windows_kernel_pdb(image)?,
    };
    let Some(pdb_path) = pdb_path else {
        return Ok(blocked(
            image,
            processes.selected_layout,
            "No identity-matched AMD64 kernel PDB is available.",
        ));
    };

    let mut processes = processes;
    if processes.symbol_source.as_deref() != Some(pdb_path.to_string_lossy().as_ref()) {
        processes = scan_windows_processes_with_pdb(image, 100_000, &pdb_path)?;
    }
    extract_windows_info(image, &processes, &pdb_path)
}

fn process_scan(image: &MemoryImage, pdb_path: Option<&Path>) -> Result<WindowsProcessResult> {
    if let Some(path) = pdb_path {
        scan_windows_processes_with_pdb(image, 100_000, path)
    } else {
        scan_windows_processes(image, 100_000)
    }
}

fn extract_windows_info(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    pdb_path: &Path,
) -> Result<WindowsInfoResult> {
    let mut result = empty_result(image, processes.selected_layout);
    result.symbol_source = Some(pdb_path.to_path_buf());
    result.architecture = Some("AMD64".to_string());
    result.is_64_bit = Some(true);
    result.is_pae = Some(false);

    let Some(system) = processes.processes.iter().find(|process| process.pid == 4) else {
        result
            .diagnostics
            .push("PID 4 System was not recovered.".into());
        return Ok(finish(result));
    };
    if system.directory_table_base == 0 {
        result
            .diagnostics
            .push("PID 4 System has no usable page-table root.".into());
        return Ok(finish(result));
    }
    result.directory_table_base = Some(system.directory_table_base);
    result.completed_checks.push(
        "recovered PID 4 System and its directory-table base from validated process structures"
            .into(),
    );

    let module_scan = extract_windows_kernel_modules(image, processes, 16_384)?;
    let Some(kdbg_address) = module_scan.kdbg_kernel_virtual_address else {
        result.diagnostics.push(format!(
            "Could not validate KDBG and PsLoadedModuleList; kernel module scan status was {}.",
            module_scan.status
        ));
        return Ok(finish(result));
    };
    result.kdbg_address = Some(kdbg_address);
    result.kdbg_loaded_module_list = module_scan.loaded_module_list;
    let kdbg =
        read_virtual_range_windows_x86_64(image, system.directory_table_base, kdbg_address, 0x50)?;
    let Some(kdbg_size) = read_u32(&kdbg, 0x14).filter(|size| *size >= 0x50) else {
        result
            .diagnostics
            .push("KDBG owner tag or structure size is invalid.".into());
        return Ok(finish(result));
    };
    if read_u32(&kdbg, 0x10) != Some(u32::from_le_bytes(*b"KDBG")) {
        result
            .diagnostics
            .push("KDBG owner tag or structure size is invalid.".into());
        return Ok(finish(result));
    }
    let kernel_base = read_u64(&kdbg, 0x18).unwrap_or(0);
    if kernel_base < 0xffff_8000_0000_0000 {
        result
            .diagnostics
            .push("KDBG kernel base is not a canonical AMD64 address.".into());
        return Ok(finish(result));
    }
    result.kernel_base = Some(kernel_base);
    result.completed_checks.push(
        "validated KDBG owner tag, size, kernel base, and PsLoadedModuleList through PID 4 page tables"
            .into(),
    );

    if let Ok(types) = read_windows_pdb_type_layouts(pdb_path, &["_KDDEBUGGER_DATA64"])
        && let Some(kdbg_layout) = types.get("_KDDEBUGGER_DATA64")
    {
        read_kdbg_version_fields(
            image,
            system.directory_table_base,
            kdbg_address,
            kdbg_size,
            kdbg_layout,
            &mut result,
        );
    } else {
        result
            .diagnostics
            .push("The matching PDB does not describe _KDDEBUGGER_DATA64 version fields.".into());
    }

    let types = read_windows_pdb_type_layouts(pdb_path, &["_KUSER_SHARED_DATA"])?;
    if let Some(shared_layout) = types.get("_KUSER_SHARED_DATA") {
        read_shared_data(
            image,
            system.directory_table_base,
            shared_layout,
            &mut result,
        );
    } else {
        result
            .diagnostics
            .push("The matching PDB does not describe _KUSER_SHARED_DATA.".into());
    }

    if let Ok(Some(rva)) = read_windows_pdb_symbol_rva(pdb_path, "KeNumberProcessors")
        && let Some(address) = kernel_base.checked_add(u64::from(rva))
        && let Ok(bytes) =
            read_virtual_range_windows_x86_64(image, system.directory_table_base, address, 4)
    {
        result.processor_count = read_u32(&bytes, 0).filter(|count| (1..=4096).contains(count));
    }
    if result.processor_count.is_none() {
        if let Some(dump) = image.windows_crash_dump_info() {
            result.processor_count = Some(dump.number_processors);
        }
    }

    if let Ok(kpcrs) = extract_windows_kpcrs(image, processes, 256) {
        if let Some(processor) = kpcrs.processors.first() {
            result.kd_version_block = processor.kd_version_block;
            if let Some(address) = processor.kd_version_block
                && let Ok(version) = read_virtual_range_windows_x86_64(
                    image,
                    system.directory_table_base,
                    address,
                    0x28,
                )
            {
                result.major_version = read_u16(&version, 0).map(u32::from);
                result.minor_version = read_u16(&version, 2).map(u32::from);
                result.machine_type = read_u16(&version, 8);
            }
        }
    }

    read_kernel_pe(image, system.directory_table_base, kernel_base, &mut result);
    Ok(finish(result))
}

fn read_shared_data(
    image: &MemoryImage,
    dtb: u64,
    layout: &crate::windows_symbols::WindowsPdbNamedTypeLayout,
    result: &mut WindowsInfoResult,
) {
    let read_member = |name: &str, size: usize| -> Option<Vec<u8>> {
        let offset = usize::try_from(*layout.members.get(name)?).ok()?;
        if offset.checked_add(size)? > usize::try_from(layout.size).ok()? {
            return None;
        }
        let address = KUSER_SHARED_DATA_X64.checked_add(offset as u64)?;
        read_virtual_range_windows_x86_64(image, dtb, address, size).ok()
    };

    if let Some(bytes) = read_member("SystemTime", KUSER_SYSTEM_TIME_SIZE) {
        let low = read_u32(&bytes, 0).unwrap_or(0);
        let high_1 = read_u32(&bytes, 4).unwrap_or(u32::MAX);
        let high_2 = read_u32(&bytes, 8).unwrap_or(u32::MAX);
        if high_1 == high_2 {
            result.system_time_filetime = Some((u64::from(high_1) << 32) | u64::from(low));
        } else {
            result
                .diagnostics
                .push("KUSER_SHARED_DATA SystemTime changed while it was read.".into());
        }
    }
    for (member, target) in [
        ("NtMajorVersion", &mut result.nt_major_version),
        ("NtMinorVersion", &mut result.nt_minor_version),
        ("NtBuildNumber", &mut result.build_number),
    ] {
        *target = read_member(member, 4).and_then(|bytes| read_u32(&bytes, 0));
    }
    result.build_number = result.build_number.map(|build| build & 0xffff);
    if let Some(bytes) = read_member("NtProductType", 4) {
        result.product_type = read_u32(&bytes, 0).map(|value| match value {
            1 => "NtProductWinNt".to_string(),
            2 => "NtProductLanManNt".to_string(),
            3 => "NtProductServer".to_string(),
            _ => format!("Unknown({value})"),
        });
    }
    if let Some(bytes) = read_member("NtSystemRoot", KUSER_ROOT_CHARS * 2) {
        let units = bytes
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .take_while(|unit| *unit != 0)
            .collect::<Vec<_>>();
        if !units.is_empty() {
            result.system_root = Some(String::from_utf16_lossy(&units));
        }
    }
    if result.system_time_filetime.is_some()
        || result.major_version.is_some()
        || result.system_root.is_some()
    {
        result.completed_checks.push(
            "read KUSER_SHARED_DATA time, version, product, and system-root fields using PDB member offsets"
                .into(),
        );
    }
}

fn read_kdbg_version_fields(
    image: &MemoryImage,
    dtb: u64,
    kdbg_address: u64,
    kdbg_size: u32,
    layout: &crate::windows_symbols::WindowsPdbNamedTypeLayout,
    result: &mut WindowsInfoResult,
) {
    let read_global_address = |name: &str| -> Option<u64> {
        let offset = usize::try_from(*layout.members.get(name)?).ok()?;
        if offset.checked_add(8)? > usize::try_from(layout.size).ok()?
            || offset.checked_add(8)? > usize::try_from(kdbg_size).ok()?
        {
            return None;
        }
        let address = kdbg_address.checked_add(offset as u64)?;
        let bytes = read_virtual_range_windows_x86_64(image, dtb, address, 8).ok()?;
        let target = read_u64(&bytes, 0)?;
        (target >= 0xffff_8000_0000_0000).then_some(target)
    };

    if let Some(address) = read_global_address("NtBuildLab")
        && let Ok(bytes) = read_virtual_range_windows_x86_64(image, dtb, address, 32)
    {
        let bytes = bytes
            .iter()
            .copied()
            .take_while(|byte| *byte != 0)
            .collect::<Vec<_>>();
        if !bytes.is_empty() && bytes.iter().all(|byte| (0x20..=0x7e).contains(byte)) {
            result.nt_build_lab = Some(String::from_utf8_lossy(&bytes).into_owned());
        }
    }

    if let Some(address) = read_global_address("CmNtCSDVersion")
        && let Ok(bytes) = read_virtual_range_windows_x86_64(image, dtb, address, 4)
    {
        result.csd_version = read_u32(&bytes, 0).map(|value| (value >> 8) & 0xffff_ffff);
    }
    if result.nt_build_lab.is_some() || result.csd_version.is_some() {
        result.completed_checks.push(
            "read NTBuildLab and CSDVersion through identity-matched _KDDEBUGGER_DATA64 PDB member offsets"
                .into(),
        );
    }
}

fn read_kernel_pe(image: &MemoryImage, dtb: u64, kernel_base: u64, result: &mut WindowsInfoResult) {
    let Ok(dos) = read_virtual_range_windows_x86_64(image, dtb, kernel_base, 0x40) else {
        result
            .diagnostics
            .push("Kernel PE DOS header is unreadable.".into());
        return;
    };
    if dos.get(..2) != Some(b"MZ") {
        result
            .diagnostics
            .push("Kernel image base does not contain an MZ header.".into());
        return;
    }
    let Some(pe_offset) = read_u32(&dos, 0x3c).map(u64::from) else {
        result
            .diagnostics
            .push("Kernel PE header offset is unreadable.".into());
        return;
    };
    if pe_offset > 0x10_0000 {
        result
            .diagnostics
            .push("Kernel PE header offset exceeds the validation bound.".into());
        return;
    }
    let Some(pe_address) = kernel_base.checked_add(pe_offset) else {
        result
            .diagnostics
            .push("Kernel PE header address overflows.".into());
        return;
    };
    let Ok(header) = read_virtual_range_windows_x86_64(image, dtb, pe_address, 0x100) else {
        result
            .diagnostics
            .push("Kernel PE header is unreadable.".into());
        return;
    };
    if header.get(..4) != Some(b"PE\0\0") {
        result
            .diagnostics
            .push("Kernel PE signature is invalid.".into());
        return;
    }
    result.machine_type = read_u16(&header, 4).or(result.machine_type);
    result.pe_time_date_stamp = read_u32(&header, 8);
    let optional = 24usize;
    let magic = read_u16(&header, optional);
    if matches!(magic, Some(0x10b | 0x20b)) {
        result.pe_major_os_version = read_u16(&header, optional + 40);
        result.pe_minor_os_version = read_u16(&header, optional + 42);
        result.completed_checks.push(
            "validated the in-memory kernel PE signature and read machine, OS-version, and timestamp fields"
                .into(),
        );
    } else {
        result
            .diagnostics
            .push("Kernel PE optional-header magic is unsupported.".into());
    }
}

fn empty_result(image: &MemoryImage, layout: Option<&'static str>) -> WindowsInfoResult {
    WindowsInfoResult {
        extractor: "windows_info",
        status: "incomplete",
        selected_layout: layout,
        architecture: None,
        is_64_bit: None,
        is_pae: None,
        kernel_base: None,
        directory_table_base: None,
        symbol_source: None,
        kdbg_address: None,
        nt_build_lab: None,
        csd_version: None,
        kd_version_block: None,
        major_version: None,
        minor_version: None,
        nt_major_version: None,
        nt_minor_version: None,
        build_number: None,
        product_type: None,
        system_root: None,
        system_time_filetime: None,
        processor_count: None,
        machine_type: None,
        pe_major_os_version: None,
        pe_minor_os_version: None,
        pe_time_date_stamp: None,
        kdbg_loaded_module_list: None,
        image_format: image.format(),
        physical_ranges: image.memory_regions().len(),
        diagnostics: Vec::new(),
        completed_checks: Vec::new(),
        limitations: vec![
            "Windows Info currently supports AMD64 images with an identity-matched kernel PDB and readable PID 4 page tables.",
            "The result reports fields recoverable from KUSER_SHARED_DATA, KDBG, KPCR, the kernel PE header, and selected PDB globals; it does not reproduce Volatility layer dependency names or every KDBG extension field.",
        ],
    }
}

fn blocked(
    image: &MemoryImage,
    layout: Option<&'static str>,
    diagnostic: &str,
) -> WindowsInfoResult {
    let mut result = empty_result(image, layout);
    result.diagnostics.push(diagnostic.to_string());
    result
}

fn finish(mut result: WindowsInfoResult) -> WindowsInfoResult {
    result.status = if result.kernel_base.is_some()
        && result.directory_table_base.is_some()
        && result.system_time_filetime.is_some()
        && result.major_version.is_some()
        && result.minor_version.is_some()
    {
        "found"
    } else if result.kernel_base.is_none() && result.diagnostics.is_empty() {
        "blocked"
    } else {
        "incomplete"
    };
    result
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(offset..offset + 2)?.try_into().ok()?,
    ))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset + 8)?.try_into().ok()?,
    ))
}
