use anyhow::{Context, Result, bail};
use serde::Serialize;

use crate::image::MemoryImage;
use crate::windows_kernel_modules::{WindowsKernelModule, scan_windows_kernel_modules};
use crate::windows_processes::{
    WindowsProcessResult, is_windows_xp_x86_layout, scan_windows_processes,
};
use crate::windows_x86_paging::{WindowsX86PagingMode, detect_xp_paging_mode, read_xp_range};
use crate::x86_paging::read_virtual_range_windows_x86_64;

const MAX_DATA_SECTION_SIZE: usize = 64 * 1024 * 1024;
const MAX_SECTIONS: usize = 96;
const MAX_RESULTS: usize = 100_000;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct WindowsTrueCryptPassphrase {
    pub module_base: u64,
    pub module_name: String,
    pub structure_address: u64,
    pub passphrase_address: u64,
    pub length: usize,
    pub passphrase: String,
    pub null_terminated: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsTrueCryptResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub module_list_status: &'static str,
    pub module_count: usize,
    pub truecrypt_module_count: usize,
    pub data_sections_scanned: usize,
    pub data_bytes_scanned: u64,
    pub minimum_length: usize,
    pub passphrases: Vec<WindowsTrueCryptPassphrase>,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Copy)]
struct DataSection {
    rva: u32,
    virtual_size: u32,
}

/// Recover cached TrueCrypt passphrases from loaded TrueCrypt kernel modules.
pub fn scan_windows_truecrypt_passphrases(
    image: &MemoryImage,
    minimum_length: usize,
    max_results: usize,
) -> Result<WindowsTrueCryptResult> {
    let minimum_length = minimum_length.clamp(1, 64);
    let max_results = max_results.clamp(1, MAX_RESULTS);
    let processes = scan_windows_processes(image, 100_000)?;
    let module_scan = scan_windows_kernel_modules(image, 100_000)?;
    extract_windows_truecrypt_passphrases(
        image,
        &processes,
        &module_scan,
        minimum_length,
        max_results,
    )
}

fn extract_windows_truecrypt_passphrases(
    image: &MemoryImage,
    processes: &WindowsProcessResult,
    module_scan: &crate::windows_kernel_modules::WindowsKernelModuleResult,
    minimum_length: usize,
    max_results: usize,
) -> Result<WindowsTrueCryptResult> {
    let minimum_length = minimum_length.clamp(1, 64);
    let max_results = max_results.clamp(1, MAX_RESULTS);
    let modules = module_scan
        .modules
        .iter()
        .filter(|module| {
            module
                .base_name
                .as_deref()
                .is_some_and(|name| name.eq_ignore_ascii_case("truecrypt.sys"))
        })
        .collect::<Vec<_>>();
    let mut result = WindowsTrueCryptResult {
        extractor: "windows_truecrypt_passphrase",
        status: "not_found",
        selected_layout: processes.selected_layout,
        module_list_status: module_scan.list_status,
        module_count: module_scan.modules.len(),
        truecrypt_module_count: modules.len(),
        data_sections_scanned: 0,
        data_bytes_scanned: 0,
        minimum_length,
        passphrases: Vec::new(),
        truncated: false,
        diagnostics: Vec::new(),
        limitations: vec![
            "Scans the loaded truecrypt.sys image's .data section for cached Password structures using Volatility's printable-byte and three-zero-padding checks; NUL termination is reported as evidence but is not required.",
            "Each .data section is bounded to 64 MiB, the image-matched module list must be readable, and image comparison with Volatility is pending.",
        ],
    };

    if !matches!(
        processes.selected_layout,
        Some("Windows 6.1.7601 x64" | "PDB-derived AMD64 EPROCESS")
    ) && !processes
        .selected_layout
        .is_some_and(is_windows_xp_x86_layout)
    {
        result.status = "unsupported";
        result.diagnostics.push(
            "TrueCrypt passphrase recovery currently supports Windows 7/PDB AMD64 and XP SP2/SP3 x86 layouts."
                .into(),
        );
        return Ok(result);
    }
    if module_scan.list_status != "complete"
        || module_scan.truncated
        || module_scan.kdbg_scan_truncated
    {
        result.status = "incomplete";
        result.diagnostics.push(format!(
            "Loaded kernel module list status is {}, result_truncated={}, KDBG_scan_truncated={}; absence of truecrypt.sys cannot be confirmed.",
            module_scan.list_status, module_scan.truncated, module_scan.kdbg_scan_truncated
        ));
    }
    if modules.is_empty() {
        if module_scan.list_status == "complete" {
            result.status = "not_found";
            result
                .diagnostics
                .push("truecrypt.sys was not present in the recovered loaded-module list.".into());
        }
        return Ok(result);
    }
    let system = processes
        .processes
        .iter()
        .find(|process| process.pid == 4)
        .context("System process page tables were not recovered")?;
    if system.directory_table_base == 0 {
        result.status = "incomplete";
        result
            .diagnostics
            .push("System process has no usable directory-table base.".into());
        return Ok(result);
    }
    let x86_mode = if is_windows_xp_x86_layout(processes.selected_layout.unwrap_or_default()) {
        Some(detect_xp_paging_mode(image, system.directory_table_base)?)
    } else {
        None
    };

    for module in modules {
        let module_name = module
            .base_name
            .clone()
            .unwrap_or_else(|| "truecrypt.sys".to_string());
        let section = match find_data_section(image, system.directory_table_base, x86_mode, module)
        {
            Ok(Some(section)) => section,
            Ok(None) => {
                result.diagnostics.push(format!(
                    "{module_name} at 0x{:x} has no .data section with a nonzero virtual size.",
                    module.dll_base
                ));
                result.status = "incomplete";
                continue;
            }
            Err(error) => {
                result.diagnostics.push(format!(
                    "Could not read PE sections for {module_name} at 0x{:x}: {error:#}",
                    module.dll_base
                ));
                result.status = "incomplete";
                continue;
            }
        };
        let section_size = usize::try_from(section.virtual_size).unwrap_or(usize::MAX);
        let bytes_to_read = section_size.min(MAX_DATA_SECTION_SIZE);
        if bytes_to_read == 0 {
            result
                .diagnostics
                .push(format!("{module_name} .data section is empty."));
            result.status = "incomplete";
            continue;
        }
        if section_size > bytes_to_read {
            result.truncated = true;
            result.status = "incomplete";
            result.diagnostics.push(format!(
                "{module_name} .data section is {section_size} bytes; scan capped at {MAX_DATA_SECTION_SIZE} bytes."
            ));
        }
        if section_size % 4 != 0 {
            result.status = "incomplete";
            result.diagnostics.push(format!(
                "{module_name} .data section is not four-byte aligned; the final {} bytes were not scanned.",
                section_size % 4
            ));
        }
        let Some(data_address) = module.dll_base.checked_add(u64::from(section.rva)) else {
            result
                .diagnostics
                .push(format!("{module_name} .data virtual address overflowed."));
            result.status = "incomplete";
            continue;
        };
        let data = match read_virtual_range(
            image,
            system.directory_table_base,
            x86_mode,
            data_address,
            bytes_to_read,
        ) {
            Ok(data) => data,
            Err(error) => {
                result.diagnostics.push(format!(
                    "Could not read {bytes_to_read} bytes from {module_name} .data at 0x{data_address:x}: {error:#}"
                ));
                result.status = "incomplete";
                continue;
            }
        };
        result.data_sections_scanned = result.data_sections_scanned.saturating_add(1);
        result.data_bytes_scanned = result.data_bytes_scanned.saturating_add(data.len() as u64);
        let candidates = find_passphrases(
            &data,
            minimum_length,
            max_results - result.passphrases.len(),
        );
        if candidates.len() >= max_results - result.passphrases.len() {
            result.truncated = true;
            result.status = "incomplete";
        }
        for (structure_offset, length, passphrase, null_terminated) in candidates {
            let Some(structure_address) = data_address.checked_add(structure_offset as u64) else {
                result
                    .diagnostics
                    .push("A passphrase structure address overflowed.".into());
                result.status = "incomplete";
                continue;
            };
            let Some(passphrase_address) = structure_address.checked_add(4) else {
                result
                    .diagnostics
                    .push("A passphrase address overflowed.".into());
                result.status = "incomplete";
                continue;
            };
            result.passphrases.push(WindowsTrueCryptPassphrase {
                module_base: module.dll_base,
                module_name: module_name.clone(),
                structure_address,
                passphrase_address,
                length,
                passphrase,
                null_terminated,
            });
        }
        if result.passphrases.len() >= max_results {
            result.truncated = true;
            result.status = "incomplete";
            result
                .diagnostics
                .push(format!("Passphrase results capped at {max_results}."));
            break;
        }
    }
    if !result.passphrases.is_empty() && result.status != "incomplete" {
        result.status = "found";
    }
    if result.passphrases.is_empty() && result.status == "not_found" {
        result.diagnostics.push(
            "No cached passphrase structure passed the length, printable-character, and zero-padding checks."
                .into(),
        );
    }
    Ok(result)
}

fn find_data_section(
    image: &MemoryImage,
    dtb: u64,
    x86_mode: Option<WindowsX86PagingMode>,
    module: &WindowsKernelModule,
) -> Result<Option<DataSection>> {
    if module.size_of_image == 0 || module.size_of_image > 1024 * 1024 * 1024 {
        bail!("module image size is invalid or exceeds 1 GiB");
    }
    let dos = read_virtual_range(image, dtb, x86_mode, module.dll_base, 0x40)?;
    if dos.get(..2) != Some(b"MZ") {
        bail!("loaded module has no DOS MZ signature");
    }
    let pe_offset = read_u32(&dos, 0x3c)? as u64;
    if pe_offset
        .checked_add(24)
        .is_none_or(|end| end > u64::from(module.size_of_image))
    {
        bail!("PE header offset lies outside the loaded module");
    }
    let headers_address = module
        .dll_base
        .checked_add(pe_offset)
        .context("PE header virtual address overflowed")?;
    let headers = read_virtual_range(image, dtb, x86_mode, headers_address, 24)?;
    if headers.get(..4) != Some(b"PE\0\0") {
        bail!("loaded module has no PE signature");
    }
    let section_count = usize::from(read_u16(&headers, 6)?);
    let optional_size = usize::from(read_u16(&headers, 20)?);
    if section_count == 0 || section_count > MAX_SECTIONS || optional_size > 4096 {
        bail!("PE section count or optional-header size is outside the supported bounds");
    }
    let section_table_offset = pe_offset
        .checked_add(24)
        .and_then(|offset| offset.checked_add(optional_size as u64))
        .context("PE section table offset overflowed")?;
    let table_size = section_count
        .checked_mul(40)
        .context("PE section table size overflowed")?;
    if section_table_offset
        .checked_add(table_size as u64)
        .is_none_or(|end| end > u64::from(module.size_of_image))
    {
        bail!("PE section table extends beyond the loaded module");
    }
    let table_address = module
        .dll_base
        .checked_add(section_table_offset)
        .context("PE section table virtual address overflowed")?;
    let table = read_virtual_range(image, dtb, x86_mode, table_address, table_size)?;
    for section in table.chunks_exact(40) {
        if section.get(..5) == Some(b".data") {
            let virtual_size = read_u32(section, 8)?;
            let virtual_address = read_u32(section, 12)?;
            if virtual_address
                .checked_add(virtual_size)
                .is_none_or(|end| end > module.size_of_image)
            {
                bail!(".data virtual range exceeds the loaded module image");
            }
            return Ok(Some(DataSection {
                rva: virtual_address,
                virtual_size,
            }));
        }
    }
    Ok(None)
}

fn find_passphrases(
    data: &[u8],
    minimum_length: usize,
    max_results: usize,
) -> Vec<(usize, usize, String, bool)> {
    let mut found = Vec::new();
    if data.len() < 8 || max_results == 0 {
        return found;
    }
    for offset in (0..=data.len() - 4).step_by(4) {
        let length = i32::from_le_bytes(
            data[offset..offset + 4]
                .try_into()
                .expect("four-byte length"),
        );
        if length < minimum_length as i32 || length > 64 {
            continue;
        }
        let length = length as usize;
        let Some(passphrase_end) = offset.checked_add(4 + length) else {
            continue;
        };
        let Some(padding_end) = passphrase_end.checked_add(4) else {
            continue;
        };
        if padding_end > data.len() {
            continue;
        }
        let candidate = &data[offset + 4..passphrase_end];
        if !candidate.iter().all(|byte| (0x20..0x7f).contains(byte))
            || data[passphrase_end + 1..padding_end]
                .iter()
                .any(|byte| *byte != 0)
        {
            continue;
        }
        found.push((
            offset,
            length,
            String::from_utf8_lossy(candidate).into_owned(),
            data[passphrase_end] == 0,
        ));
        if found.len() >= max_results {
            break;
        }
    }
    found
}

fn read_virtual_range(
    image: &MemoryImage,
    dtb: u64,
    x86_mode: Option<WindowsX86PagingMode>,
    address: u64,
    length: usize,
) -> Result<Vec<u8>> {
    if let Some(mode) = x86_mode {
        return read_xp_range(image, dtb, mode, address, length);
    }
    read_virtual_range_windows_x86_64(image, dtb, address, length)
}

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(
        bytes
            .get(offset..offset + 2)
            .context("short PE header")?
            .try_into()?,
    ))
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        bytes
            .get(offset..offset + 4)
            .context("short PE header")?
            .try_into()?,
    ))
}
