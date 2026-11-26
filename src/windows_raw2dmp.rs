use anyhow::{Context, Result, bail};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use crate::image::{ImageFormat, MemoryImage, MemoryRegion};
use crate::windows_kernel_modules::extract_windows_kernel_modules;
use crate::windows_kpcrs::extract_windows_kpcrs;
use crate::windows_processes::scan_windows_processes;
use crate::windows_symbols::read_windows_pdb_symbol_rva;
use crate::x86_paging::read_virtual_range_windows_x86_64;

const DUMP_HEADER_SIZE: usize = 0x2000;
const DUMP_RUN_TABLE: usize = 0x88;
const DUMP_TYPE_OFFSET: usize = 0xf98;
const SYSTEM_TIME_OFFSET: usize = 0xfa8;
const COMMENT_OFFSET: usize = 0xfb0;
const CONTEXT_RECORD_OFFSET: usize = 0x348;
const KUSER_SHARED_DATA: u64 = 0xffff_f780_0000_0000;
const PHYSICAL_CHUNK_SIZE: usize = 1024 * 1024;
const MAX_OUTPUT_BYTES: u64 = 1 << 40;
const MAX_RUNS: usize = (CONTEXT_RECORD_OFFSET - (DUMP_RUN_TABLE + 0x10)) / 0x10;

#[derive(Clone, Debug, Serialize)]
pub struct WindowsRaw2DmpResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub debugger_major_version: u32,
    pub debugger_minor_version: u32,
    pub architecture: &'static str,
    pub directory_table_base: u64,
    pub debugger_data_block: u64,
    pub physical_runs: usize,
    pub physical_pages: u64,
    pub bytes_written: u64,
    pub destination: PathBuf,
    pub sha256: String,
    pub limitations: Vec<&'static str>,
}

/// Convert a PDB-profiled Windows physical-memory image to a full AMD64 DMP.
/// Physical run mappings are preserved, including holes between runs.
pub fn convert_windows_raw_to_dmp(
    image: &MemoryImage,
    destination: impl AsRef<Path>,
) -> Result<WindowsRaw2DmpResult> {
    let destination = destination.as_ref().to_path_buf();
    anyhow::ensure!(
        image.format() != ImageFormat::WindowsCrashDump,
        "input is already a Windows crash dump"
    );
    let processes = scan_windows_processes(image, 100_000)?;
    if processes.selected_layout != Some("PDB-derived AMD64 EPROCESS") {
        bail!("raw2dmp currently requires an AMD64 Windows image matched to a kernel PDB");
    }
    let system = processes
        .processes
        .iter()
        .find(|process| process.pid == 4)
        .context("PID 4 System process was not recovered")?;
    anyhow::ensure!(
        system.directory_table_base != 0,
        "System process has no page-table root"
    );
    let pdb_path = processes
        .symbol_source
        .as_deref()
        .map(Path::new)
        .context("identity-matched kernel PDB path is unavailable")?;

    let modules = extract_windows_kernel_modules(image, &processes, 100_000)?;
    let kdbg = modules
        .kdbg_kernel_virtual_address
        .context("validated KDBG address was not recovered")?;
    let kdbg_bytes =
        read_virtual_range_windows_x86_64(image, system.directory_table_base, kdbg, 0x40)
            .context("cannot read the kernel debugger data block")?;
    anyhow::ensure!(
        read_u32(&kdbg_bytes, 0x10) == Some(u32::from_le_bytes(*b"KDBG"))
            && read_u32(&kdbg_bytes, 0x14).is_some_and(|size| size >= 0x40),
        "KDBG owner tag or size is invalid"
    );
    let kernel_base = read_u64(&kdbg_bytes, 0x18).context("KDBG kernel base is unavailable")?;
    anyhow::ensure!(
        kernel_base >= 0xffff_8000_0000_0000,
        "KDBG kernel base is not a canonical AMD64 address"
    );

    let rvas = [
        (
            "MmPfnDatabase",
            read_windows_pdb_symbol_rva(pdb_path, "MmPfnDatabase")?,
        ),
        (
            "PsLoadedModuleList",
            read_windows_pdb_symbol_rva(pdb_path, "PsLoadedModuleList")?,
        ),
        (
            "PsActiveProcessHead",
            read_windows_pdb_symbol_rva(pdb_path, "PsActiveProcessHead")?,
        ),
    ];
    let symbol_address = |name: &str, rva: Option<u32>| -> Result<u64> {
        kernel_base
            .checked_add(u64::from(
                rva.with_context(|| format!("PDB has no {name} symbol"))?,
            ))
            .with_context(|| format!("{name} runtime address overflows"))
    };
    let pfn_database_global = symbol_address(rvas[0].0, rvas[0].1)?;
    let pfn_database = read_virtual_u64(image, system.directory_table_base, pfn_database_global)
        .context("cannot read MmPfnDatabase")?;
    let loaded_modules = symbol_address(rvas[1].0, rvas[1].1)?;
    let active_processes = symbol_address(rvas[2].0, rvas[2].1)?;

    let shared = read_virtual_range_windows_x86_64(
        image,
        system.directory_table_base,
        KUSER_SHARED_DATA,
        0x20,
    )
    .context("cannot read KUSER_SHARED_DATA")?;
    let low_time = read_u32(&shared, 0x14).context("KUSER SystemTime is truncated")?;
    let high_time_1 = read_u32(&shared, 0x18).context("KUSER SystemTime is truncated")?;
    let high_time_2 = read_u32(&shared, 0x1c).context("KUSER SystemTime is truncated")?;
    let system_time = if high_time_1 == high_time_2 {
        (u64::from(high_time_1) << 32) | u64::from(low_time)
    } else {
        0
    };

    let kpcrs = extract_windows_kpcrs(image, &processes, 256)?;
    anyhow::ensure!(
        !kpcrs.processors.is_empty(),
        "no processor KPCR was recovered for the dump header"
    );
    let version_address = kpcrs
        .processors
        .iter()
        .find_map(|processor| processor.kd_version_block)
        .context("no KPCR exposed KdVersionBlock")?;
    let version = read_virtual_range_windows_x86_64(
        image,
        system.directory_table_base,
        version_address,
        0x28,
    )
    .context("cannot read DBGKD_GET_VERSION64")?;
    let major = u32::from(read_u16(&version, 0).context("debugger major version is truncated")?);
    let minor = u32::from(read_u16(&version, 2).context("debugger minor version is truncated")?);
    anyhow::ensure!(
        read_u16(&version, 8) == Some(0x8664)
            && read_u64(&version, 0x10) == Some(kernel_base)
            && read_u64(&version, 0x18) == Some(loaded_modules),
        "DBGKD_GET_VERSION64 does not match the validated AMD64 kernel and module list"
    );
    let regions = normalized_regions(image)?;
    anyhow::ensure!(
        !regions.is_empty(),
        "input has no mapped physical-memory ranges"
    );
    anyhow::ensure!(
        regions.len() <= MAX_RUNS,
        "physical run count exceeds the DMP header capacity"
    );
    let mut previous_end = 0u64;
    let mut physical_pages = 0u64;
    for (index, region) in regions.iter().enumerate() {
        anyhow::ensure!(
            region.length > 0 && region.physical_start % 0x1000 == 0 && region.length % 0x1000 == 0,
            "physical run {index} is empty or not page-aligned"
        );
        anyhow::ensure!(
            index == 0 || region.physical_start >= previous_end,
            "physical runs overlap or are out of order"
        );
        previous_end = region
            .physical_start
            .checked_add(region.length)
            .context("physical run address overflows")?;
        physical_pages = physical_pages
            .checked_add(region.length / 0x1000)
            .context("physical page count overflows")?;
    }
    let body_size = physical_pages
        .checked_mul(0x1000)
        .context("DMP data size overflows")?;
    let output_size = body_size
        .checked_add(DUMP_HEADER_SIZE as u64)
        .context("DMP file size overflows")?;
    anyhow::ensure!(
        output_size <= MAX_OUTPUT_BYTES,
        "DMP output exceeds the 1 TiB safety limit"
    );

    let mut header = vec![0u8; DUMP_HEADER_SIZE];
    header[0..4].copy_from_slice(b"PAGE");
    header[4..8].copy_from_slice(b"DU64");
    put_u32(&mut header, 0x08, major)?;
    put_u32(&mut header, 0x0c, minor)?;
    put_u64(&mut header, 0x10, system.directory_table_base)?;
    put_u64(&mut header, 0x18, pfn_database)?;
    put_u64(&mut header, 0x20, loaded_modules)?;
    put_u64(&mut header, 0x28, active_processes)?;
    put_u32(&mut header, 0x30, 0x8664)?;
    put_u32(&mut header, 0x34, kpcrs.processors.len() as u32)?;
    put_u64(&mut header, 0x80, kdbg)?;
    put_u32(&mut header, DUMP_RUN_TABLE, regions.len() as u32)?;
    put_u64(&mut header, DUMP_RUN_TABLE + 8, physical_pages)?;
    for (index, region) in regions.iter().enumerate() {
        let offset = DUMP_RUN_TABLE + 0x10 + index * 0x10;
        put_u64(&mut header, offset, region.physical_start / 0x1000)?;
        put_u64(&mut header, offset + 8, region.length / 0x1000)?;
    }
    put_u32(&mut header, DUMP_TYPE_OFFSET, 1)?;
    put_u64(&mut header, SYSTEM_TIME_OFFSET, system_time)?;
    // Volatility initializes only the x64 selector fields; general registers
    // cannot be recovered from a raw physical capture.
    put_u16(&mut header, CONTEXT_RECORD_OFFSET + 0x38, 0x18)?;
    put_u16(&mut header, CONTEXT_RECORD_OFFSET + 0x3a, 0x2b)?;
    put_u16(&mut header, CONTEXT_RECORD_OFFSET + 0x3c, 0x2b)?;
    put_u16(&mut header, CONTEXT_RECORD_OFFSET + 0x3e, 0x53)?;
    put_u16(&mut header, CONTEXT_RECORD_OFFSET + 0x40, 0)?;
    put_u16(&mut header, CONTEXT_RECORD_OFFSET + 0x42, 0x18)?;
    let comment = b"Converted by MAE raw2dmp; CPU context was not captured.";
    header[COMMENT_OFFSET..COMMENT_OFFSET + comment.len()].copy_from_slice(comment);

    let write_result = write_dump(image, &destination, &header, &regions, output_size);
    if let Err(error) = write_result {
        let _ = fs::remove_file(&destination);
        return Err(error).with_context(|| format!("failed to create {}", destination.display()));
    }
    let digest = hash_file(&destination)?;
    Ok(WindowsRaw2DmpResult {
        extractor: "windows_raw2dmp",
        status: "partial",
        selected_layout: processes.selected_layout,
        debugger_major_version: major,
        debugger_minor_version: minor,
        architecture: "AMD64",
        directory_table_base: system.directory_table_base,
        debugger_data_block: kdbg,
        physical_runs: regions.len(),
        physical_pages,
        bytes_written: output_size,
        destination,
        sha256: digest,
        limitations: vec![
            "Currently requires an identity-matched AMD64 kernel PDB and readable KDBG, KUSER_SHARED_DATA, and processor KPCRs. x86 and bitmap/small dump formats are unsupported.",
            "The dump header preserves mapped physical runs and debugger symbols, but processor CONTEXT and exception state are absent from raw physical captures; this output is not a substitute for a native crash dump and has not yet been image-compared with Volatility.",
        ],
    })
}

fn normalized_regions(image: &MemoryImage) -> Result<Vec<MemoryRegion>> {
    if image.memory_regions().is_empty() {
        if image.format() == ImageFormat::RawOrUnknown {
            return Ok(vec![MemoryRegion {
                physical_start: 0,
                length: image.len(),
                file_offset: 0,
            }]);
        }
        bail!("input image format does not expose mapped physical ranges");
    }
    let mut regions = image.memory_regions().to_vec();
    regions.sort_by_key(|region| region.physical_start);
    Ok(regions)
}

fn write_dump(
    image: &MemoryImage,
    destination: &Path,
    header: &[u8],
    regions: &[MemoryRegion],
    expected_size: u64,
) -> Result<()> {
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)
        .with_context(|| {
            format!(
                "cannot create {} without overwriting",
                destination.display()
            )
        })?;
    output.write_all(header)?;
    let mut written = header.len() as u64;
    let mut remaining = expected_size - written;
    for region in regions {
        let mut relative = 0u64;
        while relative < region.length {
            let size = (region.length - relative).min(PHYSICAL_CHUNK_SIZE as u64) as usize;
            let physical = region
                .physical_start
                .checked_add(relative)
                .context("physical read address overflows")?;
            let bytes = image.read_physical_range(physical, size)?;
            anyhow::ensure!(
                bytes.len() == size,
                "physical run returned a short read at 0x{physical:x}"
            );
            output.write_all(&bytes)?;
            relative += size as u64;
            written += size as u64;
            remaining -= size as u64;
        }
    }
    output.flush()?;
    anyhow::ensure!(
        remaining == 0 && written == expected_size,
        "DMP output length does not match its physical run table"
    );
    Ok(())
}

fn read_virtual_u64(image: &MemoryImage, dtb: u64, address: u64) -> Result<u64> {
    let bytes = read_virtual_range_windows_x86_64(image, dtb, address, 8)?;
    read_u64(&bytes, 0).context("virtual pointer is truncated")
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?,
    ))
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) -> Result<()> {
    let target = bytes
        .get_mut(offset..offset.checked_add(4).context("header offset overflows")?)
        .context("header u32 field is out of bounds")?;
    target.copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn put_u16(bytes: &mut [u8], offset: usize, value: u16) -> Result<()> {
    let target = bytes
        .get_mut(offset..offset.checked_add(2).context("header offset overflows")?)
        .context("header u16 field is out of bounds")?;
    target.copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn put_u64(bytes: &mut [u8], offset: usize, value: u64) -> Result<()> {
    let target = bytes
        .get_mut(offset..offset.checked_add(8).context("header offset overflows")?)
        .context("header u64 field is out of bounds")?;
    target.copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn hash_file(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; PHYSICAL_CHUNK_SIZE];
    loop {
        let length = file.read(&mut buffer)?;
        if length == 0 {
            break;
        }
        hasher.update(&buffer[..length]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}
