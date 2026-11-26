use anyhow::{Context, Result, bail};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::image::MemoryImage;
use crate::linux_modules::{
    LinuxModule, LinuxModuleResult, read_module_virtual_range, scan_linux_modules,
};

const MAX_MODULE_BYTES: u64 = 512 * 1024 * 1024;
const READ_CHUNK_BYTES: usize = 1024 * 1024;
const LAST_SECTION_SIZE_GUESS: u64 = 0x4000;
const MAX_MODULE_SECTIONS: usize = 4096;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxModuleExtractResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub module_name: String,
    pub base_address: u64,
    pub allocation_size: u64,
    pub active_list_member: Option<bool>,
    pub section_names: Vec<String>,
    pub output_format: &'static str,
    pub output_path: PathBuf,
    pub output_sha256: String,
    pub bytes_written: u64,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxModuleElfSection {
    pub name: String,
    pub virtual_address: u64,
    pub file_offset: u64,
    pub size: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxModuleElfResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub architecture: &'static str,
    pub module_name: String,
    pub base_address: u64,
    pub active_list_member: Option<bool>,
    pub final_section_bound: &'static str,
    pub section_count: usize,
    pub sections: Vec<LinuxModuleElfSection>,
    pub output_format: &'static str,
    pub output_path: PathBuf,
    pub output_sha256: String,
    pub bytes_written: u64,
    pub limitations: Vec<&'static str>,
}

/// Export the loaded module core allocation as raw bytes for follow-up analysis.
/// This is not the ELF reconstruction performed by Volatility ModuleExtract.
pub fn export_linux_module_core(
    image: &MemoryImage,
    core_base: u64,
    destination: impl AsRef<Path>,
) -> Result<LinuxModuleExtractResult> {
    let destination = destination.as_ref();
    if destination.exists() {
        bail!("output path {} already exists", destination.display());
    }
    let modules = scan_linux_modules(image, 100_000)?;
    let module = select_module(&modules, core_base)?;
    let core_size = module
        .core_size
        .context("module core allocation size is unavailable")?;
    if core_size == 0 || core_size > MAX_MODULE_BYTES {
        bail!("module core allocation size {core_size} is outside the supported bound");
    }
    if modules.kernel_page_table_root.is_none() && modules.direct_map_base.is_none() {
        bail!("no validated kernel mapping is available for module memory");
    }
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)
        .with_context(|| format!("creating module dump {}", destination.display()))?;
    let write_result = (|| -> Result<String> {
        let mut hasher = Sha256::new();
        let mut offset = 0u64;
        while offset < core_size {
            let length = (core_size - offset).min(READ_CHUNK_BYTES as u64) as usize;
            let address = core_base
                .checked_add(offset)
                .context("module core address overflows")?;
            let bytes = read_module_virtual_range(image, &modules, address, length)
                .with_context(|| format!("reading module bytes at {address:#x}"))?;
            if bytes.len() != length {
                bail!("module read at {address:#x} returned a short buffer");
            }
            output.write_all(&bytes)?;
            hasher.update(&bytes);
            offset += length as u64;
        }
        output.flush()?;
        output.sync_all()?;
        Ok(format!("{:x}", hasher.finalize()))
    })();
    let output_sha256 = match write_result {
        Ok(digest) => digest,
        Err(error) => {
            let _ = std::fs::remove_file(destination);
            return Err(error);
        }
    };
    Ok(LinuxModuleExtractResult {
        extractor: "linux_module_extract",
        status: "partial",
        module_name: module.name.clone(),
        base_address: core_base,
        allocation_size: core_size,
        active_list_member: module.active_list_member,
        section_names: module
            .sections
            .iter()
            .map(|section| section.name.clone())
            .collect(),
        output_format: "raw_module_core_allocation",
        output_path: destination.to_path_buf(),
        output_sha256,
        bytes_written: core_size,
        limitations: vec![
            "The file is the loaded module core-memory allocation, not an ELF reconstruction. ELF section tables, symbol/string tables, relocations, and normalized symbol values are not restored.",
            "Only modules found by the bounded MAE structure scan with a known core base and size are available. A candidate may be stale; active-list membership is reported but does not establish that all bytes belong to a currently loaded module.",
            "The page-table reader supports x86 and x86_64 profiles and requires every byte in the core allocation to be readable.",
        ],
    })
}

/// Rebuild a bounded x86 ELF32 or ELF64 relocatable view from recovered module
/// sections. Symbol tables and relocation data are not reconstructed.
pub fn dump_linux_module_elf(
    image: &MemoryImage,
    core_base: u64,
    destination: impl AsRef<Path>,
) -> Result<LinuxModuleElfResult> {
    let destination = destination.as_ref();
    if destination.exists() {
        bail!("output path {} already exists", destination.display());
    }
    let modules = scan_linux_modules(image, 100_000)?;
    let module = select_module(&modules, core_base)?;
    let pointer_width = modules
        .pointer_width
        .filter(|width| matches!(width, 4 | 8))
        .context("module profile pointer width is unavailable")?;
    if module.section_status != "complete" {
        bail!(
            "module section metadata is {}: {}",
            module.section_status,
            module
                .section_diagnostic
                .as_deref()
                .unwrap_or("no diagnostic")
        );
    }
    if module.sections.is_empty() || module.sections.len() > MAX_MODULE_SECTIONS {
        bail!("module section count is empty or exceeds the reconstruction bound");
    }
    if modules.kernel_page_table_root.is_none() && modules.direct_map_base.is_none() {
        bail!("no validated kernel mapping is available for module memory");
    }

    let mut ordered = module
        .sections
        .iter()
        .filter(|section| {
            section.name != ".symtab"
                && section.name != ".strtab"
                && !section.name.starts_with(".rela")
        })
        .collect::<Vec<_>>();
    ordered.sort_by_key(|section| section.virtual_address);
    if ordered
        .windows(2)
        .any(|pair| pair[0].virtual_address == pair[1].virtual_address)
    {
        bail!("multiple module sections share a start address; section sizes are ambiguous");
    }

    let elf_header_size = if pointer_width == 4 { 52u64 } else { 64u64 };
    let mut next_file_offset = elf_header_size;
    let mut sections = Vec::with_capacity(ordered.len());
    if ordered.is_empty() {
        bail!("module has no recoverable loadable sections");
    }
    let core_end = module
        .core_size
        .and_then(|size| core_base.checked_add(size));
    let final_section_address = ordered.last().map(|section| section.virtual_address);
    let final_section_bound = if final_section_address
        .is_some_and(|address| core_end.is_some_and(|end| address >= core_base && address < end))
    {
        "module_core_end"
    } else {
        "0x4000_estimate"
    };
    for (index, section) in ordered.iter().enumerate() {
        let end = ordered
            .get(index + 1)
            .map(|next| next.virtual_address)
            .unwrap_or_else(|| {
                if final_section_bound == "module_core_end" {
                    core_end.unwrap_or(section.virtual_address)
                } else {
                    section
                        .virtual_address
                        .saturating_add(LAST_SECTION_SIZE_GUESS)
                }
            });
        let size = end
            .checked_sub(section.virtual_address)
            .filter(|size| *size > 0)
            .context("module section size could not be inferred from adjacent section addresses")?;
        if size > MAX_MODULE_BYTES || next_file_offset.saturating_add(size) > MAX_MODULE_BYTES {
            bail!("inferred module section range exceeds the 512 MiB reconstruction bound");
        }
        sections.push(LinuxModuleElfSection {
            name: section.name.clone(),
            virtual_address: section.virtual_address,
            file_offset: next_file_offset,
            size,
        });
        next_file_offset = next_file_offset
            .checked_add(size)
            .context("module ELF file offset overflowed")?;
    }

    let mut section_names = vec![0u8];
    let mut name_offsets = Vec::with_capacity(sections.len() + 1);
    for section in &sections {
        name_offsets
            .push(u32::try_from(section_names.len()).context("section name table is too large")?);
        section_names.extend_from_slice(section.name.as_bytes());
        section_names.push(0);
    }
    let shstrtab_name_offset =
        u32::try_from(section_names.len()).context("section name table is too large")?;
    section_names.extend_from_slice(b".shstrtab\0");
    let section_header_offset = next_file_offset
        .checked_add(section_names.len() as u64)
        .context("section header offset overflowed")?;
    let section_count = sections.len() + 2; // null section and .shstrtab
    if section_count > u16::MAX as usize {
        bail!("module ELF has too many section headers");
    }

    let mut output = OpenOptions::new()
        .write(true)
        .read(true)
        .create_new(true)
        .open(destination)
        .with_context(|| format!("creating module ELF {}", destination.display()))?;
    let write_result = (|| -> Result<(String, u64)> {
        output.write_all(&vec![0u8; elf_header_size as usize])?;
        let mut written = elf_header_size;
        for section in &sections {
            if written != section.file_offset {
                bail!("internal module ELF section offset mismatch");
            }
            let mut offset = 0u64;
            while offset < section.size {
                let length = (section.size - offset).min(READ_CHUNK_BYTES as u64) as usize;
                let address = section
                    .virtual_address
                    .checked_add(offset)
                    .context("module section address overflowed")?;
                let bytes = read_module_virtual_range(image, &modules, address, length)
                    .with_context(|| format!("reading module section bytes at {address:#x}"))?;
                if bytes.len() != length {
                    bail!("module section read at {address:#x} returned a short buffer");
                }
                output.write_all(&bytes)?;
                offset += length as u64;
                written += length as u64;
            }
        }
        output.write_all(&section_names)?;
        written += section_names.len() as u64;
        if written != section_header_offset {
            bail!("internal module ELF section header offset mismatch");
        }
        output.write_all(&vec![0u8; if pointer_width == 4 { 40 } else { 64 }])?;
        for (index, section) in sections.iter().enumerate() {
            if pointer_width == 4 {
                write_elf32_section_header(
                    &mut output,
                    name_offsets[index],
                    section,
                    1,
                    section_flags_for_name(&section.name) as u32,
                )?;
            } else {
                write_elf64_section_header(
                    &mut output,
                    name_offsets[index],
                    section,
                    1, // SHT_PROGBITS; original symbols and relocations are omitted.
                    section_flags_for_name(&section.name),
                )?;
            }
        }
        let shstrtab = LinuxModuleElfSection {
            name: ".shstrtab".into(),
            virtual_address: 0,
            file_offset: next_file_offset,
            size: section_names.len() as u64,
        };
        if pointer_width == 4 {
            write_elf32_section_header(&mut output, shstrtab_name_offset, &shstrtab, 3, 0)?;
        } else {
            write_elf64_section_header(&mut output, shstrtab_name_offset, &shstrtab, 3, 0)?;
        }
        output.seek(SeekFrom::Start(0))?;
        if pointer_width == 4 {
            output.write_all(&elf32_header(
                section_header_offset,
                section_count as u16,
                (section_count - 1) as u16,
            )?)?;
        } else {
            output.write_all(&elf64_header(
                section_header_offset,
                section_count as u16,
                (section_count - 1) as u16,
            ))?;
        }
        output.flush()?;
        output.sync_all()?;
        let bytes_written = output.seek(SeekFrom::End(0))?;
        output.seek(SeekFrom::Start(0))?;
        let mut hasher = Sha256::new();
        let mut buffer = vec![0u8; READ_CHUNK_BYTES];
        loop {
            let count = output.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            hasher.update(&buffer[..count]);
        }
        Ok((format!("{:x}", hasher.finalize()), bytes_written))
    })();
    let (output_sha256, bytes_written) = match write_result {
        Ok(result) => result,
        Err(error) => {
            let _ = std::fs::remove_file(destination);
            return Err(error);
        }
    };

    Ok(LinuxModuleElfResult {
        extractor: "linux_moddump",
        status: "partial",
        architecture: if pointer_width == 4 {
            "ELF32 x86"
        } else {
            "ELF64 x86-64"
        },
        module_name: module.name.clone(),
        base_address: core_base,
        active_list_member: module.active_list_member,
        final_section_bound,
        section_count: sections.len(),
        sections,
        output_format: if pointer_width == 4 {
            "elf32_reconstructed_without_symbols_or_relocations"
        } else {
            "elf64_reconstructed_without_symbols_or_relocations"
        },
        output_path: destination.to_path_buf(),
        output_sha256,
        bytes_written,
        limitations: vec![
            "The reconstruction contains recovered section bytes and a new ELF32 or ELF64 section table; symbol tables and relocation records are not rebuilt.",
            "Section lengths are inferred from the next section address; the final section ends at the known core-allocation boundary when available, otherwise Volatility's 0x4000-byte estimate is used.",
            "Only supported x86 and x86_64 Linux profile mappings with complete section metadata are handled. The source module candidate may be stale; active-list membership is reported separately.",
        ],
    })
}

fn elf64_header(
    section_header_offset: u64,
    section_count: u16,
    string_section_index: u16,
) -> [u8; 64] {
    let mut header = [0u8; 64];
    header[..16].copy_from_slice(b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0");
    header[16..18].copy_from_slice(&1u16.to_le_bytes()); // ET_REL
    header[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    header[20..24].copy_from_slice(&1u32.to_le_bytes());
    header[40..48].copy_from_slice(&section_header_offset.to_le_bytes());
    header[52..54].copy_from_slice(&64u16.to_le_bytes());
    header[58..60].copy_from_slice(&64u16.to_le_bytes());
    header[60..62].copy_from_slice(&section_count.to_le_bytes());
    header[62..64].copy_from_slice(&string_section_index.to_le_bytes());
    header
}

fn elf32_header(
    section_header_offset: u64,
    section_count: u16,
    string_section_index: u16,
) -> Result<[u8; 52]> {
    let mut header = [0u8; 52];
    header[..16].copy_from_slice(b"\x7fELF\x01\x01\x01\0\0\0\0\0\0\0\0\0");
    header[16..18].copy_from_slice(&1u16.to_le_bytes()); // ET_REL
    header[18..20].copy_from_slice(&3u16.to_le_bytes()); // EM_386
    header[20..24].copy_from_slice(&1u32.to_le_bytes());
    header[32..36].copy_from_slice(
        &u32::try_from(section_header_offset)
            .context("ELF32 section-header offset exceeds 32 bits")?
            .to_le_bytes(),
    );
    header[40..42].copy_from_slice(&52u16.to_le_bytes());
    header[42..44].copy_from_slice(&32u16.to_le_bytes());
    header[44..46].copy_from_slice(&0u16.to_le_bytes());
    header[46..48].copy_from_slice(&40u16.to_le_bytes());
    header[48..50].copy_from_slice(&section_count.to_le_bytes());
    header[50..52].copy_from_slice(&string_section_index.to_le_bytes());
    Ok(header)
}

fn write_elf32_section_header(
    output: &mut impl Write,
    name_offset: u32,
    section: &LinuxModuleElfSection,
    section_type: u32,
    flags: u32,
) -> Result<()> {
    output.write_all(&name_offset.to_le_bytes())?;
    output.write_all(&section_type.to_le_bytes())?;
    output.write_all(&flags.to_le_bytes())?;
    output.write_all(
        &u32::try_from(section.virtual_address)
            .context("ELF32 section address exceeds 32 bits")?
            .to_le_bytes(),
    )?;
    output.write_all(
        &u32::try_from(section.file_offset)
            .context("ELF32 section offset exceeds 32 bits")?
            .to_le_bytes(),
    )?;
    output.write_all(
        &u32::try_from(section.size)
            .context("ELF32 section size exceeds 32 bits")?
            .to_le_bytes(),
    )?;
    output.write_all(&0u32.to_le_bytes())?; // sh_link
    output.write_all(&0u32.to_le_bytes())?; // sh_info
    output.write_all(&1u32.to_le_bytes())?; // sh_addralign
    output.write_all(&0u32.to_le_bytes())?; // sh_entsize
    Ok(())
}

fn write_elf64_section_header(
    output: &mut impl Write,
    name_offset: u32,
    section: &LinuxModuleElfSection,
    section_type: u32,
    flags: u64,
) -> Result<()> {
    output.write_all(&name_offset.to_le_bytes())?;
    output.write_all(&section_type.to_le_bytes())?;
    output.write_all(&flags.to_le_bytes())?;
    output.write_all(&section.virtual_address.to_le_bytes())?;
    output.write_all(&section.file_offset.to_le_bytes())?;
    output.write_all(&section.size.to_le_bytes())?;
    output.write_all(&0u32.to_le_bytes())?; // sh_link
    output.write_all(&0u32.to_le_bytes())?; // sh_info
    output.write_all(&1u64.to_le_bytes())?; // sh_addralign
    output.write_all(&0u64.to_le_bytes())?; // sh_entsize
    Ok(())
}

fn section_flags_for_name(name: &str) -> u64 {
    let mut flags = 2; // SHF_ALLOC
    if name == ".text" || name.starts_with(".text.") {
        flags |= 4; // SHF_EXECINSTR
    }
    if name == ".data" || name == ".bss" || name.starts_with(".data.") {
        flags |= 1; // SHF_WRITE
    }
    flags
}

fn select_module(result: &LinuxModuleResult, core_base: u64) -> Result<&LinuxModule> {
    let mut candidates = result.modules.iter().filter(|module| {
        module.core_base == Some(core_base) && module.validation == "structure_validated"
    });
    let Some(module) = candidates.next() else {
        bail!("no validated Linux module candidate has core base {core_base:#x}");
    };
    if candidates.next().is_some() {
        bail!("multiple module candidates share core base {core_base:#x}");
    }
    Ok(module)
}
