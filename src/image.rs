use anyhow::{Context, Result, bail};
use memmap2::{Mmap, MmapOptions};
use serde::Serialize;
use std::collections::HashMap;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ImageFormat {
    WindowsCrashDump,
    WindowsHibernation,
    Hpak,
    ElfCore,
    MachO,
    Lime,
    VmwareVmem,
    RawOrUnknown,
}

#[derive(Debug, Serialize)]
pub struct ImageInfo {
    pub path: PathBuf,
    pub size_bytes: u64,
    pub format: ImageFormat,
    pub format_evidence: Vec<String>,
    pub memory_regions: Vec<MemoryRegion>,
    pub windows_crash_dump: Option<WindowsCrashDumpInfo>,
    pub read_only: bool,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct WindowsCrashDumpInfo {
    pub signature: String,
    pub major_version: u32,
    pub minor_version: u32,
    pub pfn_database: u64,
    pub loaded_module_list: u64,
    pub active_process_head: u64,
    pub machine_type: u32,
    pub number_processors: u32,
    pub bugcheck_code: u32,
    pub bugcheck_parameters: [u64; 4],
    pub pae_enabled: Option<bool>,
    pub architecture: &'static str,
    pub dump_type: u32,
    pub directory_table_base: u64,
    pub debugger_data_block: u64,
    pub comment: String,
    pub system_uptime_100ns: u64,
    pub system_uptime: String,
    pub system_time_filetime: u64,
    pub system_time_utc: Option<String>,
    pub physical_pages: u64,
    pub physical_runs: u32,
    pub bitmap_header_size: Option<u64>,
    pub bitmap_size: Option<u64>,
    pub bitmap_pages: Option<u64>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct MemoryRegion {
    pub physical_start: u64,
    pub length: u64,
    pub file_offset: u64,
}

pub struct MemoryImage {
    path: PathBuf,
    map: Mmap,
    format: ImageFormat,
    format_evidence: Vec<String>,
    memory_regions: Vec<MemoryRegion>,
    pub(crate) windows_codeview_records:
        OnceLock<std::result::Result<Vec<crate::windows_symbols::WindowsCodeViewRecord>, String>>,
    pub(crate) windows_process_result:
        OnceLock<std::result::Result<crate::windows_processes::WindowsProcessResult, String>>,
    pub(crate) windows_kernel_base: OnceLock<std::result::Result<Option<u64>, String>>,
    pub(crate) content_sha256: OnceLock<std::result::Result<String, String>>,
}

const SCAN_CHUNK_SIZE: usize = 64 * 1024 * 1024;
const LIME_HEADER_SIZE: usize = 0x20;
const LIME_MAGIC: u32 = 0x4c69_4d45;
const WINDOWS_PAGE_SIZE: u64 = 0x1000;
const VMWARE_PAGE_SIZE: u64 = 0x1000;
const MAX_VMWARE_METADATA_SIZE: u64 = 64 * 1024 * 1024;

impl MemoryImage {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let metadata = fs::metadata(path)
            .with_context(|| format!("cannot inspect image {}", path.display()))?;
        if !metadata.is_file() {
            bail!("image path is not a regular file: {}", path.display());
        }
        if metadata.len() == 0 {
            bail!("image is empty: {}", path.display());
        }
        let file = File::open(path)
            .with_context(|| format!("cannot open image {} read-only", path.display()))?;
        // The image is mapped read-only and never modified by MAE.
        let map = unsafe { MmapOptions::new().map(&file) }
            .with_context(|| format!("cannot map image {}", path.display()))?;
        #[cfg(target_os = "linux")]
        map.advise(memmap2::Advice::Sequential)
            .with_context(|| format!("cannot advise sequential access for {}", path.display()))?;
        let (mut format, mut format_evidence) = detect_format(&map[..map.len().min(64)]);
        let vmware_metadata = if path
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("vmem"))
        {
            format = ImageFormat::VmwareVmem;
            find_vmware_metadata(path)
        } else {
            None
        };
        let memory_regions = match format {
            ImageFormat::Lime => parse_lime_regions(&map)?,
            ImageFormat::WindowsCrashDump => parse_windows_crash_dump_regions(&map)?,
            ImageFormat::WindowsHibernation => Vec::new(),
            ImageFormat::Hpak => Vec::new(),
            ImageFormat::ElfCore => parse_elf_core_regions(&map)?,
            ImageFormat::MachO => Vec::new(),
            ImageFormat::VmwareVmem => {
                if let Some(metadata_path) = vmware_metadata {
                    let metadata_size = fs::metadata(&metadata_path)?.len();
                    if metadata_size > MAX_VMWARE_METADATA_SIZE {
                        bail!("VMware snapshot metadata exceeds the 64 MiB safety limit");
                    }
                    let metadata = fs::read(&metadata_path).with_context(|| {
                        format!(
                            "cannot read VMware snapshot metadata {}",
                            metadata_path.display()
                        )
                    })?;
                    let regions = parse_vmware_vmem_regions(map.len() as u64, &metadata)?;
                    format_evidence = vec![format!(
                        "VMware .vmem image mapped using sibling metadata {} ({} physical ranges)",
                        metadata_path.display(),
                        regions.len()
                    )];
                    regions
                } else {
                    format_evidence = vec![
                        "VMware .vmem extension detected without a sibling .vmsn or .vmss memory map; scanning file bytes with physical addresses unavailable".to_string(),
                    ];
                    Vec::new()
                }
            }
            ImageFormat::RawOrUnknown => vec![MemoryRegion {
                physical_start: 0,
                length: map.len() as u64,
                file_offset: 0,
            }],
        };
        Ok(Self {
            path: path.to_path_buf(),
            map,
            format,
            format_evidence,
            memory_regions,
            windows_codeview_records: OnceLock::new(),
            windows_process_result: OnceLock::new(),
            windows_kernel_base: OnceLock::new(),
            content_sha256: OnceLock::new(),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn bytes(&self) -> &[u8] {
        &self.map
    }

    pub fn len(&self) -> u64 {
        self.map.len() as u64
    }

    /// Return a stable SHA-256 fingerprint of the complete image file.
    pub fn sha256(&self) -> Result<String> {
        self.content_sha256
            .get_or_init(|| {
                use sha2::{Digest, Sha256};
                Ok(format!("{:x}", Sha256::digest(&self.map[..])))
            })
            .clone()
            .map_err(anyhow::Error::msg)
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub fn format(&self) -> ImageFormat {
        self.format
    }

    pub fn format_evidence(&self) -> &[String] {
        &self.format_evidence
    }

    pub fn memory_regions(&self) -> &[MemoryRegion] {
        &self.memory_regions
    }

    pub fn windows_crash_dump_info(&self) -> Option<WindowsCrashDumpInfo> {
        if self.format != ImageFormat::WindowsCrashDump {
            return None;
        }
        let is_64_bit = self.map.starts_with(b"PAGEDU64");
        let (
            machine_type_offset,
            dump_type_offset,
            dtb_offset,
            kdbg_offset,
            pfn_database_offset,
            loaded_module_list_offset,
            active_process_head_offset,
            processor_count_offset,
            bugcheck_code_offset,
            bugcheck_params_offset,
            physical_descriptor_offset,
            system_time_offset,
            comment_offset,
            uptime_offset,
            architecture,
        ) = if is_64_bit {
            (
                0x30, 0xf98, 0x10, 0x80, 0x18, 0x20, 0x28, 0x34, 0x38, 0x40, 0x88, 0xfa8, 0xfb0,
                0x1030, "x64",
            )
        } else {
            (
                0x20, 0xf88, 0x10, 0x60, 0x14, 0x18, 0x1c, 0x24, 0x28, 0x2c, 0x64, 0xfc0, 0x820,
                0xfb8, "x86",
            )
        };
        let dump_type = read_u32_le(&self.map, dump_type_offset).ok()?;
        let parameter_width = if is_64_bit { 8 } else { 4 };
        let mut bugcheck_parameters = [0u64; 4];
        for (index, value) in bugcheck_parameters.iter_mut().enumerate() {
            let offset = bugcheck_params_offset + index * parameter_width;
            *value = if is_64_bit {
                read_u64_le(&self.map, offset).ok()?
            } else {
                u64::from(read_u32_le(&self.map, offset).ok()?)
            };
        }
        let comment = self
            .map
            .get(comment_offset..comment_offset + 128)?
            .split(|byte| *byte == 0)
            .next()
            .map(String::from_utf8_lossy)
            .map(|value| value.trim().to_string())?;
        let physical_runs = read_u32_le(&self.map, physical_descriptor_offset).ok()?;
        let physical_pages =
            u64::from(read_u32_le(&self.map, physical_descriptor_offset + 4).ok()?);
        let (bitmap_header_size, bitmap_size, bitmap_pages) = if dump_type == 5 {
            let summary_offset = if is_64_bit { 0x2000 } else { 0x1000 };
            (
                Some(read_u64_le(&self.map, summary_offset + 0x20).ok()?),
                Some(read_u64_le(&self.map, summary_offset + 0x30).ok()?),
                Some(read_u64_le(&self.map, summary_offset + 0x28).ok()?),
            )
        } else {
            (None, None, None)
        };
        let directory_table_base = if is_64_bit {
            read_u64_le(&self.map, dtb_offset).ok()?
        } else {
            u64::from(read_u32_le(&self.map, dtb_offset).ok()?)
        };
        let debugger_data_block = if is_64_bit {
            read_u64_le(&self.map, kdbg_offset).ok()?
        } else {
            u64::from(read_u32_le(&self.map, kdbg_offset).ok()?)
        };
        Some(WindowsCrashDumpInfo {
            signature: String::from_utf8_lossy(self.map.get(0..4)?).to_string(),
            major_version: read_u32_le(&self.map, 8).ok()?,
            minor_version: read_u32_le(&self.map, 12).ok()?,
            pfn_database: if is_64_bit {
                read_u64_le(&self.map, pfn_database_offset).ok()?
            } else {
                u64::from(read_u32_le(&self.map, pfn_database_offset).ok()?)
            },
            loaded_module_list: if is_64_bit {
                read_u64_le(&self.map, loaded_module_list_offset).ok()?
            } else {
                u64::from(read_u32_le(&self.map, loaded_module_list_offset).ok()?)
            },
            active_process_head: if is_64_bit {
                read_u64_le(&self.map, active_process_head_offset).ok()?
            } else {
                u64::from(read_u32_le(&self.map, active_process_head_offset).ok()?)
            },
            machine_type: read_u32_le(&self.map, machine_type_offset).ok()?,
            number_processors: read_u32_le(&self.map, processor_count_offset).ok()?,
            bugcheck_code: read_u32_le(&self.map, bugcheck_code_offset).ok()?,
            bugcheck_parameters,
            pae_enabled: if is_64_bit {
                None
            } else {
                Some(*self.map.get(0x5c)? != 0)
            },
            architecture,
            dump_type,
            directory_table_base,
            debugger_data_block,
            comment,
            system_uptime_100ns: read_u64_le(&self.map, uptime_offset).ok()?,
            system_uptime: format_uptime(read_u64_le(&self.map, uptime_offset).ok()?),
            system_time_filetime: read_u64_le(&self.map, system_time_offset).ok()?,
            system_time_utc: filetime_to_iso8601(read_u64_le(&self.map, system_time_offset).ok()?),
            physical_pages,
            physical_runs,
            bitmap_header_size,
            bitmap_size,
            bitmap_pages,
        })
    }

    pub fn physical_to_file_offset(&self, address: u64) -> Option<u64> {
        self.memory_regions.iter().find_map(|region| {
            let region_end = region.physical_start.checked_add(region.length)?;
            (address >= region.physical_start && address < region_end)
                .then(|| region.file_offset + (address - region.physical_start))
        })
    }

    pub fn file_offset_to_physical(&self, file_offset: u64) -> Option<u64> {
        self.memory_regions.iter().find_map(|region| {
            let file_end = region.file_offset.checked_add(region.length)?;
            (file_offset >= region.file_offset && file_offset < file_end)
                .then(|| {
                    region
                        .physical_start
                        .checked_add(file_offset - region.file_offset)
                })
                .flatten()
        })
    }

    /// Resolve a page-frame address to its backing file offset, including the
    /// explicit flat-VMware hypothesis when no snapshot map was supplied.
    pub fn page_frame_to_file_offset(&self, address: u64) -> Option<u64> {
        self.physical_to_file_offset(address).or_else(|| {
            (self.uses_flat_vmware_page_frame_hypothesis() && address < self.len())
                .then_some(address)
        })
    }

    pub fn read_physical_range(&self, address: u64, length: usize) -> Result<Vec<u8>> {
        let mut remaining = length;
        let mut cursor = address;
        let mut output = Vec::with_capacity(length);
        while remaining > 0 {
            let region = self
                .memory_regions
                .iter()
                .find(|region| {
                    region
                        .physical_start
                        .checked_add(region.length)
                        .is_some_and(|end| cursor >= region.physical_start && cursor < end)
                })
                .ok_or_else(|| anyhow::anyhow!("physical address 0x{cursor:x} is not present"))?;
            let within_region = cursor - region.physical_start;
            let available = (region.length - within_region).min(remaining as u64) as usize;
            let file_offset = region.file_offset + within_region;
            output.extend_from_slice(self.read_file_range(file_offset, available)?);
            cursor = cursor
                .checked_add(available as u64)
                .ok_or_else(|| anyhow::anyhow!("physical range overflows"))?;
            remaining -= available;
        }
        Ok(output)
    }

    /// Read a page-frame address. For a VMware `.vmem` without snapshot sidecar
    /// data, use the documented flat-file hypothesis so Windows page-table
    /// readers can test it against structure and list evidence. This does not
    /// create a physical memory map: `physical_to_file_offset` remains unknown.
    pub fn read_page_frame_range(&self, address: u64, length: usize) -> Result<Vec<u8>> {
        if self.format == ImageFormat::VmwareVmem && self.memory_regions.is_empty() {
            return Ok(self.read_file_range(address, length)?.to_vec());
        }
        self.read_physical_range(address, length)
    }

    pub fn uses_flat_vmware_page_frame_hypothesis(&self) -> bool {
        self.format == ImageFormat::VmwareVmem && self.memory_regions.is_empty()
    }

    pub fn page_frame_source(&self) -> &'static str {
        if self.uses_flat_vmware_page_frame_hypothesis() {
            "flat VMware file-offset hypothesis; physical map unavailable"
        } else {
            "parsed image physical map"
        }
    }

    /// Visit mapped physical-memory ranges, excluding container headers and
    /// preserving both physical addresses and source-file offsets.
    pub fn scan_memory_chunks_while<F>(&self, overlap: usize, mut visit: F) -> Result<()>
    where
        F: FnMut(u64, u64, usize, &[u8]) -> Result<bool>,
    {
        for region in &self.memory_regions {
            let region_len = usize::try_from(region.length)
                .context("memory region is too large for this host")?;
            for relative_start in (0..region_len).step_by(SCAN_CHUNK_SIZE) {
                let owned_end = (relative_start + SCAN_CHUNK_SIZE).min(region_len);
                let read_end = owned_end.saturating_add(overlap).min(region_len);
                let file_offset = region.file_offset + relative_start as u64;
                let file_start = usize::try_from(file_offset)
                    .context("memory region file offset is too large")?;
                let physical_start = region.physical_start + relative_start as u64;
                let keep_scanning = visit(
                    physical_start,
                    file_offset,
                    owned_end - relative_start,
                    &self.map[file_start..file_start + (read_end - relative_start)],
                )?;
                self.discard_range(file_start, owned_end - relative_start)?;
                if !keep_scanning {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    /// Scan memory contents with physical and file offsets when the format has
    /// a parsed map. For recognized but unparsed containers, preserve the
    /// existing bounded file-byte scan and leave the physical address unknown.
    pub fn scan_image_chunks_while<F>(&self, overlap: usize, mut visit: F) -> Result<()>
    where
        F: FnMut(Option<u64>, u64, usize, &[u8]) -> Result<bool>,
    {
        if !self.memory_regions.is_empty() {
            return self.scan_memory_chunks_while(overlap, |physical, file, owned_len, bytes| {
                visit(Some(physical), file, owned_len, bytes)
            });
        }
        self.scan_chunks_while(overlap, |start, end, bytes| {
            visit(None, start as u64, end - start, bytes)
        })
    }

    pub fn read_file_range(&self, offset: u64, length: usize) -> Result<&[u8]> {
        let start = usize::try_from(offset).context("file offset is too large")?;
        let end = start.checked_add(length).context("file range overflows")?;
        if start > self.map.len() {
            bail!("file offset {offset} is outside the image");
        }
        Ok(&self.map[start..end.min(self.map.len())])
    }

    /// Visit bounded file-offset ranges, including a lookahead tail for matches
    /// that cross a range boundary. Once a range is consumed, discard its clean
    /// file-backed pages from this process's resident mapping where supported.
    pub fn scan_chunks<F>(&self, overlap: usize, mut visit: F) -> Result<()>
    where
        F: FnMut(usize, usize, &[u8]) -> Result<()>,
    {
        self.scan_chunks_while(overlap, |start, end, bytes| {
            visit(start, end, bytes)?;
            Ok(true)
        })
    }

    pub fn scan_chunks_while<F>(&self, overlap: usize, mut visit: F) -> Result<()>
    where
        F: FnMut(usize, usize, &[u8]) -> Result<bool>,
    {
        for owned_start in (0..self.map.len()).step_by(SCAN_CHUNK_SIZE) {
            let owned_end = (owned_start + SCAN_CHUNK_SIZE).min(self.map.len());
            let read_end = owned_end.saturating_add(overlap).min(self.map.len());
            let keep_scanning = visit(owned_start, owned_end, &self.map[owned_start..read_end])?;
            self.discard_range(owned_start, owned_end - owned_start)?;
            if !keep_scanning {
                break;
            }
        }
        Ok(())
    }

    fn discard_range(&self, offset: usize, len: usize) -> Result<()> {
        #[cfg(unix)]
        if len > 0 {
            // SAFETY: The map is read-only and backed by the immutable input
            // file. MADV_DONTNEED discards clean mapped pages; later reads fault
            // the same bytes back from the file and cannot mutate the image.
            unsafe {
                self.map
                    .unchecked_advise_range(memmap2::UncheckedAdvice::DontNeed, offset, len)
            }
            .with_context(|| "cannot release processed image pages")?;
        }
        #[cfg(not(unix))]
        let _ = (offset, len);
        Ok(())
    }
}

pub(crate) fn find_vmware_metadata(vmem_path: &Path) -> Option<PathBuf> {
    ["vmss", "vmsn"]
        .into_iter()
        .map(|extension| vmem_path.with_extension(extension))
        .find(|candidate| candidate.is_file())
}

pub(crate) fn parse_vmware_vmem_regions(
    vmem_size: u64,
    metadata: &[u8],
) -> Result<Vec<MemoryRegion>> {
    let magic = read_u32_le(metadata, 0)?;
    if !matches!(magic, 0xbed2_bed0 | 0xbad1_bad1 | 0xbed2_bed2 | 0xbed3_bed3) {
        bail!("invalid VMware snapshot metadata signature 0x{magic:08x}");
    }
    let version = magic & 0xf;
    let group_count = usize::try_from(read_u32_le(metadata, 8)?)
        .context("VMware group count does not fit this host")?;
    if group_count == 0 || group_count > 4096 {
        bail!("invalid VMware snapshot group count {group_count}");
    }
    let groups_end = 12usize
        .checked_add(
            group_count
                .checked_mul(80)
                .context("VMware group table overflows")?,
        )
        .context("VMware group table overflows")?;
    if groups_end > metadata.len() {
        bail!("truncated VMware snapshot group table");
    }
    let mut memory_group = None;
    for index in 0..group_count {
        let offset = 12 + index * 80;
        let name_bytes = &metadata[offset..offset + 64];
        let name_end = name_bytes.iter().position(|byte| *byte == 0).unwrap_or(64);
        if name_bytes[..name_end] == *b"memory" {
            let tags_offset = usize::try_from(read_u64_le(metadata, offset + 64)?)
                .context("VMware tag offset does not fit this host")?;
            if memory_group.replace(tags_offset).is_some() {
                bail!("VMware snapshot contains multiple memory groups");
            }
        }
    }
    let tags_offset = memory_group.context("VMware snapshot has no memory group")?;
    let mut values: HashMap<(String, Vec<u32>), u32> = HashMap::new();
    let mut cursor = tags_offset;
    let mut terminated = false;
    for _ in 0..1_000_000usize {
        let header = metadata
            .get(
                cursor
                    ..cursor
                        .checked_add(2)
                        .context("VMware tag header overflows")?,
            )
            .context("truncated VMware memory tag header")?;
        let flags = header[0];
        let name_length = header[1] as usize;
        if flags == 0 && name_length == 0 {
            terminated = true;
            break;
        }
        let name_start = cursor + 2;
        let name_end = name_start
            .checked_add(name_length)
            .context("VMware tag name overflows")?;
        let name_bytes = metadata
            .get(name_start..name_end)
            .context("truncated VMware tag name")?;
        let name = String::from_utf8_lossy(name_bytes).into_owned();
        let index_count = ((flags >> 6) & 0x3) as usize;
        let indices_end = name_end
            .checked_add(
                index_count
                    .checked_mul(4)
                    .context("VMware indices overflow")?,
            )
            .context("VMware indices overflow")?;
        let mut indices = Vec::with_capacity(index_count);
        for index in 0..index_count {
            indices.push(read_u32_le(metadata, name_end + index * 4)?);
        }
        let original_data_offset = indices_end;
        let encoded_size = (flags & 0x3f) as usize;
        let (real_data_offset, disk_size, memory_size) = if matches!(encoded_size, 62 | 63) {
            let size_width = if version == 0 { 4 } else { 8 };
            let disk_size =
                usize::try_from(read_uint_le(metadata, original_data_offset, size_width)?)
                    .context("VMware tag disk size does not fit this host")?;
            let memory_size = usize::try_from(read_uint_le(
                metadata,
                original_data_offset + size_width,
                size_width,
            )?)
            .context("VMware tag memory size does not fit this host")?;
            let pad_offset = original_data_offset
                .checked_add(
                    size_width
                        .checked_mul(2)
                        .context("VMware tag size overflows")?,
                )
                .context("VMware tag size overflows")?;
            let pad = read_u16_le(metadata, pad_offset)? as usize;
            let data_offset = pad_offset
                .checked_add(2)
                .and_then(|offset| offset.checked_add(pad))
                .context("VMware tag data offset overflows")?;
            (data_offset, disk_size, memory_size)
        } else {
            (original_data_offset, encoded_size, encoded_size)
        };
        let disk_end = real_data_offset
            .checked_add(disk_size)
            .context("VMware tag payload overflows")?;
        if disk_end > metadata.len() {
            bail!("invalid VMware tag payload bounds for {name}");
        }
        if matches!(
            name.as_str(),
            "regionsCount" | "regionPPN" | "regionPageNum" | "regionSize"
        ) {
            if memory_size < 4 {
                bail!("VMware memory tag {name} is shorter than a 32-bit value");
            }
            let value = read_u32_le(metadata, real_data_offset)?;
            if values.insert((name.clone(), indices), value).is_some() {
                bail!("duplicate VMware memory tag {name}");
            }
        }
        if disk_end <= cursor {
            bail!("VMware tag cursor did not advance");
        }
        cursor = disk_end;
    }
    if !terminated {
        bail!("VMware memory tag table has no terminator or exceeds its safety bound");
    }
    let region_count = *values
        .get(&("regionsCount".to_string(), Vec::new()))
        .context("VMware memory group has no regionsCount tag")? as usize;
    if region_count == 0 || region_count > 4096 {
        bail!("invalid VMware memory region count {region_count}");
    }
    let mut regions = Vec::with_capacity(region_count);
    for index in 0..region_count {
        let get_page_value = |name: &str| {
            values
                .get(&(name.to_string(), vec![index as u32]))
                .copied()
                .with_context(|| format!("VMware memory region {index} has no {name} tag"))
        };
        let physical_start = u64::from(get_page_value("regionPPN")?)
            .checked_mul(VMWARE_PAGE_SIZE)
            .context("VMware physical start overflows")?;
        let file_offset = u64::from(get_page_value("regionPageNum")?)
            .checked_mul(VMWARE_PAGE_SIZE)
            .context("VMware file offset overflows")?;
        let length = u64::from(get_page_value("regionSize")?)
            .checked_mul(VMWARE_PAGE_SIZE)
            .context("VMware memory region size overflows")?;
        if length == 0 {
            bail!("VMware memory region {index} is empty");
        }
        if file_offset
            .checked_add(length)
            .is_none_or(|end| end > vmem_size)
        {
            bail!("VMware memory region {index} exceeds the .vmem file");
        }
        physical_start
            .checked_add(length)
            .context("VMware physical memory range overflows")?;
        regions.push(MemoryRegion {
            physical_start,
            length,
            file_offset,
        });
    }
    regions.sort_unstable_by_key(|region| region.physical_start);
    for pair in regions.windows(2) {
        let previous_end = pair[0]
            .physical_start
            .checked_add(pair[0].length)
            .context("VMware physical memory range overflows")?;
        if pair[1].physical_start < previous_end {
            bail!("overlapping VMware physical memory regions");
        }
    }
    Ok(regions)
}

pub fn detect_format(bytes: &[u8]) -> (ImageFormat, Vec<String>) {
    let mut evidence = Vec::new();
    if bytes.starts_with(b"PAGEDUMP") || bytes.starts_with(b"PAGEDU64") {
        evidence.push(format!(
            "recognized Windows dump signature {:?}",
            &bytes[..8.min(bytes.len())]
        ));
        return (ImageFormat::WindowsCrashDump, evidence);
    }
    if bytes.starts_with(b"hibr") || bytes.starts_with(b"wake") {
        evidence.push(format!(
            "recognized Windows hibernation signature {:?}; compressed memory pages are not mapped",
            &bytes[..4]
        ));
        return (ImageFormat::WindowsHibernation, evidence);
    }
    if bytes.starts_with(b"HPAK") {
        evidence.push(
            "recognized HPAK container; its PHYSDUMP section must be extracted before memory analysis".into(),
        );
        return (ImageFormat::Hpak, evidence);
    }
    if bytes.starts_with(b"\x7fELF") {
        evidence.push("ELF magic at file offset 0".to_string());
        return (ImageFormat::ElfCore, evidence);
    }
    if bytes.starts_with(b"\xce\xfa\xed\xfe") || bytes.starts_with(b"\xcf\xfa\xed\xfe") {
        evidence.push("little-endian Mach-O memory dump signature at file offset 0".to_string());
        return (ImageFormat::MachO, evidence);
    }
    if bytes.starts_with(b"EMiL") || bytes.starts_with(b"LiME") {
        if bytes.starts_with(b"EMiL") {
            evidence.push("little-endian LiME magic at file offset 0".to_string());
        } else {
            evidence.push(
                "big-endian LiME magic at file offset 0; byte order is not supported".to_string(),
            );
        }
        return (ImageFormat::Lime, evidence);
    }
    evidence.push(
        "no recognized container signature at file offset 0; treating bytes as a raw memory image"
            .to_string(),
    );
    (ImageFormat::RawOrUnknown, evidence)
}

fn parse_lime_regions(bytes: &[u8]) -> Result<Vec<MemoryRegion>> {
    let mut regions = Vec::new();
    let mut file_offset = 0usize;
    let mut previous_physical_end = None;
    while file_offset < bytes.len() {
        let header_end = file_offset
            .checked_add(LIME_HEADER_SIZE)
            .ok_or_else(|| anyhow::anyhow!("LiME header offset overflows"))?;
        let header = bytes.get(file_offset..header_end).ok_or_else(|| {
            anyhow::anyhow!("truncated LiME range header at file offset 0x{file_offset:x}")
        })?;
        let magic = u32::from_le_bytes(header[0..4].try_into().unwrap());
        if magic != LIME_MAGIC {
            anyhow::bail!("invalid little-endian LiME magic at file offset 0x{file_offset:x}");
        }
        let version = u32::from_le_bytes(header[4..8].try_into().unwrap());
        if version != 1 {
            anyhow::bail!("unsupported LiME version {version} at file offset 0x{file_offset:x}");
        }
        let physical_start = u64::from_le_bytes(header[8..16].try_into().unwrap());
        let physical_end = u64::from_le_bytes(header[16..24].try_into().unwrap());
        if physical_end < physical_start {
            anyhow::bail!("invalid LiME physical range at file offset 0x{file_offset:x}");
        }
        if previous_physical_end.is_some_and(|end| physical_start < end) {
            anyhow::bail!("overlapping or unordered LiME physical ranges");
        }
        let length = physical_end
            .checked_sub(physical_start)
            .and_then(|size| size.checked_add(1))
            .ok_or_else(|| anyhow::anyhow!("LiME physical range length overflows"))?;
        let data_offset = header_end;
        let data_end = data_offset
            .checked_add(usize::try_from(length).context("LiME range is too large")?)
            .ok_or_else(|| anyhow::anyhow!("LiME file range overflows"))?;
        if data_end > bytes.len() {
            anyhow::bail!("truncated LiME data range at file offset 0x{data_offset:x}");
        }
        regions.push(MemoryRegion {
            physical_start,
            length,
            file_offset: data_offset as u64,
        });
        previous_physical_end = physical_end.checked_add(1);
        file_offset = data_end;
    }
    if regions.is_empty() {
        anyhow::bail!("LiME image contains no physical-memory ranges");
    }
    Ok(regions)
}

fn parse_windows_crash_dump_regions(bytes: &[u8]) -> Result<Vec<MemoryRegion>> {
    let is_64_bit = if bytes.starts_with(b"PAGEDUMP") {
        false
    } else if bytes.starts_with(b"PAGEDU64") {
        true
    } else {
        bail!("unrecognized Windows crash dump signature");
    };
    let header_size = if is_64_bit { 0x2000usize } else { 0x1000usize };
    if bytes.len() < header_size {
        bail!("truncated Windows crash dump header");
    }
    let valid_dump_signature = if is_64_bit { b"DU64" } else { b"DUMP" };
    if bytes.get(4..8) != Some(valid_dump_signature) {
        bail!("invalid Windows crash dump validation signature");
    }

    let dump_type_offset = if is_64_bit { 0xf98 } else { 0xf88 };
    let dump_type = read_u32_le(bytes, dump_type_offset)?;
    if dump_type == 5 {
        return parse_windows_bitmap_dump_regions(bytes, is_64_bit);
    }
    if dump_type != 1 {
        bail!("unsupported Windows crash dump type {dump_type}; full and bitmap dumps are mapped");
    }

    let descriptor_offset = if is_64_bit { 0x88 } else { 0x64 };
    let run_count = usize::try_from(read_u32_le(bytes, descriptor_offset)?)
        .context("Windows crash dump run count does not fit this host")?;
    if run_count == 0 || run_count > 1_000_000 {
        bail!("invalid Windows crash dump physical run count {run_count}");
    }
    let (number_of_pages, first_run_offset, run_entry_size) = if is_64_bit {
        (
            read_u64_le(bytes, descriptor_offset + 8)?,
            descriptor_offset + 0x10,
            0x10,
        )
    } else {
        (
            read_u32_le(bytes, descriptor_offset + 4)? as u64,
            descriptor_offset + 0x08,
            0x08,
        )
    };
    let runs_end = first_run_offset
        .checked_add(
            run_count
                .checked_mul(run_entry_size)
                .context("Windows crash dump run table size overflows")?,
        )
        .context("Windows crash dump run table range overflows")?;
    if runs_end > header_size {
        bail!("Windows crash dump run table exceeds its header");
    }

    let mut regions = Vec::with_capacity(run_count);
    let mut file_offset = header_size as u64;
    let mut total_pages = 0u64;
    let mut previous_physical_end = 0u64;
    for index in 0..run_count {
        let offset = first_run_offset + index * run_entry_size;
        let (base_page, page_count) = if is_64_bit {
            (read_u64_le(bytes, offset)?, read_u64_le(bytes, offset + 8)?)
        } else {
            (
                read_u32_le(bytes, offset)? as u64,
                read_u32_le(bytes, offset + 4)? as u64,
            )
        };
        if page_count == 0 {
            bail!("Windows crash dump run {index} has no pages");
        }
        let physical_start = base_page
            .checked_mul(WINDOWS_PAGE_SIZE)
            .context("Windows crash dump physical address overflows")?;
        let length = page_count
            .checked_mul(WINDOWS_PAGE_SIZE)
            .context("Windows crash dump run length overflows")?;
        let physical_end = physical_start
            .checked_add(length)
            .context("Windows crash dump physical range overflows")?;
        if index > 0 && physical_start < previous_physical_end {
            bail!("Windows crash dump physical runs overlap or are unordered");
        }
        let file_end = file_offset
            .checked_add(length)
            .context("Windows crash dump file range overflows")?;
        if file_end > bytes.len() as u64 {
            bail!("truncated Windows crash dump physical run {index}");
        }
        regions.push(MemoryRegion {
            physical_start,
            length,
            file_offset,
        });
        total_pages = total_pages
            .checked_add(page_count)
            .context("Windows crash dump page total overflows")?;
        previous_physical_end = physical_end;
        file_offset = file_end;
    }
    if total_pages != number_of_pages {
        bail!("Windows crash dump page count does not match its physical runs");
    }
    Ok(regions)
}

fn parse_windows_bitmap_dump_regions(bytes: &[u8], is_64_bit: bool) -> Result<Vec<MemoryRegion>> {
    let bitmap_header_offset: usize = if is_64_bit { 0x2000 } else { 0x1000 };
    const BITMAP_FIXED_SIZE: usize = 0x38;

    let header_size = usize::try_from(read_u64_le(bytes, bitmap_header_offset + 0x20)?)
        .context("Windows bitmap dump header size does not fit this host")?;
    // _SUMMARY_DUMP stores Pages before BitmapSize. BitmapSize is the number
    // of PFNs represented by the bitmap; Pages is the number of set bits.
    let page_count = read_u64_le(bytes, bitmap_header_offset + 0x28)?;
    let bitmap_size = read_u64_le(bytes, bitmap_header_offset + 0x30)?;
    if bitmap_size == 0 || page_count == 0 {
        bail!("Windows bitmap dump has an empty physical-page bitmap");
    }
    let bitmap_len = usize::try_from(bitmap_size.div_ceil(8))
        .context("Windows bitmap dump bitmap is too large for this host")?;
    let bitmap_start = bitmap_header_offset
        .checked_add(BITMAP_FIXED_SIZE)
        .context("Windows bitmap dump bitmap offset overflows")?;
    let bitmap_end = bitmap_start
        .checked_add(bitmap_len)
        .context("Windows bitmap dump bitmap size overflows")?;
    if header_size < bitmap_end || header_size > bytes.len() {
        bail!("Windows bitmap dump header size does not contain its bitmap");
    }

    let mut regions = Vec::new();
    let mut file_offset = header_size as u64;
    let mut counted_pages = 0u64;
    let mut run_start_pfn: Option<u64> = None;
    let mut run_start_file = 0u64;
    let mut previous_pfn: Option<u64> = None;
    for pfn in 0..bitmap_size {
        let bitmap_byte = bytes[bitmap_start + (pfn / 8) as usize];
        let present = (bitmap_byte & (1 << (pfn % 8))) != 0;
        if present {
            if run_start_pfn.is_none() {
                run_start_pfn = Some(pfn);
                run_start_file = file_offset;
            } else if previous_pfn.is_some_and(|previous| previous + 1 != pfn) {
                let start = run_start_pfn.take().unwrap();
                regions.push(MemoryRegion {
                    physical_start: start
                        .checked_mul(WINDOWS_PAGE_SIZE)
                        .context("Windows bitmap dump physical address overflows")?,
                    length: (previous_pfn.unwrap() - start + 1)
                        .checked_mul(WINDOWS_PAGE_SIZE)
                        .context("Windows bitmap dump run length overflows")?,
                    file_offset: run_start_file,
                });
                run_start_pfn = Some(pfn);
                run_start_file = file_offset;
            }
            counted_pages = counted_pages
                .checked_add(1)
                .context("Windows bitmap dump page count overflows")?;
            file_offset = file_offset
                .checked_add(WINDOWS_PAGE_SIZE)
                .context("Windows bitmap dump file range overflows")?;
            previous_pfn = Some(pfn);
        }
    }
    if let Some(start) = run_start_pfn {
        let last = previous_pfn.context("Windows bitmap dump run has no final page")?;
        regions.push(MemoryRegion {
            physical_start: start
                .checked_mul(WINDOWS_PAGE_SIZE)
                .context("Windows bitmap dump physical address overflows")?,
            length: (last - start + 1)
                .checked_mul(WINDOWS_PAGE_SIZE)
                .context("Windows bitmap dump run length overflows")?,
            file_offset: run_start_file,
        });
    }
    if counted_pages != page_count {
        bail!("Windows bitmap dump page count does not match its bitmap");
    }
    if file_offset > bytes.len() as u64 {
        bail!("truncated Windows bitmap dump page data");
    }
    if regions.is_empty() {
        bail!("Windows bitmap dump contains no mapped physical pages");
    }
    Ok(regions)
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32> {
    let raw = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| anyhow::anyhow!("truncated Windows crash dump header field"))?;
    Ok(u32::from_le_bytes(raw.try_into().unwrap()))
}

fn format_uptime(ticks_100ns: u64) -> String {
    let total_microseconds = ticks_100ns / 10;
    let total_seconds = total_microseconds / 1_000_000;
    let days = total_seconds / 86_400;
    let hours = (total_seconds % 86_400) / 3_600;
    let minutes = (total_seconds % 3_600) / 60;
    let seconds = total_seconds % 60;
    let micros = total_microseconds % 1_000_000;
    if days > 0 {
        format!("{days}d {hours:02}:{minutes:02}:{seconds:02}.{micros:06}")
    } else {
        format!("{hours:02}:{minutes:02}:{seconds:02}.{micros:06}")
    }
}

fn filetime_to_iso8601(filetime: u64) -> Option<String> {
    const UNIX_EPOCH_FILETIME: u64 = 116_444_736_000_000_000;
    const TICKS_PER_SECOND: u64 = 10_000_000;
    let unix_ticks = i128::from(filetime) - i128::from(UNIX_EPOCH_FILETIME);
    let unix_seconds = i64::try_from(unix_ticks.div_euclid(i128::from(TICKS_PER_SECOND))).ok()?;
    let subsecond_ticks = unix_ticks.rem_euclid(i128::from(TICKS_PER_SECOND));
    let days = unix_seconds.div_euclid(86_400);
    let day_seconds = unix_seconds.rem_euclid(86_400);

    // Gregorian civil date from days since 1970-01-01.
    let shifted_days = days.checked_add(719_468)?;
    let era = if shifted_days >= 0 {
        shifted_days / 146_097
    } else {
        (shifted_days - 146_096) / 146_097
    };
    let day_of_era = shifted_days - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    year += i64::from(month <= 2);
    if !(0..=9999).contains(&year) {
        return None;
    }
    let hour = day_seconds / 3_600;
    let minute = (day_seconds % 3_600) / 60;
    let second = day_seconds % 60;
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{subsecond_ticks:07}Z"
    ))
}

fn read_uint_le(bytes: &[u8], offset: usize, width: usize) -> Result<u64> {
    match width {
        4 => Ok(u64::from(read_u32_le(bytes, offset)?)),
        8 => read_u64_le(bytes, offset),
        _ => bail!("unsupported VMware integer width {width}"),
    }
}

fn read_u64_le(bytes: &[u8], offset: usize) -> Result<u64> {
    let raw = bytes
        .get(offset..offset + 8)
        .ok_or_else(|| anyhow::anyhow!("truncated Windows crash dump header field"))?;
    Ok(u64::from_le_bytes(raw.try_into().unwrap()))
}

fn parse_elf_core_regions(bytes: &[u8]) -> Result<Vec<MemoryRegion>> {
    if bytes.len() < 16 || !bytes.starts_with(b"\x7fELF") {
        bail!("truncated or invalid ELF identification header");
    }
    if bytes[5] != 1 {
        bail!("only little-endian ELF core images are supported");
    }
    let is_64_bit = match bytes[4] {
        1 => false,
        2 => true,
        class => bail!("unsupported ELF class {class}"),
    };
    let header_size = if is_64_bit { 64 } else { 52 };
    if bytes.len() < header_size {
        bail!("truncated ELF header");
    }
    if read_u16_le(bytes, 16)? != 4 {
        bail!("ELF image is not an ET_CORE file");
    }
    let (program_header_offset, entry_size_offset, entry_count_offset, minimum_entry_size) =
        if is_64_bit {
            (read_u64_le(bytes, 32)?, 54, 56, 56usize)
        } else {
            (read_u32_le(bytes, 28)? as u64, 42, 44, 32usize)
        };
    let program_header_size = read_u16_le(bytes, entry_size_offset)? as usize;
    let program_header_count = read_u16_le(bytes, entry_count_offset)? as usize;
    if program_header_size < minimum_entry_size {
        bail!("ELF program header entry is smaller than the standard layout");
    }
    if program_header_count == 0 || program_header_count > 1_000_000 {
        bail!("invalid ELF program header count {program_header_count}");
    }
    let table_start = usize::try_from(program_header_offset)
        .context("ELF program header offset does not fit this host")?;
    let table_length = program_header_size
        .checked_mul(program_header_count)
        .context("ELF program header table size overflows")?;
    let table_end = table_start
        .checked_add(table_length)
        .context("ELF program header table range overflows")?;
    if table_end > bytes.len() {
        bail!("ELF program header table extends beyond the file");
    }

    let mut regions = Vec::new();
    for index in 0..program_header_count {
        let entry = table_start + index * program_header_size;
        let (segment_type, file_offset, physical_start, file_size, memory_size) = if is_64_bit {
            (
                read_u32_le(bytes, entry)?,
                read_u64_le(bytes, entry + 8)?,
                read_u64_le(bytes, entry + 24)?,
                read_u64_le(bytes, entry + 32)?,
                read_u64_le(bytes, entry + 40)?,
            )
        } else {
            (
                read_u32_le(bytes, entry)?,
                read_u32_le(bytes, entry + 4)? as u64,
                read_u32_le(bytes, entry + 12)? as u64,
                read_u32_le(bytes, entry + 16)? as u64,
                read_u32_le(bytes, entry + 20)? as u64,
            )
        };
        if segment_type != 1 || file_size == 0 {
            continue;
        }
        if file_size != memory_size {
            continue;
        }
        let file_end = file_offset
            .checked_add(file_size)
            .context("ELF load segment file range overflows")?;
        if file_end > bytes.len() as u64 {
            bail!("ELF load segment {index} extends beyond the file");
        }
        physical_start
            .checked_add(file_size)
            .context("ELF load segment physical range overflows")?;
        regions.push(MemoryRegion {
            physical_start,
            length: file_size,
            file_offset,
        });
    }
    if regions.is_empty() {
        bail!("ELF core contains no fully file-backed PT_LOAD segments");
    }
    regions.sort_unstable_by_key(|region| region.physical_start);
    for pair in regions.windows(2) {
        let previous_end = pair[0]
            .physical_start
            .checked_add(pair[0].length)
            .context("ELF load segment physical range overflows")?;
        if pair[1].physical_start < previous_end {
            bail!("ELF load segments overlap in physical memory");
        }
    }
    Ok(regions)
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Result<u16> {
    let raw = bytes
        .get(offset..offset + 2)
        .ok_or_else(|| anyhow::anyhow!("truncated ELF header field"))?;
    Ok(u16::from_le_bytes(raw.try_into().unwrap()))
}

pub fn inspect_image(path: impl AsRef<Path>) -> Result<ImageInfo> {
    let image = MemoryImage::open(path)?;
    Ok(ImageInfo {
        path: image.path().to_path_buf(),
        size_bytes: image.len(),
        format: image.format(),
        format_evidence: image.format_evidence().to_vec(),
        memory_regions: image.memory_regions().to_vec(),
        windows_crash_dump: image.windows_crash_dump_info(),
        read_only: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn detects_raw_elf_lime_and_windows_dump_signatures() {
        assert_eq!(detect_format(b"raw image").0, ImageFormat::RawOrUnknown);
        assert_eq!(detect_format(b"DUMP metadata").0, ImageFormat::RawOrUnknown);
        assert_eq!(detect_format(b"\x7fELFcore").0, ImageFormat::ElfCore);
        assert_eq!(detect_format(b"EMiL\0\0\0\0").0, ImageFormat::Lime);
        assert!(detect_format(b"LiME").1[0].contains("not supported"));
        assert_eq!(detect_format(b"PAGEDUMP").0, ImageFormat::WindowsCrashDump);
        assert_eq!(detect_format(b"PAGEDU64").0, ImageFormat::WindowsCrashDump);
    }

    #[test]
    fn parses_vmware_snapshot_page_map_and_uses_it_for_vmem_images() {
        let metadata = make_vmware_snapshot_metadata(&[(0, 0, 0x300), (0x400, 0x300, 0x100)]);
        let regions = parse_vmware_vmem_regions(0x400 * 0x1000, &metadata).unwrap();
        assert_eq!(
            regions,
            vec![
                MemoryRegion {
                    physical_start: 0,
                    length: 0x300 * VMWARE_PAGE_SIZE,
                    file_offset: 0,
                },
                MemoryRegion {
                    physical_start: 0x400 * VMWARE_PAGE_SIZE,
                    length: 0x100 * VMWARE_PAGE_SIZE,
                    file_offset: 0x300 * VMWARE_PAGE_SIZE,
                },
            ]
        );

        let directory = tempfile::tempdir().unwrap();
        let image_path = directory.path().join("memory.vmem");
        let metadata_path = directory.path().join("memory.vmsn");
        let mut bytes = vec![0; 0x400 * 0x1000];
        bytes[0x300 * 0x1000..].fill(0x5a);
        std::fs::write(&image_path, bytes).unwrap();
        std::fs::write(&metadata_path, metadata).unwrap();

        let image = MemoryImage::open(&image_path).unwrap();
        assert_eq!(image.format(), ImageFormat::VmwareVmem);
        assert_eq!(image.memory_regions(), regions);
        assert_eq!(
            image.physical_to_file_offset(0x400 * 0x1000),
            Some(0x300 * 0x1000)
        );
        assert_eq!(
            image.read_physical_range(0x400 * 0x1000, 1).unwrap(),
            &[0x5a]
        );
        assert_eq!(image.physical_to_file_offset(0x300 * 0x1000), None);
    }

    #[test]
    fn permits_evidence_backed_flat_vmware_page_reads_without_claiming_a_physical_map() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("flat.vmem");
        fs::write(&path, b"0123456789abcdef").unwrap();
        let image = MemoryImage::open(&path).unwrap();

        assert!(image.uses_flat_vmware_page_frame_hypothesis());
        assert_eq!(image.read_page_frame_range(4, 4).unwrap(), b"4567");
        assert!(image.read_physical_range(4, 4).is_err());
        assert_eq!(image.physical_to_file_offset(4), None);
    }

    #[test]
    fn rejects_invalid_vmware_snapshot_maps() {
        let mut metadata = make_vmware_snapshot_metadata(&[(0, 0, 4)]);
        metadata[0..4].copy_from_slice(&0x1234u32.to_le_bytes());
        assert!(parse_vmware_vmem_regions(4 * 0x1000, &metadata).is_err());

        let metadata = make_vmware_snapshot_metadata(&[(0, 0, 5)]);
        assert!(parse_vmware_vmem_regions(4 * 0x1000, &metadata).is_err());

        let metadata = make_vmware_snapshot_metadata(&[(0, 0, 4), (2, 3, 2)]);
        assert!(parse_vmware_vmem_regions(8 * 0x1000, &metadata).is_err());
    }

    fn make_vmware_snapshot_metadata(regions: &[(u32, u32, u32)]) -> Vec<u8> {
        let mut metadata = vec![0; 12 + 80];
        metadata[0..4].copy_from_slice(&0xbed2_bed2u32.to_le_bytes());
        metadata[8..12].copy_from_slice(&1u32.to_le_bytes());
        metadata[12..18].copy_from_slice(b"memory");
        let tags_offset = metadata.len() as u64;
        metadata[76..84].copy_from_slice(&tags_offset.to_le_bytes());

        let mut append_tag = |name: &str, indices: &[u32], value: u32| {
            metadata.push(((indices.len() as u8) << 6) | 4);
            metadata.push(name.len() as u8);
            metadata.extend_from_slice(name.as_bytes());
            for index in indices {
                metadata.extend_from_slice(&index.to_le_bytes());
            }
            metadata.extend_from_slice(&value.to_le_bytes());
        };
        append_tag("regionsCount", &[], regions.len() as u32);
        for (index, (ppn, page_num, size)) in regions.iter().enumerate() {
            let index = index as u32;
            append_tag("regionPPN", &[index], *ppn);
            append_tag("regionPageNum", &[index], *page_num);
            append_tag("regionSize", &[index], *size);
        }
        metadata.extend_from_slice(&[0, 0]);
        metadata
    }

    #[test]
    fn rejects_empty_images_and_reports_read_only_metadata() {
        let directory = tempfile::tempdir().unwrap();
        let empty_path = directory.path().join("empty.raw");
        File::create(&empty_path).unwrap();
        assert!(MemoryImage::open(&empty_path).is_err());

        let image_path = directory.path().join("memory.raw");
        File::create(&image_path)
            .unwrap()
            .write_all(b"Linux version 6.5.0")
            .unwrap();
        let info = inspect_image(&image_path).unwrap();
        assert_eq!(info.size_bytes, 19);
        assert_eq!(info.format, ImageFormat::RawOrUnknown);
        assert!(info.read_only);
    }

    #[test]
    fn parses_lime_headers_and_maps_physical_ranges_without_scanning_headers() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("memory.lime");
        let mut bytes = Vec::new();
        append_lime_range(&mut bytes, 0x1000, b"ABCD");
        append_lime_range(&mut bytes, 0x3000, b"WXYZ");
        std::fs::write(&path, bytes).unwrap();

        let image = MemoryImage::open(&path).unwrap();
        assert_eq!(image.format(), ImageFormat::Lime);
        assert_eq!(image.memory_regions().len(), 2);
        assert_eq!(image.physical_to_file_offset(0x1002), Some(0x22));
        assert_eq!(image.physical_to_file_offset(0x3001), Some(0x45));
        assert_eq!(image.read_physical_range(0x1001, 2).unwrap(), b"BC");
        assert!(image.read_physical_range(0x1002, 4).is_err());

        let mut scanned = Vec::new();
        image
            .scan_memory_chunks_while(0, |physical, file, len, data| {
                scanned.push((physical, file, data[..len].to_vec()));
                Ok(true)
            })
            .unwrap();
        assert_eq!(scanned.len(), 2);
        assert_eq!(scanned[0], (0x1000, 0x20, b"ABCD".to_vec()));
        assert_eq!(scanned[1], (0x3000, 0x44, b"WXYZ".to_vec()));
    }

    #[test]
    fn rejects_malformed_lime_range_tables() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("bad.lime");
        let mut bytes = Vec::new();
        append_lime_range(&mut bytes, 0x2000, b"ABCD");
        append_lime_range(&mut bytes, 0x1000, b"WXYZ");
        std::fs::write(&path, bytes).unwrap();
        assert!(MemoryImage::open(&path).is_err());
    }

    #[test]
    fn maps_windows_32_bit_full_dump_runs_and_excludes_header() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("windows32.dmp");
        let mut bytes = make_windows_crash_dump(false, &[(1, 1), (5, 2)]);
        bytes[8..12].copy_from_slice(&5u32.to_le_bytes());
        bytes[12..16].copy_from_slice(&2600u32.to_le_bytes());
        bytes[0x20..0x24].copy_from_slice(&0x14cu32.to_le_bytes());
        bytes[0x60..0x64].copy_from_slice(&0x80400000u32.to_le_bytes());
        bytes[0x1000..0x2000].fill(b'A');
        bytes[0x2000..0x3000].fill(b'B');
        bytes[0x3000..0x4000].fill(b'C');
        std::fs::write(&path, bytes).unwrap();

        let image = MemoryImage::open(&path).unwrap();
        assert_eq!(image.format(), ImageFormat::WindowsCrashDump);
        assert_eq!(
            image.windows_crash_dump_info(),
            Some(WindowsCrashDumpInfo {
                signature: "PAGE".into(),
                major_version: 5,
                minor_version: 2600,
                pfn_database: 0,
                loaded_module_list: 0,
                active_process_head: 0,
                machine_type: 0x14c,
                number_processors: 0,
                bugcheck_code: 0,
                bugcheck_parameters: [0; 4],
                pae_enabled: Some(false),
                architecture: "x86",
                dump_type: 1,
                directory_table_base: 0,
                debugger_data_block: 0x8040_0000,
                comment: String::new(),
                system_uptime_100ns: 0,
                system_uptime: "00:00:00.000000".into(),
                system_time_filetime: 0,
                system_time_utc: Some("1601-01-01T00:00:00.0000000Z".into()),
                physical_pages: 3,
                physical_runs: 2,
                bitmap_header_size: None,
                bitmap_size: None,
                bitmap_pages: None,
            })
        );
        assert_eq!(image.memory_regions().len(), 2);
        assert_eq!(image.physical_to_file_offset(0x1000), Some(0x1000));
        assert_eq!(image.physical_to_file_offset(0x5000), Some(0x2000));
        assert_eq!(image.physical_to_file_offset(0x2000), None);
        assert_eq!(image.read_physical_range(0x5000, 1).unwrap(), b"B");
        assert!(image.read_physical_range(0x1fff, 2).is_err());

        let mut first_byte = None;
        image
            .scan_image_chunks_while(0, |physical, file, _, bytes| {
                first_byte.get_or_insert((physical, file, bytes[0]));
                Ok(false)
            })
            .unwrap();
        assert_eq!(first_byte, Some((Some(0x1000), 0x1000, b'A')));
    }

    #[test]
    fn maps_windows_64_bit_full_dump_runs() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("windows64.dmp");
        let mut bytes = make_windows_crash_dump(true, &[(0x10_0000, 2)]);
        bytes[8..12].copy_from_slice(&15u32.to_le_bytes());
        bytes[12..16].copy_from_slice(&26100u32.to_le_bytes());
        bytes[0x10..0x18].copy_from_slice(&0x1ae002u64.to_le_bytes());
        bytes[0x30..0x34].copy_from_slice(&0x8664u32.to_le_bytes());
        bytes[0x80..0x88].copy_from_slice(&0xffff_e009_25d8_8080u64.to_le_bytes());
        std::fs::write(&path, bytes).unwrap();

        let image = MemoryImage::open(&path).unwrap();
        assert_eq!(image.memory_regions().len(), 1);
        assert_eq!(image.memory_regions()[0].physical_start, 0x1_0000_0000);
        assert_eq!(image.memory_regions()[0].file_offset, 0x2000);
        assert_eq!(image.memory_regions()[0].length, 2 * WINDOWS_PAGE_SIZE);
        assert_eq!(
            image.windows_crash_dump_info(),
            Some(WindowsCrashDumpInfo {
                signature: "PAGE".into(),
                major_version: 15,
                minor_version: 26100,
                pfn_database: 0,
                loaded_module_list: 0,
                active_process_head: 0,
                machine_type: 0x8664,
                number_processors: 0,
                bugcheck_code: 0,
                bugcheck_parameters: [0; 4],
                pae_enabled: None,
                architecture: "x64",
                dump_type: 1,
                directory_table_base: 0x1ae002,
                debugger_data_block: 0xffff_e009_25d8_8080,
                comment: String::new(),
                system_uptime_100ns: 0,
                system_uptime: "00:00:00.000000".into(),
                system_time_filetime: 0,
                system_time_utc: Some("1601-01-01T00:00:00.0000000Z".into()),
                physical_pages: 2,
                physical_runs: 1,
                bitmap_header_size: None,
                bitmap_size: None,
                bitmap_pages: None,
            })
        );
    }

    #[test]
    fn maps_windows_64_bit_bitmap_dump_pages_and_excludes_header() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("windows64-bitmap.dmp");
        let mut bytes = make_windows_crash_dump(true, &[(0, 1)]);
        bytes[0xf98..0xf9c].copy_from_slice(&5u32.to_le_bytes());
        let bitmap_header = 0x2000;
        let data_start = 0x3000usize;
        bytes[bitmap_header + 0x20..bitmap_header + 0x28]
            .copy_from_slice(&(data_start as u64).to_le_bytes());
        bytes[bitmap_header + 0x28..bitmap_header + 0x30].copy_from_slice(&3u64.to_le_bytes());
        bytes[bitmap_header + 0x30..bitmap_header + 0x38].copy_from_slice(&6u64.to_le_bytes());
        bytes[bitmap_header + 0x38] = 0b0010_0110;
        bytes.resize(data_start + 3 * WINDOWS_PAGE_SIZE as usize, 0);
        bytes[data_start..data_start + WINDOWS_PAGE_SIZE as usize].fill(b'A');
        bytes[data_start + WINDOWS_PAGE_SIZE as usize..data_start + 2 * WINDOWS_PAGE_SIZE as usize]
            .fill(b'B');
        bytes[data_start + 2 * WINDOWS_PAGE_SIZE as usize..].fill(b'C');
        std::fs::write(&path, bytes).unwrap();

        let image = MemoryImage::open(&path).unwrap();
        assert_eq!(image.memory_regions().len(), 2);
        assert_eq!(
            image.memory_regions()[0],
            MemoryRegion {
                physical_start: 0x1000,
                length: 2 * WINDOWS_PAGE_SIZE,
                file_offset: data_start as u64,
            }
        );
        assert_eq!(
            image.memory_regions()[1],
            MemoryRegion {
                physical_start: 0x5000,
                length: WINDOWS_PAGE_SIZE,
                file_offset: (data_start + 2 * WINDOWS_PAGE_SIZE as usize) as u64,
            }
        );
        assert_eq!(image.read_physical_range(0x1000, 1).unwrap(), b"A");
        assert_eq!(image.read_physical_range(0x5000, 1).unwrap(), b"C");
        assert!(image.read_physical_range(0, 1).is_err());
    }

    #[test]
    fn maps_windows_32_bit_bitmap_dump_pages_and_excludes_header() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("windows32-bitmap.dmp");
        let mut bytes = make_windows_crash_dump(false, &[(0, 1)]);
        bytes[0xf88..0xf8c].copy_from_slice(&5u32.to_le_bytes());
        let bitmap_header = 0x1000;
        let data_start = 0x2000usize;
        bytes[bitmap_header + 0x20..bitmap_header + 0x28]
            .copy_from_slice(&(data_start as u64).to_le_bytes());
        bytes[bitmap_header + 0x28..bitmap_header + 0x30].copy_from_slice(&3u64.to_le_bytes());
        bytes[bitmap_header + 0x30..bitmap_header + 0x38].copy_from_slice(&6u64.to_le_bytes());
        bytes[bitmap_header + 0x38] = 0b0010_0110;
        bytes.resize(data_start + 3 * WINDOWS_PAGE_SIZE as usize, 0);
        bytes[data_start..data_start + WINDOWS_PAGE_SIZE as usize].fill(b'A');
        bytes[data_start + WINDOWS_PAGE_SIZE as usize..data_start + 2 * WINDOWS_PAGE_SIZE as usize]
            .fill(b'B');
        bytes[data_start + 2 * WINDOWS_PAGE_SIZE as usize..].fill(b'C');
        std::fs::write(&path, bytes).unwrap();

        let image = MemoryImage::open(&path).unwrap();
        assert_eq!(image.memory_regions().len(), 2);
        assert_eq!(
            image.memory_regions()[0],
            MemoryRegion {
                physical_start: 0x1000,
                length: 2 * WINDOWS_PAGE_SIZE,
                file_offset: data_start as u64,
            }
        );
        assert_eq!(
            image.memory_regions()[1],
            MemoryRegion {
                physical_start: 0x5000,
                length: WINDOWS_PAGE_SIZE,
                file_offset: (data_start + 2 * WINDOWS_PAGE_SIZE as usize) as u64,
            }
        );
        assert_eq!(image.read_physical_range(0x1000, 1).unwrap(), b"A");
        assert_eq!(image.read_physical_range(0x5000, 1).unwrap(), b"C");
        assert!(image.read_physical_range(0, 1).is_err());
        assert_eq!(image.windows_crash_dump_info().unwrap().architecture, "x86");
    }

    #[test]
    fn rejects_windows_bitmap_dump_with_page_count_mismatch() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("bad-bitmap.dmp");
        let mut bytes = make_windows_crash_dump(true, &[(0, 1)]);
        bytes[0xf98..0xf9c].copy_from_slice(&5u32.to_le_bytes());
        let bitmap_header = 0x2000;
        bytes[bitmap_header + 0x20..bitmap_header + 0x28].copy_from_slice(&0x3000u64.to_le_bytes());
        bytes[bitmap_header + 0x28..bitmap_header + 0x30].copy_from_slice(&2u64.to_le_bytes());
        bytes[bitmap_header + 0x30..bitmap_header + 0x38].copy_from_slice(&8u64.to_le_bytes());
        bytes[bitmap_header + 0x38] = 1;
        bytes.resize(0x3000 + WINDOWS_PAGE_SIZE as usize, 0);
        std::fs::write(&path, bytes).unwrap();
        assert!(MemoryImage::open(&path).is_err());

        let mut bytes = make_windows_crash_dump(true, &[(0, 1)]);
        bytes[0xf98..0xf9c].copy_from_slice(&5u32.to_le_bytes());
        bytes[bitmap_header + 0x20..bitmap_header + 0x28].copy_from_slice(&0x2038u64.to_le_bytes());
        bytes[bitmap_header + 0x28..bitmap_header + 0x30].copy_from_slice(&1u64.to_le_bytes());
        bytes[bitmap_header + 0x30..bitmap_header + 0x38].copy_from_slice(&8u64.to_le_bytes());
        bytes[bitmap_header + 0x38] = 1;
        std::fs::write(&path, bytes).unwrap();
        assert!(MemoryImage::open(&path).is_err());

        let mut bytes = make_windows_crash_dump(true, &[(0, 1)]);
        bytes[0xf98..0xf9c].copy_from_slice(&5u32.to_le_bytes());
        bytes[bitmap_header + 0x20..bitmap_header + 0x28].copy_from_slice(&0x3000u64.to_le_bytes());
        bytes[bitmap_header + 0x28..bitmap_header + 0x30].copy_from_slice(&1u64.to_le_bytes());
        bytes[bitmap_header + 0x30..bitmap_header + 0x38].copy_from_slice(&8u64.to_le_bytes());
        bytes[bitmap_header + 0x38] = 1;
        bytes.resize(0x3000, 0);
        std::fs::write(&path, bytes).unwrap();
        assert!(MemoryImage::open(&path).is_err());
    }

    #[test]
    fn rejects_unsupported_or_malformed_windows_crash_dumps() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("unsupported.dmp");
        let mut bytes = make_windows_crash_dump(false, &[(1, 1)]);
        bytes[0xf88..0xf8c].copy_from_slice(&2u32.to_le_bytes());
        std::fs::write(&path, bytes).unwrap();
        assert!(MemoryImage::open(&path).is_err());

        let mut bytes = make_windows_crash_dump(false, &[(1, 1)]);
        bytes[0x64..0x68].copy_from_slice(&u32::MAX.to_le_bytes());
        std::fs::write(&path, bytes).unwrap();
        assert!(MemoryImage::open(&path).is_err());
    }

    #[test]
    fn maps_little_endian_elf_core_load_segments() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("memory.core");
        let bytes = make_elf_core(true, &[(0x3000, b"second"), (0x1000, b"first")]);
        std::fs::write(&path, bytes).unwrap();

        let image = MemoryImage::open(&path).unwrap();
        assert_eq!(image.format(), ImageFormat::ElfCore);
        assert_eq!(image.memory_regions().len(), 2);
        assert_eq!(image.memory_regions()[0].physical_start, 0x1000);
        assert_eq!(image.memory_regions()[0].file_offset, 64 + 56 * 2 + 6);
        assert_eq!(image.read_physical_range(0x1000, 5).unwrap(), b"first");
        assert_eq!(image.read_physical_range(0x3000, 6).unwrap(), b"second");
        assert!(image.read_physical_range(0x2000, 1).is_err());
    }

    #[test]
    fn rejects_unsupported_and_malformed_elf_core_images() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("bad.core");
        let mut bytes = make_elf_core(false, &[(0x1000, b"valid")]);
        bytes[5] = 2;
        std::fs::write(&path, bytes).unwrap();
        assert!(MemoryImage::open(&path).is_err());

        let mut bytes = make_elf_core(false, &[(0x1000, b"valid")]);
        let program_offset = 52;
        let segment_offset = read_u32_le(&bytes, program_offset + 4).unwrap() as usize;
        bytes[program_offset + 16..program_offset + 20].copy_from_slice(&u32::MAX.to_le_bytes());
        std::fs::write(&path, &bytes).unwrap();
        assert!(MemoryImage::open(&path).is_err());

        bytes[program_offset + 16..program_offset + 20]
            .copy_from_slice(&(segment_offset as u32).to_le_bytes());
        bytes[program_offset + 20..program_offset + 24]
            .copy_from_slice(&((segment_offset + 1) as u32).to_le_bytes());
        std::fs::write(&path, bytes).unwrap();
        assert!(MemoryImage::open(&path).is_err());
    }

    fn make_elf_core(is_64_bit: bool, segments: &[(u64, &[u8])]) -> Vec<u8> {
        let header_size = if is_64_bit { 64 } else { 52 };
        let entry_size = if is_64_bit { 56 } else { 32 };
        let table_end = header_size + entry_size * segments.len();
        let mut bytes = vec![0; table_end];
        bytes[..4].copy_from_slice(b"\x7fELF");
        bytes[4] = if is_64_bit { 2 } else { 1 };
        bytes[5] = 1;
        bytes[6] = 1;
        bytes[16..18].copy_from_slice(&4u16.to_le_bytes());
        if is_64_bit {
            bytes[32..40].copy_from_slice(&(header_size as u64).to_le_bytes());
            bytes[54..56].copy_from_slice(&(entry_size as u16).to_le_bytes());
            bytes[56..58].copy_from_slice(&(segments.len() as u16).to_le_bytes());
        } else {
            bytes[28..32].copy_from_slice(&(header_size as u32).to_le_bytes());
            bytes[42..44].copy_from_slice(&(entry_size as u16).to_le_bytes());
            bytes[44..46].copy_from_slice(&(segments.len() as u16).to_le_bytes());
        }
        for (index, (physical_start, data)) in segments.iter().enumerate() {
            let entry = header_size + index * entry_size;
            let file_offset = bytes.len() as u64;
            bytes.resize(bytes.len() + data.len(), 0);
            bytes[file_offset as usize..][..data.len()].copy_from_slice(data);
            bytes[entry..entry + 4].copy_from_slice(&1u32.to_le_bytes());
            if is_64_bit {
                bytes[entry + 8..entry + 16].copy_from_slice(&file_offset.to_le_bytes());
                bytes[entry + 24..entry + 32].copy_from_slice(&physical_start.to_le_bytes());
                bytes[entry + 32..entry + 40].copy_from_slice(&(data.len() as u64).to_le_bytes());
                bytes[entry + 40..entry + 48].copy_from_slice(&(data.len() as u64).to_le_bytes());
            } else {
                bytes[entry + 4..entry + 8].copy_from_slice(&(file_offset as u32).to_le_bytes());
                bytes[entry + 12..entry + 16]
                    .copy_from_slice(&(*physical_start as u32).to_le_bytes());
                bytes[entry + 16..entry + 20].copy_from_slice(&(data.len() as u32).to_le_bytes());
                bytes[entry + 20..entry + 24].copy_from_slice(&(data.len() as u32).to_le_bytes());
            }
        }
        bytes
    }

    fn make_windows_crash_dump(is_64_bit: bool, runs: &[(u64, u64)]) -> Vec<u8> {
        let header_size = if is_64_bit { 0x2000 } else { 0x1000 };
        let descriptor_offset = if is_64_bit { 0x88 } else { 0x64 };
        let run_size = if is_64_bit { 0x10 } else { 0x08 };
        let page_count: u64 = runs.iter().map(|(_, count)| count).sum();
        let mut bytes = vec![0; header_size + page_count as usize * WINDOWS_PAGE_SIZE as usize];
        bytes[..8].copy_from_slice(if is_64_bit { b"PAGEDU64" } else { b"PAGEDUMP" });
        let dump_type_offset = if is_64_bit { 0xf98 } else { 0xf88 };
        bytes[dump_type_offset..dump_type_offset + 4].copy_from_slice(&1u32.to_le_bytes());
        bytes[descriptor_offset..descriptor_offset + 4]
            .copy_from_slice(&(runs.len() as u32).to_le_bytes());
        if is_64_bit {
            bytes[descriptor_offset + 4..descriptor_offset + 8]
                .copy_from_slice(&(page_count as u32).to_le_bytes());
            bytes[descriptor_offset + 8..descriptor_offset + 16].fill(0);
        } else {
            bytes[descriptor_offset + 4..descriptor_offset + 8]
                .copy_from_slice(&(page_count as u32).to_le_bytes());
        }
        let first_run_offset = descriptor_offset + if is_64_bit { 0x10 } else { 0x08 };
        for (index, (base_page, count)) in runs.iter().enumerate() {
            let offset = first_run_offset + index * run_size;
            if is_64_bit {
                bytes[offset..offset + 8].copy_from_slice(&base_page.to_le_bytes());
                bytes[offset + 8..offset + 16].copy_from_slice(&count.to_le_bytes());
            } else {
                bytes[offset..offset + 4].copy_from_slice(&(*base_page as u32).to_le_bytes());
                bytes[offset + 4..offset + 8].copy_from_slice(&(*count as u32).to_le_bytes());
            }
        }
        bytes
    }

    fn append_lime_range(bytes: &mut Vec<u8>, physical_start: u64, data: &[u8]) {
        bytes.extend_from_slice(&LIME_MAGIC.to_le_bytes());
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&physical_start.to_le_bytes());
        bytes.extend_from_slice(&(physical_start + data.len() as u64 - 1).to_le_bytes());
        bytes.extend_from_slice(&0u64.to_le_bytes());
        bytes.extend_from_slice(data);
    }
}
