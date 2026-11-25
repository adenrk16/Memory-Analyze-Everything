use anyhow::{Context, Result, bail};
use serde::Serialize;
use std::fs;
use std::path::Path;

use crate::image::{MemoryImage, MemoryRegion, find_vmware_metadata, parse_vmware_vmem_regions};

const MAX_METADATA_BYTES: u64 = 64 * 1024 * 1024;
const MAX_GROUPS: usize = 4096;
const MAX_TAGS: usize = 1_000_000;

#[derive(Clone, Debug, Serialize)]
pub struct VmwareInfoTag {
    pub name: String,
    pub indices: Vec<u32>,
    pub data_offset: u64,
    pub data_disk_size: u64,
    pub data_memory_size: u64,
    pub scalar_value: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct VmwareInfoGroup {
    pub name: String,
    pub tags_offset: u64,
    pub tags: Vec<VmwareInfoTag>,
}

#[derive(Clone, Debug, Serialize)]
pub struct VmwareInfoResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub metadata_path: Option<String>,
    pub magic: Option<u32>,
    pub version: Option<u32>,
    pub group_count: usize,
    pub groups: Vec<VmwareInfoGroup>,
    pub memory_runs: Vec<VmwareInfoRun>,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Debug, Serialize)]
pub struct VmwareInfoRun {
    pub physical_start: u64,
    pub file_offset: u64,
    pub size: u64,
}

/// Inspect VMware VMSS/VMSN metadata, optionally paired with a `.vmem` file.
pub fn scan_vmware_info(image: &MemoryImage) -> Result<VmwareInfoResult> {
    let path = image.path();
    let (metadata_path, metadata): (Option<String>, &[u8]) = match extension(path).as_deref() {
        Some("vmem") => {
            let Some(sidecar) = find_vmware_metadata(path) else {
                let mut result = empty_result();
                result.status = "incomplete";
                result
                    .diagnostics
                    .push("VMEM input has no sibling VMSS/VMSN metadata file".into());
                return Ok(result);
            };
            let size = fs::metadata(&sidecar)?.len();
            if size > MAX_METADATA_BYTES {
                bail!("VMware snapshot metadata exceeds the 64 MiB safety limit");
            }
            let bytes = fs::read(&sidecar)
                .with_context(|| format!("reading VMware metadata {}", sidecar.display()))?;
            return parse_metadata(&bytes, Some(sidecar.display().to_string()), image.len());
        }
        Some("vmss") | Some("vmsn") => (Some(path.display().to_string()), image.bytes()),
        _ => {
            let mut result = empty_result();
            result
                .diagnostics
                .push("input extension is not .vmem, .vmss, or .vmsn".into());
            return Ok(result);
        }
    };
    let _ = &metadata_path;
    parse_metadata(metadata, metadata_path, image.len())
}

fn parse_metadata(
    metadata: &[u8],
    metadata_path: Option<String>,
    memory_file_size: u64,
) -> Result<VmwareInfoResult> {
    let magic = read_u32(metadata, 0)?;
    if !matches!(magic, 0xbed2_bed0 | 0xbad1_bad1 | 0xbed2_bed2 | 0xbed3_bed3) {
        bail!("invalid VMware snapshot metadata signature 0x{magic:08x}");
    }
    let version = magic & 0xf;
    let group_count = usize::try_from(read_u32(metadata, 8)?)
        .context("VMware group count does not fit this host")?;
    if group_count == 0 || group_count > MAX_GROUPS {
        bail!("invalid VMware snapshot group count {group_count}");
    }
    let table_size = group_count
        .checked_mul(80)
        .context("VMware group table overflows")?;
    let table_end = 12usize
        .checked_add(table_size)
        .context("VMware group table overflows")?;
    if table_end > metadata.len() {
        bail!("truncated VMware group table");
    }
    let mut groups = Vec::with_capacity(group_count);
    let mut total_tags = 0usize;
    for index in 0..group_count {
        let offset = 12 + index * 80;
        let raw_name = &metadata[offset..offset + 64];
        let name_end = raw_name
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(raw_name.len());
        let name = String::from_utf8_lossy(&raw_name[..name_end])
            .trim()
            .to_string();
        let tags_offset = read_u64(metadata, offset + 64)?;
        let tags = parse_tag_table(metadata, tags_offset, version, &mut total_tags)?;
        groups.push(VmwareInfoGroup {
            name,
            tags_offset,
            tags,
        });
    }
    let memory_runs = match parse_vmware_vmem_regions(memory_file_size, metadata) {
        Ok(regions) => regions.iter().map(to_info_run).collect(),
        Err(error) => {
            let mut result = VmwareInfoResult {
                extractor: "vmwareinfo",
                status: "incomplete",
                metadata_path,
                magic: Some(magic),
                version: Some(version),
                group_count,
                groups,
                memory_runs: Vec::new(),
                diagnostics: vec![format!("VMware memory map could not be built: {error:#}")],
                completed_checks: vec![
                    "validated snapshot header, group table, and bounded tag tables".into(),
                ],
                limitations: limitations(),
            };
            result.diagnostics.shrink_to_fit();
            return Ok(result);
        }
    };
    Ok(VmwareInfoResult {
        extractor: "vmwareinfo",
        status: "found",
        metadata_path,
        magic: Some(magic),
        version: Some(version),
        group_count,
        groups,
        memory_runs,
        diagnostics: Vec::new(),
        completed_checks: vec![
            "validated VMware signature/version and bounded group table".into(),
            "traversed bounded tag tables and checked each tag's on-disk data bounds".into(),
            "validated the memory group page map against the associated memory file".into(),
        ],
        limitations: limitations(),
    })
}

fn parse_tag_table(
    metadata: &[u8],
    offset: u64,
    version: u32,
    total_tags: &mut usize,
) -> Result<Vec<VmwareInfoTag>> {
    let mut cursor = usize::try_from(offset).context("VMware tag table offset is too large")?;
    let mut tags = Vec::new();
    loop {
        *total_tags = total_tags.saturating_add(1);
        if *total_tags > MAX_TAGS {
            bail!("VMware snapshot exceeds the {MAX_TAGS}-tag safety limit");
        }
        let header = metadata
            .get(cursor..cursor.checked_add(2).context("tag header overflows")?)
            .context("truncated VMware tag header")?;
        let flags = header[0];
        let name_length = header[1] as usize;
        if flags == 0 && name_length == 0 {
            break;
        }
        let name_start = cursor + 2;
        let name_end = name_start
            .checked_add(name_length)
            .context("tag name range overflows")?;
        let name_bytes = metadata
            .get(name_start..name_end)
            .context("truncated VMware tag name")?;
        let name = String::from_utf8_lossy(name_bytes).into_owned();
        let index_count = usize::from((flags >> 6) & 3);
        let index_bytes = index_count
            .checked_mul(4)
            .context("tag index size overflows")?;
        let indices_end = name_end
            .checked_add(index_bytes)
            .context("tag index range overflows")?;
        if indices_end > metadata.len() {
            bail!("truncated VMware tag indices");
        }
        let mut indices = Vec::with_capacity(index_count);
        for index in 0..index_count {
            indices.push(read_u32(metadata, name_end + index * 4)?);
        }
        let encoded_size = usize::from(flags & 0x3f);
        let (data_offset, disk_size, memory_size) = if matches!(encoded_size, 62 | 63) {
            let width = if version == 0 { 4 } else { 8 };
            let disk_size = usize::try_from(read_uint(metadata, indices_end, width)?)
                .context("tag disk size does not fit this host")?;
            let mem_offset = indices_end
                .checked_add(width)
                .context("tag memory-size offset overflows")?;
            let memory_size = usize::try_from(read_uint(metadata, mem_offset, width)?)
                .context("tag memory size does not fit this host")?;
            let pad_offset = mem_offset
                .checked_add(width)
                .context("tag padding offset overflows")?;
            let pad_size = read_u16(metadata, pad_offset)? as usize;
            let data_offset = pad_offset
                .checked_add(2)
                .and_then(|value| value.checked_add(pad_size))
                .context("tag data offset overflows")?;
            (data_offset, disk_size, memory_size)
        } else {
            (indices_end, encoded_size, encoded_size)
        };
        let data_end = data_offset
            .checked_add(disk_size)
            .context("tag payload range overflows")?;
        if data_end > metadata.len() {
            bail!("VMware tag {name} payload extends beyond the metadata file");
        }
        let scalar_value = if disk_size == memory_size && matches!(memory_size, 1 | 2 | 4 | 8) {
            Some(format!(
                "0x{}",
                metadata[data_offset..data_end]
                    .iter()
                    .rev()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>()
            ))
        } else {
            None
        };
        tags.push(VmwareInfoTag {
            name,
            indices,
            data_offset: data_offset as u64,
            data_disk_size: disk_size as u64,
            data_memory_size: memory_size as u64,
            scalar_value,
        });
        if data_end <= cursor {
            bail!("VMware tag table cursor did not advance");
        }
        cursor = data_end;
    }
    Ok(tags)
}

fn to_info_run(region: &MemoryRegion) -> VmwareInfoRun {
    VmwareInfoRun {
        physical_start: region.physical_start,
        file_offset: region.file_offset,
        size: region.length,
    }
}

fn extension(path: &Path) -> Option<String> {
    path.extension()?
        .to_str()
        .map(|value| value.to_ascii_lowercase())
}

fn limitations() -> Vec<&'static str> {
    vec![
        "VMware metadata parsing follows the supported VMSS/VMSN tag layout; compressed or unknown tag payloads are described by size and offset but not decoded.",
        "A `.vmem` input requires a sibling `.vmss` or `.vmsn` file. Direct `.vmss`/`.vmsn` inputs are checked as both metadata and the memory backing file, so snapshots with external memory backing may report incomplete runs.",
        "VMware CPU state and screenshot contents are not semantically decoded; image comparison remains pending.",
    ]
}

fn empty_result() -> VmwareInfoResult {
    VmwareInfoResult {
        extractor: "vmwareinfo",
        status: "not_found",
        metadata_path: None,
        magic: None,
        version: None,
        group_count: 0,
        groups: Vec::new(),
        memory_runs: Vec::new(),
        diagnostics: Vec::new(),
        completed_checks: Vec::new(),
        limitations: limitations(),
    }
}

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(
        bytes
            .get(offset..offset.checked_add(2).context("u16 offset overflow")?)
            .context("truncated u16")?
            .try_into()?,
    ))
}
fn read_u32(bytes: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        bytes
            .get(offset..offset.checked_add(4).context("u32 offset overflow")?)
            .context("truncated u32")?
            .try_into()?,
    ))
}
fn read_u64(bytes: &[u8], offset: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(
        bytes
            .get(offset..offset.checked_add(8).context("u64 offset overflow")?)
            .context("truncated u64")?
            .try_into()?,
    ))
}
fn read_uint(bytes: &[u8], offset: usize, width: usize) -> Result<u64> {
    match width {
        4 => Ok(u64::from(read_u32(bytes, offset)?)),
        8 => read_u64(bytes, offset),
        _ => bail!("unsupported VMware integer width {width}"),
    }
}
