use anyhow::{Context, Result, bail};
use serde::Serialize;

use crate::image::MemoryImage;

const MH_MAGIC: u32 = 0xfeed_face;
const MH_MAGIC_64: u32 = 0xfeed_facf;
const LC_SEGMENT: u32 = 0x1;
const LC_SEGMENT_64: u32 = 0x19;
const MAX_LOAD_COMMANDS: u32 = 100_000;
const MAX_LOAD_COMMAND_BYTES: u32 = 64 * 1024 * 1024;

#[derive(Clone, Debug, Serialize)]
pub struct MachOSegment {
    pub name: String,
    pub file_offset: u64,
    pub file_size: u64,
    pub memory_address: u64,
    pub memory_size: u64,
    pub max_protection: i32,
    pub initial_protection: i32,
    pub sections: u32,
    pub flags: u32,
    pub file_range_in_bounds: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct MachOInfoResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub path: String,
    pub magic: u32,
    pub architecture_bits: u8,
    pub cpu_type: i32,
    pub cpu_subtype: i32,
    pub file_type: u32,
    pub load_command_count: u32,
    pub load_command_bytes: u32,
    pub flags: u32,
    pub segment_count: usize,
    pub segments: Vec<MachOSegment>,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Read the little-endian Mach-O memory-dump header and its segment commands.
pub fn scan_macho_info(image: &MemoryImage) -> Result<MachOInfoResult> {
    let bytes = image.bytes();
    if bytes.len() < 4 {
        bail!("image is too short to contain a Mach-O magic value");
    }
    let bits = match &bytes[..4] {
        [0xce, 0xfa, 0xed, 0xfe] => 32,
        [0xcf, 0xfa, 0xed, 0xfe] => 64,
        _ => bail!("image does not begin with a supported little-endian Mach-O magic value"),
    };
    let header_size = if bits == 64 { 32usize } else { 28usize };
    if bytes.len() < header_size {
        bail!("truncated {bits}-bit Mach-O header");
    }
    let magic = read_u32(bytes, 0)?;
    debug_assert_eq!(magic, if bits == 64 { MH_MAGIC_64 } else { MH_MAGIC });
    let cpu_type = read_i32(bytes, 4)?;
    let cpu_subtype = read_i32(bytes, 8)?;
    let file_type = read_u32(bytes, 12)?;
    let load_command_count = read_u32(bytes, 16)?;
    let load_command_bytes = read_u32(bytes, 20)?;
    let flags = read_u32(bytes, 24)?;
    if load_command_count > MAX_LOAD_COMMANDS {
        bail!("Mach-O declares too many load commands ({load_command_count})");
    }
    if load_command_bytes > MAX_LOAD_COMMAND_BYTES {
        bail!(
            "Mach-O load-command table exceeds the {} byte limit",
            MAX_LOAD_COMMAND_BYTES
        );
    }
    let commands_start = header_size;
    let commands_end = commands_start
        .checked_add(load_command_bytes as usize)
        .context("Mach-O load-command table range overflows")?;
    if commands_end > bytes.len() {
        bail!("Mach-O load-command table extends beyond the image");
    }

    let mut segments = Vec::new();
    let mut command_offset = commands_start;
    for index in 0..load_command_count {
        if command_offset + 8 > commands_end {
            bail!("Mach-O load command {index} has a truncated header");
        }
        let command = read_u32(bytes, command_offset)?;
        let command_size = read_u32(bytes, command_offset + 4)? as usize;
        if command_size < 8 {
            bail!("Mach-O load command {index} has an invalid size {command_size}");
        }
        let command_end = command_offset
            .checked_add(command_size)
            .context("Mach-O load-command range overflows")?;
        if command_end > commands_end {
            bail!("Mach-O load command {index} extends beyond sizeofcmds");
        }
        match (bits, command) {
            (32, LC_SEGMENT) => {
                if command_size < 56 {
                    bail!("32-bit LC_SEGMENT command {index} is shorter than 56 bytes");
                }
                segments.push(parse_segment(bytes, command_offset, false, image.len())?);
            }
            (64, LC_SEGMENT_64) => {
                if command_size < 72 {
                    bail!("64-bit LC_SEGMENT_64 command {index} is shorter than 72 bytes");
                }
                segments.push(parse_segment(bytes, command_offset, true, image.len())?);
            }
            _ => {}
        }
        command_offset = command_end;
    }

    let diagnostics = if command_offset != commands_end {
        vec![format!(
            "{} unparsed bytes remain in the declared load-command table",
            commands_end - command_offset
        )]
    } else {
        Vec::new()
    };
    let mut diagnostics = diagnostics;
    for segment in &segments {
        if !segment.file_range_in_bounds {
            diagnostics.push(format!(
                "segment {} file range 0x{:x}+0x{:x} extends beyond the image",
                segment.name, segment.file_offset, segment.file_size
            ));
        }
    }
    Ok(MachOInfoResult {
        extractor: "machoinfo",
        status: if diagnostics.is_empty()
            && segments.iter().all(|segment| segment.file_range_in_bounds)
        {
            "complete"
        } else {
            "incomplete"
        },
        path: image.path().display().to_string(),
        magic,
        architecture_bits: bits,
        cpu_type,
        cpu_subtype,
        file_type,
        load_command_count,
        load_command_bytes,
        flags,
        segment_count: segments.len(),
        segments,
        diagnostics,
        limitations: vec![
            "Supports the little-endian 32-bit and 64-bit Mach-O headers used by Volatility 2 Mach-O memory dumps; big-endian and fat/universal binaries are not parsed.",
            "Only LC_SEGMENT and LC_SEGMENT_64 commands are returned. Other load commands are counted and skipped.",
            "This reports Mach-O layout metadata; it does not create a virtual memory layer or validate an image against a kernel profile.",
            "Volatility 2 image comparison remains pending.",
        ],
    })
}

fn parse_segment(
    bytes: &[u8],
    offset: usize,
    is_64_bit: bool,
    image_len: u64,
) -> Result<MachOSegment> {
    let name_bytes = bytes
        .get(offset + 8..offset + 24)
        .context("truncated Mach-O segment name")?;
    let name_length = name_bytes.iter().position(|byte| *byte == 0).unwrap_or(16);
    let name = String::from_utf8_lossy(&name_bytes[..name_length]).into_owned();
    let (
        memory_address,
        memory_size,
        file_offset,
        file_size,
        max_protection,
        initial_protection,
        sections,
        flags,
    ) = if is_64_bit {
        (
            read_u64(bytes, offset + 24)?,
            read_u64(bytes, offset + 32)?,
            read_u64(bytes, offset + 40)?,
            read_u64(bytes, offset + 48)?,
            read_i32(bytes, offset + 56)?,
            read_i32(bytes, offset + 60)?,
            read_u32(bytes, offset + 64)?,
            read_u32(bytes, offset + 68)?,
        )
    } else {
        (
            u64::from(read_u32(bytes, offset + 24)?),
            u64::from(read_u32(bytes, offset + 28)?),
            u64::from(read_u32(bytes, offset + 32)?),
            u64::from(read_u32(bytes, offset + 36)?),
            read_i32(bytes, offset + 40)?,
            read_i32(bytes, offset + 44)?,
            read_u32(bytes, offset + 48)?,
            read_u32(bytes, offset + 52)?,
        )
    };
    let file_range_in_bounds = file_offset
        .checked_add(file_size)
        .is_some_and(|end| end <= image_len);
    Ok(MachOSegment {
        name,
        file_offset,
        file_size,
        memory_address,
        memory_size,
        max_protection,
        initial_protection,
        sections,
        flags,
        file_range_in_bounds,
    })
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32> {
    let raw = bytes
        .get(offset..offset + 4)
        .context("truncated Mach-O integer field")?;
    Ok(u32::from_le_bytes(raw.try_into().unwrap()))
}

fn read_i32(bytes: &[u8], offset: usize) -> Result<i32> {
    Ok(read_u32(bytes, offset)? as i32)
}

fn read_u64(bytes: &[u8], offset: usize) -> Result<u64> {
    let raw = bytes
        .get(offset..offset + 8)
        .context("truncated Mach-O integer field")?;
    Ok(u64::from_le_bytes(raw.try_into().unwrap()))
}
