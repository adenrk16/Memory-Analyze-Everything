use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::image::MemoryImage;
use crate::macos_processes::{
    load_isf, read_virtual_bytes, read_virtual_u32, read_virtual_u64, scan_macos_processes,
};

const MAX_SEGMENTS: usize = 1_000_000;
const MAX_PAGES: usize = 100_000;
const PAGE_SIZE: usize = 4096;
const C_SEG_BUFSIZE: u64 = 256 * 1024;
const C_SEG_ALLOCSIZE: u64 = C_SEG_BUFSIZE + PAGE_SIZE as u64;
const SLOT_ARRAYS: usize = 6;
const SLOT_ARRAY_SIZE: usize = 64;
const MAX_OUTPUT_BYTES: u64 = 1024 * 1024 * 1024;
const KERNEL_BASE: u64 = 0xffff_ff80_0000_0000;
const BANNER: &str = "Darwin Kernel Version 13.3.0";

const HASH_LOOKUP: [u8; 256] = [
    0, 13, 2, 14, 4, 3, 7, 5, 1, 9, 12, 6, 11, 10, 8, 15, 2, 3, 7, 5, 1, 15, 4, 9, 6, 12, 11, 8,
    13, 14, 10, 3, 2, 12, 4, 13, 15, 7, 14, 8, 5, 6, 9, 10, 11, 1, 2, 10, 15, 8, 5, 11, 1, 9, 13,
    6, 4, 14, 12, 3, 7, 4, 2, 10, 9, 7, 8, 3, 1, 11, 13, 5, 6, 12, 15, 14, 10, 12, 2, 8, 7, 9, 1,
    11, 5, 14, 15, 6, 13, 4, 3, 3, 1, 12, 5, 2, 13, 4, 15, 6, 9, 11, 7, 14, 10, 8, 9, 5, 6, 15, 10,
    11, 13, 4, 8, 1, 12, 2, 7, 14, 3, 7, 8, 10, 13, 9, 4, 5, 12, 2, 1, 15, 6, 14, 11, 3, 2, 9, 6,
    7, 4, 15, 5, 14, 8, 10, 12, 3, 1, 11, 13, 11, 10, 3, 14, 2, 9, 6, 15, 7, 12, 1, 8, 5, 4, 13,
    15, 3, 6, 9, 2, 1, 4, 14, 12, 11, 10, 13, 8, 5, 7, 8, 3, 9, 7, 6, 14, 10, 4, 13, 11, 1, 5, 15,
    2, 12, 12, 13, 3, 5, 8, 11, 9, 7, 1, 10, 6, 2, 14, 15, 4, 9, 8, 2, 10, 1, 13, 6, 11, 5, 3, 7,
    12, 14, 4, 15, 1, 13, 15, 12, 5, 4, 14, 11, 6, 2, 10, 3, 8, 7, 9, 6, 8, 3, 1, 5, 4, 15, 9, 7,
    2, 13, 10, 12, 11, 14,
];

#[derive(Clone, Debug, Serialize)]
pub struct MacosCompressedPage {
    pub segment_index: usize,
    pub slot_array: usize,
    pub slot_index: usize,
    pub compressed: bool,
    pub compressed_size: usize,
    pub output_path: PathBuf,
    pub sha256: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosCompressedSwapResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub symbol_source: Option<String>,
    pub compressor_bytes_used: Option<u64>,
    pub available_uncompressed_pages: Option<u64>,
    pub available_pages: Option<u64>,
    pub segments_available: Option<u64>,
    pub segments_busy: Option<u64>,
    pub segment_count: Option<u64>,
    pub segment_compressed_bytes: Option<u64>,
    pub segments_scanned: usize,
    pub slots_scanned: usize,
    pub pages_written: usize,
    pub bytes_written: u64,
    pub pages: Vec<MacosCompressedPage>,
    pub result_limit: usize,
    pub max_output_bytes: u64,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Recover resident WKdm compressed and uncompressed pages from XNU compressor segments.
pub fn dump_macos_compressed_swap(
    image: &MemoryImage,
    output_dir: &Path,
    max_pages: usize,
    max_output_bytes: u64,
    symbols_path: Option<&Path>,
) -> Result<MacosCompressedSwapResult> {
    anyhow::ensure!(
        output_dir.is_dir(),
        "output directory does not exist: {}",
        output_dir.display()
    );
    let max_pages = max_pages.clamp(1, MAX_PAGES);
    let max_output_bytes = max_output_bytes.clamp(PAGE_SIZE as u64, MAX_OUTPUT_BYTES);
    let process_scan = scan_macos_processes(image, 100_000, symbols_path)?;
    let (Some(source), Some(root), Some(slide)) = (
        process_scan.symbol_source.as_deref(),
        process_scan.kernel_page_table_root,
        process_scan.kaslr_slide,
    ) else {
        return Ok(blocked(
            &process_scan,
            max_pages,
            max_output_bytes,
            "Exact-banner symbols and captured x86_64 kernel page tables are required.",
        ));
    };
    if !process_scan
        .kernel_banner
        .as_deref()
        .is_some_and(|banner| banner.contains(BANNER))
    {
        return Ok(blocked(
            &process_scan,
            max_pages,
            max_output_bytes,
            "The compressor and c_segment layouts currently support Darwin 13.3.0 (Mavericks 10.9.3) x64.",
        ));
    }
    let isf = load_isf(Path::new(source))?;
    let stats = read_stats(image, root, slide, &isf)?;
    let count = usize::try_from(stats.segment_count.unwrap_or(0)).unwrap_or(usize::MAX);
    let segments_limit = count.min(MAX_SEGMENTS);
    let mut diagnostics = Vec::new();
    let mut pages = Vec::new();
    let mut slots_scanned = 0usize;
    let mut segments_scanned = 0usize;
    let mut bytes_written = 0u64;
    let mut truncated = process_scan.truncated || count > MAX_SEGMENTS;
    let segments_ptr = global_pointer(image, root, slide, &isf, "c_segments")?;
    if count > 0 && !kernel_ptr(segments_ptr) {
        return Ok(incomplete(
            &process_scan,
            max_pages,
            max_output_bytes,
            stats,
            0,
            0,
            "c_segments pointer is invalid".into(),
        ));
    }
    let seg_type = user_type(&isf, "c_segment")?;
    let slot_type = user_type(&isf, "c_slot")?;
    let slot_size_pos = bitfield(slot_type, "c_size")?;
    let slot_offset_pos = bitfield(slot_type, "c_offset")?;
    let mut stop = false;
    for segment_index in 0..segments_limit {
        segments_scanned += 1;
        if pages.len() >= max_pages || bytes_written + PAGE_SIZE as u64 > max_output_bytes {
            truncated = true;
            break;
        }
        let seg_ref_addr = segments_ptr
            .checked_add((segment_index * 8) as u64)
            .context("c_segments array address overflow")?;
        let segment = match read_virtual_u64(image, root, seg_ref_addr) {
            Ok(ptr) if kernel_ptr(ptr) && ptr % 8 == 0 => ptr,
            Ok(_) => {
                diagnostics.push(format!(
                    "c_segments[{segment_index}] contains invalid c_segment pointer"
                ));
                continue;
            }
            Err(error) => {
                diagnostics.push(format!("c_segments[{segment_index}] unreadable: {error:#}"));
                continue;
            }
        };
        let segment_bytes =
            match read_virtual_bytes(image, root, segment, struct_size(seg_type, "c_segment")?) {
                Ok(bytes) => bytes,
                Err(error) => {
                    diagnostics.push(format!("c_segment 0x{segment:x} unreadable: {error:#}"));
                    continue;
                }
            };
        let on_disk = bit_value(&segment_bytes, seg_type, "c_ondisk")? != 0;
        let bytes_used = read_i32(&segment_bytes, field(seg_type, "c_bytes_used")?)?;
        let next_slot = read_u16(&segment_bytes, field(seg_type, "c_nextslot")?)? as usize;
        if on_disk {
            diagnostics.push(format!(
                "segment {segment_index} is swapped to disk; slots skipped"
            ));
            continue;
        }
        if bytes_used <= 0
            || bytes_used as u64 > C_SEG_ALLOCSIZE
            || next_slot > SLOT_ARRAYS * SLOT_ARRAY_SIZE
        {
            diagnostics.push(format!("segment {segment_index} has invalid bytes_used={bytes_used} or nextslot={next_slot}"));
            continue;
        }
        let store_type = type_name(seg_type, "c_store")?;
        let store_type = user_type(&isf, store_type)?;
        let buffer_offset = field(store_type, "c_buffer")?;
        let buffer = read_u64(&segment_bytes, field(seg_type, "c_store")? + buffer_offset)?;
        if !kernel_ptr(buffer) || buffer % 4 != 0 {
            diagnostics.push(format!(
                "segment {segment_index} has invalid c_buffer pointer 0x{buffer:x}"
            ));
            continue;
        }
        let slots_base = field(seg_type, "c_slots")?;
        for flat_slot in 0..next_slot {
            if pages.len() >= max_pages || bytes_written + PAGE_SIZE as u64 > max_output_bytes {
                truncated = true;
                stop = true;
                break;
            }
            let array_index = flat_slot / SLOT_ARRAY_SIZE;
            let slot_index = flat_slot % SLOT_ARRAY_SIZE;
            let slot_array = read_u64(&segment_bytes, slots_base + array_index * 8)?;
            if !kernel_ptr(slot_array) || slot_array % 8 != 0 {
                diagnostics.push(format!(
                    "segment {segment_index} slot array {array_index} is invalid"
                ));
                continue;
            }
            let slot_address = slot_array
                .checked_add((slot_index * 8) as u64)
                .context("c_slot address overflow")?;
            let raw_slot = match read_virtual_u64(image, root, slot_address) {
                Ok(value) => value,
                Err(error) => {
                    diagnostics.push(format!(
                        "segment {segment_index} slot {flat_slot} unreadable: {error:#}"
                    ));
                    continue;
                }
            };
            slots_scanned += 1;
            let c_size = extract_bitfield(raw_slot, slot_size_pos.0, slot_size_pos.1) as usize;
            if c_size == 0 {
                continue;
            }
            let compressed = c_size != 4095;
            let data_size = if compressed { c_size } else { PAGE_SIZE };
            if data_size == 0 || data_size > PAGE_SIZE || (compressed && data_size % 4 != 0) {
                diagnostics.push(format!(
                    "segment {segment_index} slot {flat_slot} has invalid size {c_size}"
                ));
                continue;
            }
            let offset_words =
                extract_bitfield(raw_slot, slot_offset_pos.0, slot_offset_pos.1) as u64;
            let offset = offset_words
                .checked_mul(4)
                .context("compressed slot byte offset overflow")?;
            if offset
                .checked_add(data_size as u64)
                .is_none_or(|end| end > C_SEG_BUFSIZE || end > bytes_used as u64)
            {
                diagnostics.push(format!("segment {segment_index} slot {flat_slot} points outside c_buffer (offset=0x{offset:x}, size={data_size})"));
                continue;
            }
            let address = buffer
                .checked_add(offset)
                .context("slot data virtual address overflow")?;
            let packed = match read_virtual_bytes(image, root, address, data_size) {
                Ok(data) => data,
                Err(error) => {
                    diagnostics.push(format!(
                        "segment {segment_index} slot {flat_slot} data unreadable: {error:#}"
                    ));
                    continue;
                }
            };
            let page_data = if compressed {
                match wkdm_decompress(&packed) {
                    Ok(page) => page,
                    Err(error) => {
                        diagnostics.push(format!(
                            "segment {segment_index} slot {flat_slot} WKdm failed: {error:#}"
                        ));
                        continue;
                    }
                }
            } else {
                packed
            };
            let filename = format!(
                "segment-{segment_index}-slot-{array_index}-{slot_index}-{}.page",
                if compressed { "wkdm" } else { "raw" }
            );
            let destination = output_dir.join(filename);
            let mut file = match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&destination)
            {
                Ok(file) => file,
                Err(error) => {
                    diagnostics.push(format!("cannot create {}: {error}", destination.display()));
                    continue;
                }
            };
            if let Err(error) = file.write_all(&page_data).and_then(|_| file.flush()) {
                drop(file);
                let _ = fs::remove_file(&destination);
                diagnostics.push(format!("cannot write {}: {error}", destination.display()));
                continue;
            }
            let digest = Sha256::digest(&page_data);
            pages.push(MacosCompressedPage {
                segment_index,
                slot_array: array_index,
                slot_index,
                compressed,
                compressed_size: data_size,
                output_path: destination,
                sha256: format!("{:x}", digest),
            });
            bytes_written += PAGE_SIZE as u64;
        }
        if stop {
            break;
        }
    }
    let incomplete = truncated || !diagnostics.is_empty() || process_scan.status != "complete";
    Ok(MacosCompressedSwapResult {
        extractor: "macos_compressed_swap",
        status: if incomplete {
            "partial"
        } else if pages.is_empty() {
            "not_found"
        } else {
            "complete"
        },
        kernel_banner: process_scan.kernel_banner,
        symbol_source: Some(source.to_owned()),
        compressor_bytes_used: stats.compressor_bytes_used,
        available_uncompressed_pages: stats.available_uncompressed_pages,
        available_pages: stats.available_pages,
        segments_available: stats.segments_available,
        segments_busy: stats.segments_busy,
        segment_count: stats.segment_count,
        segment_compressed_bytes: stats.segment_compressed_bytes,
        segments_scanned,
        slots_scanned,
        pages_written: pages.len(),
        bytes_written,
        pages,
        result_limit: max_pages,
        max_output_bytes,
        truncated,
        diagnostics,
        limitations: vec![
            "Supports the Mavericks 10.9.3 x64 compressor layout and Apple-compatible WKdm 4 KiB pages. Segments marked on-disk are not read from swap files.",
            "Only resident segment slots are recovered. Codec variants other than WKdm are not decoded; the initial local corpus profile is Mavericks 10.9.3 x64 and image comparison remains pending.",
        ],
    })
}

#[derive(Default)]
struct CompressorStats {
    compressor_bytes_used: Option<u64>,
    available_uncompressed_pages: Option<u64>,
    available_pages: Option<u64>,
    segments_available: Option<u64>,
    segments_busy: Option<u64>,
    segment_count: Option<u64>,
    segment_compressed_bytes: Option<u64>,
}
fn read_stats(image: &MemoryImage, root: u64, slide: u64, isf: &Value) -> Result<CompressorStats> {
    let read = |name: &str| -> Result<u64> {
        let address = symbol_address(isf, name, slide)?;
        Ok(read_virtual_u64(image, root, address)?)
    };
    let read32 = |name: &str| -> Result<u64> {
        let address = symbol_address(isf, name, slide)?;
        Ok(read_virtual_u32(image, root, address)? as u64)
    };
    let compressor_bytes_used = read("compressor_bytes_used")?;
    let active = read32("vm_page_active_count")?;
    let inactive = read32("vm_page_inactive_count")?;
    let free = read32("vm_page_free_count")?;
    let speculative = read32("vm_page_speculative_count")?;
    let uncompressed = active + inactive + free + speculative;
    let object = symbol_address(isf, "compressor_object_store", slide)?;
    let object_type = user_type(isf, "vm_object")?;
    let resident = read_virtual_u32(
        image,
        root,
        object + field(object_type, "resident_page_count")? as u64,
    )? as u64;
    Ok(CompressorStats {
        compressor_bytes_used: Some(compressor_bytes_used),
        available_uncompressed_pages: Some(uncompressed),
        available_pages: Some(uncompressed + resident),
        segments_available: Some(read32("c_segments_available")?),
        segments_busy: Some(read32("c_segments_busy")?),
        segment_count: Some(read32("c_segment_count")?),
        segment_compressed_bytes: Some(read("c_segment_compressed_bytes")?),
    })
}
fn global_pointer(
    image: &MemoryImage,
    root: u64,
    slide: u64,
    isf: &Value,
    name: &str,
) -> Result<u64> {
    let address = symbol_address(isf, name, slide)?;
    read_virtual_u64(image, root, address)
        .with_context(|| format!("cannot read {name} global pointer"))
}
fn symbol_address(isf: &Value, name: &str, slide: u64) -> Result<u64> {
    isf.pointer(&format!("/symbols/{name}/address"))
        .and_then(Value::as_u64)
        .context("ISF symbol address is absent")?
        .checked_add(slide)
        .context("slid symbol address overflows")
}
fn user_type<'a>(isf: &'a Value, name: &str) -> Result<&'a Value> {
    isf.pointer(&format!("/user_types/{name}"))
        .with_context(|| format!("ISF does not describe {name}"))
}
fn struct_size(info: &Value, name: &str) -> Result<usize> {
    info.get("size")
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .filter(|v| *v > 0 && *v <= 4096)
        .with_context(|| format!("invalid {name} structure size"))
}
fn field(info: &Value, name: &str) -> Result<usize> {
    info.pointer(&format!("/fields/{name}/offset"))
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .with_context(|| format!("ISF does not describe {name}"))
}
fn type_name<'a>(info: &'a Value, name: &str) -> Result<&'a str> {
    info.pointer(&format!("/fields/{name}/type/name"))
        .and_then(Value::as_str)
        .with_context(|| format!("ISF does not name {name} type"))
}
fn bitfield(info: &Value, name: &str) -> Result<(u8, u8)> {
    let field = info
        .pointer(&format!("/fields/{name}/type"))
        .context("ISF bitfield is absent")?;
    let pos = field
        .get("bit_position")
        .and_then(Value::as_u64)
        .and_then(|v| u8::try_from(v).ok())
        .context("ISF bit position invalid")?;
    let len = field
        .get("bit_length")
        .and_then(Value::as_u64)
        .and_then(|v| u8::try_from(v).ok())
        .context("ISF bit length invalid")?;
    anyhow::ensure!(len > 0 && pos + len <= 64, "invalid ISF bitfield width");
    Ok((pos, len))
}
fn bit_value(bytes: &[u8], info: &Value, name: &str) -> Result<u64> {
    let pos = info
        .pointer(&format!("/fields/{name}/type/bit_position"))
        .and_then(Value::as_u64)
        .context("ISF bit position unavailable")? as u32;
    let len = info
        .pointer(&format!("/fields/{name}/type/bit_length"))
        .and_then(Value::as_u64)
        .context("ISF bit length unavailable")? as u32;
    anyhow::ensure!(
        len > 0 && pos + len <= 32,
        "ISF bitfield does not fit its 32-bit container"
    );
    let raw = read_u32(bytes, field(info, name)?)?;
    Ok(((raw >> pos) & ((1u32 << len) - 1)) as u64)
}
fn extract_bitfield(raw: u64, position: u8, length: u8) -> u64 {
    (raw >> position) & ((1u64 << length) - 1)
}
fn read_u16(bytes: &[u8], offset: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(
        bytes
            .get(offset..offset + 2)
            .context("truncated u16")?
            .try_into()?,
    ))
}
fn read_i32(bytes: &[u8], offset: usize) -> Result<i32> {
    Ok(i32::from_le_bytes(
        bytes
            .get(offset..offset + 4)
            .context("truncated i32")?
            .try_into()?,
    ))
}
fn read_u32(bytes: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        bytes
            .get(offset..offset + 4)
            .context("truncated u32")?
            .try_into()?,
    ))
}
fn read_u64(bytes: &[u8], offset: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(
        bytes
            .get(offset..offset + 8)
            .context("truncated u64")?
            .try_into()?,
    ))
}
fn kernel_ptr(value: u64) -> bool {
    value >= KERNEL_BASE
}
fn blocked(
    scan: &crate::macos_processes::MacosProcessResult,
    limit: usize,
    max_bytes: u64,
    diagnostic: &str,
) -> MacosCompressedSwapResult {
    MacosCompressedSwapResult {
        extractor: "macos_compressed_swap",
        status: "blocked",
        kernel_banner: scan.kernel_banner.clone(),
        symbol_source: scan.symbol_source.clone(),
        compressor_bytes_used: None,
        available_uncompressed_pages: None,
        available_pages: None,
        segments_available: None,
        segments_busy: None,
        segment_count: None,
        segment_compressed_bytes: None,
        segments_scanned: 0,
        slots_scanned: 0,
        pages_written: 0,
        bytes_written: 0,
        pages: Vec::new(),
        result_limit: limit,
        max_output_bytes: max_bytes,
        truncated: false,
        diagnostics: vec![diagnostic.into()],
        limitations: vec![
            "Only the Mavericks 10.9.3 x64 compressor layout is currently supported.",
        ],
    }
}
fn incomplete(
    scan: &crate::macos_processes::MacosProcessResult,
    limit: usize,
    max_bytes: u64,
    stats: CompressorStats,
    segments: usize,
    slots: usize,
    diagnostic: String,
) -> MacosCompressedSwapResult {
    let mut r = blocked(
        scan,
        limit,
        max_bytes,
        "Compressed store could not be traversed safely.",
    );
    r.status = "partial";
    r.compressor_bytes_used = stats.compressor_bytes_used;
    r.available_uncompressed_pages = stats.available_uncompressed_pages;
    r.available_pages = stats.available_pages;
    r.segments_available = stats.segments_available;
    r.segments_busy = stats.segments_busy;
    r.segment_count = stats.segment_count;
    r.segment_compressed_bytes = stats.segment_compressed_bytes;
    r.segments_scanned = segments;
    r.slots_scanned = slots;
    r.diagnostics = vec![diagnostic];
    r
}

fn wkdm_decompress(input: &[u8]) -> Result<Vec<u8>> {
    if input.len() < 67 * 4 || input.len() % 4 != 0 {
        anyhow::bail!("WKdm source size is too small or unaligned")
    };
    let words: Vec<u32> = input
        .chunks_exact(4)
        .map(|chunk| u32::from_le_bytes(chunk.try_into().unwrap()))
        .collect();
    let qpos_start = words[0] as usize;
    let low_start = words[1] as usize;
    let end = words[2] as usize;
    anyhow::ensure!(
        67 <= qpos_start && qpos_start <= low_start && low_start <= end && end <= words.len(),
        "WKdm header boundaries are invalid"
    );
    let mut tags = vec![0u8; 1024];
    for (index, tag) in tags.iter_mut().enumerate() {
        let word = words[3 + index / 16];
        *tag = ((word >> ((index % 16) * 2)) & 3) as u8;
    }
    let mut dictionary = [1u32; 16];
    dictionary[15] = 0;
    let mut next_qpos = 0usize;
    let mut next_low = 0usize;
    let mut next_full = 67usize;
    let mut output = vec![0u32; 1024];
    for (index, tag) in tags.into_iter().enumerate() {
        output[index] = match tag {
            0 => 0,
            1 => {
                let loc = read_4bit(&words, qpos_start, low_start, next_qpos)? as usize;
                next_qpos += 1;
                anyhow::ensure!(loc < 16, "WKdm dictionary index out of range");
                let low = read_10bit(&words, low_start, end, next_low)?;
                next_low += 1;
                let value = (dictionary[loc] & !0x3ff) | low;
                dictionary[loc] = value;
                value
            }
            2 => {
                let value = *words
                    .get(next_full)
                    .context("WKdm full-word stream is truncated")?;
                next_full += 1;
                let loc = HASH_LOOKUP[((value >> 10) & 0xff) as usize] as usize;
                dictionary[loc] = value;
                value
            }
            3 => {
                let loc = read_4bit(&words, qpos_start, low_start, next_qpos)? as usize;
                next_qpos += 1;
                anyhow::ensure!(loc < 16, "WKdm dictionary index out of range");
                dictionary[loc]
            }
            _ => unreachable!(),
        };
    }
    let mut result = Vec::with_capacity(PAGE_SIZE);
    for word in output {
        result.extend_from_slice(&word.to_le_bytes());
    }
    Ok(result)
}
fn read_4bit(words: &[u32], start: usize, end: usize, index: usize) -> Result<u32> {
    let word_index = start
        .checked_add(index / 8)
        .context("WKdm queue index overflow")?;
    anyhow::ensure!(word_index < end, "WKdm queue-position stream is truncated");
    Ok((words[word_index] >> ((index % 8) * 4)) & 0xf)
}
fn read_10bit(words: &[u32], start: usize, end: usize, index: usize) -> Result<u32> {
    let word_index = start
        .checked_add(index / 3)
        .context("WKdm low-bit index overflow")?;
    anyhow::ensure!(word_index < end, "WKdm low-bit stream is truncated");
    Ok((words[word_index] >> ((index % 3) * 10)) & 0x3ff)
}
