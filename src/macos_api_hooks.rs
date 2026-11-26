use anyhow::{Context, Result};
use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_bash_hash::read_user_bytes;
use crate::macos_dyld_maps::{MacosDyldImage, MacosDyldMapsResult, scan_macos_dyld_maps};
use crate::macos_procdump::{process_user_root, user_root_offsets};
use crate::macos_processes::{MacosProcessResult, load_isf, scan_macos_processes};

const MAX_PROCESSES: usize = 10_000;
const MAX_IMAGES_PER_PROCESS: usize = 4096;
const MAX_LOAD_COMMANDS: usize = 100_000;
const MAX_LOAD_COMMAND_BYTES: usize = 16 * 1024 * 1024;
const MAX_BIND_BYTES: usize = 16 * 1024 * 1024;
const MAX_BIND_RECORDS: usize = 100_000;
const MAX_CSTRING: usize = 4096;

const LC_SEGMENT_64: u32 = 0x19;
const LC_LOAD_DYLIB: u32 = 0xc;
const LC_LOAD_WEAK_DYLIB: u32 = 0x8000_0018;
const LC_REEXPORT_DYLIB: u32 = 0x8000_001f;
const LC_LOAD_UPWARD_DYLIB: u32 = 0x8000_0023;
const LC_DYLD_INFO: u32 = 0x22;
const LC_DYLD_INFO_ONLY: u32 = 0x8000_0022;

#[derive(Clone, Debug, Serialize)]
pub struct MacosApiHook {
    pub pid: i32,
    pub process_name: String,
    pub image_path: String,
    pub symbol: String,
    pub dependency_path: Option<String>,
    pub import_slot: u64,
    pub target_address: Option<u64>,
    pub target_image: Option<String>,
    pub lazy_or_self_resolved: Option<bool>,
    pub pointer_hooked: Option<bool>,
    pub api_hooked: Option<bool>,
    pub hook_type: Option<String>,
    pub hook_address: Option<u64>,
    pub hook_image: Option<String>,
    pub status: &'static str,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosApiHooksResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub symbol_source: Option<String>,
    pub process_count: usize,
    pub images_scanned: usize,
    pub import_slots_scanned: usize,
    pub hooks_found: usize,
    pub entries: Vec<MacosApiHook>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Debug)]
struct Segment {
    name: String,
    vmaddr: u64,
    vmsize: u64,
    fileoff: u64,
    filesize: u64,
    initprot: i32,
}

#[derive(Clone, Debug)]
struct ParsedImage {
    path: String,
    base: u64,
    slide: u64,
    dependencies: Vec<String>,
    segments: Vec<Segment>,
    linkedit_bind: Option<(u32, u32)>,
    linkedit_lazy_bind: Option<(u32, u32)>,
}

#[derive(Clone, Debug)]
struct BindRecord {
    slot: u64,
    symbol: String,
    dylib_ordinal: i64,
}

#[derive(Clone, Debug)]
struct ImageRange {
    path: String,
    start: u64,
    end: u64,
    executable: bool,
}

pub fn scan_macos_api_hooks(
    image: &MemoryImage,
    pid_filter: Option<i32>,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosApiHooksResult> {
    let max_results = max_results.clamp(1, MAX_BIND_RECORDS);
    let process_scan = scan_macos_processes(image, MAX_PROCESSES, symbols_path)?;
    let Some(symbol_source) = process_scan.symbol_source.as_deref() else {
        return Ok(empty_result(
            &process_scan,
            max_results,
            "exact-banner macOS ISF is unavailable",
        ));
    };
    let Some(kernel_root) = process_scan.kernel_page_table_root else {
        return Ok(empty_result(
            &process_scan,
            max_results,
            "kernel page-table root is unavailable",
        ));
    };
    let dyld = scan_macos_dyld_maps(
        image,
        pid_filter,
        MAX_PROCESSES,
        Some(Path::new(symbol_source)),
    )?;
    extract_macos_api_hooks(image, &process_scan, &dyld, kernel_root, max_results)
}

fn extract_macos_api_hooks(
    image: &MemoryImage,
    process_scan: &MacosProcessResult,
    dyld: &MacosDyldMapsResult,
    kernel_root: u64,
    max_results: usize,
) -> Result<MacosApiHooksResult> {
    let max_results = max_results.clamp(1, MAX_BIND_RECORDS);
    let Some(source) = process_scan.symbol_source.as_deref() else {
        return Ok(empty_result(
            process_scan,
            max_results,
            "exact-banner macOS ISF is unavailable",
        ));
    };
    let isf = load_isf(Path::new(source))?;
    let root_offsets = user_root_offsets(&isf)?;
    let process_by_pid = process_scan
        .processes
        .iter()
        .map(|process| (process.pid, process))
        .collect::<HashMap<_, _>>();
    let mut entries = Vec::new();
    let mut diagnostics = Vec::new();
    if dyld.status != "complete" {
        diagnostics.push(format!("dyld image scan status is {}.", dyld.status));
    }
    let mut images_scanned = 0usize;
    let mut import_slots_scanned = 0usize;
    let mut truncated = dyld.truncated;
    for process in &dyld.processes {
        let Some(proc) = process_by_pid.get(&process.pid) else {
            diagnostics.push(format!(
                "PID {} from dyld image list is absent from the validated process list.",
                process.pid
            ));
            continue;
        };
        let user_root = match process_user_root(
            image,
            kernel_root,
            proc.kernel_virtual_address,
            root_offsets,
        ) {
            Ok(root) => root,
            Err(error) => {
                diagnostics.push(format!(
                    "PID {} user page-table root is unavailable: {error:#}",
                    process.pid
                ));
                continue;
            }
        };
        if process.images.len() > MAX_IMAGES_PER_PROCESS {
            diagnostics.push(format!(
                "PID {} image count exceeds the {} image bound.",
                process.pid, MAX_IMAGES_PER_PROCESS
            ));
            truncated = true;
        }
        let mut parsed = Vec::new();
        for dyld_image in process.images.iter().take(MAX_IMAGES_PER_PROCESS) {
            let Some(path) = dyld_image.image_file_path.clone() else {
                diagnostics.push(format!(
                    "PID {} has an image without a path at 0x{:x}.",
                    process.pid, dyld_image.image_load_address
                ));
                continue;
            };
            match parse_loaded_image(image, user_root, dyld_image, &path) {
                Ok(macho) => parsed.push(macho),
                Err(error) => diagnostics.push(format!(
                    "PID {} image {} at 0x{:x} could not be parsed: {error:#}",
                    process.pid, path, dyld_image.image_load_address
                )),
            }
        }
        images_scanned = images_scanned.saturating_add(parsed.len());
        let ranges = parsed
            .iter()
            .flat_map(|macho| {
                macho.segments.iter().filter_map(|segment| {
                    segment.vmaddr.checked_add(macho.slide).and_then(|start| {
                        start.checked_add(segment.vmsize).map(|end| ImageRange {
                            path: macho.path.clone(),
                            start,
                            end,
                            executable: segment.initprot & 4 != 0,
                        })
                    })
                })
            })
            .collect::<Vec<_>>();
        let mut seen_slots = HashSet::new();
        for macho in &parsed {
            for (stream_offset, stream_size, is_lazy) in [
                (
                    macho.linkedit_bind.unwrap_or((0, 0)).0,
                    macho.linkedit_bind.unwrap_or((0, 0)).1,
                    false,
                ),
                (
                    macho.linkedit_lazy_bind.unwrap_or((0, 0)).0,
                    macho.linkedit_lazy_bind.unwrap_or((0, 0)).1,
                    true,
                ),
            ] {
                if stream_size == 0 {
                    continue;
                }
                let Ok(records) =
                    parse_bind_stream(image, user_root, macho, stream_offset, stream_size, is_lazy)
                else {
                    diagnostics.push(format!(
                        "PID {} image {} has an invalid or unreadable {} binding stream.",
                        process.pid,
                        macho.path,
                        if is_lazy { "lazy" } else { "regular" }
                    ));
                    continue;
                };
                for bind in records {
                    if !seen_slots.insert(bind.slot) {
                        continue;
                    }
                    if import_slots_scanned >= MAX_BIND_RECORDS || entries.len() >= max_results {
                        truncated = true;
                        break;
                    }
                    import_slots_scanned = import_slots_scanned.saturating_add(1);
                    let dependency_path = dependency_for_ordinal(macho, bind.dylib_ordinal);
                    let target = read_user_u64(image, user_root, bind.slot);
                    let target_range = target.and_then(|address| {
                        ranges
                            .iter()
                            .find(|range| address >= range.start && address < range.end)
                    });
                    let target_image = target_range.map(|range| range.path.clone());
                    let lazy_or_self_resolved =
                        target.map(|address| address >= macho.base && address < macho_end(macho));
                    let mut diagnostic = None;
                    let pointer_hooked = if lazy_or_self_resolved == Some(true) {
                        Some(false)
                    } else {
                        match (target, target_range, dependency_path.as_deref()) {
                            (Some(_), Some(range), Some(dependency)) => {
                                Some(!same_image_path(&range.path, dependency))
                            }
                            (Some(_), Some(range), None) => {
                                Some(!same_image_path(&range.path, &macho.path))
                            }
                            (Some(_), None, _) => {
                                diagnostic = Some(
                                    "resolved import target is outside known dyld image ranges"
                                        .into(),
                                );
                                Some(true)
                            }
                            _ => None,
                        }
                    };
                    let mut api_hooked = None;
                    let mut hook_type = None;
                    let mut hook_address = None;
                    let mut hook_image = None;
                    if let Some(target_address) = target {
                        if target_range.is_some_and(|range| !range.executable) {
                            diagnostic = Some(
                                "resolved import target is in a non-executable image segment"
                                    .into(),
                            );
                        } else {
                            match read_user_bytes(image, user_root, target_address, 24) {
                                Some(bytes) => {
                                    if let Some((kind, destination)) =
                                        detect_redirect(&bytes, target_address)
                                    {
                                        let destination_image = ranges.iter().find(|range| {
                                            destination >= range.start && destination < range.end
                                        });
                                        let is_same_image = target_range
                                            .zip(destination_image)
                                            .is_some_and(|(left, right)| left.path == right.path);
                                        if !is_same_image {
                                            api_hooked = Some(true);
                                            hook_type = Some(kind);
                                            hook_address = Some(destination);
                                            hook_image =
                                                destination_image.map(|range| range.path.clone());
                                        } else {
                                            api_hooked = Some(false);
                                        }
                                    } else {
                                        api_hooked = Some(false);
                                    }
                                }
                                None => {
                                    diagnostic =
                                        Some("resolved import target prologue is unreadable".into())
                                }
                            }
                        }
                    } else {
                        diagnostic = Some("import pointer slot is unreadable".into());
                    }
                    let pointer_flag = pointer_hooked.unwrap_or(false);
                    let api_flag = api_hooked.unwrap_or(false);
                    if pointer_flag || api_flag || target.is_none() {
                        entries.push(MacosApiHook {
                            pid: process.pid,
                            process_name: process.name.clone(),
                            image_path: macho.path.clone(),
                            symbol: bind.symbol,
                            dependency_path,
                            import_slot: bind.slot,
                            target_address: target,
                            target_image,
                            lazy_or_self_resolved,
                            pointer_hooked,
                            api_hooked,
                            hook_type,
                            hook_address,
                            hook_image,
                            status: if target.is_some() && diagnostic.is_none() {
                                "complete"
                            } else {
                                "incomplete"
                            },
                            diagnostic,
                        });
                    }
                }
                if truncated {
                    break;
                }
            }
            if truncated {
                break;
            }
        }
        if truncated {
            break;
        }
    }
    let partial = entries
        .iter()
        .filter(|entry| entry.status != "complete")
        .count();
    if partial > 0 {
        diagnostics.push(format!(
            "{partial} API-hook candidate(s) have unreadable pointers or target code."
        ));
    }
    if truncated {
        diagnostics.push(format!("API-hook scanning reached the configured limit of {max_results}, {MAX_BIND_RECORDS} imports, or per-process image bound."));
    }
    let status = if truncated || !diagnostics.is_empty() || partial > 0 || dyld.status != "complete"
    {
        "incomplete"
    } else if entries.is_empty() {
        "not_found"
    } else {
        "found"
    };
    let hooks_found = entries
        .iter()
        .filter(|entry| entry.pointer_hooked == Some(true) || entry.api_hooked == Some(true))
        .count();
    Ok(MacosApiHooksResult {
        extractor: "macos-api-hooks",
        status,
        kernel_banner: process_scan.kernel_banner.clone(),
        symbol_source: process_scan.symbol_source.clone(),
        process_count: dyld.processes.len(),
        images_scanned,
        import_slots_scanned,
        hooks_found,
        entries,
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks: vec![
            "Each loader-reported 64-bit Mach-O image's dyld binding and lazy-binding streams were interpreted with bounded opcode and record counts.".into(),
            "Resolved import slots were compared against the declared dependency image ranges and the first x86_64 instructions at their targets were checked for direct redirects.".into(),
        ],
        limitations: {
            let mut limitations = dyld.limitations.clone();
            limitations.extend([
                "Currently supports x86_64 macOS images with LC_DYLD_INFO/LC_DYLD_INFO_ONLY binding streams. Chained fixups and threaded bind opcodes are not implemented.",
                "Pointer target ownership is compared only with dyld-reported image executable ranges; shared-cache, manually mapped, and anonymous executable mappings can remain unresolved or appear suspicious.",
                "Only JMP, CALL, MOV-immediate/JMP, and PUSH/RET redirects in the first four decoded instructions are detected; image comparison with Volatility remains pending.",
            ].into_iter().map(str::to_string));
            limitations
        },
    })
}

fn parse_loaded_image(
    image: &MemoryImage,
    root: u64,
    image_info: &MacosDyldImage,
    path: &str,
) -> Result<ParsedImage> {
    let base = image_info.image_load_address;
    let header =
        read_user_bytes(image, root, base, 32).context("Mach-O 64-bit header is unreadable")?;
    anyhow::ensure!(
        u32_at(&header, 0)? == 0xfeed_facf,
        "image is not a little-endian 64-bit Mach-O"
    );
    anyhow::ensure!(u32_at(&header, 4)? == 0x0100_0007, "image is not x86_64");
    let command_count = u32_at(&header, 16)? as usize;
    let command_bytes = u32_at(&header, 20)? as usize;
    anyhow::ensure!(
        command_count <= MAX_LOAD_COMMANDS,
        "too many Mach-O load commands"
    );
    anyhow::ensure!(
        command_bytes <= MAX_LOAD_COMMAND_BYTES,
        "Mach-O load-command table exceeds bound"
    );
    let commands = read_user_bytes(
        image,
        root,
        base.checked_add(32)
            .context("Mach-O command address overflows")?,
        command_bytes,
    )
    .context("Mach-O load-command table is unreadable")?;
    let mut segments = Vec::new();
    let mut dependencies = Vec::new();
    let mut linkedit_bind = None;
    let mut linkedit_lazy_bind = None;
    let mut linkedit_commands = None;
    let mut cursor = 0usize;
    for _ in 0..command_count {
        let command = u32_at(&commands, cursor)?;
        let size = u32_at(&commands, cursor + 4)? as usize;
        anyhow::ensure!(
            size >= 8
                && cursor
                    .checked_add(size)
                    .is_some_and(|end| end <= commands.len()),
            "invalid Mach-O load-command size"
        );
        match command {
            LC_SEGMENT_64 if size >= 72 => {
                let name = cstr_from_fixed(&commands[cursor + 8..cursor + 24]);
                segments.push(Segment {
                    name,
                    vmaddr: u64_at(&commands, cursor + 24)?,
                    vmsize: u64_at(&commands, cursor + 32)?,
                    fileoff: u64_at(&commands, cursor + 40)?,
                    filesize: u64_at(&commands, cursor + 48)?,
                    initprot: i32_at(&commands, cursor + 60)?,
                });
            }
            LC_LOAD_DYLIB | LC_LOAD_WEAK_DYLIB | LC_REEXPORT_DYLIB | LC_LOAD_UPWARD_DYLIB
                if size >= 24 =>
            {
                let name_offset = u32_at(&commands, cursor + 8)? as usize;
                if name_offset >= 24 && name_offset < size {
                    let name = c_string(&commands[cursor + name_offset..cursor + size]);
                    if !name.is_empty() {
                        dependencies.push(name);
                    }
                }
            }
            LC_DYLD_INFO | LC_DYLD_INFO_ONLY if size >= 48 => {
                linkedit_bind = Some((
                    u32_at(&commands, cursor + 16)?,
                    u32_at(&commands, cursor + 20)?,
                ));
                linkedit_lazy_bind = Some((
                    u32_at(&commands, cursor + 32)?,
                    u32_at(&commands, cursor + 36)?,
                ));
                linkedit_commands = Some((
                    u32_at(&commands, cursor + 16)?,
                    u32_at(&commands, cursor + 20)?,
                    u32_at(&commands, cursor + 32)?,
                    u32_at(&commands, cursor + 36)?,
                ));
            }
            _ => {}
        }
        cursor += size;
    }
    anyhow::ensure!(
        cursor == commands.len(),
        "Mach-O command count/size mismatch"
    );
    let text = segments
        .iter()
        .find(|segment| segment.name == "__TEXT")
        .context("Mach-O has no __TEXT segment")?;
    let slide = base
        .checked_sub(text.vmaddr)
        .context("image base precedes __TEXT vmaddr")?;
    if let Some((bind_offset, bind_size, lazy_offset, lazy_size)) = linkedit_commands {
        if bind_size > 0 || lazy_size > 0 {
            let linkedit = segments
                .iter()
                .find(|segment| segment.name == "__LINKEDIT")
                .context("bind stream exists but __LINKEDIT is absent")?;
            let stream_address = |offset: u32| -> Result<u64> {
                let relative = u64::from(offset)
                    .checked_sub(linkedit.fileoff)
                    .context("bind stream precedes __LINKEDIT file range")?;
                linkedit
                    .vmaddr
                    .checked_add(slide)
                    .and_then(|base| base.checked_add(relative))
                    .context("bind stream address overflows")
            };
            if bind_size > 0 {
                let _ = stream_address(bind_offset)?;
            }
            if lazy_size > 0 {
                let _ = stream_address(lazy_offset)?;
            }
            linkedit_bind = Some((bind_offset, bind_size));
            linkedit_lazy_bind = Some((lazy_offset, lazy_size));
        }
    }
    Ok(ParsedImage {
        path: path.into(),
        base,
        slide,
        dependencies,
        segments,
        linkedit_bind,
        linkedit_lazy_bind,
    })
}

fn parse_bind_stream(
    image: &MemoryImage,
    root: u64,
    macho: &ParsedImage,
    file_offset: u32,
    size: u32,
    lazy: bool,
) -> Result<Vec<BindRecord>> {
    anyhow::ensure!(size as usize <= MAX_BIND_BYTES, "bind stream exceeds bound");
    let linkedit = macho
        .segments
        .iter()
        .find(|segment| segment.name == "__LINKEDIT")
        .context("__LINKEDIT is missing")?;
    let stream_end = u64::from(file_offset)
        .checked_add(u64::from(size))
        .context("bind stream end overflows")?;
    let linkedit_file_end = linkedit
        .fileoff
        .checked_add(linkedit.filesize)
        .context("__LINKEDIT file range overflows")?;
    anyhow::ensure!(
        u64::from(file_offset) >= linkedit.fileoff && stream_end <= linkedit_file_end,
        "bind stream exceeds __LINKEDIT file range"
    );
    let relative = u64::from(file_offset)
        .checked_sub(linkedit.fileoff)
        .context("bind offset precedes __LINKEDIT")?;
    let address = linkedit
        .vmaddr
        .checked_add(macho.slide)
        .and_then(|value| value.checked_add(relative))
        .context("bind stream address overflows")?;
    let bytes = read_user_bytes(image, root, address, size as usize)
        .context("bind stream bytes are unreadable")?;
    let mut records = Vec::new();
    let mut cursor = 0usize;
    let mut ordinal = 0i64;
    let mut symbol = String::new();
    let mut segment_index = None::<usize>;
    let mut segment_offset = 0u64;
    let mut record_count = 0usize;
    while cursor < bytes.len() {
        let byte = bytes[cursor];
        cursor += 1;
        let opcode = byte & 0xf0;
        let immediate = byte & 0x0f;
        match opcode {
            0x00 => {
                if !lazy {
                    break;
                }
                ordinal = 0;
                symbol.clear();
                segment_index = None;
                segment_offset = 0;
            }
            0x10 => ordinal = i64::from(immediate),
            0x20 => ordinal = read_uleb(&bytes, &mut cursor)? as i64,
            0x30 => ordinal = ((immediate as i8) << 4 >> 4) as i64,
            0x40 => {
                let end = bytes[cursor..]
                    .iter()
                    .position(|value| *value == 0)
                    .context("unterminated bind symbol name")?
                    + cursor;
                symbol = String::from_utf8_lossy(&bytes[cursor..end]).into_owned();
                cursor = end + 1;
            }
            0x50 => {}
            0x60 => {
                let _ = read_sleb(&bytes, &mut cursor)?;
            }
            0x70 => {
                segment_index = Some(usize::from(immediate));
                segment_offset = read_uleb(&bytes, &mut cursor)?;
            }
            0x80 => {
                segment_offset = segment_offset
                    .checked_add(read_uleb(&bytes, &mut cursor)?)
                    .context("bind segment offset overflows")?
            }
            0x90 => emit_bind(
                macho,
                &mut records,
                &symbol,
                ordinal,
                segment_index,
                segment_offset,
                &mut record_count,
            )?,
            0xa0 => {
                emit_bind(
                    macho,
                    &mut records,
                    &symbol,
                    ordinal,
                    segment_index,
                    segment_offset,
                    &mut record_count,
                )?;
                let skip = read_uleb(&bytes, &mut cursor)?;
                let increment = 8u64
                    .checked_add(skip)
                    .context("bind skip increment overflows")?;
                segment_offset = segment_offset
                    .checked_add(increment)
                    .context("bind segment offset overflows")?;
            }
            0xb0 => {
                emit_bind(
                    macho,
                    &mut records,
                    &symbol,
                    ordinal,
                    segment_index,
                    segment_offset,
                    &mut record_count,
                )?;
                segment_offset = segment_offset
                    .checked_add(8 * (u64::from(immediate) + 1))
                    .context("bind segment offset overflows")?;
            }
            0xc0 => {
                let count = read_uleb(&bytes, &mut cursor)? as usize;
                let skip = read_uleb(&bytes, &mut cursor)?;
                let increment = 8u64
                    .checked_add(skip)
                    .context("bind repeat increment overflows")?;
                anyhow::ensure!(count <= MAX_BIND_RECORDS, "bind repeat count exceeds bound");
                for _ in 0..count {
                    emit_bind(
                        macho,
                        &mut records,
                        &symbol,
                        ordinal,
                        segment_index,
                        segment_offset,
                        &mut record_count,
                    )?;
                    segment_offset = segment_offset
                        .checked_add(increment)
                        .context("bind segment offset overflows")?;
                }
            }
            0xd0 => anyhow::bail!("threaded bind opcodes are not supported"),
            _ => anyhow::bail!("unknown bind opcode 0x{opcode:x}"),
        }
        anyhow::ensure!(
            record_count <= MAX_BIND_RECORDS,
            "bind record count exceeds bound"
        );
    }
    Ok(records)
}

fn emit_bind(
    macho: &ParsedImage,
    records: &mut Vec<BindRecord>,
    symbol: &str,
    ordinal: i64,
    segment_index: Option<usize>,
    offset: u64,
    count: &mut usize,
) -> Result<()> {
    *count = count.saturating_add(1);
    anyhow::ensure!(
        *count <= MAX_BIND_RECORDS,
        "bind record count exceeds bound"
    );
    if symbol.is_empty() {
        return Ok(());
    }
    let index = segment_index.context("DO_BIND occurs before SET_SEGMENT_AND_OFFSET")?;
    let segment = macho
        .segments
        .get(index)
        .context("bind opcode references an invalid segment")?;
    anyhow::ensure!(
        offset
            .checked_add(8)
            .is_some_and(|end| end <= segment.vmsize),
        "bind slot exceeds segment bounds"
    );
    let slot = segment
        .vmaddr
        .checked_add(macho.slide)
        .and_then(|base| base.checked_add(offset))
        .context("bind slot overflows")?;
    records.push(BindRecord {
        slot,
        symbol: symbol.to_string(),
        dylib_ordinal: ordinal,
    });
    Ok(())
}

fn dependency_for_ordinal(macho: &ParsedImage, ordinal: i64) -> Option<String> {
    if ordinal > 0 {
        macho.dependencies.get((ordinal - 1) as usize).cloned()
    } else if ordinal == 0 {
        Some(macho.path.clone())
    } else {
        None
    }
}

fn detect_redirect(bytes: &[u8], address: u64) -> Option<(String, u64)> {
    let mut decoder = Decoder::with_ip(64, bytes, address, DecoderOptions::NONE);
    let mut previous: Option<Instruction> = None;
    let mut count = 0;
    while decoder.can_decode() && count < 4 {
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            break;
        }
        count += 1;
        let near = matches!(
            instruction.op0_kind(),
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
        );
        if instruction.flow_control() == FlowControl::UnconditionalBranch && near {
            return Some(("JMP".into(), instruction.near_branch_target()));
        }
        if instruction.flow_control() == FlowControl::Call && near {
            return Some(("CALL".into(), instruction.near_branch_target()));
        }
        if instruction.mnemonic() == Mnemonic::Jmp
            && instruction.op0_kind() == OpKind::Register
            && let Some(prev) = previous
            && prev.mnemonic() == Mnemonic::Mov
            && prev.op0_kind() == OpKind::Register
            && prev.op_register(0) == instruction.op_register(0)
            && matches!(
                prev.op1_kind(),
                OpKind::Immediate8
                    | OpKind::Immediate16
                    | OpKind::Immediate32
                    | OpKind::Immediate64
            )
        {
            return Some(("MOV/JMP".into(), prev.immediate(1)));
        }
        if instruction.mnemonic() == Mnemonic::Ret
            && let Some(prev) = previous
            && prev.mnemonic() == Mnemonic::Push
            && matches!(
                prev.op0_kind(),
                OpKind::Immediate8
                    | OpKind::Immediate16
                    | OpKind::Immediate32
                    | OpKind::Immediate64
            )
        {
            return Some(("PUSH/RET".into(), prev.immediate(0)));
        }
        previous = Some(instruction);
    }
    None
}

fn macho_end(macho: &ParsedImage) -> u64 {
    macho
        .segments
        .iter()
        .filter_map(|segment| {
            segment
                .vmaddr
                .checked_add(macho.slide)?
                .checked_add(segment.vmsize)
        })
        .max()
        .unwrap_or(macho.base)
}

fn same_image_path(left: &str, right: &str) -> bool {
    left == right || basename(left) == basename(right)
}

fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn read_user_u64(image: &MemoryImage, root: u64, address: u64) -> Option<u64> {
    let bytes = read_user_bytes(image, root, address, 8)?;
    Some(u64::from_le_bytes(bytes.try_into().ok()?))
}

fn read_uleb(bytes: &[u8], cursor: &mut usize) -> Result<u64> {
    let mut value = 0u64;
    for shift in (0..=63).step_by(7) {
        let byte = *bytes.get(*cursor).context("truncated ULEB128")?;
        *cursor += 1;
        value |= u64::from(byte & 0x7f)
            .checked_shl(shift)
            .context("ULEB128 overflow")?;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    anyhow::bail!("ULEB128 exceeds 64 bits")
}

fn read_sleb(bytes: &[u8], cursor: &mut usize) -> Result<i64> {
    let mut value = 0i64;
    let mut shift = 0u32;
    let mut byte;
    loop {
        byte = *bytes.get(*cursor).context("truncated SLEB128")?;
        *cursor += 1;
        value |= i64::from(byte & 0x7f)
            .checked_shl(shift)
            .context("SLEB128 overflow")?;
        shift += 7;
        if byte & 0x80 == 0 {
            break;
        }
        anyhow::ensure!(shift < 70, "SLEB128 exceeds 64 bits");
    }
    if shift < 64 && byte & 0x40 != 0 {
        value |= !0i64 << shift;
    }
    Ok(value)
}

fn u32_at(bytes: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        bytes
            .get(offset..offset + 4)
            .context("truncated Mach-O field")?
            .try_into()?,
    ))
}

fn i32_at(bytes: &[u8], offset: usize) -> Result<i32> {
    Ok(u32_at(bytes, offset)? as i32)
}

fn u64_at(bytes: &[u8], offset: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(
        bytes
            .get(offset..offset + 8)
            .context("truncated Mach-O field")?
            .try_into()?,
    ))
}

fn cstr_from_fixed(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn c_string(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .take(MAX_CSTRING)
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len().min(MAX_CSTRING));
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn empty_result(
    scan: &MacosProcessResult,
    max_results: usize,
    diagnostic: &str,
) -> MacosApiHooksResult {
    MacosApiHooksResult {
        extractor: "macos-api-hooks", status: "blocked", kernel_banner: scan.kernel_banner.clone(), symbol_source: scan.symbol_source.clone(),
        process_count: 0, images_scanned: 0, import_slots_scanned: 0, hooks_found: 0, entries: Vec::new(), result_limit: max_results, truncated: false,
        diagnostics: vec![diagnostic.into()], completed_checks: Vec::new(), limitations: vec!["Requires x86_64 macOS images, exact-banner ISF symbols, dyld maps, and process page tables.".into()],
    }
}
