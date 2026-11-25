use anyhow::Result;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::image::MemoryImage;
use crate::linux_dmesg::{read_kernel_virtual_range, resolve_kernel_symbol_runtime};
use crate::linux_process_memory::{
    dwarf_member_offset, dwarf_member_type_name, dwarf_structure_size, infer_direct_map_base,
    isf_member_offset, isf_member_type_name, isf_structure_size, read_pointer,
};
use crate::linux_processes::{
    LinuxProcessResult, LinuxProfile, is_kernel_pointer, isf_pointer_width, linux_symbol_address,
    scan_linux_processes, visit_linux_profiles_with,
};

const MAX_FRAMEBUFFERS: usize = 32;
const MAX_FRAMEBUFFER_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxFbColorField {
    pub channel: &'static str,
    pub offset: u32,
    pub length: u32,
    pub msb_right: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxFramebuffer {
    pub index: usize,
    pub fb_info_address: u64,
    pub screen_base: u64,
    pub id: String,
    pub size_bytes: u64,
    pub virtual_width: u32,
    pub virtual_height: u32,
    pub line_length: u32,
    pub bits_per_pixel: u32,
    pub grayscale_or_fourcc: u32,
    pub state: &'static str,
    pub color_fields: Vec<LinuxFbColorField>,
    pub status: &'static str,
    pub raw_dump_path: Option<PathBuf>,
    pub raw_dump_sha256: Option<String>,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxFbdevResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub registered_count: Option<usize>,
    pub framebuffers: Vec<LinuxFramebuffer>,
    pub dump_directory: Option<PathBuf>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct FbLayout {
    pointer_width: usize,
    fb_info_size: usize,
    screen_base: usize,
    state: usize,
    fix: usize,
    fix_size: usize,
    fix_id: usize,
    line_length: usize,
    var: usize,
    var_size: usize,
    grayscale: usize,
    xres_virtual: usize,
    yres_virtual: usize,
    bits_per_pixel: usize,
    color_fields: [usize; 4],
}

pub fn scan_linux_fbdev(
    image: &MemoryImage,
    dump_directory: Option<&Path>,
    max_results: usize,
) -> Result<LinuxFbdevResult> {
    let max_results = max_results.clamp(1, MAX_FRAMEBUFFERS);
    let tasks = scan_linux_processes(image, 100_000)?;
    let Some(release) = tasks.kernel_release.clone() else {
        return Ok(blocked(
            &tasks,
            max_results,
            dump_directory,
            "Linux kernel release is unavailable",
        ));
    };
    let Some(banner) = crate::linux_banner::extract_linux_banners(image, 100)?
        .banners
        .into_iter()
        .find(|banner| banner.banner.split_whitespace().nth(2) == Some(release.as_str()))
    else {
        return Ok(blocked(
            &tasks,
            max_results,
            dump_directory,
            "matching Linux kernel banner is unavailable",
        ));
    };
    let direct_map = infer_direct_map_base(&tasks.tasks);
    let mut selected = None;
    visit_linux_profiles_with(&release, &banner.banner, parse_layout, |profile, layout| {
        if tasks.profile_source.as_deref() != Some(profile.source.as_str()) {
            return Ok(false);
        }
        selected = Some(scan_profile(
            image,
            &tasks,
            &profile,
            &layout,
            direct_map,
            dump_directory,
            max_results,
        ));
        Ok(true)
    })?;
    Ok(selected.unwrap_or_else(|| {
        blocked(
            &tasks,
            max_results,
            dump_directory,
            "exact-compatible profile does not describe fb_info and fb screen layouts",
        )
    }))
}

fn parse_layout(profile: &LinuxProfile) -> Option<FbLayout> {
    let pointer_width = profile
        .isf
        .as_ref()
        .and_then(isf_pointer_width)
        .or_else(|| {
            crate::linux_processes::parse_task_layout_from_profile(profile).map(|v| v.pointer_width)
        })?;
    if pointer_width != 8 {
        return None;
    }
    let member = |structure: &str, field: &str| {
        profile
            .isf
            .as_ref()
            .and_then(|isf| isf_member_offset(isf, structure, field))
            .or_else(|| dwarf_member_offset(&profile.dwarf, structure, field))
    };
    let type_name = |structure: &str, field: &str| {
        profile
            .isf
            .as_ref()
            .and_then(|isf| isf_member_type_name(isf, structure, field))
            .or_else(|| dwarf_member_type_name(&profile.dwarf, structure, field))
    };
    let size = |structure: &str| {
        profile
            .isf
            .as_ref()
            .and_then(|isf| isf_structure_size(isf, structure))
            .or_else(|| dwarf_structure_size(&profile.dwarf, structure))
    };
    let fix_name = type_name("fb_info", "fix")?;
    let var_name = type_name("fb_info", "var")?;
    let layout = FbLayout {
        pointer_width,
        fb_info_size: size("fb_info")?,
        screen_base: member("fb_info", "screen_base")?,
        state: member("fb_info", "state")?,
        fix: member("fb_info", "fix")?,
        fix_size: size(&fix_name)?,
        fix_id: member(&fix_name, "id")?,
        line_length: member(&fix_name, "line_length")?,
        var: member("fb_info", "var")?,
        var_size: size(&var_name)?,
        grayscale: member(&var_name, "grayscale")?,
        xres_virtual: member(&var_name, "xres_virtual")?,
        yres_virtual: member(&var_name, "yres_virtual")?,
        bits_per_pixel: member(&var_name, "bits_per_pixel")?,
        color_fields: [
            member(&var_name, "red")?,
            member(&var_name, "green")?,
            member(&var_name, "blue")?,
            member(&var_name, "transp")?,
        ],
    };
    if layout.fb_info_size > 1024 * 1024
        || layout.fix_size > 64 * 1024
        || layout.var_size > 64 * 1024
        || !within(layout.screen_base, 8, layout.fb_info_size)
        || !within(layout.state, 4, layout.fb_info_size)
        || !within(layout.fix, layout.fix_size, layout.fb_info_size)
        || !within(layout.var, layout.var_size, layout.fb_info_size)
        || !within(layout.fix_id, 16, layout.fix_size)
        || !within(layout.line_length, 4, layout.fix_size)
        || !within(layout.grayscale, 4, layout.var_size)
        || !within(layout.xres_virtual, 4, layout.var_size)
        || !within(layout.yres_virtual, 4, layout.var_size)
        || !within(layout.bits_per_pixel, 4, layout.var_size)
        || layout
            .color_fields
            .iter()
            .any(|offset| !within(*offset, 12, layout.var_size))
    {
        return None;
    }
    Some(layout)
}

fn within(offset: usize, length: usize, total: usize) -> bool {
    offset.checked_add(length).is_some_and(|end| end <= total)
}

fn scan_profile(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    profile: &LinuxProfile,
    layout: &FbLayout,
    direct_map: Option<u64>,
    dump_directory: Option<&Path>,
    result_limit: usize,
) -> LinuxFbdevResult {
    let mut result = base_result(tasks, result_limit, dump_directory);
    let Some(num_symbol) = linux_symbol_address(profile, "num_registered_fb") else {
        result.status = "unsupported";
        result
            .diagnostics
            .push("num_registered_fb is missing from the matched profile".into());
        return result;
    };
    let Some(fb_symbol) = linux_symbol_address(profile, "registered_fb") else {
        result.status = "unsupported";
        result
            .diagnostics
            .push("registered_fb is missing from the matched profile".into());
        return result;
    };
    let Some((root, num_runtime)) = resolve_kernel_symbol_runtime(
        image,
        profile,
        &tasks.tasks,
        direct_map,
        "num_registered_fb",
    ) else {
        result.status = "incomplete";
        result
            .diagnostics
            .push("num_registered_fb relocation could not validate kernel page tables".into());
        return result;
    };
    let Some((fb_root, _)) =
        resolve_kernel_symbol_runtime(image, profile, &tasks.tasks, direct_map, "registered_fb")
    else {
        result.status = "incomplete";
        result
            .diagnostics
            .push("registered_fb relocation could not validate kernel page tables".into());
        return result;
    };
    if root != fb_root {
        result.status = "incomplete";
        result
            .diagnostics
            .push("the two framebuffer symbols resolved to different kernel roots".into());
        return result;
    }
    let Some(slide) = num_runtime.checked_sub(num_symbol) else {
        result.status = "incomplete";
        result
            .diagnostics
            .push("kernel symbol slide underflowed".into());
        return result;
    };
    let Some(fb_array) = fb_symbol.checked_add(slide) else {
        result.status = "incomplete";
        result
            .diagnostics
            .push("registered_fb runtime address overflowed".into());
        return result;
    };
    let Some(count_bytes) = read_kernel_virtual_range(image, root, direct_map, num_runtime, 4)
    else {
        result.status = "incomplete";
        result
            .diagnostics
            .push("num_registered_fb is unreadable".into());
        return result;
    };
    let Some(count) = read_u32(&count_bytes, 0) else {
        result.status = "incomplete";
        result
            .diagnostics
            .push("num_registered_fb bytes are malformed".into());
        return result;
    };
    let count = count as usize;
    result.registered_count = Some(count);
    if count > MAX_FRAMEBUFFERS {
        result.status = "incomplete";
        result.truncated = true;
        result.diagnostics.push(format!(
            "registered framebuffer count {count} exceeds the {MAX_FRAMEBUFFERS}-entry bound"
        ));
        return result;
    }
    if count == 0 {
        result.status = if tasks.status == "complete" {
            "not_found_after_completed_checks"
        } else {
            "incomplete"
        };
        return result;
    }
    if let Some(directory) = dump_directory {
        if let Err(error) = std::fs::create_dir_all(directory) {
            result.status = "incomplete";
            result
                .diagnostics
                .push(format!("cannot create framebuffer dump directory: {error}"));
            return result;
        }
    }
    let scan_count = count.min(result_limit);
    result.truncated = scan_count < count;
    for index in 0..scan_count {
        let Some(slot) = fb_array.checked_add((index * layout.pointer_width) as u64) else {
            result
                .diagnostics
                .push(format!("framebuffer slot {index} address overflowed"));
            continue;
        };
        let Some(pointer_bytes) =
            read_kernel_virtual_range(image, root, direct_map, slot, layout.pointer_width)
        else {
            result
                .diagnostics
                .push(format!("framebuffer slot {index} is unreadable"));
            continue;
        };
        let Some(info_address) =
            read_pointer(&pointer_bytes, 0, layout.pointer_width).filter(|value| *value != 0)
        else {
            result
                .diagnostics
                .push(format!("framebuffer slot {index} is null or malformed"));
            continue;
        };
        let Some(info) =
            read_kernel_virtual_range(image, root, direct_map, info_address, layout.fb_info_size)
        else {
            result
                .diagnostics
                .push(format!("fb_info at {info_address:#x} is unreadable"));
            continue;
        };
        if info.len() != layout.fb_info_size {
            result
                .diagnostics
                .push(format!("fb_info at {info_address:#x} is truncated"));
            continue;
        }
        let Some(screen_base) = read_pointer(&info, layout.screen_base, layout.pointer_width)
            .filter(|value| is_kernel_pointer(*value, layout.pointer_width))
        else {
            result.diagnostics.push(format!(
                "fb_info at {info_address:#x} has an invalid screen_base"
            ));
            continue;
        };
        let Some(state_value) = read_u32(&info, layout.state) else {
            result
                .diagnostics
                .push(format!("fb_info at {info_address:#x} has unreadable state"));
            continue;
        };
        let Some(fix_address) = info_address.checked_add(layout.fix as u64) else {
            continue;
        };
        let Some(fix) =
            read_kernel_virtual_range(image, root, direct_map, fix_address, layout.fix_size)
        else {
            result.diagnostics.push(format!(
                "fb_fix_screeninfo at {fix_address:#x} is unreadable"
            ));
            continue;
        };
        let Some(var_address) = info_address.checked_add(layout.var as u64) else {
            continue;
        };
        let Some(var) =
            read_kernel_virtual_range(image, root, direct_map, var_address, layout.var_size)
        else {
            result.diagnostics.push(format!(
                "fb_var_screeninfo at {var_address:#x} is unreadable"
            ));
            continue;
        };
        let Some(id_bytes) = fix.get(layout.fix_id..layout.fix_id.saturating_add(16)) else {
            continue;
        };
        let id = String::from_utf8_lossy(
            &id_bytes[..id_bytes
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(id_bytes.len())],
        )
        .trim()
        .to_string();
        let Some(line_length) = read_u32(&fix, layout.line_length) else {
            continue;
        };
        let Some(width) = read_u32(&var, layout.xres_virtual) else {
            continue;
        };
        let Some(height) = read_u32(&var, layout.yres_virtual) else {
            continue;
        };
        let Some(bits_per_pixel) = read_u32(&var, layout.bits_per_pixel) else {
            continue;
        };
        let Some(grayscale) = read_u32(&var, layout.grayscale) else {
            continue;
        };
        let Some(size_bytes) = (height as u64).checked_mul(line_length as u64) else {
            continue;
        };
        if width == 0
            || height == 0
            || line_length == 0
            || bits_per_pixel == 0
            || size_bytes > MAX_FRAMEBUFFER_BYTES
        {
            result.diagnostics.push(format!("framebuffer {index} has invalid or oversized geometry ({width}x{height}, {bits_per_pixel} bpp, {size_bytes} bytes)"));
            continue;
        }
        let channels = ["red", "green", "blue", "transp"];
        let mut color_fields = Vec::new();
        for (channel, offset) in channels.into_iter().zip(layout.color_fields) {
            if let (Some(offset), Some(length), Some(msb_right)) = (
                read_u32(&var, offset),
                read_u32(&var, offset + 4),
                read_u32(&var, offset + 8),
            ) {
                color_fields.push(LinuxFbColorField {
                    channel,
                    offset,
                    length,
                    msb_right: msb_right != 0,
                });
            }
        }
        let mut framebuffer = LinuxFramebuffer {
            index,
            fb_info_address: info_address,
            screen_base,
            id: if id.is_empty() { "N-A".into() } else { id },
            size_bytes,
            virtual_width: width,
            virtual_height: height,
            line_length,
            bits_per_pixel,
            grayscale_or_fourcc: grayscale,
            state: if state_value == 0 {
                "RUNNING"
            } else {
                "SUSPENDED"
            },
            color_fields,
            status: "found",
            raw_dump_path: None,
            raw_dump_sha256: None,
            diagnostic: None,
        };
        if let Some(directory) = dump_directory {
            dump_framebuffer(image, root, direct_map, directory, &mut framebuffer);
        }
        result.framebuffers.push(framebuffer);
    }
    let incomplete = result.truncated
        || tasks.status != "complete"
        || !result.diagnostics.is_empty()
        || result.framebuffers.iter().any(|fb| fb.status != "found");
    result.status = if incomplete {
        "incomplete"
    } else if result.framebuffers.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    result
}

fn dump_framebuffer(
    image: &MemoryImage,
    root: u64,
    direct_map: Option<u64>,
    directory: &Path,
    framebuffer: &mut LinuxFramebuffer,
) {
    let Some(bytes) = read_kernel_virtual_range(
        image,
        root,
        direct_map,
        framebuffer.screen_base,
        framebuffer.size_bytes as usize,
    ) else {
        framebuffer.status = "unreadable";
        framebuffer.diagnostic = Some("screen_base buffer is unreadable".into());
        return;
    };
    let safe_id = framebuffer
        .id
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '_' | '-') {
                character
            } else {
                '_'
            }
        })
        .collect::<String>();
    let output = directory.join(format!(
        "fb{}_{}_{}x{}_{}bpp.raw",
        framebuffer.index,
        safe_id,
        framebuffer.virtual_width,
        framebuffer.virtual_height,
        framebuffer.bits_per_pixel
    ));
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&output);
    let Ok(mut file) = file else {
        framebuffer.status = "dump_failed";
        framebuffer.diagnostic = Some(format!("cannot create {}", output.display()));
        return;
    };
    if let Err(error) = file.write_all(&bytes).and_then(|_| file.sync_all()) {
        let _ = std::fs::remove_file(&output);
        framebuffer.status = "dump_failed";
        framebuffer.diagnostic = Some(format!("writing framebuffer failed: {error}"));
        return;
    }
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    framebuffer.raw_dump_sha256 = Some(format!("{:x}", hasher.finalize()));
    framebuffer.raw_dump_path = Some(output);
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn base_result(
    tasks: &LinuxProcessResult,
    result_limit: usize,
    dump_directory: Option<&Path>,
) -> LinuxFbdevResult {
    LinuxFbdevResult {
        extractor: "linux_fbdev",
        status: "incomplete",
        kernel_release: tasks.kernel_release.clone(),
        profile_source: tasks.profile_source.clone(),
        registered_count: None,
        framebuffers: Vec::new(),
        dump_directory: dump_directory.map(Path::to_path_buf),
        result_limit,
        truncated: false,
        diagnostics: Vec::new(),
        limitations: vec![
            "Supports the profile-described x86_64 fbdev registered_fb array. A framebuffer driver built as a module may not expose the core registered_fb symbols.",
            "Raw buffers are exported when requested; PNG conversion is not performed. FOURCC and unusual pixel formats are left as raw bytes with their grayscale/FourCC value and bitfield metadata.",
            "Device names and driver-specific metadata are not included. The scan is capped at 32 devices and 128 MiB per framebuffer; image comparison with Volatility remains pending.",
        ]
        .into_iter()
        .map(str::to_string)
        .collect(),
    }
}

fn blocked(
    tasks: &LinuxProcessResult,
    result_limit: usize,
    dump_directory: Option<&Path>,
    diagnostic: &str,
) -> LinuxFbdevResult {
    let mut result = base_result(tasks, result_limit, dump_directory);
    result.status = "blocked";
    result.diagnostics.push(diagnostic.to_string());
    result
}
