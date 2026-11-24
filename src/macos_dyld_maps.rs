use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashSet;
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_processes::{
    MacosProcess, load_isf, read_virtual_bytes, read_virtual_u32, read_virtual_u64,
    scan_macos_processes,
};

const MAX_PROCESSES: usize = 100_000;
const MAX_IMAGES_PER_PROCESS: usize = 4096;
const MAX_PATH_BYTES: usize = 4096;
const DYLD_ALL_IMAGE_INFOS_SIZE: usize = 28;
const DYLD_IMAGE_INFO_SIZE: usize = 24;

#[derive(Clone, Debug, Serialize)]
pub struct MacosDyldImage {
    pub image_load_address: u64,
    pub image_info_virtual_address: u64,
    pub image_file_path: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosProcessDyldImages {
    pub pid: i32,
    pub name: String,
    pub kernel_virtual_address: u64,
    pub all_image_info_address: Option<u64>,
    pub dyld_version: Option<u32>,
    pub declared_image_count: Option<u32>,
    pub images: Vec<MacosDyldImage>,
    pub status: &'static str,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosDyldMapsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub symbol_source: Option<String>,
    pub processes: Vec<MacosProcessDyldImages>,
    pub process_count: usize,
    pub image_count: usize,
    pub partial_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

/// Read the active dyld image-info arrays from process user memory.
pub fn scan_macos_dyld_maps(
    image: &MemoryImage,
    pid_filter: Option<i32>,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosDyldMapsResult> {
    let max_results = max_results.clamp(1, MAX_PROCESSES);
    let process_scan = scan_macos_processes(image, MAX_PROCESSES, symbols_path)?;
    let Some(symbol_source) = process_scan.symbol_source.clone() else {
        return Ok(empty_result(
            process_scan.status,
            process_scan.kernel_banner,
            max_results,
            process_scan.limitations,
        ));
    };
    let Some(kernel_root) = process_scan.kernel_page_table_root else {
        return Ok(empty_result(
            process_scan.status,
            process_scan.kernel_banner,
            max_results,
            process_scan.limitations,
        ));
    };
    let isf = load_isf(Path::new(&symbol_source))?;
    let proc_fields = fields(&isf, "proc")?;
    let task_offset = field_offset(proc_fields, "task")?;
    let task_fields = fields(&isf, "task")?;
    let map_offset = field_offset(task_fields, "map")?;
    let info_address_offset = field_offset(task_fields, "all_image_info_addr")?;
    let vm_map_name = pointer_subtype_name(task_fields, "map")?;
    let map_fields = fields(&isf, &vm_map_name)?;
    let pmap_offset = field_offset(map_fields, "pmap")?;
    let pmap_name = pointer_subtype_name(map_fields, "pmap")?;
    let pmap_fields = fields(&isf, &pmap_name)?;
    let cr3_offset = field_offset(pmap_fields, "pm_cr3")?;
    let task_map_offset = field_offset(pmap_fields, "pm_task_map")?;
    let map_enum = pmap_fields
        .pointer("/pm_task_map/type/name")
        .and_then(Value::as_str)
        .context("ISF does not describe the pmap.pm_task_map enum")?;
    let x64_map = isf
        .pointer(&format!("/enums/{map_enum}/constants/TASK_MAP_64BIT"))
        .and_then(Value::as_u64)
        .context("ISF does not define TASK_MAP_64BIT")? as u32;

    let selected: Vec<&MacosProcess> = process_scan
        .processes
        .iter()
        .filter(|process| pid_filter.is_none_or(|pid| process.pid == pid))
        .collect();
    let truncated = selected.len() > max_results;
    let mut processes = Vec::with_capacity(selected.len().min(max_results));
    for process in selected.into_iter().take(max_results) {
        processes.push(recover_process_images(
            image,
            kernel_root,
            process,
            task_offset,
            map_offset,
            pmap_offset,
            info_address_offset,
            cr3_offset,
            task_map_offset,
            x64_map,
        ));
    }
    let image_count = processes.iter().map(|process| process.images.len()).sum();
    let partial_count = processes
        .iter()
        .filter(|process| process.status != "complete")
        .count();
    let mut limitations = process_scan.limitations;
    if partial_count > 0 {
        limitations.push(format!(
            "dyld image data was unavailable or incomplete for {partial_count} of {} selected process records",
            processes.len()
        ));
    }
    if truncated {
        limitations.push(format!(
            "result limit {max_results} truncated the process list"
        ));
    }
    limitations.push(
        "dyld image-info arrays describe loader-reported images; they do not establish that every mapped page is resident or that an image is still executable.".into(),
    );
    let status = if process_scan.status == "complete" && partial_count == 0 && !truncated {
        "complete"
    } else {
        "incomplete"
    };
    Ok(MacosDyldMapsResult {
        extractor: "macos_dyld_maps",
        status,
        kernel_banner: process_scan.kernel_banner,
        symbol_source: Some(symbol_source),
        processes,
        process_count: selected_count_for_limit(&process_scan.processes, pid_filter, max_results),
        image_count,
        partial_count,
        result_limit: max_results,
        truncated,
        completed_checks: vec![
            "selected the ISF whose embedded Darwin banner exactly matches the image".into(),
            "resolved proc.task, task.map, vm_map.pmap, and process-specific pm_cr3 from ISF fields".into(),
            "read bounded 64-bit dyld image-info records and their user-space path strings".into(),
        ],
        limitations,
    })
}

#[allow(clippy::too_many_arguments)]
fn recover_process_images(
    image: &MemoryImage,
    kernel_root: u64,
    process: &MacosProcess,
    task_offset: u64,
    map_offset: u64,
    pmap_offset: u64,
    info_address_offset: u64,
    cr3_offset: u64,
    task_map_offset: u64,
    x64_map: u32,
) -> MacosProcessDyldImages {
    let unavailable = |address, diagnostic: String| MacosProcessDyldImages {
        pid: process.pid,
        name: process.name.clone(),
        kernel_virtual_address: process.kernel_virtual_address,
        all_image_info_address: address,
        dyld_version: None,
        declared_image_count: None,
        images: Vec::new(),
        status: "unavailable",
        diagnostic: Some(diagnostic),
    };
    let read_kernel_u64 = |address| read_virtual_u64(image, kernel_root, address);
    let task = match read_kernel_u64(process.kernel_virtual_address + task_offset) {
        Ok(value) if value != 0 => value,
        Ok(_) => return unavailable(None, "proc.task is null".into()),
        Err(error) => return unavailable(None, format!("cannot read proc.task: {error:#}")),
    };
    let all_image_info = match read_virtual_u64(image, kernel_root, task + info_address_offset) {
        Ok(value) if value > 0x1000 && value < 0x0000_8000_0000_0000 => value,
        Ok(value) => {
            return unavailable(
                Some(value),
                "task.all_image_info_addr is null or non-user address".into(),
            );
        }
        Err(error) => {
            return unavailable(
                None,
                format!("cannot read task.all_image_info_addr: {error:#}"),
            );
        }
    };
    let task_map = match read_kernel_u64(task + map_offset) {
        Ok(value) if value != 0 => value,
        Ok(_) => return unavailable(Some(all_image_info), "task.map is null".into()),
        Err(error) => {
            return unavailable(
                Some(all_image_info),
                format!("cannot read task.map: {error:#}"),
            );
        }
    };
    let pmap = match read_virtual_u64(image, kernel_root, task_map + pmap_offset) {
        Ok(value) if value != 0 => value,
        Ok(_) => return unavailable(Some(all_image_info), "vm_map.pmap is null".into()),
        Err(error) => {
            return unavailable(
                Some(all_image_info),
                format!("cannot read vm_map.pmap: {error:#}"),
            );
        }
    };
    let map_kind = match read_virtual_u32(image, kernel_root, pmap + task_map_offset) {
        Ok(value) => value,
        Err(error) => {
            return unavailable(
                Some(all_image_info),
                format!("cannot read pmap.pm_task_map: {error:#}"),
            );
        }
    };
    if map_kind != x64_map {
        return unavailable(
            Some(all_image_info),
            format!("process page-table mode {map_kind} is not the validated 64-bit task map"),
        );
    }
    let user_root = match read_kernel_u64(pmap + cr3_offset) {
        Ok(value) if value != 0 => value & 0xffff_ffff_ffff_ffe0,
        Ok(_) => return unavailable(Some(all_image_info), "pmap.pm_cr3 is zero".into()),
        Err(error) => {
            return unavailable(
                Some(all_image_info),
                format!("cannot read pmap.pm_cr3: {error:#}"),
            );
        }
    };
    let infos =
        match read_virtual_bytes(image, user_root, all_image_info, DYLD_ALL_IMAGE_INFOS_SIZE) {
            Ok(bytes) => bytes,
            Err(error) => {
                return unavailable(
                    Some(all_image_info),
                    format!("cannot read dyld_all_image_infos: {error:#}"),
                );
            }
        };
    let version = u32::from_le_bytes(infos[0..4].try_into().expect("4-byte dyld version"));
    let declared_count = u32::from_le_bytes(infos[4..8].try_into().expect("4-byte dyld count"));
    let info_array = u64::from_le_bytes(
        infos[8..16]
            .try_into()
            .expect("8-byte dyld image array pointer"),
    );
    if !(1..=32).contains(&version) {
        return partial_process(
            process,
            Some(all_image_info),
            Some(version),
            Some(declared_count),
            Vec::new(),
            format!("unsupported dyld_all_image_infos.version={version}"),
        );
    }
    if declared_count as usize > MAX_IMAGES_PER_PROCESS {
        return partial_process(
            process,
            Some(all_image_info),
            Some(version),
            Some(declared_count),
            Vec::new(),
            format!(
                "dyld image count {declared_count} exceeds the {MAX_IMAGES_PER_PROCESS} image bound"
            ),
        );
    }
    if declared_count == 0 {
        return MacosProcessDyldImages {
            pid: process.pid,
            name: process.name.clone(),
            kernel_virtual_address: process.kernel_virtual_address,
            all_image_info_address: Some(all_image_info),
            dyld_version: Some(version),
            declared_image_count: Some(0),
            images: Vec::new(),
            status: "complete",
            diagnostic: None,
        };
    }
    if info_array <= 0x1000 || info_array >= 0x0000_8000_0000_0000 {
        return partial_process(
            process,
            Some(all_image_info),
            Some(version),
            Some(declared_count),
            Vec::new(),
            format!("dyld image-info array pointer 0x{info_array:x} is not a user address"),
        );
    }
    let Some(array_bytes) = (declared_count as usize).checked_mul(DYLD_IMAGE_INFO_SIZE) else {
        return partial_process(
            process,
            Some(all_image_info),
            Some(version),
            Some(declared_count),
            Vec::new(),
            "dyld image-info array size overflow".into(),
        );
    };
    let array = match read_virtual_bytes(image, user_root, info_array, array_bytes) {
        Ok(bytes) => bytes,
        Err(error) => {
            return partial_process(
                process,
                Some(all_image_info),
                Some(version),
                Some(declared_count),
                Vec::new(),
                format!("cannot read dyld image-info array: {error:#}"),
            );
        }
    };
    let mut images = Vec::with_capacity(declared_count as usize);
    let mut diagnostic = None;
    let mut visited = HashSet::new();
    for (index, record) in array
        .as_chunks::<DYLD_IMAGE_INFO_SIZE>()
        .0
        .iter()
        .enumerate()
    {
        let record_address = info_array + (index * DYLD_IMAGE_INFO_SIZE) as u64;
        let load_address =
            u64::from_le_bytes(record[0..8].try_into().expect("8-byte image address"));
        let path_address =
            u64::from_le_bytes(record[8..16].try_into().expect("8-byte path address"));
        if load_address <= 0x1000
            || load_address >= 0x0000_8000_0000_0000
            || !visited.insert(load_address)
        {
            if diagnostic.is_none() {
                diagnostic = Some(format!(
                    "invalid or duplicate dyld image load address 0x{load_address:x} at index {index}"
                ));
            }
            continue;
        }
        let path = match read_user_string(image, user_root, path_address) {
            Ok(path)
                if path.chars().count() > 1
                    && path.chars().all(|character| !character.is_control()) =>
            {
                Some(path)
            }
            Ok(_) => {
                if diagnostic.is_none() {
                    diagnostic = Some(format!(
                        "dyld image path at 0x{path_address:x} is not a printable string"
                    ));
                }
                None
            }
            Err(error) => {
                if diagnostic.is_none() {
                    diagnostic = Some(format!(
                        "cannot read dyld image path at 0x{path_address:x}: {error:#}"
                    ));
                }
                None
            }
        };
        images.push(MacosDyldImage {
            image_load_address: load_address,
            image_info_virtual_address: record_address,
            image_file_path: path,
        });
    }
    MacosProcessDyldImages {
        pid: process.pid,
        name: process.name.clone(),
        kernel_virtual_address: process.kernel_virtual_address,
        all_image_info_address: Some(all_image_info),
        dyld_version: Some(version),
        declared_image_count: Some(declared_count),
        status: if diagnostic.is_none() && images.len() == declared_count as usize {
            "complete"
        } else {
            "incomplete"
        },
        images,
        diagnostic,
    }
}

fn read_user_string(image: &MemoryImage, root: u64, address: u64) -> Result<String> {
    anyhow::ensure!(
        address > 0x1000 && address < 0x0000_8000_0000_0000,
        "string pointer is not a user address"
    );
    let mut bytes = Vec::new();
    while bytes.len() < MAX_PATH_BYTES {
        let current = address + bytes.len() as u64;
        let remaining_page = 4096 - (current as usize & 0xfff);
        let amount = remaining_page.min(256).min(MAX_PATH_BYTES - bytes.len());
        let chunk = read_virtual_bytes(image, root, current, amount)?;
        if let Some(end) = chunk.iter().position(|byte| *byte == 0) {
            bytes.extend_from_slice(&chunk[..end]);
            return Ok(String::from_utf8_lossy(&bytes).into_owned());
        }
        bytes.extend_from_slice(&chunk);
    }
    anyhow::bail!("dyld image path has no NUL terminator within {MAX_PATH_BYTES} bytes")
}

fn partial_process(
    process: &MacosProcess,
    all_image_info_address: Option<u64>,
    version: Option<u32>,
    count: Option<u32>,
    images: Vec<MacosDyldImage>,
    diagnostic: String,
) -> MacosProcessDyldImages {
    MacosProcessDyldImages {
        pid: process.pid,
        name: process.name.clone(),
        kernel_virtual_address: process.kernel_virtual_address,
        all_image_info_address,
        dyld_version: version,
        declared_image_count: count,
        images,
        status: "incomplete",
        diagnostic: Some(diagnostic),
    }
}

fn selected_count_for_limit(
    processes: &[MacosProcess],
    pid_filter: Option<i32>,
    limit: usize,
) -> usize {
    processes
        .iter()
        .filter(|process| pid_filter.is_none_or(|pid| process.pid == pid))
        .count()
        .min(limit)
}

fn empty_result(
    status: &'static str,
    kernel_banner: Option<String>,
    result_limit: usize,
    limitations: Vec<String>,
) -> MacosDyldMapsResult {
    MacosDyldMapsResult {
        extractor: "macos_dyld_maps",
        status,
        kernel_banner,
        symbol_source: None,
        processes: Vec::new(),
        process_count: 0,
        image_count: 0,
        partial_count: 0,
        result_limit,
        truncated: false,
        completed_checks: Vec::new(),
        limitations,
    }
}

fn fields<'a>(isf: &'a Value, name: &str) -> Result<&'a Value> {
    isf.pointer(&format!("/user_types/{name}/fields"))
        .with_context(|| format!("ISF does not describe {name} fields"))
}

fn field_offset(fields: &Value, name: &str) -> Result<u64> {
    fields
        .get(name)
        .and_then(|field| field.get("offset"))
        .and_then(Value::as_u64)
        .with_context(|| format!("ISF does not describe field {name}"))
}

fn pointer_subtype_name(fields: &Value, name: &str) -> Result<String> {
    fields
        .pointer(&format!("/{name}/type/subtype/name"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .with_context(|| format!("ISF field {name} has no pointer subtype"))
}

#[cfg(test)]
mod tests {
    use super::{DYLD_ALL_IMAGE_INFOS_SIZE, DYLD_IMAGE_INFO_SIZE, MAX_IMAGES_PER_PROCESS};

    #[test]
    fn pins_the_validated_mavericks_64_bit_dyld_structure_bounds() {
        assert_eq!(DYLD_ALL_IMAGE_INFOS_SIZE, 28);
        assert_eq!(DYLD_IMAGE_INFO_SIZE, 24);
        assert_eq!(MAX_IMAGES_PER_PROCESS, 4096);
    }
}
