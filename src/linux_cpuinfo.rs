use anyhow::Result;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::linux_banner::extract_linux_banners;
use crate::linux_dmesg::{
    read_kernel_virtual_range, resolve_kernel_symbol_runtime, resolve_kernel_symbol_runtime_x86,
};
use crate::linux_process_memory::{
    infer_direct_map_base, isf_member_offset, isf_structure_size, read_pointer,
};
use crate::linux_processes::{
    LinuxProcessResult, LinuxProfile, isf_pointer_width, linux_symbol_address,
    parse_task_layout_from_profile, scan_linux_processes, visit_linux_profiles_with,
};
use crate::x86_paging::read_virtual_range_x86_auto;

const MAX_CPUS: usize = 256;
const VENDOR_BYTES: usize = 16;
const MODEL_BYTES: usize = 64;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxCpuInfo {
    pub processor: usize,
    pub vendor: Option<String>,
    pub model: Option<String>,
    pub cpuinfo_kernel_address: Option<u64>,
    pub status: &'static str,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxCpuInfoResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub source: Option<&'static str>,
    pub online_cpu_count: usize,
    pub result_limit: usize,
    pub cpus: Vec<LinuxCpuInfo>,
    pub diagnostic: Option<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CpuInfoLayout {
    pointer_width: usize,
    size: usize,
    vendor: usize,
    model: usize,
}

pub fn scan_linux_cpuinfo(image: &MemoryImage, max_results: usize) -> Result<LinuxCpuInfoResult> {
    let tasks = scan_linux_processes(image, 100_000)?;
    scan_linux_cpuinfo_with_tasks(image, &tasks, max_results)
}

pub(crate) fn scan_linux_cpuinfo_with_tasks(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    max_results: usize,
) -> Result<LinuxCpuInfoResult> {
    let max_results = max_results.clamp(1, MAX_CPUS);
    let Some(release) = tasks.kernel_release.as_deref() else {
        return Ok(empty(
            tasks,
            max_results,
            "blocked",
            "Linux kernel release is unavailable",
        ));
    };
    let Some(banner) = extract_linux_banners(image, 100)?
        .banners
        .into_iter()
        .find(|banner| banner.banner.split_whitespace().nth(2) == Some(release))
    else {
        return Ok(empty(
            tasks,
            max_results,
            "blocked",
            "Linux banner is unavailable for exact-profile matching",
        ));
    };
    let Some(direct_map) = infer_direct_map_base(&tasks.tasks) else {
        return Ok(empty(
            tasks,
            max_results,
            "incomplete",
            "kernel direct-map base could not be inferred",
        ));
    };

    let mut result = None;
    visit_linux_profiles_with(
        release,
        &banner.banner,
        parse_cpuinfo_layout,
        |profile, layout| {
            if tasks.profile_source.as_deref() != Some(profile.source.as_str()) {
                return Ok(false);
            }
            result = Some(scan_profile(
                image,
                tasks,
                &profile,
                layout,
                direct_map,
                max_results,
            ));
            Ok(true)
        },
    )?;
    Ok(result.unwrap_or_else(|| {
        empty(
            tasks,
            max_results,
            "unsupported",
            "the exact profile does not describe cpuinfo_x86 vendor and model fields",
        )
    }))
}

fn parse_cpuinfo_layout(profile: &LinuxProfile) -> Option<CpuInfoLayout> {
    let pointer_width = profile
        .isf
        .as_ref()
        .and_then(isf_pointer_width)
        .or_else(|| parse_task_layout_from_profile(profile).map(|layout| layout.pointer_width))?;
    if !matches!(pointer_width, 4 | 8) {
        return None;
    }
    let (size, vendor, model) = if let Some(isf) = profile.isf.as_ref() {
        (
            isf_structure_size(isf, "cpuinfo_x86")?,
            isf_member_offset(isf, "cpuinfo_x86", "x86_vendor_id")?,
            isf_member_offset(isf, "cpuinfo_x86", "x86_model_id")?,
        )
    } else {
        (
            crate::linux_process_memory::dwarf_structure_size(&profile.dwarf, "cpuinfo_x86")?,
            crate::linux_process_memory::dwarf_member_offset(
                &profile.dwarf,
                "cpuinfo_x86",
                "x86_vendor_id",
            )?,
            crate::linux_process_memory::dwarf_member_offset(
                &profile.dwarf,
                "cpuinfo_x86",
                "x86_model_id",
            )?,
        )
    };
    if vendor.checked_add(VENDOR_BYTES)? > size || model.checked_add(MODEL_BYTES)? > size {
        return None;
    }
    Some(CpuInfoLayout {
        pointer_width,
        size,
        vendor,
        model,
    })
}

fn scan_profile(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    profile: &LinuxProfile,
    layout: CpuInfoLayout,
    direct_map: u64,
    result_limit: usize,
) -> LinuxCpuInfoResult {
    let Some(init_task) = linux_symbol_address(profile, "init_task") else {
        return empty(
            tasks,
            result_limit,
            "unsupported",
            "profile init_task symbol is unavailable",
        );
    };
    let resolved = if layout.pointer_width == 4 {
        resolve_kernel_symbol_runtime_x86(
            image,
            profile,
            &tasks.tasks,
            Some(direct_map),
            "init_task",
        )
    } else {
        resolve_kernel_symbol_runtime(image, profile, &tasks.tasks, Some(direct_map), "init_task")
    };
    let Some((root, runtime_init_task)) = resolved else {
        return empty(
            tasks,
            result_limit,
            "incomplete",
            "init_task could not be relocated through validated kernel page tables",
        );
    };
    let Some(slide) = signed_delta(runtime_init_task, init_task) else {
        return empty(
            tasks,
            result_limit,
            "incomplete",
            "kernel relocation cannot be represented as a signed 64-bit value",
        );
    };

    let online_symbol = ["cpu_online_bits", "cpu_present_map", "__cpu_present_mask"]
        .into_iter()
        .find(|name| linux_symbol_address(profile, name).is_some());
    let Some(online_symbol) = online_symbol else {
        return empty(
            tasks,
            result_limit,
            "unsupported",
            "online CPU bitmap symbols are unavailable",
        );
    };
    let Some(online_address) =
        apply_delta(linux_symbol_address(profile, online_symbol).unwrap(), slide)
    else {
        return empty(
            tasks,
            result_limit,
            "incomplete",
            "online CPU bitmap relocation overflowed",
        );
    };
    let cpu_limit = if online_symbol == "__cpu_present_mask" {
        MAX_CPUS
    } else {
        layout.pointer_width * 8
    };
    let bitmap = read_kernel_range_for_arch(
        image,
        root,
        direct_map,
        layout.pointer_width,
        online_address,
        cpu_limit.div_ceil(8),
    );
    let Some(bitmap) = bitmap else {
        return empty(
            tasks,
            result_limit,
            "incomplete",
            "online CPU bitmap is unreadable",
        );
    };
    let online_cpus = (0..cpu_limit)
        .filter(|cpu| {
            bitmap
                .get(cpu / 8)
                .is_some_and(|byte| byte & (1 << (cpu % 8)) != 0)
        })
        .collect::<Vec<_>>();
    if online_cpus.is_empty() {
        return empty(
            tasks,
            result_limit,
            "incomplete",
            "the recovered online CPU bitmap contains no online processors",
        );
    }

    let per_cpu_symbol = ["cpu_info", "per_cpu__cpu_info"]
        .into_iter()
        .find_map(|name| linux_symbol_address(profile, name).map(|address| (name, address)));
    let boot_symbol = linux_symbol_address(profile, "boot_cpu_data");
    let mut cpus = Vec::new();
    let source;
    let per_cpu_offsets_symbol = linux_symbol_address(profile, "__per_cpu_offset");
    if let (Some((_, per_cpu_address)), Some(offsets_address)) =
        (per_cpu_symbol, per_cpu_offsets_symbol)
    {
        source = Some("per_cpu_cpu_info");
        let Some(offsets_runtime) = apply_delta(offsets_address, slide) else {
            return empty(
                tasks,
                result_limit,
                "incomplete",
                "per-CPU offset table relocation overflowed",
            );
        };
        let offset_count = online_cpus.iter().max().copied().unwrap_or(0) + 1;
        let Some(offset_bytes_len) = offset_count.checked_mul(layout.pointer_width) else {
            return empty(
                tasks,
                result_limit,
                "incomplete",
                "per-CPU offset table size overflowed",
            );
        };
        let Some(offset_bytes) = read_kernel_range_for_arch(
            image,
            root,
            direct_map,
            layout.pointer_width,
            offsets_runtime,
            offset_bytes_len,
        ) else {
            return empty(
                tasks,
                result_limit,
                "incomplete",
                "per-CPU offset table is unreadable",
            );
        };
        for cpu in online_cpus.iter().copied().take(result_limit) {
            let per_cpu_offset = read_pointer(
                &offset_bytes,
                cpu * layout.pointer_width,
                layout.pointer_width,
            )
            .unwrap_or(0);
            let Some(address) = apply_delta(per_cpu_address, slide)
                .and_then(|base| base.checked_add(per_cpu_offset))
            else {
                cpus.push(unavailable_cpu(cpu, "per-CPU cpu_info address overflowed"));
                continue;
            };
            cpus.push(read_cpu(image, root, direct_map, address, cpu, layout));
        }
    } else if let Some(boot_cpu_data) = boot_symbol {
        source = Some("boot_cpu_data");
        let Some(address) = apply_delta(boot_cpu_data, slide) else {
            return empty(
                tasks,
                result_limit,
                "incomplete",
                "boot_cpu_data relocation overflowed",
            );
        };
        cpus.push(read_cpu(image, root, direct_map, address, 0, layout));
    } else {
        return empty(
            tasks,
            result_limit,
            "unsupported",
            "neither per-CPU cpu_info nor boot_cpu_data is available",
        );
    }

    let resolved = cpus.iter().filter(|cpu| cpu.status == "found").count();
    let truncated = online_cpus.len() > result_limit;
    let only_boot_cpu = source == Some("boot_cpu_data");
    let status =
        if resolved == cpus.len() && !truncated && (!only_boot_cpu || online_cpus.len() <= 1) {
            "complete"
        } else {
            "incomplete"
        };
    LinuxCpuInfoResult {
        extractor: "linux_cpuinfo",
        status,
        kernel_release: tasks.kernel_release.clone(),
        profile_source: Some(profile.source.clone()),
        source,
        online_cpu_count: online_cpus.len(),
        result_limit,
        cpus,
        diagnostic: None,
        completed_checks: vec![
            "matched the exact kernel profile and relocated init_task through captured page tables".into(),
            format!("read the online processor bitmap from {online_symbol}"),
        ],
        limitations: vec![
            "Supports x86 and x86_64 profiles with cpuinfo_x86 vendor and model fields.".into(),
            "The online bitmap scan is bounded to 256 processor IDs, and per-CPU extraction requires __per_cpu_offset.".into(),
            "When only boot_cpu_data is available, Volatility's single-CPU path is reproduced and only processor 0 is returned.".into(),
            "Image comparison with Volatility remains pending.".into(),
        ],
    }
}

fn read_cpu(
    image: &MemoryImage,
    root: u64,
    direct_map: u64,
    address: u64,
    processor: usize,
    layout: CpuInfoLayout,
) -> LinuxCpuInfo {
    let Some(bytes) = read_kernel_range_for_arch(
        image,
        root,
        direct_map,
        layout.pointer_width,
        address,
        layout.size,
    ) else {
        return unavailable_cpu(processor, "cpuinfo_x86 bytes are unreadable");
    };
    let vendor = bytes
        .get(layout.vendor..layout.vendor + VENDOR_BYTES)
        .map(decode_c_string);
    let model = bytes
        .get(layout.model..layout.model + MODEL_BYTES)
        .map(decode_c_string);
    LinuxCpuInfo {
        processor,
        vendor,
        model,
        cpuinfo_kernel_address: Some(address),
        status: "found",
        diagnostic: None,
    }
}

fn read_kernel_range_for_arch(
    image: &MemoryImage,
    root: u64,
    direct_map: u64,
    pointer_width: usize,
    address: u64,
    length: usize,
) -> Option<Vec<u8>> {
    if pointer_width == 4 {
        read_virtual_range_x86_auto(image, root, address, length).ok()
    } else {
        read_kernel_virtual_range(image, root, Some(direct_map), address, length)
    }
}

fn decode_c_string(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).trim().to_string()
}

fn unavailable_cpu(processor: usize, diagnostic: &str) -> LinuxCpuInfo {
    LinuxCpuInfo {
        processor,
        vendor: None,
        model: None,
        cpuinfo_kernel_address: None,
        status: "incomplete",
        diagnostic: Some(diagnostic.into()),
    }
}

fn signed_delta(left: u64, right: u64) -> Option<i64> {
    i64::try_from(i128::from(left) - i128::from(right)).ok()
}

fn apply_delta(address: u64, delta: i64) -> Option<u64> {
    u64::try_from(i128::from(address) + i128::from(delta)).ok()
}

fn empty(
    tasks: &LinuxProcessResult,
    result_limit: usize,
    status: &'static str,
    diagnostic: &str,
) -> LinuxCpuInfoResult {
    LinuxCpuInfoResult {
        extractor: "linux_cpuinfo",
        status,
        kernel_release: tasks.kernel_release.clone(),
        profile_source: tasks.profile_source.clone(),
        source: None,
        online_cpu_count: 0,
        result_limit,
        cpus: Vec::new(),
        diagnostic: Some(diagnostic.into()),
        completed_checks: Vec::new(),
        limitations: vec![diagnostic.into()],
    }
}
