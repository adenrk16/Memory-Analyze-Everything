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
    scan_linux_processes, visit_linux_profiles_with,
};
use crate::x86_paging::read_virtual_range_x86_auto;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxBootTimeResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub boot_time_unix_nanoseconds: Option<i64>,
    pub boot_time_utc: Option<String>,
    pub time_namespace_status: &'static str,
    pub boot_times: Vec<LinuxBootTimeEntry>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxBootTimeEntry {
    pub time_namespace_id: Option<u32>,
    pub representative_pid: Option<u32>,
    pub boot_time_unix_nanoseconds: i64,
    pub boot_time_utc: String,
}

/// Recover the boot timestamp from the exact profile's relocated timekeeper.
/// Supports x86 and x86_64 ISFs exposing `tk_core` and signed 64-bit
/// `offs_real`/`offs_boot` members.
pub fn scan_linux_boottime(image: &MemoryImage) -> Result<LinuxBootTimeResult> {
    let tasks = scan_linux_processes(image, 100_000)?;
    scan_linux_boottime_with_tasks(image, &tasks)
}

pub(crate) fn scan_linux_boottime_with_tasks(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
) -> Result<LinuxBootTimeResult> {
    let banner = extract_linux_banners(image, 100)?
        .banners
        .into_iter()
        .next();
    let Some(banner) = banner else {
        return Ok(blocked(
            None,
            None,
            "Linux kernel version banner was not recovered",
        ));
    };
    let release = banner
        .banner
        .split_whitespace()
        .nth(2)
        .unwrap_or_default()
        .to_string();
    if release.is_empty() {
        return Ok(blocked(
            None,
            None,
            "Linux banner did not include a parseable kernel release",
        ));
    }

    let direct_map = infer_direct_map_base(&tasks.tasks);
    let mut result = None;
    visit_linux_profiles_with(
        &release,
        &banner.banner,
        parse_profile,
        |profile, layout| {
            let candidate =
                extract_with_profile(image, &profile, &layout, tasks, direct_map, &release);
            let try_another = candidate.status == "unsupported";
            result = Some(candidate);
            Ok(!try_another)
        },
    )?;
    Ok(result.unwrap_or_else(|| {
        blocked(
            Some(release),
            tasks.profile_source.clone(),
            "no exact-release ISF exposed a supported tk_core timekeeper layout",
        )
    }))
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct BootTimeLayout {
    pointer_width: usize,
    symbol_size: usize,
    timekeeper_offset: usize,
    offs_real: usize,
    offs_boot: usize,
    integer_offsets: bool,
    namespaces: Option<TimeNamespaceLayout>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TimeNamespaceLayout {
    pointer_width: usize,
    task_size: usize,
    task_nsproxy: usize,
    nsproxy_size: usize,
    nsproxy_time_ns: usize,
    time_namespace_size: usize,
    namespace_id: usize,
    namespace_offsets: usize,
    boottime_offset: usize,
    offset_seconds: usize,
    offset_nanoseconds: usize,
}

fn parse_profile(profile: &LinuxProfile) -> Option<BootTimeLayout> {
    let isf = profile.isf.as_ref()?;
    let pointer_width = isf_pointer_width(isf)?;
    if !matches!(pointer_width, 4 | 8) {
        return None;
    }
    let symbol_type = isf
        .pointer("/symbols/tk_core/type/name")?
        .as_str()?
        .to_string();
    let symbol_size = isf_structure_size(isf, &symbol_type)?;
    let timekeeper_offset = isf_member_offset(isf, &symbol_type, "timekeeper")?;
    let timekeeper_size = isf_structure_size(isf, "timekeeper")?;
    let offs_real = isf_member_offset(isf, "timekeeper", "offs_real")?;
    let offs_boot = isf_member_offset(isf, "timekeeper", "offs_boot")?;
    let real_type = isf_member_type(isf, "timekeeper", "offs_real")?;
    let boot_type = isf_member_type(isf, "timekeeper", "offs_boot")?;
    let integer_offsets = is_signed_64_type(&real_type, pointer_width)
        && is_signed_64_type(&boot_type, pointer_width);
    if !integer_offsets
        || timekeeper_offset.checked_add(timekeeper_size)? > symbol_size
        || offs_real.checked_add(8)? > timekeeper_size
        || offs_boot.checked_add(8)? > timekeeper_size
    {
        return None;
    }
    Some(BootTimeLayout {
        pointer_width,
        symbol_size,
        timekeeper_offset,
        offs_real,
        offs_boot,
        integer_offsets,
        namespaces: parse_time_namespace_layout(isf, pointer_width),
    })
}

fn parse_time_namespace_layout(
    isf: &serde_json::Value,
    pointer_width: usize,
) -> Option<TimeNamespaceLayout> {
    let task_size = isf_structure_size(isf, "task_struct")?;
    let task_nsproxy = isf_member_offset(isf, "task_struct", "nsproxy")?;
    let nsproxy_size = isf_structure_size(isf, "nsproxy")?;
    let nsproxy_time_ns = isf_member_offset(isf, "nsproxy", "time_ns")?;
    let time_namespace_size = isf_structure_size(isf, "time_namespace")?;
    let namespace_id = isf_member_offset(isf, "time_namespace", "inum")?;
    let namespace_offsets = isf_member_offset(isf, "time_namespace", "offsets")?;
    let boottime_offset = isf_member_offset(isf, "timens_offsets", "boottime")?;
    let offset_seconds = isf_member_offset(isf, "timespec64", "tv_sec")?;
    let offset_nanoseconds = isf_member_offset(isf, "timespec64", "tv_nsec")?;
    if task_nsproxy.checked_add(pointer_width)? > task_size
        || nsproxy_time_ns.checked_add(pointer_width)? > nsproxy_size
        || namespace_id.checked_add(4)? > time_namespace_size
        || namespace_offsets.checked_add(boottime_offset)? > time_namespace_size
        || namespace_offsets
            .checked_add(boottime_offset)?
            .checked_add(offset_seconds)?
            .checked_add(8)?
            > time_namespace_size
        || namespace_offsets
            .checked_add(boottime_offset)?
            .checked_add(offset_nanoseconds)?
            .checked_add(8)?
            > time_namespace_size
    {
        return None;
    }
    Some(TimeNamespaceLayout {
        pointer_width,
        task_size,
        task_nsproxy,
        nsproxy_size,
        nsproxy_time_ns,
        time_namespace_size,
        namespace_id,
        namespace_offsets,
        boottime_offset,
        offset_seconds,
        offset_nanoseconds,
    })
}

fn isf_member_type(isf: &serde_json::Value, structure: &str, member: &str) -> Option<String> {
    let ty = isf.pointer(&format!("/user_types/{structure}/fields/{member}/type"))?;
    if ty.get("kind")?.as_str()? == "base" {
        ty.get("name")?.as_str().map(str::to_string)
    } else {
        None
    }
}

fn is_signed_64_type(name: &str, pointer_width: usize) -> bool {
    matches!(name, "long long int" | "s64" | "__s64") || (pointer_width == 8 && name == "long int")
}

fn extract_with_profile(
    image: &MemoryImage,
    profile: &LinuxProfile,
    layout: &BootTimeLayout,
    tasks: &LinuxProcessResult,
    direct_map: Option<u64>,
    release: &str,
) -> LinuxBootTimeResult {
    if linux_symbol_address(profile, "tk_core").is_none() {
        return unsupported(release, profile, "exact profile does not define tk_core");
    }
    if !layout.integer_offsets {
        return unsupported(
            release,
            profile,
            "timekeeper offsets are not signed 64-bit nanosecond values",
        );
    }
    let resolved = if layout.pointer_width == 4 {
        resolve_kernel_symbol_runtime_x86(image, profile, &tasks.tasks, direct_map, "tk_core")
    } else {
        resolve_kernel_symbol_runtime(image, profile, &tasks.tasks, direct_map, "tk_core")
    };
    let Some((root, runtime_symbol)) = resolved else {
        return blocked(
            Some(release.into()),
            Some(profile.source.clone()),
            "tk_core relocation or kernel page-table mapping could not be validated",
        );
    };
    let Some(symbol_bytes) = read_kernel_range_for_arch(
        image,
        root,
        direct_map,
        layout.pointer_width,
        runtime_symbol,
        layout.symbol_size,
    ) else {
        return blocked(
            Some(release.into()),
            Some(profile.source.clone()),
            "relocated tk_core bytes are not fully readable",
        );
    };
    let Some(real_offset) = layout.timekeeper_offset.checked_add(layout.offs_real) else {
        return blocked(
            Some(release.into()),
            Some(profile.source.clone()),
            "tk_core member offset overflows",
        );
    };
    let Some(boot_offset) = layout.timekeeper_offset.checked_add(layout.offs_boot) else {
        return blocked(
            Some(release.into()),
            Some(profile.source.clone()),
            "tk_core member offset overflows",
        );
    };
    let Some(real) = read_i64(&symbol_bytes, real_offset) else {
        return blocked(
            Some(release.into()),
            Some(profile.source.clone()),
            "timekeeper.offs_real is truncated",
        );
    };
    let Some(boot) = read_i64(&symbol_bytes, boot_offset) else {
        return blocked(
            Some(release.into()),
            Some(profile.source.clone()),
            "timekeeper.offs_boot is truncated",
        );
    };
    let Some(boot_time_ns) = real.checked_sub(boot) else {
        return blocked(
            Some(release.into()),
            Some(profile.source.clone()),
            "boot-time arithmetic overflowed",
        );
    };
    let boot_time_utc = format_unix_nanoseconds(boot_time_ns);
    if boot_time_utc.is_none() {
        return blocked(
            Some(release.into()),
            Some(profile.source.clone()),
            "boot time is outside the supported UTC range",
        );
    }
    let (boot_times, time_namespace_status, namespace_limitations) = if let Some(layout) =
        &layout.namespaces
    {
        collect_time_namespace_boot_times(image, tasks, root, direct_map, layout, boot_time_ns)
    } else {
        (
            boot_time_entry(None, None, boot_time_ns)
                .into_iter()
                .collect(),
            "unsupported",
            vec![
                "The exact ISF does not expose time-namespace offsets; only the root boot time is reported.",
            ],
        )
    };
    LinuxBootTimeResult {
        extractor: "linux_boottime",
        status: match time_namespace_status {
            "complete" => "complete",
            "incomplete" => "incomplete",
            _ => "partial",
        },
        kernel_release: Some(release.to_string()),
        profile_source: Some(profile.source.clone()),
        boot_time_unix_nanoseconds: Some(boot_time_ns),
        boot_time_utc,
        time_namespace_status,
        boot_times,
        completed_checks: vec![
            "exact-release ISF describes tk_core and signed 64-bit timekeeper offsets on x86 or x86_64".into(),
            "tk_core relocation was resolved through captured kernel page tables".into(),
            "boot timestamp computed as timekeeper.offs_real minus timekeeper.offs_boot".into(),
            format!("time-namespace enumeration status: {time_namespace_status}"),
        ],
        limitations: vec![
            "Supports x86 and x86_64 ISFs with signed 64-bit nanosecond offs_real and offs_boot members.",
            "The result has not yet been image-compared with pinned Volatility output.",
        ].into_iter().chain(namespace_limitations).collect(),
    }
}

fn collect_time_namespace_boot_times(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    root: u64,
    direct_map: Option<u64>,
    layout: &TimeNamespaceLayout,
    root_boot_time_ns: i64,
) -> (Vec<LinuxBootTimeEntry>, &'static str, Vec<&'static str>) {
    let mut seen = std::collections::HashSet::new();
    let mut entries = Vec::new();
    let mut incomplete = false;
    for task in tasks
        .tasks
        .iter()
        .filter(|task| task.active_list_member == Some(true))
    {
        let Some(task_address) = task.physical_address else {
            incomplete = true;
            continue;
        };
        let Ok(task_bytes) = image.read_page_frame_range(task_address, layout.task_size) else {
            incomplete = true;
            continue;
        };
        let Some(nsproxy) = read_pointer(&task_bytes, layout.task_nsproxy, layout.pointer_width)
        else {
            incomplete = true;
            continue;
        };
        if nsproxy == 0 {
            if seen.insert(None)
                && let Some(entry) = boot_time_entry(None, Some(task.pid), root_boot_time_ns)
            {
                entries.push(entry);
            }
            continue;
        }
        let Some(nsproxy_bytes) = read_kernel_range_for_arch(
            image,
            root,
            direct_map,
            layout.pointer_width,
            nsproxy,
            layout.nsproxy_size,
        ) else {
            incomplete = true;
            continue;
        };
        let Some(time_namespace) =
            read_pointer(&nsproxy_bytes, layout.nsproxy_time_ns, layout.pointer_width)
        else {
            incomplete = true;
            continue;
        };
        if time_namespace == 0 {
            if seen.insert(None) {
                if let Some(entry) = boot_time_entry(None, Some(task.pid), root_boot_time_ns) {
                    entries.push(entry);
                }
            }
            continue;
        }
        let Some(namespace_bytes) = read_kernel_range_for_arch(
            image,
            root,
            direct_map,
            layout.pointer_width,
            time_namespace,
            layout.time_namespace_size,
        ) else {
            incomplete = true;
            continue;
        };
        let Some(namespace_id) = read_u32(&namespace_bytes, layout.namespace_id) else {
            incomplete = true;
            continue;
        };
        let Some(seconds_offset) = layout
            .namespace_offsets
            .checked_add(layout.boottime_offset)
            .and_then(|offset| offset.checked_add(layout.offset_seconds))
            .and_then(|offset| read_i64(&namespace_bytes, offset))
        else {
            incomplete = true;
            continue;
        };
        let Some(nanoseconds_offset) = layout
            .namespace_offsets
            .checked_add(layout.boottime_offset)
            .and_then(|offset| offset.checked_add(layout.offset_nanoseconds))
            .and_then(|offset| read_i64(&namespace_bytes, offset))
        else {
            incomplete = true;
            continue;
        };
        let Some(offset_ns) = seconds_offset
            .checked_mul(1_000_000_000)
            .and_then(|seconds| seconds.checked_add(nanoseconds_offset))
        else {
            incomplete = true;
            continue;
        };
        if !seen.insert(Some(namespace_id)) {
            continue;
        }
        let Some(namespace_boot_time) = root_boot_time_ns.checked_sub(offset_ns) else {
            incomplete = true;
            continue;
        };
        if let Some(entry) =
            boot_time_entry(Some(namespace_id), Some(task.pid), namespace_boot_time)
        {
            entries.push(entry);
        } else {
            incomplete = true;
        }
    }
    if entries.is_empty() {
        if let Some(entry) = boot_time_entry(None, None, root_boot_time_ns) {
            entries.push(entry);
        }
        incomplete = true;
    }
    let mut limitations = Vec::new();
    if tasks.active_list_status != "complete" {
        incomplete = true;
        limitations.push(
            "Time-namespace enumeration uses only tasks in a completely validated active list.",
        );
    }
    if tasks.truncated {
        incomplete = true;
        limitations.push(
            "The process/task result was truncated; additional time namespaces may be omitted.",
        );
    }
    if incomplete {
        limitations.push("Some active tasks did not expose readable time-namespace records.");
    }
    let status = if incomplete { "incomplete" } else { "complete" };
    (entries, status, limitations)
}

fn read_kernel_range_for_arch(
    image: &MemoryImage,
    root: u64,
    direct_map: Option<u64>,
    pointer_width: usize,
    address: u64,
    length: usize,
) -> Option<Vec<u8>> {
    if pointer_width == 4 {
        read_virtual_range_x86_auto(image, root, address, length).ok()
    } else {
        read_kernel_virtual_range(image, root, direct_map, address, length)
    }
}

fn boot_time_entry(
    namespace_id: Option<u32>,
    representative_pid: Option<u32>,
    timestamp: i64,
) -> Option<LinuxBootTimeEntry> {
    Some(LinuxBootTimeEntry {
        time_namespace_id: namespace_id,
        representative_pid,
        boot_time_unix_nanoseconds: timestamp,
        boot_time_utc: format_unix_nanoseconds(timestamp)?,
    })
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn read_i64(bytes: &[u8], offset: usize) -> Option<i64> {
    Some(i64::from_le_bytes(
        bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?,
    ))
}

pub(crate) fn format_unix_nanoseconds(timestamp: i64) -> Option<String> {
    let seconds = timestamp.div_euclid(1_000_000_000);
    let nanos = timestamp.rem_euclid(1_000_000_000);
    let days = seconds.div_euclid(86_400);
    let day_seconds = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days)?;
    if !(0..=9999).contains(&year) {
        return None;
    }
    let hour = day_seconds / 3600;
    let minute = day_seconds % 3600 / 60;
    let second = day_seconds % 60;
    let fraction = if nanos == 0 {
        String::new()
    } else {
        format!(".{nanos:09}").trim_end_matches('0').to_string()
    };
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}{fraction}Z"
    ))
}

fn civil_from_days(days_since_epoch: i64) -> Option<(i64, i64, i64)> {
    let z = days_since_epoch.checked_add(719_468)?;
    let era = if z >= 0 { z } else { z - 146_096 }.div_euclid(146_097);
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    year += i64::from(month <= 2);
    Some((year, month, day))
}

fn unsupported(
    release: &str,
    profile: &LinuxProfile,
    message: &'static str,
) -> LinuxBootTimeResult {
    blocked(Some(release.into()), Some(profile.source.clone()), message)
}

fn blocked(
    release: Option<String>,
    source: Option<String>,
    message: &'static str,
) -> LinuxBootTimeResult {
    LinuxBootTimeResult {
        extractor: "linux_boottime",
        status: "incomplete",
        kernel_release: release,
        profile_source: source,
        boot_time_unix_nanoseconds: None,
        boot_time_utc: None,
        time_namespace_status: "incomplete",
        boot_times: Vec::new(),
        completed_checks: Vec::new(),
        limitations: vec![message],
    }
}
