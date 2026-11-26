use anyhow::Result;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::linux_banner::extract_linux_banners;
use crate::linux_dmesg::{
    read_kernel_virtual_range, resolve_kernel_symbol_runtime, resolve_kernel_symbol_runtime_x86,
};
use crate::linux_process_memory::{dwarf_member_offset, infer_direct_map_base, isf_member_offset};
use crate::linux_processes::{
    LinuxProcessResult, LinuxProfile, isf_pointer_width, linux_symbol_address,
    parse_task_layout_from_profile, scan_linux_processes, visit_linux_profiles_with,
};
use crate::x86_paging::read_virtual_range_x86_auto;

const X86_LINK_BASE: u64 = 0xc000_0000;
const X86_64_LINK_BASE: u64 = 0xffff_ffff_8000_0000;
const INIT_TASK_VALIDATION_BYTES: usize = 128;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxAslrShiftResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub architecture: Option<&'static str>,
    pub profile_init_task: Option<u64>,
    pub runtime_init_task: Option<u64>,
    pub physical_init_task: Option<u64>,
    pub virtual_shift: Option<i64>,
    pub physical_shift: Option<i64>,
    pub physical_shift_reference_virtual_base: u64,
    pub diagnostic: Option<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

pub fn scan_linux_aslr_shift(image: &MemoryImage) -> Result<LinuxAslrShiftResult> {
    let tasks = scan_linux_processes(image, 100_000)?;
    scan_linux_aslr_shift_with_tasks(image, &tasks)
}

pub(crate) fn scan_linux_aslr_shift_with_tasks(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
) -> Result<LinuxAslrShiftResult> {
    let Some(release) = tasks.kernel_release.as_deref() else {
        return Ok(empty(
            tasks,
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
            "blocked",
            "Linux banner is unavailable for exact-profile matching",
        ));
    };
    let mut result = None;
    visit_linux_profiles_with(
        release,
        &banner.banner,
        parse_aslr_profile,
        |profile, pointer_width| {
            if tasks.profile_source.as_deref() != Some(profile.source.as_str()) {
                return Ok(false);
            }
            result = Some(calculate_shifts(image, tasks, &profile, pointer_width));
            Ok(true)
        },
    )?;
    Ok(result.unwrap_or_else(|| {
        empty(
            tasks,
            "unsupported",
            "the selected profile does not provide a supported x86 or x86_64 init_task symbol",
        )
    }))
}

fn parse_aslr_profile(profile: &LinuxProfile) -> Option<usize> {
    let pointer_width = profile
        .isf
        .as_ref()
        .and_then(isf_pointer_width)
        .or_else(|| parse_task_layout_from_profile(profile).map(|layout| layout.pointer_width))?;
    let x86_thread_layout = profile
        .isf
        .as_ref()
        .and_then(|isf| isf_member_offset(isf, "thread_struct", "sp0"))
        .or_else(|| dwarf_member_offset(&profile.dwarf, "thread_struct", "sp0"))
        .is_some();
    (matches!(pointer_width, 4 | 8)
        && x86_thread_layout
        && linux_symbol_address(profile, "init_task").is_some())
    .then_some(pointer_width)
}

fn calculate_shifts(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    profile: &LinuxProfile,
    pointer_width: usize,
) -> LinuxAslrShiftResult {
    let link_base = if pointer_width == 4 {
        X86_LINK_BASE
    } else {
        X86_64_LINK_BASE
    };
    let architecture = if pointer_width == 4 { "x86" } else { "x86_64" };
    let incomplete = |diagnostic: &str| LinuxAslrShiftResult {
        extractor: "linux_aslr_shift",
        status: "incomplete",
        kernel_release: tasks.kernel_release.clone(),
        profile_source: Some(profile.source.clone()),
        architecture: Some(architecture),
        profile_init_task: linux_symbol_address(profile, "init_task"),
        runtime_init_task: None,
        physical_init_task: None,
        virtual_shift: None,
        physical_shift: None,
        physical_shift_reference_virtual_base: link_base,
        diagnostic: Some(diagnostic.into()),
        completed_checks: Vec::new(),
        limitations: limitations(),
    };
    let Some(init_task) = tasks
        .tasks
        .iter()
        .find(|task| task.pid == 0 && task.tgid == 0 && task.comm == "swapper/0")
    else {
        return incomplete("the PID 0 swapper task candidate was not recovered");
    };
    let (Some(profile_init_task), Some(physical_init_task)) = (
        linux_symbol_address(profile, "init_task"),
        init_task.physical_address,
    ) else {
        return incomplete("profile or captured physical init_task address is unavailable");
    };
    let Some(direct_map) = infer_direct_map_base(&tasks.tasks) else {
        return incomplete("kernel direct-map base could not be inferred");
    };
    let resolved = if pointer_width == 4 {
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
        return incomplete("init_task could not be relocated through validated kernel page tables");
    };
    if init_task.kernel_virtual_address != Some(runtime_init_task) {
        return incomplete(
            "relocated init_task address does not match the recovered PID 0 task candidate",
        );
    }
    let virtual_bytes = if pointer_width == 4 {
        read_virtual_range_x86_auto(image, root, runtime_init_task, INIT_TASK_VALIDATION_BYTES).ok()
    } else {
        read_kernel_virtual_range(
            image,
            root,
            Some(direct_map),
            runtime_init_task,
            INIT_TASK_VALIDATION_BYTES,
        )
    };
    let Some(virtual_bytes) = virtual_bytes else {
        return incomplete("relocated init_task bytes are unreadable through kernel page tables");
    };
    let Ok(physical_bytes) =
        image.read_page_frame_range(physical_init_task, INIT_TASK_VALIDATION_BYTES)
    else {
        return incomplete("captured physical init_task bytes are unreadable");
    };
    if virtual_bytes != physical_bytes {
        return incomplete(
            "virtual init_task bytes differ from the recovered physical PID 0 candidate",
        );
    }
    let Some(virtual_delta) = signed_delta(runtime_init_task, profile_init_task) else {
        return incomplete("virtual shift cannot be represented as a signed 64-bit value");
    };
    if profile_init_task < link_base {
        return incomplete("profile init_task lies below the selected architecture link base");
    }
    let Some(reference_offset) = runtime_init_task.checked_sub(link_base) else {
        return incomplete("runtime init_task lies below the selected architecture link base");
    };
    let Some(physical_delta) = signed_delta(physical_init_task, reference_offset) else {
        return incomplete("physical shift cannot be represented as a signed 64-bit value");
    };
    if virtual_delta % 4096 != 0 || physical_delta % 4096 != 0 {
        return incomplete("computed shifts are not page-aligned");
    }
    LinuxAslrShiftResult {
        extractor: "linux_aslr_shift",
        status: "complete",
        kernel_release: tasks.kernel_release.clone(),
        profile_source: Some(profile.source.clone()),
        architecture: Some(architecture),
        profile_init_task: Some(profile_init_task),
        runtime_init_task: Some(runtime_init_task),
        physical_init_task: Some(physical_init_task),
        virtual_shift: Some(virtual_delta),
        physical_shift: Some(physical_delta),
        physical_shift_reference_virtual_base: link_base,
        diagnostic: None,
        completed_checks: vec![
            format!(
                "matched profile init_task 0x{profile_init_task:x} to runtime address 0x{runtime_init_task:x}"
            ),
            format!(
                "compared {INIT_TASK_VALIDATION_BYTES} virtual init_task bytes against the recovered physical PID 0 task"
            ),
            "computed page-aligned virtual and physical shifts".into(),
        ],
        limitations: limitations(),
    }
}

fn signed_delta(left: u64, right: u64) -> Option<i64> {
    let delta = i128::from(left) - i128::from(right);
    i64::try_from(delta).ok()
}

fn limitations() -> Vec<String> {
    vec![
        "Currently supports x86 and x86_64 exact profiles with an init_task symbol and recovered PID 0 task; 32-bit profiles must use the conventional 0xc0000000 kernel virtual base.".into(),
        "physical_shift is relative to the reported architecture link base (0xc0000000 for x86 or 0xffffffff80000000 for x86_64); kernels linked at another base require interpreting that reference.".into(),
        "This reports shifts for the captured kernel and does not identify why relocation occurred or validate every symbol in the profile.".into(),
        "Image comparison with Volatility is pending.".into(),
    ]
}

fn empty(
    tasks: &LinuxProcessResult,
    status: &'static str,
    diagnostic: &str,
) -> LinuxAslrShiftResult {
    LinuxAslrShiftResult {
        extractor: "linux_aslr_shift",
        status,
        kernel_release: tasks.kernel_release.clone(),
        profile_source: tasks.profile_source.clone(),
        architecture: None,
        profile_init_task: None,
        runtime_init_task: None,
        physical_init_task: None,
        virtual_shift: None,
        physical_shift: None,
        physical_shift_reference_virtual_base: X86_64_LINK_BASE,
        diagnostic: Some(diagnostic.into()),
        completed_checks: Vec::new(),
        limitations: limitations(),
    }
}
