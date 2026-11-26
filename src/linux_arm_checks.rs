use anyhow::Result;
use serde::Serialize;
use serde_json::Value;
use std::collections::HashMap;

use crate::image::MemoryImage;
use crate::linux_banner::extract_linux_banners;
use crate::linux_processes::{
    LinuxProfile, isf_pointer_width, linux_symbol_address, parse_task_layout_from_profile,
    scan_linux_processes, visit_linux_profiles_with,
};

const ARM_PAGE_OFFSETS: [u64; 4] = [0xc000_0000, 0xb000_0000, 0x8000_0000, 0x4000_0000];
const MAX_SYSCALLS: usize = 65_536;
const MAX_PROFILE_SYMBOLS: usize = 2_000_000;
const MAX_VECTOR_INSTRUCTIONS: usize = 1024;
const ARM_VECTOR_LDR_PC_MASK: u32 = 0xffff_f000;
const ARM_VECTOR_LDR_PC: u32 = 0xe59f_f000;
const ARM_SWI_TABLE_ADD_MASK: u32 = 0xffff_ff00;
const ARM_SWI_TABLE_ADD: u32 = 0xe28f_8000;
const ARM_SWI_COUNT_CMP_MASK: u32 = 0xffff_0000;
const ARM_SWI_COUNT_CMP: u32 = 0xe357_0000;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxArmCheckFinding {
    pub check: String,
    pub status: &'static str,
    pub address: Option<u64>,
    pub information: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxCheckEvtArmResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub vector_swi_symbol: Option<u64>,
    pub vector_page_physical_address: Option<u64>,
    pub findings: Vec<LinuxArmCheckFinding>,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxArmSyscall {
    pub index: usize,
    pub handler_address: u64,
    pub handler_symbol: Option<String>,
    pub appears_hooked: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxCheckSyscallArmResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub vector_swi_symbol: Option<u64>,
    pub syscall_table_symbol: Option<u64>,
    pub syscall_table_physical_address: Option<u64>,
    pub syscall_count: usize,
    pub syscalls: Vec<LinuxArmSyscall>,
    pub hooked_count: usize,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ArmSymbols {
    vector_swi: u64,
    sys_call_table: Option<u64>,
    function_addresses: HashMap<u64, String>,
}

pub fn scan_linux_check_evt_arm(image: &MemoryImage) -> Result<LinuxCheckEvtArmResult> {
    let tasks = scan_linux_processes(image, 100_000)?;
    let Some(release) = tasks.kernel_release.as_deref() else {
        return Ok(blocked_evt(
            None,
            tasks.profile_source.clone(),
            "Linux kernel release is unavailable",
        ));
    };
    let banner = extract_linux_banners(image, 100)?
        .banners
        .into_iter()
        .find(|candidate| candidate.banner.split_whitespace().nth(2) == Some(release));
    let Some(banner) = banner else {
        return Ok(blocked_evt(
            Some(release.into()),
            tasks.profile_source.clone(),
            "exact kernel banner was not recovered",
        ));
    };
    let mut result = None;
    visit_linux_profiles_with(
        release,
        &banner.banner,
        |profile| parse_arm_symbols(profile, false),
        |profile, symbols| {
            if tasks
                .profile_source
                .as_deref()
                .is_some_and(|source| source != profile.source)
            {
                return Ok(false);
            }
            result = Some(check_evt_arm_with_profile(
                image, release, &profile, symbols,
            ));
            Ok(true)
        },
    )?;
    Ok(result.unwrap_or_else(|| {
        blocked_evt(
            Some(release.into()),
            tasks.profile_source.clone(),
            "no exact-compatible 32-bit ARM profile contains vector_swi",
        )
    }))
}

pub fn scan_linux_check_syscall_arm(image: &MemoryImage) -> Result<LinuxCheckSyscallArmResult> {
    let tasks = scan_linux_processes(image, 100_000)?;
    let Some(release) = tasks.kernel_release.as_deref() else {
        return Ok(blocked_syscall(
            None,
            tasks.profile_source.clone(),
            "Linux kernel release is unavailable",
        ));
    };
    let banner = extract_linux_banners(image, 100)?
        .banners
        .into_iter()
        .find(|candidate| candidate.banner.split_whitespace().nth(2) == Some(release));
    let Some(banner) = banner else {
        return Ok(blocked_syscall(
            Some(release.into()),
            tasks.profile_source.clone(),
            "exact kernel banner was not recovered",
        ));
    };
    let mut result = None;
    visit_linux_profiles_with(
        release,
        &banner.banner,
        |profile| parse_arm_symbols(profile, true),
        |profile, symbols| {
            if tasks
                .profile_source
                .as_deref()
                .is_some_and(|source| source != profile.source)
            {
                return Ok(false);
            }
            result = Some(check_syscall_arm_with_profile(
                image, release, &profile, symbols,
            ));
            Ok(true)
        },
    )?;
    Ok(result.unwrap_or_else(|| {
        blocked_syscall(
            Some(release.into()),
            tasks.profile_source.clone(),
            "no exact-compatible 32-bit ARM profile exposes vector_swi and sys_call_table",
        )
    }))
}

fn parse_arm_symbols(profile: &LinuxProfile, need_table: bool) -> Option<ArmSymbols> {
    let pointer_width = parse_task_layout_from_profile(profile)
        .map(|layout| layout.pointer_width)
        .or_else(|| profile.isf.as_ref().and_then(isf_pointer_width))?;
    if pointer_width != 4 {
        return None;
    }
    let vector_swi = linux_symbol_address(profile, "vector_swi")?;
    let sys_call_table = linux_symbol_address(profile, "sys_call_table");
    if need_table && sys_call_table.is_none() {
        return None;
    }
    let mut function_addresses = HashMap::new();
    if let Some(system_map) = &profile.system_map {
        for line in system_map.lines().take(MAX_PROFILE_SYMBOLS) {
            let mut fields = line.split_whitespace();
            let (Some(address), Some(_kind), Some(name)) =
                (fields.next(), fields.next(), fields.next())
            else {
                continue;
            };
            if let Ok(address) = u64::from_str_radix(address, 16) {
                function_addresses
                    .entry(address & 0xffff_ffff)
                    .or_insert_with(|| name.to_string());
            }
        }
    }
    if let Some(symbols) = profile
        .isf
        .as_ref()
        .and_then(|isf| isf.get("symbols"))
        .and_then(Value::as_object)
    {
        for (name, symbol) in symbols.iter().take(MAX_PROFILE_SYMBOLS) {
            if let Some(address) = symbol.get("address").and_then(Value::as_u64) {
                function_addresses
                    .entry(address & 0xffff_ffff)
                    .or_insert_with(|| name.clone());
            }
        }
    }
    Some(ArmSymbols {
        vector_swi,
        sys_call_table,
        function_addresses,
    })
}

fn check_evt_arm_with_profile(
    image: &MemoryImage,
    release: &str,
    profile: &LinuxProfile,
    symbols: ArmSymbols,
) -> LinuxCheckEvtArmResult {
    let mut diagnostics = Vec::new();
    let mut findings = Vec::new();
    let vector = find_swi_vector(image, symbols.vector_swi);
    match vector {
        Some((physical, instruction, target)) => {
            findings.push(LinuxArmCheckFinding {
                check: "SWI Offset Instruction".into(),
                status: "PASS",
                address: Some(physical),
                information: format!("LDR PC vector instruction 0x{instruction:08x} validated at physical 0x{physical:x}"),
            });
            findings.push(LinuxArmCheckFinding {
                check: "vector_swi address".into(),
                status: if target == (symbols.vector_swi as u32) {
                    "PASS"
                } else {
                    "FAIL"
                },
                address: Some(u64::from(target)),
                information: format!(
                    "vector points to 0x{target:08x}; profile vector_swi is 0x{:08x}",
                    symbols.vector_swi as u32
                ),
            });
        }
        None => {
            diagnostics.push("could not locate a validated high-vector SWI LDR-PC instruction and literal in captured physical memory".into());
            findings.push(LinuxArmCheckFinding {
                check: "SWI Offset Instruction".into(),
                status: "UNAVAILABLE",
                address: None,
                information: "ARM high-vector page was not located".into(),
            });
        }
    }
    let vector_function_physical = find_arm_symbol_physical(image, symbols.vector_swi);
    match vector_function_physical {
        Some((physical, opcode_address, opcode)) => findings.push(LinuxArmCheckFinding {
            check: "vector_swi code modification".into(),
            status: "PASS",
            address: Some(opcode_address),
            information: format!("expected ADD r8, pc, #imm opcode 0x{opcode:08x} found in vector_swi at physical 0x{physical:x}"),
        }),
        None => {
            diagnostics.push("vector_swi could not be translated through the supported 32-bit linear-map offsets or its syscall-table ADD signature was not found".into());
            findings.push(LinuxArmCheckFinding {
                check: "vector_swi code modification".into(),
                status: "UNAVAILABLE",
                address: None,
                information: "vector_swi code signature could not be validated".into(),
            });
        }
    }
    let failed = findings.iter().any(|finding| finding.status == "FAIL");
    let unavailable = findings
        .iter()
        .any(|finding| finding.status == "UNAVAILABLE");
    LinuxCheckEvtArmResult {
        extractor: "linux_check_evt_arm",
        status: if failed { "findings" } else if unavailable { "incomplete" } else { "complete" },
        kernel_release: Some(release.into()),
        profile_source: Some(profile.source.clone()),
        vector_swi_symbol: Some(symbols.vector_swi),
        vector_page_physical_address: vector.map(|(physical, _, _)| physical & !0xfff),
        findings,
        diagnostics,
        completed_checks: vec!["ARM high-vector SWI instruction/literal and vector_swi syscall-table instruction signature were checked against an exact-release profile.".into()],
        limitations: vec![
            "Supports 32-bit ARM Linux high vectors and the conventional linear-map page offsets used by Volatility 2's ARM profile path. ARM LPAE/short-descriptor translation, VBAR relocation, KASLR, and image comparison remain pending.",
            "A missing vector candidate is reported unavailable; physical image scanning cannot prove that a missing page was not mapped elsewhere.",
        ].into_iter().map(str::to_string).collect(),
    }
}

fn check_syscall_arm_with_profile(
    image: &MemoryImage,
    release: &str,
    profile: &LinuxProfile,
    symbols: ArmSymbols,
) -> LinuxCheckSyscallArmResult {
    let mut diagnostics = Vec::new();
    let Some(sys_call_table) = symbols.sys_call_table else {
        return blocked_syscall(
            Some(release.into()),
            Some(profile.source.clone()),
            "matched ARM profile does not contain sys_call_table",
        );
    };
    let Some((vector_physical, count_opcode)) = find_swi_count_opcode(image, symbols.vector_swi)
    else {
        return LinuxCheckSyscallArmResult {
            extractor: "linux_check_syscall_arm", status: "incomplete", kernel_release: Some(release.into()), profile_source: Some(profile.source.clone()),
            vector_swi_symbol: Some(symbols.vector_swi), syscall_table_symbol: Some(sys_call_table), syscall_table_physical_address: None,
            syscall_count: 0, syscalls: Vec::new(), hooked_count: 0,
            diagnostics: vec!["vector_swi syscall-count CMP instruction was not found through supported linear-map offsets".into()],
            completed_checks: Vec::new(), limitations: arm_limitations(),
        };
    };
    let Some(count) =
        decode_arm_syscall_count(count_opcode).filter(|count| (1..=MAX_SYSCALLS).contains(count))
    else {
        return blocked_syscall(
            Some(release.into()),
            Some(profile.source.clone()),
            "vector_swi contains an invalid syscall-count CMP immediate",
        );
    };
    let table_bytes = count.saturating_mul(4);
    let mut candidate_tables = Vec::new();
    for page_offset in ARM_PAGE_OFFSETS {
        let Some(physical) = sys_call_table.checked_sub(page_offset) else {
            continue;
        };
        let Ok(bytes) = image.read_physical_range(physical, table_bytes) else {
            continue;
        };
        let matches = bytes
            .chunks_exact(4)
            .filter(|chunk| {
                let handler = u32::from_le_bytes((*chunk).try_into().unwrap());
                handler != 0 && symbols.function_addresses.contains_key(&u64::from(handler))
            })
            .count();
        candidate_tables.push((matches, physical, bytes));
    }
    candidate_tables.sort_by_key(|(matches, _, _)| std::cmp::Reverse(*matches));
    let Some((matches, table_physical, bytes)) = candidate_tables.into_iter().next() else {
        return LinuxCheckSyscallArmResult {
            extractor: "linux_check_syscall_arm",
            status: "incomplete",
            kernel_release: Some(release.into()),
            profile_source: Some(profile.source.clone()),
            vector_swi_symbol: Some(symbols.vector_swi),
            syscall_table_symbol: Some(sys_call_table),
            syscall_table_physical_address: None,
            syscall_count: count,
            syscalls: Vec::new(),
            hooked_count: 0,
            diagnostics: vec![
                "sys_call_table is not present under any supported 32-bit ARM linear-map offset"
                    .into(),
            ],
            completed_checks: vec![format!(
                "read vector_swi at physical 0x{vector_physical:x} and decoded a {count}-entry syscall table"
            )],
            limitations: arm_limitations(),
        };
    };
    if matches == 0 || matches.saturating_mul(2) < count {
        diagnostics.push("table candidate has fewer than half of its entries matched to profile symbols; verify the profile and linear-map offset".into());
    }
    let syscalls = bytes
        .chunks_exact(4)
        .enumerate()
        .filter_map(|(index, chunk)| {
            let handler = u64::from(u32::from_le_bytes(chunk.try_into().unwrap()));
            if handler == 0 {
                return None;
            }
            let handler_symbol = symbols.function_addresses.get(&handler).cloned();
            Some(LinuxArmSyscall {
                index,
                handler_address: handler,
                appears_hooked: handler_symbol.is_none(),
                handler_symbol,
            })
        })
        .collect::<Vec<_>>();
    let hooked_count = syscalls.iter().filter(|entry| entry.appears_hooked).count();
    if candidate_tables_tied_for_best(image, sys_call_table, table_bytes, matches, &symbols) {
        diagnostics.push("multiple linear-map candidates have equal symbol-match scores; selected the first configured offset".into());
    }
    LinuxCheckSyscallArmResult {
        extractor: "linux_check_syscall_arm",
        status: if !diagnostics.is_empty() {
            "incomplete"
        } else if hooked_count > 0 {
            "findings"
        } else {
            "complete"
        },
        kernel_release: Some(release.into()),
        profile_source: Some(profile.source.clone()),
        vector_swi_symbol: Some(symbols.vector_swi),
        syscall_table_symbol: Some(sys_call_table),
        syscall_table_physical_address: Some(table_physical),
        syscall_count: count,
        syscalls,
        hooked_count,
        diagnostics,
        completed_checks: vec![format!(
            "read vector_swi at physical 0x{vector_physical:x}, decoded the CMP-derived syscall count, and compared table entries against exact-profile symbol addresses"
        )],
        limitations: arm_limitations(),
    }
}

fn candidate_tables_tied_for_best(
    image: &MemoryImage,
    symbol: u64,
    size: usize,
    best: usize,
    symbols: &ArmSymbols,
) -> bool {
    ARM_PAGE_OFFSETS
        .iter()
        .filter_map(|offset| symbol.checked_sub(*offset))
        .filter_map(|physical| image.read_physical_range(physical, size).ok())
        .filter(|bytes| {
            bytes
                .chunks_exact(4)
                .filter(|chunk| {
                    let handler = u32::from_le_bytes((*chunk).try_into().unwrap());
                    handler != 0 && symbols.function_addresses.contains_key(&u64::from(handler))
                })
                .count()
                == best
        })
        .count()
        > 1
}

fn find_swi_vector(image: &MemoryImage, expected: u64) -> Option<(u64, u32, u32)> {
    for (index, word_bytes) in image.bytes().chunks_exact(4).enumerate() {
        let instruction = u32::from_le_bytes(word_bytes.try_into().ok()?);
        if instruction & ARM_VECTOR_LDR_PC_MASK != ARM_VECTOR_LDR_PC {
            continue;
        }
        let instruction_file = (index * 4) as u64;
        let Some(physical) = image.file_offset_to_physical(instruction_file) else {
            continue;
        };
        if physical & 0xfff != 8 {
            continue;
        }
        let literal_address = physical
            .checked_add(8)?
            .checked_add(u64::from(instruction & 0xfff))?;
        if literal_address & !0xfff != physical & !0xfff {
            continue;
        }
        let Ok(literal) = image.read_physical_range(literal_address, 4) else {
            continue;
        };
        let target = u32::from_le_bytes(literal.try_into().ok()?);
        if u64::from(target) == (expected & 0xffff_ffff) {
            return Some((physical, instruction, target));
        }
    }
    None
}

fn find_arm_symbol_physical(image: &MemoryImage, symbol: u64) -> Option<(u64, u64, u32)> {
    for page_offset in ARM_PAGE_OFFSETS {
        let Some(physical) = symbol.checked_sub(page_offset) else {
            continue;
        };
        let Ok(bytes) = image.read_physical_range(physical, MAX_VECTOR_INSTRUCTIONS * 4) else {
            continue;
        };
        for (index, chunk) in bytes.chunks_exact(4).enumerate() {
            let opcode = u32::from_le_bytes(chunk.try_into().ok()?);
            if opcode & ARM_SWI_TABLE_ADD_MASK == ARM_SWI_TABLE_ADD {
                return Some((physical, physical + (index * 4) as u64, opcode));
            }
        }
    }
    None
}

fn find_swi_count_opcode(image: &MemoryImage, symbol: u64) -> Option<(u64, u32)> {
    for page_offset in ARM_PAGE_OFFSETS {
        let Some(physical) = symbol.checked_sub(page_offset) else {
            continue;
        };
        let Ok(bytes) = image.read_physical_range(physical, MAX_VECTOR_INSTRUCTIONS * 4) else {
            continue;
        };
        for chunk in bytes.chunks_exact(4) {
            let opcode = u32::from_le_bytes(chunk.try_into().ok()?);
            if opcode & ARM_SWI_COUNT_CMP_MASK == ARM_SWI_COUNT_CMP {
                return Some((physical, opcode));
            }
        }
    }
    None
}

fn decode_arm_syscall_count(opcode: u32) -> Option<usize> {
    let rotate = ((opcode & 0x0000_ff00) >> 8) as usize;
    let shift = 16usize.checked_sub(rotate)?;
    let immediate = (opcode & 0xff) as usize;
    immediate.checked_shl((2 * shift).try_into().ok()?)
}

fn arm_limitations() -> Vec<String> {
    vec![
        "Supports exact-profile 32-bit ARM kernels using one of the conventional PAGE_OFFSET linear mappings. ARM LPAE/short-descriptor page-table walking, KASLR, other architectures, and image comparison remain pending.".into(),
        "Syscall candidates are compared against exact profile/System.map symbol addresses; missing, stripped, or non-exported legitimate handlers can be reported as candidates.".into(),
    ]
}

fn blocked_evt(
    release: Option<String>,
    source: Option<String>,
    diagnostic: &str,
) -> LinuxCheckEvtArmResult {
    LinuxCheckEvtArmResult {
        extractor: "linux_check_evt_arm",
        status: "blocked",
        kernel_release: release,
        profile_source: source,
        vector_swi_symbol: None,
        vector_page_physical_address: None,
        findings: Vec::new(),
        diagnostics: vec![diagnostic.into()],
        completed_checks: Vec::new(),
        limitations: arm_limitations(),
    }
}

fn blocked_syscall(
    release: Option<String>,
    source: Option<String>,
    diagnostic: &str,
) -> LinuxCheckSyscallArmResult {
    LinuxCheckSyscallArmResult {
        extractor: "linux_check_syscall_arm",
        status: "blocked",
        kernel_release: release,
        profile_source: source,
        vector_swi_symbol: None,
        syscall_table_symbol: None,
        syscall_table_physical_address: None,
        syscall_count: 0,
        syscalls: Vec::new(),
        hooked_count: 0,
        diagnostics: vec![diagnostic.into()],
        completed_checks: Vec::new(),
        limitations: arm_limitations(),
    }
}
