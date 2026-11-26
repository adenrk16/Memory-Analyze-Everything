use anyhow::Result;
use serde::Serialize;
use std::collections::HashMap;

use crate::image::MemoryImage;
use crate::linux_banner::extract_linux_banners;
use crate::linux_dmesg::{
    read_kernel_virtual_range, resolve_kernel_symbol_runtime, resolve_kernel_symbol_runtime_x86,
};
use crate::linux_find_file::scan_linux_find_files;
use crate::linux_modules::{LinuxModule, scan_linux_modules};
use crate::linux_page_cache::{LinuxPageCacheResult, scan_linux_page_cache};
use crate::linux_process_memory::{dwarf_member_offset, infer_direct_map_base, isf_member_offset};
use crate::linux_processes::{
    LinuxProcessResult, LinuxProfile, linux_symbol_address, parse_task_layout_from_profile,
    scan_linux_processes, visit_linux_profiles_with,
};
use crate::x86_paging::read_virtual_range_x86_auto;

const MAX_SYSCALLS_PER_TABLE: usize = 65_536;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxSyscallHandler {
    pub table_name: &'static str,
    pub table_runtime_address: u64,
    pub index: usize,
    pub handler_address: u64,
    pub handler_symbol: Option<String>,
    pub handler_symbol_source: Option<&'static str>,
    pub syscall_name: Option<String>,
    pub syscall_name_source: Option<&'static str>,
    pub handler_module: Option<String>,
    pub module_active_list_member: Option<bool>,
    pub module_offset: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxSyscallTable {
    pub table_name: &'static str,
    pub abi: &'static str,
    pub runtime_address: u64,
    pub syscall_count: usize,
    pub handlers: Vec<LinuxSyscallHandler>,
    pub unresolved_handler_count: usize,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxCheckSyscallResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub architecture: Option<&'static str>,
    pub tables: Vec<LinuxSyscallTable>,
    pub syscall_count: usize,
    pub unresolved_handler_count: usize,
    pub module_attributed_handler_count: usize,
    pub module_symbol_handler_count: usize,
    pub module_scan_status: &'static str,
    pub module_symbol_scan_status: &'static str,
    pub syscall_names_status: &'static str,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

fn find_handler_module(address: u64, modules: &[LinuxModule]) -> Option<&LinuxModule> {
    modules
        .iter()
        .filter(|module| module.validation == "structure_validated")
        .filter(|module| module.active_list_member.is_some())
        .filter(|module| {
            module
                .core_base
                .zip(module.core_size)
                .is_some_and(|(base, size)| {
                    base.checked_add(size)
                        .is_some_and(|end| address >= base && address < end)
                })
        })
        .min_by_key(|module| {
            (
                module.active_list_member != Some(true),
                module.core_size.unwrap_or(u64::MAX),
            )
        })
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SyscallTableLayout {
    pointer_width: usize,
    table_name: &'static str,
    abi: &'static str,
    symbol_address: u64,
    syscall_count: usize,
}

pub fn scan_linux_check_syscall(image: &MemoryImage) -> Result<LinuxCheckSyscallResult> {
    let tasks = scan_linux_processes(image, 100_000)?;
    scan_linux_check_syscall_with_tasks(image, &tasks)
}

pub(crate) fn scan_linux_check_syscall_with_tasks(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
) -> Result<LinuxCheckSyscallResult> {
    let Some(release) = tasks.kernel_release.as_deref() else {
        return Ok(blocked(tasks, "Linux kernel release is unavailable"));
    };
    let banner = extract_linux_banners(image, 100)?
        .banners
        .into_iter()
        .find(|banner| banner.banner.split_whitespace().nth(2) == Some(release));
    let Some(banner) = banner else {
        return Ok(blocked(
            tasks,
            "Linux kernel banner is unavailable for exact-profile matching",
        ));
    };
    let mut result = None;
    visit_linux_profiles_with(
        release,
        &banner.banner,
        parse_syscall_layouts,
        |profile, layouts| {
            if tasks
                .profile_source
                .as_deref()
                .is_some_and(|source| source != profile.source)
            {
                return Ok(false);
            }
            result = Some(scan_with_profile(image, tasks, &profile, layouts));
            Ok(true)
        },
    )?;
    Ok(result.unwrap_or_else(|| {
        blocked(
            tasks,
            "no exact-compatible profile exposes a supported sys_call_table symbol",
        )
    }))
}

fn blocked(tasks: &LinuxProcessResult, diagnostic: &'static str) -> LinuxCheckSyscallResult {
    LinuxCheckSyscallResult {
        extractor: "linux_check_syscall",
        status: "blocked",
        kernel_release: tasks.kernel_release.clone(),
        profile_source: tasks.profile_source.clone(),
        architecture: None,
        tables: Vec::new(),
        syscall_count: 0,
        unresolved_handler_count: 0,
        module_attributed_handler_count: 0,
        module_symbol_handler_count: 0,
        module_scan_status: "not_attempted",
        module_symbol_scan_status: "not_attempted",
        syscall_names_status: "not_attempted",
        diagnostics: vec![diagnostic.into()],
        completed_checks: vec![diagnostic.into()],
        limitations: vec!["Syscall handlers are not assessed without an exact profile and validated runtime kernel mapping.".into()],
    }
}

fn parse_syscall_layouts(profile: &LinuxProfile) -> Option<Vec<SyscallTableLayout>> {
    let pointer_width = parse_task_layout_from_profile(profile)?.pointer_width;
    if !matches!(pointer_width, 4 | 8) {
        return None;
    }
    if pointer_width == 4
        && profile
            .isf
            .as_ref()
            .and_then(|isf| isf_member_offset(isf, "thread_struct", "sp0"))
            .or_else(|| dwarf_member_offset(&profile.dwarf, "thread_struct", "sp0"))
            .is_none()
    {
        return None;
    }
    let mut layouts = Vec::new();
    let tables = if pointer_width == 4 {
        vec![("sys_call_table", "32bit")]
    } else {
        vec![
            ("sys_call_table", "64bit"),
            ("ia32_sys_call_table", "32bit"),
        ]
    };
    for (table_name, abi) in tables {
        let Some(symbol_address) = linux_symbol_address(profile, table_name) else {
            continue;
        };
        let syscall_count = infer_syscall_table_count(profile, symbol_address, pointer_width)?;
        if syscall_count == 0 || syscall_count > MAX_SYSCALLS_PER_TABLE {
            continue;
        }
        layouts.push(SyscallTableLayout {
            pointer_width,
            table_name,
            abi,
            symbol_address,
            syscall_count,
        });
    }
    (!layouts.is_empty()).then_some(layouts)
}

fn infer_syscall_table_count(
    profile: &LinuxProfile,
    table_address: u64,
    pointer_width: usize,
) -> Option<usize> {
    let mut sizes = Vec::new();
    let mut syscall_meta_count = 0usize;
    let mut next_symbol = None::<u64>;
    let mut visit_symbol = |name: &str, address: u64| {
        if name.starts_with("__syscall_meta__") {
            syscall_meta_count = syscall_meta_count.saturating_add(1);
        }
        if address > table_address && next_symbol.is_none_or(|next| address < next) {
            next_symbol = Some(address);
        }
    };
    if let Some(system_map) = &profile.system_map {
        for line in system_map.lines() {
            let mut fields = line.split_whitespace();
            let (Some(address), Some(_kind), Some(name)) =
                (fields.next(), fields.next(), fields.next())
            else {
                continue;
            };
            if let Ok(address) = u64::from_str_radix(address, 16) {
                visit_symbol(name, address);
            }
        }
    }
    if let Some(symbols) = profile
        .isf
        .as_ref()
        .and_then(|isf| isf.get("symbols"))
        .and_then(serde_json::Value::as_object)
    {
        for (name, symbol) in symbols {
            if let Some(address) = symbol.get("address").and_then(serde_json::Value::as_u64) {
                visit_symbol(name, address);
            }
        }
    }
    if syscall_meta_count > 0 {
        sizes.push(syscall_meta_count);
    }
    if let Some(next) = next_symbol {
        let bytes = next.checked_sub(table_address)?;
        let entries = usize::try_from(bytes / pointer_width as u64).ok()?;
        if entries > 0 {
            sizes.push(entries);
        }
    }
    sizes.into_iter().min()
}

fn scan_with_profile(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    profile: &LinuxProfile,
    layouts: Vec<SyscallTableLayout>,
) -> LinuxCheckSyscallResult {
    let Some(pointer_width) = layouts.first().map(|layout| layout.pointer_width) else {
        return unsupported(tasks, profile, "no supported syscall tables were described");
    };
    if layouts
        .iter()
        .any(|layout| layout.pointer_width != pointer_width)
    {
        return unsupported(
            tasks,
            profile,
            "syscall tables use inconsistent pointer widths",
        );
    }
    let Some(direct_map) = infer_direct_map_base(&tasks.tasks) else {
        return unsupported(
            tasks,
            profile,
            "kernel direct-map base could not be inferred",
        );
    };
    let resolved = if pointer_width == 4 {
        resolve_kernel_symbol_runtime_x86(
            image,
            profile,
            &tasks.tasks,
            Some(direct_map),
            "sys_call_table",
        )
    } else {
        resolve_kernel_symbol_runtime(
            image,
            profile,
            &tasks.tasks,
            Some(direct_map),
            "sys_call_table",
        )
    };
    let Some((root, main_runtime_address)) = resolved else {
        return unsupported(
            tasks,
            profile,
            "sys_call_table could not be relocated through validated kernel page tables",
        );
    };
    let Some(slide) = linux_symbol_address(profile, "sys_call_table")
        .and_then(|symbol| signed_delta(main_runtime_address, symbol))
    else {
        return unsupported(
            tasks,
            profile,
            "sys_call_table relocation could not be calculated",
        );
    };
    let mut tables = Vec::new();
    let mut total_syscalls = 0usize;
    let mut unresolved = 0usize;
    let mut partial = false;
    let mut diagnostics = Vec::new();
    for layout in layouts {
        let Some(runtime_address) = relocate_symbol(layout.symbol_address, slide)
            .filter(|address| pointer_width == 8 || *address <= u32::MAX as u64)
        else {
            partial = true;
            tables.push(LinuxSyscallTable {
                table_name: layout.table_name,
                abi: layout.abi,
                runtime_address: 0,
                syscall_count: 0,
                handlers: Vec::new(),
                unresolved_handler_count: 0,
                diagnostic: Some("table symbol could not be relocated".into()),
            });
            continue;
        };
        let Some(byte_count) = layout.syscall_count.checked_mul(layout.pointer_width) else {
            partial = true;
            continue;
        };
        let bytes = if layout.pointer_width == 4 {
            read_virtual_range_x86_auto(image, root, runtime_address, byte_count).ok()
        } else {
            read_kernel_virtual_range(image, root, Some(direct_map), runtime_address, byte_count)
        };
        let Some(bytes) = bytes else {
            partial = true;
            tables.push(LinuxSyscallTable {
                table_name: layout.table_name,
                abi: layout.abi,
                runtime_address,
                syscall_count: 0,
                handlers: Vec::new(),
                unresolved_handler_count: 0,
                diagnostic: Some("syscall table bytes are unreadable".into()),
            });
            continue;
        };
        let symbol_slide = signed_delta(runtime_address, layout.symbol_address);
        let symbols = profile_symbols(profile, symbol_slide);
        let mut handlers = Vec::with_capacity(layout.syscall_count);
        let mut table_unresolved = 0usize;
        for index in 0..layout.syscall_count {
            let offset = index * layout.pointer_width;
            let Some(handler_address) = read_pointer(&bytes, offset, layout.pointer_width) else {
                table_unresolved += 1;
                continue;
            };
            let handler_symbol = (handler_address != 0)
                .then(|| symbols.get(&handler_address).cloned())
                .flatten();
            if handler_address != 0 && handler_symbol.is_none() {
                table_unresolved += 1;
            }
            handlers.push(LinuxSyscallHandler {
                table_name: layout.table_name,
                table_runtime_address: runtime_address,
                index,
                handler_address,
                syscall_name: handler_symbol.as_deref().and_then(infer_syscall_name),
                handler_symbol_source: handler_symbol.as_ref().map(|_| "core_profile_symbol"),
                syscall_name_source: handler_symbol
                    .as_deref()
                    .and_then(infer_syscall_name)
                    .map(|_| "handler_symbol"),
                handler_symbol,
                handler_module: None,
                module_active_list_member: None,
                module_offset: None,
            });
        }
        if handlers.len() != layout.syscall_count {
            partial = true;
        }
        total_syscalls = total_syscalls.saturating_add(handlers.len());
        unresolved = unresolved.saturating_add(table_unresolved);
        tables.push(LinuxSyscallTable {
            table_name: layout.table_name,
            abi: layout.abi,
            runtime_address,
            syscall_count: handlers.len(),
            handlers,
            unresolved_handler_count: table_unresolved,
            diagnostic: None,
        });
    }
    let mut module_attributed_handler_count = 0usize;
    let mut module_symbol_handler_count = 0usize;
    let mut module_scan_status = "not_needed";
    let mut module_symbol_scan_status = "not_attempted";
    if unresolved > 0 {
        match scan_linux_modules(image, 100_000) {
            Ok(module_scan)
                if module_scan.profile_source.as_deref() == Some(profile.source.as_str()) =>
            {
                module_scan_status = if module_scan.active_list_status == "complete"
                    && module_scan.status == "found"
                    && !module_scan.truncated
                {
                    "complete"
                } else {
                    "incomplete"
                };
                for table in &mut tables {
                    for handler in &mut table.handlers {
                        if handler.handler_address == 0 || handler.handler_symbol.is_some() {
                            continue;
                        }
                        if let Some(module) =
                            find_handler_module(handler.handler_address, &module_scan.modules)
                        {
                            handler.module_offset = module
                                .core_base
                                .and_then(|base| handler.handler_address.checked_sub(base));
                            handler.module_active_list_member = module.active_list_member;
                            handler.handler_module = Some(module.name.clone());
                            module_attributed_handler_count =
                                module_attributed_handler_count.saturating_add(1);
                        }
                    }
                }
                let module_handler_addresses = tables
                    .iter()
                    .flat_map(|table| &table.handlers)
                    .filter(|handler| handler.handler_module.is_some())
                    .filter(|handler| handler.handler_symbol.is_none())
                    .map(|handler| handler.handler_address)
                    .collect::<Vec<_>>();
                if !module_handler_addresses.is_empty() {
                    match (
                        module_scan.kernel_page_table_root,
                        module_scan.direct_map_base,
                    ) {
                        (Some(root), Some(direct_map)) if pointer_width == 8 => {
                            if let Some(symbols) =
                                crate::linux_kthreads::resolve_linux_module_symbol_names(
                                    image,
                                    root,
                                    direct_map,
                                    profile,
                                    &module_scan,
                                    &module_handler_addresses,
                                )
                            {
                                module_symbol_scan_status = "attempted";
                                for handler in
                                    tables.iter_mut().flat_map(|table| &mut table.handlers)
                                {
                                    if let Some(symbol) = symbols.get(&handler.handler_address) {
                                        handler.handler_symbol = Some(symbol.clone());
                                        handler.handler_symbol_source = Some("module_kallsyms");
                                        module_symbol_handler_count =
                                            module_symbol_handler_count.saturating_add(1);
                                    }
                                }
                            } else {
                                module_symbol_scan_status = "unsupported_layout";
                            }
                        }
                        (Some(_), Some(_)) => {
                            module_symbol_scan_status = "unsupported_architecture"
                        }
                        _ => module_symbol_scan_status = "unavailable_mapping",
                    }
                }
                if module_scan_status != "complete" {
                    partial = true;
                    diagnostics.push(module_scan.active_list_diagnostic.unwrap_or_else(|| {
                        "active Linux module membership could not be fully validated".into()
                    }));
                }
            }
            Ok(module_scan) => {
                module_scan_status = "incompatible_profile";
                partial = true;
                diagnostics.push(format!(
                    "module scan profile {:?} differs from syscall profile {}",
                    module_scan.profile_source, profile.source
                ));
            }
            Err(error) => {
                module_scan_status = "unavailable";
                partial = true;
                diagnostics.push(format!("module attribution scan failed: {error:#}"));
            }
        }
    }
    let (header_names, mut syscall_names_status, name_diagnostics) =
        recover_syscall_names(image, tasks, profile, &tables);
    diagnostics.extend(name_diagnostics);
    for table in &mut tables {
        for handler in &mut table.handlers {
            if let Some(name) = header_names.get(&(table.abi.to_string(), handler.index)) {
                handler.syscall_name = Some(name.clone());
                handler.syscall_name_source = Some("captured_unistd_header");
            }
        }
    }
    if syscall_names_status == "not_found"
        && tables
            .iter()
            .flat_map(|table| &table.handlers)
            .any(|handler| handler.syscall_name_source == Some("handler_symbol"))
    {
        syscall_names_status = "inferred";
    }
    let mut completed_checks = vec![
        format!(
            "relocated sys_call_table through a validated {} kernel page-table root",
            if pointer_width == 4 { "x86" } else { "x86_64" }
        ),
        "bounded table length using available exact-profile syscall metadata and the next kernel symbol".into(),
        "read handler addresses and resolved exact core kernel symbol matches".into(),
    ];
    if module_scan_status != "not_needed" {
        completed_checks.push(format!(
            "attempted module core-range attribution; module scan status is {module_scan_status}"
        ));
    }
    if module_symbol_scan_status != "not_attempted" {
        completed_checks.push(format!(
            "attempted exact module kallsyms resolution; status is {module_symbol_scan_status}, resolved {module_symbol_handler_count} handlers"
        ));
    }
    completed_checks.push(format!(
        "syscall index-name mapping status is {syscall_names_status}"
    ));
    LinuxCheckSyscallResult {
        extractor: "linux_check_syscall",
        status: if partial { "incomplete" } else { "partial" },
        kernel_release: tasks.kernel_release.clone(),
        profile_source: Some(profile.source.clone()),
        architecture: Some(if pointer_width == 4 { "x86" } else { "x86_64" }),
        tables,
        syscall_count: total_syscalls,
        unresolved_handler_count: unresolved,
        module_attributed_handler_count,
        module_symbol_handler_count,
        module_scan_status,
        module_symbol_scan_status,
        syscall_names_status,
        diagnostics,
        completed_checks,
        limitations: vec![
            "Supports x86 and x86_64 syscall tables; module kallsyms attribution currently supports x86_64 only.".into(),
            "Table bounds use profile symbols and syscall metadata; Capstone-based size recovery is not implemented.".into(),
            "Handlers inside validated visible or unlisted module core ranges are attributed by module name; exact module kallsyms matches are added when the matched profile exposes readable module symbol tables. Non-exact core-kernel function addresses remain unresolved. An unlisted module range can be stale and is not proof of hooking.".into(),
            "Volatility image comparison is pending.".into(),
        ],
    }
}

fn infer_syscall_name(symbol: &str) -> Option<String> {
    let suffix = [
        "__x64_sys_",
        "__ia32_sys_",
        "__se_sys_",
        "__do_sys_",
        "__arm64_sys_",
        "__sys_",
        "compat_sys_",
        "sys_",
    ]
    .iter()
    .find_map(|prefix| symbol.strip_prefix(prefix))?;
    (!suffix.is_empty() && !matches!(suffix, "ni_syscall" | "ni_syscall32"))
        .then(|| suffix.to_string())
}

fn recover_syscall_names(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    profile: &LinuxProfile,
    tables: &[LinuxSyscallTable],
) -> (HashMap<(String, usize), String>, &'static str, Vec<String>) {
    const X64_HEADERS: &[&str] = &[
        "/usr/include/x86_64-linux-gnu/asm/unistd_64.h",
        "/usr/include/asm/unistd_64.h",
    ];
    const IA32_HEADERS: &[&str] = &[
        "/usr/include/x86_64-linux-gnu/asm/unistd_32.h",
        "/usr/include/asm/unistd_32.h",
    ];
    let mut names = HashMap::new();
    let mut diagnostics = Vec::new();
    let mut found_header_count = 0usize;
    let mut requested_abi_count = 0usize;
    for abi in tables
        .iter()
        .map(|table| table.abi)
        .collect::<std::collections::BTreeSet<_>>()
    {
        requested_abi_count += 1;
        let paths = if abi == "64bit" {
            X64_HEADERS
        } else {
            IA32_HEADERS
        };
        for path in paths {
            let files = match scan_linux_find_files(image, tasks, 16, Some(path)) {
                Ok(files) => files,
                Err(error) => {
                    diagnostics.push(format!(
                        "captured syscall header path {path} could not be searched: {error:#}"
                    ));
                    continue;
                }
            };
            if files.profile_source.as_deref() != Some(profile.source.as_str()) {
                diagnostics.push(format!("file scan profile {:?} differs from syscall profile {} while looking for {path}", files.profile_source, profile.source));
                continue;
            }
            let Some(file) = files
                .files
                .iter()
                .find(|file| file.path.as_deref() == Some(path))
            else {
                continue;
            };
            let Some(size) = file
                .size_bytes
                .filter(|size| *size > 0 && *size <= MAX_SYSCALL_HEADER_BYTES as u64)
            else {
                diagnostics.push(format!(
                    "captured syscall header {path} has an unavailable or out-of-bound size"
                ));
                break;
            };
            let page_count = size.div_ceil(4096) as usize;
            if page_count == 0 || page_count > MAX_SYSCALL_HEADER_PAGES {
                diagnostics.push(format!(
                    "captured syscall header {path} exceeds the page bound"
                ));
                break;
            }
            let cache =
                match scan_linux_page_cache(image, tasks, file.inode_kernel_address, page_count) {
                    Ok(cache) => cache,
                    Err(error) => {
                        diagnostics.push(format!(
                            "resident page-cache scan for {path} failed: {error:#}"
                        ));
                        break;
                    }
                };
            if cache.profile_source.as_deref() != Some(profile.source.as_str()) {
                diagnostics.push(format!(
                    "page-cache profile {:?} differs from syscall profile {} for {path}",
                    cache.profile_source, profile.source
                ));
                break;
            }
            let Some(contents) = assemble_complete_file(&cache, size, page_count) else {
                diagnostics.push(format!(
                    "captured syscall header {path} is not fully resident and readable"
                ));
                break;
            };
            let parsed = parse_syscall_header(&contents);
            if parsed.is_empty() {
                diagnostics.push(format!(
                    "captured syscall header {path} contains no parseable __NR_ definitions"
                ));
                break;
            }
            names.extend(
                parsed
                    .into_iter()
                    .map(|(index, name)| ((abi.to_string(), index), name)),
            );
            found_header_count += 1;
            break;
        }
    }
    let status = if !diagnostics.is_empty() {
        "incomplete"
    } else if found_header_count == requested_abi_count && found_header_count > 0 {
        "found"
    } else if found_header_count > 0 {
        "partial"
    } else {
        "not_found"
    };
    (names, status, diagnostics)
}

const MAX_SYSCALL_HEADER_BYTES: usize = 4 * 1024 * 1024;
const MAX_SYSCALL_HEADER_PAGES: usize = 1024;

fn assemble_complete_file(
    cache: &LinuxPageCacheResult,
    file_size: u64,
    expected_pages: usize,
) -> Option<Vec<u8>> {
    if cache.truncated || cache.unreadable_page_count > 0 || cache.status == "blocked" {
        return None;
    }
    let file_size = usize::try_from(file_size).ok()?;
    let mut output = vec![0u8; file_size];
    let mut seen = vec![false; expected_pages];
    for page in &cache.cached_pages {
        let index = usize::try_from(page.index).ok()?;
        if index >= expected_pages {
            continue;
        }
        let start = index.checked_mul(4096)?;
        let length = (file_size - start).min(4096);
        if page.data.len() < length {
            return None;
        }
        output[start..start + length].copy_from_slice(&page.data[..length]);
        seen[index] = true;
    }
    seen.iter().all(|present| *present).then_some(output)
}

fn parse_syscall_header(contents: &[u8]) -> HashMap<usize, String> {
    let text = String::from_utf8_lossy(contents);
    let mut known = HashMap::<String, usize>::new();
    let mut by_index = HashMap::<usize, String>::new();
    for line in text.lines() {
        let line = line.split("//").next().unwrap_or_default();
        let line = line.split("/*").next().unwrap_or_default();
        let mut fields = line.split_whitespace();
        if fields.next() != Some("#define") {
            continue;
        }
        let Some(name) = fields.next().and_then(|value| value.strip_prefix("__NR_")) else {
            continue;
        };
        if name.is_empty() || name.starts_with('(') || name == "syscalls" {
            continue;
        }
        let expression = fields.collect::<Vec<_>>().join("");
        let Some(index) = resolve_syscall_index(&expression, &known) else {
            continue;
        };
        if index >= MAX_SYSCALLS_PER_TABLE {
            continue;
        }
        known.entry(name.into()).or_insert(index);
        by_index.entry(index).or_insert_with(|| name.into());
    }
    by_index
}

fn resolve_syscall_index(expression: &str, known: &HashMap<String, usize>) -> Option<usize> {
    let expression = expression.trim().trim_matches(|ch| ch == '(' || ch == ')');
    if let Some((symbol, offset)) = expression.split_once('+') {
        let symbol = symbol.trim().strip_prefix("__NR_").unwrap_or(symbol.trim());
        let offset = parse_c_integer(offset.trim())?;
        return known.get(symbol)?.checked_add(offset);
    }
    if let Some(symbol) = expression.strip_prefix("__NR_") {
        return known.get(symbol.trim()).copied();
    }
    parse_c_integer(expression)
}

fn parse_c_integer(text: &str) -> Option<usize> {
    let text = text.trim().trim_matches(|ch| ch == '(' || ch == ')');
    let text = text.trim_end_matches(['u', 'U', 'l', 'L']);
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        usize::from_str_radix(hex, 16).ok()
    } else {
        text.parse().ok()
    }
}

fn unsupported(
    tasks: &LinuxProcessResult,
    profile: &LinuxProfile,
    diagnostic: &'static str,
) -> LinuxCheckSyscallResult {
    LinuxCheckSyscallResult {
        extractor: "linux_check_syscall",
        status: "unsupported",
        kernel_release: tasks.kernel_release.clone(),
        profile_source: Some(profile.source.clone()),
        architecture: parse_task_layout_from_profile(profile).map(|layout| {
            if layout.pointer_width == 4 {
                "x86"
            } else {
                "x86_64"
            }
        }),
        tables: Vec::new(),
        syscall_count: 0,
        unresolved_handler_count: 0,
        module_attributed_handler_count: 0,
        module_symbol_handler_count: 0,
        module_scan_status: "not_attempted",
        module_symbol_scan_status: "not_attempted",
        syscall_names_status: "not_attempted",
        diagnostics: vec![diagnostic.into()],
        completed_checks: vec![diagnostic.into()],
        limitations: vec!["Syscall table output is withheld unless table symbols and kernel page-table mappings are validated.".into()],
    }
}

fn profile_symbols(profile: &LinuxProfile, slide: Option<i64>) -> HashMap<u64, String> {
    let mut symbols = HashMap::new();
    let Some(slide) = slide else {
        return symbols;
    };
    if let Some(system_map) = &profile.system_map {
        for line in system_map.lines() {
            let mut fields = line.split_whitespace();
            let (Some(address), Some(_kind), Some(name)) =
                (fields.next(), fields.next(), fields.next())
            else {
                continue;
            };
            let Ok(address) = u64::from_str_radix(address, 16) else {
                continue;
            };
            let Some(runtime) = relocate_symbol(address, slide) else {
                continue;
            };
            symbols.entry(runtime).or_insert_with(|| name.to_string());
        }
    }
    if let Some(profile_symbols) = profile
        .isf
        .as_ref()
        .and_then(|isf| isf.get("symbols"))
        .and_then(serde_json::Value::as_object)
    {
        for (name, symbol) in profile_symbols {
            let Some(address) = symbol.get("address").and_then(serde_json::Value::as_u64) else {
                continue;
            };
            let Some(runtime) = relocate_symbol(address, slide) else {
                continue;
            };
            symbols.entry(runtime).or_insert_with(|| name.clone());
        }
    }
    symbols
}

fn signed_delta(left: u64, right: u64) -> Option<i64> {
    i64::try_from(i128::from(left) - i128::from(right)).ok()
}

fn relocate_symbol(address: u64, slide: i64) -> Option<u64> {
    if slide >= 0 {
        address.checked_add(slide as u64)
    } else {
        address.checked_sub(slide.unsigned_abs())
    }
}

fn read_pointer(bytes: &[u8], offset: usize, width: usize) -> Option<u64> {
    match width {
        4 => Some(
            u32::from_le_bytes(bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?) as u64,
        ),
        8 => Some(u64::from_le_bytes(
            bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?,
        )),
        _ => None,
    }
}
