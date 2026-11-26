use anyhow::Result;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::linux_banner::extract_linux_banners;
use crate::linux_dmesg::{
    read_kernel_virtual_range, resolve_kernel_symbol_runtime, resolve_kernel_symbol_runtime_x86,
};
use crate::linux_ebpf::enumerate_linux_bpf_kallsyms;
use crate::linux_ftrace::enumerate_linux_ftrace_symbols;
use crate::linux_kthreads::enumerate_linux_module_symbols;
use crate::linux_modules::scan_linux_modules;
use crate::linux_process_memory::infer_direct_map_base;
use crate::linux_processes::{
    LinuxProcessResult, LinuxProfile, isf_pointer_width, linux_symbol_address,
    scan_linux_processes, visit_linux_profiles_with,
};
use crate::x86_paging::read_virtual_range_x86_auto;

const MAX_SYMBOLS: usize = 2_000_000;
const MAX_SYMBOL_TABLE_BYTES: usize = 64 * 1024 * 1024;
const TOKEN_INDEX_ENTRIES: usize = 256;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxKernelSymbol {
    pub address: u64,
    pub symbol_type: Option<char>,
    pub type_description: Option<&'static str>,
    pub size: Option<u64>,
    pub exported: Option<bool>,
    pub subsystem: String,
    pub module_name: String,
    pub name: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxKallsymsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub core_symbol_count: usize,
    pub module_symbol_count: usize,
    pub module_scan_status: &'static str,
    pub module_symbol_status: &'static str,
    pub bpf_symbol_count: usize,
    pub bpf_symbol_status: &'static str,
    pub ftrace_symbol_count: usize,
    pub ftrace_symbol_status: &'static str,
    pub symbol_count: usize,
    pub symbols: Vec<LinuxKernelSymbol>,
    pub selected_sources: Vec<String>,
    /// Maximum number of symbols returned for each selected source.
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Copy, Debug)]
pub struct LinuxKallsymsSources {
    pub core: bool,
    pub modules: bool,
    pub ftrace: bool,
    pub bpf: bool,
}

impl Default for LinuxKallsymsSources {
    fn default() -> Self {
        Self::from_selection_flags(false, false, false, false)
    }
}

impl LinuxKallsymsSources {
    /// Matches Volatility: selecting no individual source means include all.
    pub fn from_selection_flags(core: bool, modules: bool, ftrace: bool, bpf: bool) -> Self {
        if !(core || modules || ftrace || bpf) {
            Self {
                core: true,
                modules: true,
                ftrace: true,
                bpf: true,
            }
        } else {
            Self {
                core,
                modules,
                ftrace,
                bpf,
            }
        }
    }

    fn selected(self) -> Vec<String> {
        [
            (self.core, "core"),
            (self.modules, "modules"),
            (self.ftrace, "ftrace"),
            (self.bpf, "bpf"),
        ]
        .into_iter()
        .filter_map(|(enabled, name)| enabled.then(|| name.to_string()))
        .collect()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct KallsymsLayout {
    pointer_width: usize,
    num_syms_width: usize,
    address_width: usize,
    token_index_width: usize,
    offsets_width: usize,
    relative_base_width: usize,
    has_offsets: bool,
}

/// Enumerate core, loaded-module, ftrace, and modern BPF symbols.
pub fn scan_linux_kallsyms(image: &MemoryImage, max_results: usize) -> Result<LinuxKallsymsResult> {
    scan_linux_kallsyms_with_sources(
        image,
        max_results,
        LinuxKallsymsSources::from_selection_flags(false, false, false, false),
    )
}

pub fn scan_linux_kallsyms_with_sources(
    image: &MemoryImage,
    max_results: usize,
    sources: LinuxKallsymsSources,
) -> Result<LinuxKallsymsResult> {
    if sources.modules && !sources.core && !sources.ftrace && !sources.bpf {
        return scan_module_symbols_only(image, max_results);
    }
    let tasks = scan_linux_processes(image, 100_000)?;
    scan_linux_kallsyms_with_tasks_and_sources(image, &tasks, max_results, sources)
}

fn scan_module_symbols_only(
    image: &MemoryImage,
    max_results: usize,
) -> Result<LinuxKallsymsResult> {
    let max_results = max_results.clamp(1, MAX_SYMBOLS);
    let selected_sources = vec!["modules".to_string()];
    let modules = scan_linux_modules(image, 100_000)?;
    let Some(release) = modules.kernel_release.clone() else {
        return Ok(blocked(
            None,
            modules.profile_source.clone(),
            max_results,
            &selected_sources,
            "Linux kernel release is unavailable for module kallsyms",
        ));
    };
    let Some(root) = modules.kernel_page_table_root else {
        return Ok(blocked(
            Some(release),
            modules.profile_source.clone(),
            max_results,
            &selected_sources,
            "validated kernel page tables are unavailable for module kallsyms",
        ));
    };
    let Some(direct_map) = modules.direct_map_base else {
        return Ok(blocked(
            Some(release),
            modules.profile_source.clone(),
            max_results,
            &selected_sources,
            "validated kernel direct map is unavailable for module kallsyms",
        ));
    };
    let Some(banner) = extract_linux_banners(image, 100)?
        .banners
        .into_iter()
        .find(|banner| banner.banner.split_whitespace().nth(2) == Some(release.as_str()))
    else {
        return Ok(blocked(
            Some(release),
            modules.profile_source.clone(),
            max_results,
            &selected_sources,
            "Linux kernel banner is unavailable for exact module-profile matching",
        ));
    };

    let mut module_scan = None;
    visit_linux_profiles_with(
        &release,
        &banner.banner,
        |profile| Some(profile.source.clone()),
        |profile, _| {
            if modules.profile_source.as_deref() != Some(profile.source.as_str()) {
                return Ok(false);
            }
            module_scan = enumerate_linux_module_symbols(
                image,
                root,
                direct_map,
                &profile,
                &modules,
                max_results,
            );
            Ok(true)
        },
    )?;

    let Some(module_scan) = module_scan else {
        return Ok(blocked(
            Some(release),
            modules.profile_source.clone(),
            max_results,
            &selected_sources,
            "the matched profile does not describe a supported module ELF symbol table",
        ));
    };
    let symbols = module_scan
        .symbols
        .into_iter()
        .map(|symbol| LinuxKernelSymbol {
            address: symbol.address,
            symbol_type: symbol.symbol_type,
            type_description: symbol.symbol_type.and_then(symbol_type_description),
            size: Some(symbol.size),
            exported: symbol.exported,
            subsystem: "module".into(),
            module_name: symbol.module_name,
            name: Some(symbol.name),
        })
        .collect::<Vec<_>>();
    let truncated = module_scan.truncated || modules.truncated;
    let incomplete = module_scan.incomplete
        || truncated
        || modules.active_list_status != "complete"
        || modules.status != "found";
    let module_symbol_status = if incomplete {
        "incomplete"
    } else if symbols.is_empty() {
        "not_found"
    } else {
        "found"
    };
    let mut limitations = vec![
        "Only module kallsyms were requested; core, ftrace, and BPF symbols are not included."
            .to_string(),
    ];
    if module_scan.incomplete {
        limitations.push("One or more module symbol tables could not be fully read.".into());
    }
    if truncated {
        limitations
            .push("The module symbol scan reached its configured result or scan bound.".into());
    }
    Ok(LinuxKallsymsResult {
        extractor: "linux_kallsyms",
        status: if incomplete { "incomplete" } else { "found" },
        kernel_release: Some(release),
        profile_source: modules.profile_source,
        core_symbol_count: 0,
        module_symbol_count: symbols.len(),
        module_scan_status: if modules.active_list_status == "complete" {
            "complete"
        } else {
            "incomplete"
        },
        module_symbol_status,
        bpf_symbol_count: 0,
        bpf_symbol_status: "not_requested",
        ftrace_symbol_count: 0,
        ftrace_symbol_status: "not_requested",
        symbol_count: symbols.len(),
        symbols,
        selected_sources,
        result_limit: max_results,
        truncated,
        completed_checks: vec![
            "resolved the exact kernel profile and module symbol-table layouts".into(),
            format!(
                "scanned {} module symbol tables",
                module_scan.scanned_module_count
            ),
        ],
        limitations,
    })
}

pub(crate) fn scan_linux_kallsyms_with_tasks(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    max_results: usize,
) -> Result<LinuxKallsymsResult> {
    scan_linux_kallsyms_with_tasks_and_sources(
        image,
        tasks,
        max_results,
        LinuxKallsymsSources::from_selection_flags(false, false, false, false),
    )
}

pub(crate) fn scan_linux_kallsyms_with_tasks_and_sources(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    max_results: usize,
    sources: LinuxKallsymsSources,
) -> Result<LinuxKallsymsResult> {
    let max_results = max_results.clamp(1, MAX_SYMBOLS);
    let selected_sources = sources.selected();
    let Some(release) = tasks.kernel_release.clone() else {
        return Ok(blocked(
            None,
            tasks.profile_source.clone(),
            max_results,
            &selected_sources,
            "Linux kernel release is unavailable",
        ));
    };
    let Some(banner) = extract_linux_banners(image, 100)?
        .banners
        .into_iter()
        .find(|banner| banner.banner.split_whitespace().nth(2) == Some(release.as_str()))
    else {
        return Ok(blocked(
            Some(release),
            tasks.profile_source.clone(),
            max_results,
            &selected_sources,
            "Linux kernel banner is unavailable for exact-profile matching",
        ));
    };
    let direct_map = infer_direct_map_base(&tasks.tasks);
    let mut result = None;
    visit_linux_profiles_with(&release, &banner.banner, parse_layout, |profile, layout| {
        let mut scanned = scan_with_profile(
            image,
            tasks,
            &profile,
            &layout,
            &release,
            direct_map,
            max_results,
            sources,
        );
        scanned.selected_sources = selected_sources.clone();
        result = Some(scanned);
        Ok(false)
    })?;
    Ok(result.unwrap_or_else(|| {
        blocked(
            Some(release),
            tasks.profile_source.clone(),
            max_results,
            &selected_sources,
            "no exact-release ISF exposed a supported x86 or x86_64 core kallsyms layout",
        )
    }))
}

fn parse_layout(profile: &LinuxProfile) -> Option<KallsymsLayout> {
    let isf = profile.isf.as_ref()?;
    let pointer_width = isf_pointer_width(isf)?;
    if !matches!(pointer_width, 4 | 8) {
        return None;
    }
    let num_syms_width = symbol_type_width(isf, "kallsyms_num_syms", pointer_width)?;
    let token_index_width = array_element_width(isf, "kallsyms_token_index", pointer_width)?;
    if token_index_width != 2 {
        return None;
    }
    let has_offsets = linux_symbol_address(profile, "kallsyms_offsets").is_some();
    let address_width = if has_offsets {
        0
    } else {
        array_element_width(isf, "kallsyms_addresses", pointer_width)?
    };
    let offsets_width = if has_offsets {
        array_element_width(isf, "kallsyms_offsets", pointer_width)?
    } else {
        0
    };
    let relative_base_width = if has_offsets {
        symbol_type_width(isf, "kallsyms_relative_base", pointer_width)?
    } else {
        0
    };
    if has_offsets && (offsets_width != 4 || relative_base_width != pointer_width) {
        return None;
    }
    Some(KallsymsLayout {
        pointer_width,
        num_syms_width,
        address_width,
        token_index_width,
        offsets_width,
        relative_base_width,
        has_offsets,
    })
}

fn symbol_type_width(isf: &serde_json::Value, symbol: &str, pointer_width: usize) -> Option<usize> {
    let ty = isf.pointer(&format!("/symbols/{symbol}/type"))?;
    base_type_width(ty.get("name")?.as_str()?, pointer_width)
}

fn array_element_width(
    isf: &serde_json::Value,
    symbol: &str,
    pointer_width: usize,
) -> Option<usize> {
    let ty = isf.pointer(&format!("/symbols/{symbol}/type"))?;
    let subtype = ty.get("subtype")?;
    base_type_width(subtype.get("name")?.as_str()?, pointer_width)
}

fn base_type_width(name: &str, pointer_width: usize) -> Option<usize> {
    match name {
        "char" | "signed char" | "unsigned char" | "_Bool" => Some(1),
        "short int" | "unsigned short int" | "short unsigned int" => Some(2),
        "int" | "unsigned int" | "signed int" | "s32" | "u32" => Some(4),
        "long int" | "long unsigned int" | "unsigned long int" => Some(pointer_width),
        "s64" | "u64" | "long long int" | "long long unsigned int" | "unsigned long long int" => {
            Some(8)
        }
        _ => None,
    }
}

fn scan_with_profile(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    profile: &LinuxProfile,
    layout: &KallsymsLayout,
    release: &str,
    direct_map: Option<u64>,
    max_results: usize,
    sources: LinuxKallsymsSources,
) -> LinuxKallsymsResult {
    let Some(num_syms_symbol) = linux_symbol_address(profile, "kallsyms_num_syms") else {
        return unsupported(release, profile, max_results, "kallsyms_num_syms is absent");
    };
    let resolved = if layout.pointer_width == 4 {
        resolve_kernel_symbol_runtime_x86(
            image,
            profile,
            &tasks.tasks,
            direct_map,
            "kallsyms_num_syms",
        )
    } else {
        resolve_kernel_symbol_runtime(
            image,
            profile,
            &tasks.tasks,
            direct_map,
            "kallsyms_num_syms",
        )
    };
    let Some((root, num_syms_runtime)) = resolved else {
        return blocked(
            Some(release.into()),
            Some(profile.source.clone()),
            max_results,
            &[],
            "kernel relocation and page-table mapping could not be validated",
        );
    };
    let Some(slide) = signed_delta(num_syms_runtime, num_syms_symbol) else {
        return blocked(
            Some(release.into()),
            Some(profile.source.clone()),
            max_results,
            &[],
            "resolved symbol relocation is inconsistent with the exact profile",
        );
    };
    let runtime_symbol = |name: &str| -> Option<u64> {
        apply_signed_delta(linux_symbol_address(profile, name)?, slide)
    };
    let read_range = |address: u64, size: usize| -> Option<Vec<u8>> {
        if layout.pointer_width == 4 {
            read_virtual_range_x86_auto(image, root, address, size).ok()
        } else {
            read_kernel_virtual_range(image, root, direct_map, address, size)
        }
    };
    let read_symbol = |name: &str, size: usize| -> Option<Vec<u8>> {
        let address = runtime_symbol(name)?;
        read_range(address, size)
    };

    let Some(num_syms_bytes) = read_symbol("kallsyms_num_syms", layout.num_syms_width) else {
        return incomplete(
            release,
            profile,
            max_results,
            "kallsyms_num_syms is unreadable",
        );
    };
    let Some(num_syms) = read_uint(&num_syms_bytes, 0, layout.num_syms_width)
        .and_then(|value| usize::try_from(value).ok())
        .filter(|count| *count > 0 && *count <= MAX_SYMBOLS)
    else {
        return incomplete(
            release,
            profile,
            max_results,
            "kallsyms_num_syms is zero, implausible, or exceeds the safety bound",
        );
    };
    let Some(names_address) = runtime_symbol("kallsyms_names") else {
        return unsupported(release, profile, max_results, "kallsyms_names is absent");
    };
    let Some(token_table_address) = runtime_symbol("kallsyms_token_table") else {
        return unsupported(
            release,
            profile,
            max_results,
            "kallsyms_token_table is absent",
        );
    };
    if runtime_symbol("kallsyms_token_index").is_none() {
        return unsupported(
            release,
            profile,
            max_results,
            "kallsyms_token_index is absent",
        );
    }
    let Some(names_length) = token_table_address
        .checked_sub(names_address)
        .and_then(|length| usize::try_from(length).ok())
        .filter(|length| *length > 0 && *length <= MAX_SYMBOL_TABLE_BYTES)
    else {
        return incomplete(
            release,
            profile,
            max_results,
            "kallsyms_names and token table do not define a bounded positive range",
        );
    };
    let Some(token_table_length) = runtime_symbol("kallsyms_token_index")
        .and_then(|token_index| token_index.checked_sub(token_table_address))
        .and_then(|length| usize::try_from(length).ok())
        .filter(|length| *length > 0 && *length <= MAX_SYMBOL_TABLE_BYTES)
    else {
        return incomplete(
            release,
            profile,
            max_results,
            "kallsyms_token_table and token index do not define a bounded positive range",
        );
    };
    let Some(names) = read_range(names_address, names_length) else {
        return incomplete(
            release,
            profile,
            max_results,
            "compressed kallsyms names are unreadable",
        );
    };
    let Some(token_table) = read_range(token_table_address, token_table_length) else {
        return incomplete(
            release,
            profile,
            max_results,
            "kallsyms token table is unreadable",
        );
    };
    let token_index_length = TOKEN_INDEX_ENTRIES
        .checked_mul(layout.token_index_width)
        .unwrap_or(0);
    let Some(token_index_bytes) = read_symbol("kallsyms_token_index", token_index_length) else {
        return incomplete(
            release,
            profile,
            max_results,
            "kallsyms token index is unreadable",
        );
    };
    let token_index = (0..TOKEN_INDEX_ENTRIES)
        .map(|index| {
            read_uint(
                &token_index_bytes,
                index * layout.token_index_width,
                layout.token_index_width,
            )
        })
        .collect::<Option<Vec<_>>>();
    let Some(token_index) = token_index else {
        return incomplete(
            release,
            profile,
            max_results,
            "kallsyms token index is truncated",
        );
    };
    let addresses = if layout.has_offsets {
        let Some(offset_address) = runtime_symbol("kallsyms_offsets") else {
            return unsupported(release, profile, max_results, "kallsyms_offsets is absent");
        };
        let Some(relative_base_address) = runtime_symbol("kallsyms_relative_base") else {
            return unsupported(
                release,
                profile,
                max_results,
                "kallsyms_relative_base is absent",
            );
        };
        let Some(offset_bytes) = read_range(
            offset_address,
            num_syms.saturating_mul(layout.offsets_width),
        ) else {
            return incomplete(
                release,
                profile,
                max_results,
                "kallsyms_offsets array is unreadable",
            );
        };
        let Some(relative_bytes) = read_range(relative_base_address, layout.relative_base_width)
        else {
            return incomplete(
                release,
                profile,
                max_results,
                "kallsyms_relative_base is unreadable",
            );
        };
        let Some(relative_base) = read_uint(&relative_bytes, 0, layout.relative_base_width) else {
            return incomplete(
                release,
                profile,
                max_results,
                "kallsyms_relative_base is truncated",
            );
        };
        let Some(addresses) = (0..num_syms)
            .map(|index| {
                let offset = index.checked_mul(layout.offsets_width)?;
                let signed = read_int(&offset_bytes, offset, layout.offsets_width)?;
                if signed < 0 {
                    relative_base
                        .checked_sub(1)?
                        .checked_add(signed.unsigned_abs())
                } else {
                    Some(signed as u64)
                }
            })
            .collect::<Option<Vec<_>>>()
        else {
            return incomplete(
                release,
                profile,
                max_results,
                "one or more kallsyms relative addresses are invalid",
            );
        };
        addresses
    } else {
        let Some(address_symbol) = runtime_symbol("kallsyms_addresses") else {
            return unsupported(
                release,
                profile,
                max_results,
                "kallsyms_addresses is absent",
            );
        };
        let Some(address_bytes) = read_range(
            address_symbol,
            num_syms.saturating_mul(layout.address_width),
        ) else {
            return incomplete(
                release,
                profile,
                max_results,
                "kallsyms_addresses array is unreadable",
            );
        };
        let Some(addresses) = (0..num_syms)
            .map(|index| {
                let offset = index.checked_mul(layout.address_width)?;
                read_uint(&address_bytes, offset, layout.address_width)
            })
            .collect::<Option<Vec<_>>>()
        else {
            return incomplete(
                release,
                profile,
                max_results,
                "one or more kallsyms addresses are truncated",
            );
        };
        addresses
    };
    if addresses.windows(2).any(|pair| pair[0] > pair[1]) {
        return incomplete(
            release,
            profile,
            max_results,
            "kallsyms addresses are not monotonically ordered",
        );
    }
    let mut symbols = if sources.core {
        let Some(symbols) = decode_symbols(
            &names,
            &token_table,
            &token_index,
            max_results.min(num_syms),
        ) else {
            return incomplete(
                release,
                profile,
                max_results,
                "compressed kallsyms names could not be decoded within their profile range",
            );
        };
        symbols
    } else {
        Vec::new()
    };
    let end_address = runtime_symbol("_end").or_else(|| runtime_symbol("_etext"));
    let init_text_start = runtime_symbol("_sinittext");
    let init_text_end = runtime_symbol("_einittext");
    if end_address.is_none() {
        return incomplete(
            release,
            profile,
            max_results,
            "neither _end nor _etext is defined for the final symbol size",
        );
    }
    let mut sizes = vec![None; addresses.len()];
    let mut next_distinct = None;
    for index in (0..addresses.len()).rev() {
        let address = addresses[index];
        if let Some(next_address) = addresses.get(index + 1)
            && *next_address > address
        {
            next_distinct = Some(*next_address);
        }
        let fallback = if init_text_start.is_some_and(|start| address >= start)
            && init_text_end.is_some_and(|end| address < end)
        {
            init_text_end
        } else {
            end_address
        };
        sizes[index] = next_distinct
            .or(fallback)
            .and_then(|end| end.checked_sub(address));
    }
    for (index, symbol) in symbols.iter_mut().enumerate() {
        let address = addresses[index];
        symbol.address = address;
        symbol.size = sizes[index];
        symbol.exported = symbol
            .symbol_type
            .map(|kind| kind.is_ascii_uppercase() || matches!(kind, 'u' | 'v' | 'w'));
    }
    let core_symbol_count = symbols.len();
    let mut module_symbol_count = 0usize;
    let mut module_scan_status = if sources.modules {
        "not_attempted"
    } else {
        "not_requested"
    };
    let mut module_symbol_status = if sources.modules {
        "not_attempted"
    } else {
        "not_requested"
    };
    let mut bpf_symbol_count = 0usize;
    let mut bpf_symbol_status = if sources.bpf {
        "not_attempted"
    } else {
        "not_requested"
    };
    let mut ftrace_symbol_count = 0usize;
    let mut ftrace_symbol_status = if sources.ftrace {
        "not_attempted"
    } else {
        "not_requested"
    };
    let mut truncated = sources.core && num_syms > max_results;
    if sources.modules {
        match scan_linux_modules(image, 100_000) {
            Ok(modules) if modules.profile_source.as_deref() == Some(profile.source.as_str()) => {
                module_scan_status = if modules.active_list_status == "complete" {
                    "complete"
                } else {
                    "incomplete"
                };
                if let Some(direct_map) = direct_map {
                    match enumerate_linux_module_symbols(
                        image,
                        root,
                        direct_map,
                        profile,
                        &modules,
                        max_results,
                    ) {
                        Some(module_scan) => {
                            module_symbol_count = module_scan.symbols.len();
                            truncated |= module_scan.truncated;
                            module_symbol_status = if module_scan.incomplete {
                                "incomplete"
                            } else if module_scan.symbols.is_empty() {
                                "not_found"
                            } else {
                                "found"
                            };
                            symbols.extend(module_scan.symbols.into_iter().map(|symbol| {
                                LinuxKernelSymbol {
                                    address: symbol.address,
                                    symbol_type: symbol.symbol_type,
                                    type_description: symbol
                                        .symbol_type
                                        .and_then(symbol_type_description),
                                    size: Some(symbol.size),
                                    exported: symbol.exported,
                                    subsystem: "module".into(),
                                    module_name: symbol.module_name,
                                    name: Some(symbol.name),
                                }
                            }));
                            if module_scan.incomplete || module_scan.truncated {
                                module_scan_status = "incomplete";
                            }
                        }
                        None => module_symbol_status = "unsupported_layout",
                    }
                } else {
                    module_scan_status = "unavailable_mapping";
                    module_symbol_status = "unavailable_mapping";
                }
            }
            Ok(_) => {
                module_scan_status = "incompatible_profile";
                module_symbol_status = "profile_mismatch";
            }
            Err(_) => {
                module_scan_status = "unavailable";
                module_symbol_status = "unavailable";
            }
        }
    }
    if sources.ftrace {
        match enumerate_linux_ftrace_symbols(
            image,
            root,
            direct_map,
            profile,
            &tasks.tasks,
            max_results,
        ) {
            Some(ftrace_scan) => {
                ftrace_symbol_count = ftrace_scan.symbols.len();
                truncated |= ftrace_scan.truncated;
                ftrace_symbol_status = if ftrace_scan.incomplete {
                    "incomplete"
                } else if ftrace_scan.symbols.is_empty() {
                    "not_found"
                } else {
                    "found"
                };
                symbols.extend(ftrace_scan.symbols.into_iter().map(|symbol| {
                    let exported = symbol.symbol_type.is_ascii_uppercase();
                    LinuxKernelSymbol {
                        address: symbol.address,
                        symbol_type: Some(symbol.symbol_type),
                        type_description: symbol_type_description(symbol.symbol_type),
                        size: Some(symbol.size),
                        exported: Some(exported),
                        subsystem: "ftrace".into(),
                        module_name: symbol.module_name,
                        name: Some(symbol.name),
                    }
                }));
            }
            None => ftrace_symbol_status = "unsupported_layout",
        }
    }
    if sources.bpf {
        if let Some(direct_map) = direct_map {
            match enumerate_linux_bpf_kallsyms(
                image,
                root,
                direct_map,
                profile,
                &tasks.tasks,
                max_results,
            ) {
                Some(bpf_scan) => {
                    bpf_symbol_count = bpf_scan.symbols.len();
                    truncated |= bpf_scan.truncated;
                    bpf_symbol_status = if bpf_scan.incomplete {
                        "incomplete"
                    } else if bpf_scan.symbols.is_empty() {
                        "not_found"
                    } else {
                        "found"
                    };
                    symbols.extend(
                        bpf_scan
                            .symbols
                            .into_iter()
                            .map(|symbol| LinuxKernelSymbol {
                                address: symbol.address,
                                symbol_type: Some('t'),
                                type_description: symbol_type_description('t'),
                                size: Some(symbol.size),
                                exported: Some(false),
                                subsystem: "bpf".into(),
                                module_name: "bpf".into(),
                                name: symbol.name,
                            }),
                    );
                }
                None => bpf_symbol_status = "unsupported_layout",
            }
        } else {
            bpf_symbol_status = "unavailable_mapping";
        }
    }
    let symbol_count = symbols.len();
    let status = "partial";
    LinuxKallsymsResult {
        extractor: "linux_kallsyms",
        status,
        kernel_release: Some(release.into()),
        profile_source: Some(profile.source.clone()),
        core_symbol_count,
        module_symbol_count,
        module_scan_status,
        module_symbol_status,
        bpf_symbol_count,
        bpf_symbol_status,
        ftrace_symbol_count,
        ftrace_symbol_status,
        symbol_count,
        symbols,
        selected_sources: sources.selected(),
        result_limit: max_results,
        truncated,
        completed_checks: vec![
            "exact-release ISF resolved the core kallsyms table symbols".into(),
            "kernel relocation and captured page tables were validated before reading tables".into(),
            if sources.core {
                "compressed core names were expanded through the 256-entry token index and token table".into()
            } else {
                "core name decoding was skipped by source selection".into()
            },
            "symbol addresses were verified as monotonically ordered".into(),
            format!("module scan status is {module_scan_status}; module kallsyms status is {module_symbol_status}"),
            format!("BPF kallsyms status is {bpf_symbol_status}"),
            format!("ftrace kallsyms status is {ftrace_symbol_status}"),
        ],
        limitations: vec![
            "Core symbols include addresses, types, sizes, and export flags. Module type data comes from the profile-described typetab or st_info; export flags are set only when the module kernel_symbol export table can be read. Missing metadata remains null.".into(),
            "BPF symbols support the modern profile-described bpf_ksym list and the legacy bpf_prog_aux list, including JIT allocation size recovery. Older programs without an aux name are returned with name=null. Ftrace module-map and trampoline symbols are included when their profile layouts are available.".into(),
            "Core kallsyms supports x86 and x86_64 exact-release ISFs. Module ELF32 enumeration and export flags require profile-described Elf32_Sym, kernel_symbol, and kallsyms layouts.".into(),
            "The result has not yet been image-compared with pinned Volatility output.".into(),
            "The configured result limit applies independently to each selected source.".into(),
            if truncated {
                "One or more selected sources reached the configured per-source result bound.".into()
            } else {
                "The status remains partial because exact image comparison with pinned Volatility output remains pending.".into()
            },
        ],
    }
}

fn decode_symbols(
    names: &[u8],
    token_table: &[u8],
    token_index: &[u64],
    max_results: usize,
) -> Option<Vec<LinuxKernelSymbol>> {
    let mut symbols = Vec::new();
    let mut cursor = 0usize;
    while symbols.len() < max_results {
        let first = *names.get(cursor)?;
        cursor = cursor.checked_add(1)?;
        let compressed_length = if first & 0x80 != 0 {
            let upper = *names.get(cursor)? as usize;
            cursor = cursor.checked_add(1)?;
            (upper << 7) | (first as usize & 0x7f)
        } else {
            first as usize
        };
        let payload_end = cursor.checked_add(compressed_length)?;
        let compressed = names.get(cursor..payload_end)?;
        cursor = payload_end;
        let mut expanded = Vec::new();
        for token in compressed {
            let token_offset = usize::try_from(*token_index.get(*token as usize)?).ok()?;
            let remaining = token_table.get(token_offset..)?;
            let token_end = remaining.iter().position(|byte| *byte == 0)?;
            expanded.extend_from_slice(&remaining[..token_end]);
        }
        let symbol_type = expanded.first().copied().map(char::from);
        let name = String::from_utf8_lossy(expanded.get(1..)?).into_owned();
        if name.is_empty() {
            return None;
        }
        symbols.push(LinuxKernelSymbol {
            address: 0,
            symbol_type,
            type_description: symbol_type.and_then(symbol_type_description),
            size: None,
            exported: None,
            subsystem: "core".into(),
            module_name: "kernel".into(),
            name: Some(name),
        });
    }
    Some(symbols)
}

fn read_uint(bytes: &[u8], offset: usize, width: usize) -> Option<u64> {
    let data = bytes.get(offset..offset.checked_add(width)?)?;
    match width {
        1 => Some(u64::from(data[0])),
        2 => Some(u16::from_le_bytes(data.try_into().ok()?) as u64),
        4 => Some(u32::from_le_bytes(data.try_into().ok()?) as u64),
        8 => Some(u64::from_le_bytes(data.try_into().ok()?)),
        _ => None,
    }
}

fn symbol_type_description(symbol_type: char) -> Option<&'static str> {
    let description = match symbol_type {
        'a' => "Symbol is absolute and doesn't change during linking",
        'b' => {
            "Symbol in the BSS section, typically holding zero-initialized or uninitialized data"
        }
        'c' => "Symbol is common, typically holding uninitialized data",
        'd' => "Symbol is in the initialized data section",
        'g' => "Symbol is in an initialized data section for small objects",
        'i' => "Symbol is an indirect reference to another symbol",
        'N' => "Symbol is a debugging symbol",
        'n' => "Symbol is in a non-data, non-code, non-debug read-only section",
        'p' => "Symbol is in a stack unwind section",
        'r' => "Symbol is in a read only data section",
        's' => "Symbol is in an uninitialized or zero-initialized data section for small objects",
        't' => "Symbol is in the text (code) section",
        'U' => "Symbol is undefined",
        'u' => "Symbol is a unique global symbol",
        'V' => "Symbol is a weak object, with a default value",
        'v' => "Symbol is a weak object",
        'W' => {
            "Symbol is a weak symbol but not marked as a weak object symbol, with a default value"
        }
        'w' => "Symbol is a weak symbol but not marked as a weak object symbol",
        '?' => "Symbol type is unknown",
        upper if upper.is_ascii_uppercase() => {
            return symbol_type_description(upper.to_ascii_lowercase());
        }
        _ => return None,
    };
    Some(description)
}

fn read_int(bytes: &[u8], offset: usize, width: usize) -> Option<i64> {
    let data = bytes.get(offset..offset.checked_add(width)?)?;
    match width {
        4 => Some(i32::from_le_bytes(data.try_into().ok()?) as i64),
        8 => Some(i64::from_le_bytes(data.try_into().ok()?)),
        _ => None,
    }
}

fn signed_delta(runtime: u64, profile: u64) -> Option<i64> {
    if runtime >= profile {
        i64::try_from(runtime.checked_sub(profile)?).ok()
    } else {
        i64::try_from(profile.checked_sub(runtime)?)
            .ok()?
            .checked_neg()
    }
}

fn apply_signed_delta(address: u64, delta: i64) -> Option<u64> {
    if delta >= 0 {
        address.checked_add(delta as u64)
    } else {
        address.checked_sub(delta.unsigned_abs())
    }
}

fn unsupported(
    release: &str,
    profile: &LinuxProfile,
    max_results: usize,
    message: &str,
) -> LinuxKallsymsResult {
    blocked(
        Some(release.to_string()),
        Some(profile.source.clone()),
        max_results,
        &[],
        message,
    )
}

fn incomplete(
    release: &str,
    profile: &LinuxProfile,
    max_results: usize,
    message: &str,
) -> LinuxKallsymsResult {
    LinuxKallsymsResult {
        extractor: "linux_kallsyms",
        status: "incomplete",
        kernel_release: Some(release.to_string()),
        profile_source: Some(profile.source.clone()),
        core_symbol_count: 0,
        module_symbol_count: 0,
        module_scan_status: "not_attempted",
        module_symbol_status: "not_attempted",
        bpf_symbol_count: 0,
        bpf_symbol_status: "not_attempted",
        ftrace_symbol_count: 0,
        ftrace_symbol_status: "not_attempted",
        symbol_count: 0,
        symbols: Vec::new(),
        selected_sources: Vec::new(),
        result_limit: max_results,
        truncated: false,
        completed_checks: Vec::new(),
        limitations: vec![message.to_string()],
    }
}

fn blocked(
    release: Option<String>,
    source: Option<String>,
    max_results: usize,
    selected_sources: &[String],
    message: &str,
) -> LinuxKallsymsResult {
    LinuxKallsymsResult {
        extractor: "linux_kallsyms",
        status: "unsupported",
        kernel_release: release,
        profile_source: source,
        core_symbol_count: 0,
        module_symbol_count: 0,
        module_scan_status: "not_attempted",
        module_symbol_status: "not_attempted",
        bpf_symbol_count: 0,
        bpf_symbol_status: "not_attempted",
        ftrace_symbol_count: 0,
        ftrace_symbol_status: "not_attempted",
        symbol_count: 0,
        symbols: Vec::new(),
        selected_sources: selected_sources.to_vec(),
        result_limit: max_results,
        truncated: false,
        completed_checks: Vec::new(),
        limitations: vec![message.to_string()],
    }
}
