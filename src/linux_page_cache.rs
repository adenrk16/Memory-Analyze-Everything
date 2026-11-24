use anyhow::Result;
use anyhow::{Context, bail};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::image::MemoryImage;
use crate::linux_banner::extract_linux_banners;
use crate::linux_process_memory::{
    dwarf_member_offset, dwarf_structure_size, infer_direct_map_base, isf_member_offset,
    isf_structure_size, parse_process_memory_layout, read_pointer, read_pointer_at_file,
};
use crate::linux_processes::{
    LinuxProcessResult, LinuxProfile, linux_symbol_address, linux_symbol_runtime_matches,
    visit_linux_profiles_with,
};
use crate::x86_paging::{translate_x86_64, translate_x86_64_la57};
use std::collections::HashSet;

const PAGE_SIZE: u64 = 4096;
const MAX_PAGES: usize = 65_536;
const MAX_XARRAY_NODES: usize = 1_000_000;
const MAX_EXPORT_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxCachedPage {
    pub index: u64,
    pub physical_address: Option<u64>,
    pub source_file_offset: Option<u64>,
    pub preview_hex: String,
    #[serde(skip)]
    pub(crate) data: Vec<u8>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxMissingPageRange {
    pub start_offset: u64,
    pub end_offset: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxPageCacheExport {
    pub extractor: &'static str,
    pub status: &'static str,
    pub inode_kernel_address: u64,
    pub inode_number: Option<u64>,
    pub source_file_size: u64,
    pub output_path: PathBuf,
    pub manifest_path: PathBuf,
    pub bytes_written: u64,
    pub output_sha256: String,
    pub recovered_page_count: usize,
    pub expected_page_count: u64,
    pub missing_page_ranges: Vec<LinuxMissingPageRange>,
    pub source_scan_status: &'static str,
    pub source_diagnostics: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxPageCacheResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub inode_kernel_address: u64,
    pub inode_number: Option<u64>,
    pub file_size: Option<u64>,
    pub page_size: u64,
    pub cached_pages: Vec<LinuxCachedPage>,
    pub cached_page_count: usize,
    pub unreadable_page_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PageCacheLayout {
    pointer_width: usize,
    inode_size: usize,
    inode_mapping: usize,
    inode_number: Option<usize>,
    inode_file_size: usize,
    mapping_size: usize,
    mapping_pages: usize,
    tree_kind: PageCacheTreeKind,
    xa_node_size: usize,
    xa_node_shift: usize,
    xa_node_slots: usize,
    radix_root_height: Option<usize>,
    radix_root_node: usize,
    radix_node_size: usize,
    radix_node_slots: usize,
    radix_node_height: Option<usize>,
    radix_node_shift: Option<usize>,
    page_size: usize,
    page_index: usize,
    page_mapping: usize,
    vmemmap_base_symbol: &'static str,
    struct_page_size: usize,
    init_mm_pgd: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PageCacheTreeKind {
    XArray,
    RadixTree,
}

/// Enumerate resident Linux page-cache pages for an inode whose kernel address
/// came from another validated MAE result (for example, `linux_files`).
/// Missing indexes are reported as uncached; unreadable translations keep the
/// result incomplete and are never represented as recovered zero bytes.
pub fn scan_linux_page_cache(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    inode_kernel_address: u64,
    max_results: usize,
) -> Result<LinuxPageCacheResult> {
    let max_results = max_results.clamp(1, MAX_PAGES);
    let banners = extract_linux_banners(image, 100)?;
    let Some(banner) = banners.banners.first() else {
        return Ok(blocked(
            max_results,
            inode_kernel_address,
            None,
            None,
            "Linux kernel banner is unavailable",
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
            max_results,
            inode_kernel_address,
            None,
            None,
            "Linux banner has no parseable release",
        ));
    }
    let mut last = None;
    visit_linux_profiles_with(&release, &banner.banner, parse_layout, |profile, layout| {
        let mut result = scan_profile(
            image,
            tasks,
            &profile,
            &layout,
            inode_kernel_address,
            max_results,
        );
        result.kernel_release = Some(release.clone());
        result.profile_source = Some(profile.source.clone());
        let complete = result.status == "found" || result.status == "not_found";
        last = Some(result);
        Ok(complete)
    })?;
    Ok(last.unwrap_or_else(|| blocked(
        max_results,
        inode_kernel_address,
        Some(release),
        None,
        "No exact-compatible profile exposes the required inode, address_space page tree, struct page, and physical page array fields",
    )))
}

/// Reconstruct a sparse file from resident page-cache contents. Missing pages
/// are zero-filled in the output and listed in an adjacent manifest; the
/// result is marked partial whenever any original bytes were unavailable.
pub fn export_linux_page_cache(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    inode_kernel_address: u64,
    destination: impl AsRef<Path>,
    max_results: usize,
) -> Result<LinuxPageCacheExport> {
    let destination = destination.as_ref();
    let report = scan_linux_page_cache(image, tasks, inode_kernel_address, max_results)?;
    let file_size = report
        .file_size
        .context("file size is unavailable; cached pages cannot be laid out safely")?;
    if file_size > MAX_EXPORT_BYTES {
        bail!("file size {file_size} exceeds the {MAX_EXPORT_BYTES}-byte page-cache export limit");
    }
    let manifest_path = manifest_path(destination);
    if destination.exists() || manifest_path.exists() {
        bail!("output file or page-cache manifest already exists");
    }
    let expected_page_count = file_size.div_ceil(PAGE_SIZE);
    let mut page_indexes = report
        .cached_pages
        .iter()
        .filter(|page| page.index < expected_page_count)
        .map(|page| page.index)
        .collect::<Vec<_>>();
    page_indexes.sort_unstable();
    page_indexes.dedup();
    let missing_page_ranges = missing_page_ranges(file_size, expected_page_count, &page_indexes);
    let status = if missing_page_ranges.is_empty()
        && report.unreadable_page_count == 0
        && !report.truncated
        && report.status != "blocked"
    {
        "complete"
    } else {
        "partial"
    };

    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)
        .with_context(|| format!("creating page-cache output {}", destination.display()))?;
    let write_result = (|| -> Result<String> {
        output.set_len(file_size)?;
        for page in &report.cached_pages {
            let offset = page
                .index
                .checked_mul(PAGE_SIZE)
                .context("page index overflows file offset")?;
            if offset >= file_size {
                continue;
            }
            let length = usize::try_from((file_size - offset).min(PAGE_SIZE))?;
            if page.data.len() < length {
                bail!(
                    "cached page {} has only {} bytes; expected at least {length}",
                    page.index,
                    page.data.len()
                );
            }
            output.seek(SeekFrom::Start(offset))?;
            output.write_all(&page.data[..length])?;
        }
        output.flush()?;
        drop(output);
        let mut file = File::open(destination)?;
        let mut hasher = Sha256::new();
        let mut buffer = [0u8; 1024 * 1024];
        loop {
            let read = file.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
        }
        Ok(format!("{:x}", hasher.finalize()))
    })();
    let output_sha256 = match write_result {
        Ok(digest) => digest,
        Err(error) => {
            let _ = std::fs::remove_file(destination);
            return Err(error);
        }
    };
    let result = LinuxPageCacheExport {
        extractor: "linux_page_cache_export",
        status,
        inode_kernel_address,
        inode_number: report.inode_number,
        source_file_size: file_size,
        output_path: destination.to_path_buf(),
        manifest_path: manifest_path.clone(),
        bytes_written: file_size,
        output_sha256,
        recovered_page_count: page_indexes.len(),
        expected_page_count,
        missing_page_ranges,
        source_scan_status: report.status,
        source_diagnostics: report.diagnostics,
    };
    let mut manifest = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&manifest_path)
    {
        Ok(file) => file,
        Err(error) => {
            let _ = std::fs::remove_file(destination);
            return Err(error).with_context(|| {
                format!("creating page-cache manifest {}", manifest_path.display())
            });
        }
    };
    if let Err(error) = serde_json::to_writer_pretty(&mut manifest, &result)
        .and_then(|()| manifest.write_all(b"\n").map_err(serde_json::Error::io))
    {
        let _ = std::fs::remove_file(destination);
        let _ = std::fs::remove_file(&manifest_path);
        return Err(error).context("writing page-cache reconstruction manifest");
    }
    Ok(result)
}

fn manifest_path(destination: &Path) -> PathBuf {
    let mut name = destination.as_os_str().to_os_string();
    name.push(".mae.json");
    PathBuf::from(name)
}

fn missing_page_ranges(
    file_size: u64,
    expected_page_count: u64,
    present_indexes: &[u64],
) -> Vec<LinuxMissingPageRange> {
    let present = present_indexes.iter().copied().collect::<HashSet<_>>();
    let mut missing = Vec::new();
    let mut start = None;
    for index in 0..expected_page_count {
        if !present.contains(&index) {
            start.get_or_insert(index);
        } else if let Some(first) = start.take() {
            missing.push(page_range(first, index, file_size));
        }
    }
    if let Some(first) = start {
        missing.push(page_range(first, expected_page_count, file_size));
    }
    missing
}

fn page_range(first_page: u64, end_page_exclusive: u64, file_size: u64) -> LinuxMissingPageRange {
    LinuxMissingPageRange {
        start_offset: first_page * PAGE_SIZE,
        end_offset: (end_page_exclusive * PAGE_SIZE).min(file_size),
    }
}

fn blocked(
    result_limit: usize,
    inode_kernel_address: u64,
    kernel_release: Option<String>,
    profile_source: Option<String>,
    diagnostic: &'static str,
) -> LinuxPageCacheResult {
    LinuxPageCacheResult {
        extractor: "linux_page_cache",
        status: "blocked",
        kernel_release,
        profile_source,
        inode_kernel_address,
        inode_number: None,
        file_size: None,
        page_size: PAGE_SIZE,
        cached_pages: Vec::new(),
        cached_page_count: 0,
        unreadable_page_count: 0,
        result_limit,
        truncated: false,
        diagnostics: Vec::new(),
        completed_checks: vec![diagnostic.into()],
        limitations: vec![
            "Real-image page-cache validation covers Linux x86_64 XArray and 32-bit flat-memory radix-tree layouts; other page-table and page-array layouts remain unverified. Inode addresses may come from descriptor, mapping, dentry, or mounted-superblock inode-list discovery.",
        ],
    }
}

fn parse_layout(profile: &LinuxProfile) -> Option<PageCacheLayout> {
    let get = |structure: &str, member: &str| {
        profile
            .isf
            .as_ref()
            .and_then(|isf| isf_member_offset(isf, structure, member))
            .or_else(|| dwarf_member_offset(&profile.dwarf, structure, member))
    };
    let size = |structure: &str| {
        profile
            .isf
            .as_ref()
            .and_then(|isf| isf_structure_size(isf, structure))
            .or_else(|| dwarf_structure_size(&profile.dwarf, structure))
    };
    let pointer_width =
        crate::linux_processes::parse_task_layout_from_profile(profile)?.pointer_width;
    if pointer_width != 4 && pointer_width != 8 {
        return None;
    }
    let has_xarray_layout = get("address_space", "i_pages").is_some()
        && get("xarray", "xa_head").is_some()
        && get("xa_node", "slots").is_some()
        && size("xa_node").is_some()
        && get("xa_node", "shift").is_some();
    let has_radix_layout = get("address_space", "page_tree").is_some()
        && get("radix_tree_root", "rnode").is_some()
        && (get("radix_tree_root", "height").is_some() || get("radix_tree_root", "path").is_some())
        && size("radix_tree_node").is_some()
        && get("radix_tree_node", "slots").is_some()
        && (get("radix_tree_node", "height").is_some()
            || get("radix_tree_node", "shift").is_some());
    let tree_kind =
        select_page_cache_tree_kind(pointer_width, has_xarray_layout, has_radix_layout)?;
    let (
        mapping_pages,
        xa_node_slots,
        xa_node_size,
        xa_node_shift,
        radix_root_height,
        radix_root_node,
        radix_node_size,
        radix_node_slots,
        radix_node_height,
        radix_node_shift,
    ) = if tree_kind == PageCacheTreeKind::XArray {
        let i_pages = get("address_space", "i_pages")?;
        let xarray_head = get("xarray", "xa_head")?;
        (
            i_pages.checked_add(xarray_head)?,
            get("xa_node", "slots")?,
            size("xa_node")?,
            get("xa_node", "shift")?,
            None,
            0,
            0,
            0,
            None,
            None,
        )
    } else {
        let root = get("address_space", "page_tree")?;
        let radix_root_node = get("radix_tree_root", "rnode")?;
        let radix_root_height =
            get("radix_tree_root", "height").or_else(|| get("radix_tree_root", "path"))?;
        let radix_node_size = size("radix_tree_node")?;
        let radix_node_slots = get("radix_tree_node", "slots")?;
        let radix_node_height = get("radix_tree_node", "height");
        let radix_node_shift = get("radix_tree_node", "shift");
        if radix_node_height.is_none() && radix_node_shift.is_none() {
            return None;
        }
        (
            root.checked_add(radix_root_node)?,
            0,
            0,
            0,
            Some(radix_root_height),
            radix_root_node,
            radix_node_size,
            radix_node_slots,
            radix_node_height,
            radix_node_shift,
        )
    };
    let vmemmap_base_symbol = if linux_symbol_address(profile, "vmemmap_base").is_some() {
        "vmemmap_base"
    } else if linux_symbol_address(profile, "mem_map").is_some() {
        "mem_map"
    } else {
        return None;
    };
    Some(PageCacheLayout {
        pointer_width,
        inode_size: size("inode")?,
        inode_mapping: get("inode", "i_mapping")?,
        inode_number: get("inode", "i_ino"),
        inode_file_size: get("inode", "i_size")?,
        mapping_size: size("address_space")?,
        mapping_pages,
        tree_kind,
        xa_node_size,
        xa_node_shift,
        xa_node_slots,
        radix_root_height,
        radix_root_node,
        radix_node_size,
        radix_node_slots,
        radix_node_height,
        radix_node_shift,
        page_size: size("page")?,
        page_index: get("page", "index")?,
        page_mapping: get("page", "mapping")?,
        vmemmap_base_symbol,
        struct_page_size: size("page")?,
        init_mm_pgd: if pointer_width == 8 {
            get("mm_struct", "pgd")?
        } else {
            0
        },
    })
}

fn select_page_cache_tree_kind(
    pointer_width: usize,
    has_xarray_layout: bool,
    has_radix_layout: bool,
) -> Option<PageCacheTreeKind> {
    if pointer_width != 4 && pointer_width != 8 {
        return None;
    }
    if has_xarray_layout {
        Some(PageCacheTreeKind::XArray)
    } else if has_radix_layout {
        Some(PageCacheTreeKind::RadixTree)
    } else {
        None
    }
}

fn scan_profile(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    profile: &LinuxProfile,
    layout: &PageCacheLayout,
    inode_address: u64,
    result_limit: usize,
) -> LinuxPageCacheResult {
    let mut result = blocked(
        result_limit,
        inode_address,
        tasks.kernel_release.clone(),
        Some(profile.source.clone()),
        "page-cache scan has not completed",
    );
    let root_tasks = tasks
        .tasks
        .iter()
        .filter(|task| {
            task.pid == 0
                && task.tgid == 0
                && if layout.pointer_width == 4 {
                    task.comm.starts_with("swapper")
                } else {
                    task.comm == "swapper/0"
                }
        })
        .collect::<Vec<_>>();
    let (Some(root_task), Some(direct_map_base)) = (
        root_tasks.first().copied(),
        infer_direct_map_base(&tasks.tasks),
    ) else {
        result.completed_checks =
            vec!["A verified PID 0 task and kernel direct-map translation are required".into()];
        return result;
    };
    let (Some(init_symbol), Some(init_physical)) = (
        linux_symbol_address(profile, "init_task"),
        root_task.physical_address,
    ) else {
        result.completed_checks = vec![
            "Exact profile init_task symbol and PID 0 physical mapping are unavailable".into(),
        ];
        return result;
    };
    let symbol_anchor = if root_task
        .kernel_virtual_address
        .is_some_and(|address| linux_symbol_runtime_matches(init_symbol, address))
    {
        "validated init_task runtime address"
    } else if root_tasks.len() == 1 && root_task.validation == "structure_validated" {
        "unique profile-validated swapper/0 physical candidate"
    } else {
        result.completed_checks =
            vec!["PID 0 symbol anchor is ambiguous or lacks a validated kernel address".into()];
        return result;
    };
    let symbol_physical = |symbol: u64| -> Option<u64> {
        if symbol >= init_symbol {
            init_physical.checked_add(symbol - init_symbol)
        } else {
            init_physical.checked_sub(init_symbol - symbol)
        }
    };
    // The verified direct-map base distinguishes the 57-bit layout used by
    // Linux LA57 captures; trying both walkers can produce two plausible but
    // conflicting translations for a high vmemmap address. Legacy 32-bit
    // flat-memory kernels directly map kernel virtual addresses to physical.
    let use_la57 = layout.pointer_width == 8 && direct_map_base >> 48 != 0xffff;
    let (root_pgd, page_table_source) = if layout.pointer_width == 4 {
        (0, "32-bit direct map")
    } else {
        let Some(init_mm_symbol) = linux_symbol_address(profile, "init_mm") else {
            result.completed_checks = vec!["Exact profile does not expose init_mm".into()];
            return result;
        };
        let Some(init_mm_physical) = symbol_physical(init_mm_symbol) else {
            return result;
        };
        let Some(pgd_virtual) = image
            .read_physical_range(init_mm_physical + layout.init_mm_pgd as u64, 8)
            .ok()
            .and_then(|bytes| read_pointer(&bytes, 0, 8))
        else {
            result.completed_checks = vec![
                "init_mm.pgd could not be read through the validated kernel image mapping".into(),
            ];
            return result;
        };
        find_validated_process_page_table(image, tasks, profile, direct_map_base, use_la57)
            .map(|root| (root, "validated process mm_struct"))
            .or_else(|| {
                pgd_virtual
                    .checked_sub(direct_map_base)
                    .filter(|root| image.read_physical_range(*root, 8).is_ok())
                    .map(|root| (root, "init_mm"))
            })
            .unwrap_or((u64::MAX, "unavailable"))
    };
    if root_pgd == u64::MAX {
        result.completed_checks = vec![
            "Neither a validated process mm_struct nor an init_mm page-table root resolves through the direct map".into(),
        ];
        return result;
    }
    let translate = |virtual_address: u64| -> Option<u64> {
        if layout.pointer_width == 4 {
            return None;
        }
        if use_la57 {
            translate_x86_64_la57(image, root_pgd, virtual_address)
                .ok()
                .flatten()
        } else {
            translate_x86_64(image, root_pgd, virtual_address)
                .ok()
                .flatten()
        }
    };
    let read_virtual = |address: u64, length: usize| -> Option<Vec<u8>> {
        let mut bytes = Vec::with_capacity(length);
        let mut cursor = address;
        let mut remaining = length;
        while remaining > 0 {
            let physical = cursor
                .checked_sub(direct_map_base)
                .filter(|physical| image.read_physical_range(*physical, 1).is_ok())
                .or_else(|| translate(cursor))?;
            let take = remaining.min((PAGE_SIZE - physical % PAGE_SIZE) as usize);
            bytes.extend(image.read_physical_range(physical, take).ok()?);
            cursor = cursor.checked_add(take as u64)?;
            remaining -= take;
        }
        Some(bytes)
    };
    let Some(inode) = read_virtual(inode_address, layout.inode_size) else {
        result.completed_checks = vec![
            "Selected inode address is not readable through resolved kernel page tables".into(),
        ];
        return result;
    };
    let Some(mapping) =
        read_pointer(&inode, layout.inode_mapping, layout.pointer_width).filter(|p| *p != 0)
    else {
        result.completed_checks = vec!["inode.i_mapping is null or unreadable".into()];
        return result;
    };
    let Some(mapping_bytes) = read_virtual(mapping, layout.mapping_size) else {
        result.completed_checks =
            vec!["address_space is not readable through resolved kernel page tables".into()];
        return result;
    };
    let Some(head) = read_pointer(&mapping_bytes, layout.mapping_pages, layout.pointer_width)
    else {
        result.completed_checks = vec!["address_space page-tree root is unreadable".into()];
        return result;
    };
    result.inode_number = layout
        .inode_number
        .and_then(|offset| read_pointer(&inode, offset, layout.pointer_width));
    result.file_size = read_pointer(&inode, layout.inode_file_size, 8);
    let page_array_base =
        linux_symbol_address(profile, layout.vmemmap_base_symbol).and_then(|symbol| {
            let bytes = if layout.pointer_width == 8 {
                symbol_physical(symbol)
                    .and_then(|physical| image.read_physical_range(physical, 8).ok())
            } else {
                read_virtual(symbol, layout.pointer_width)
            }?;
            read_pointer(&bytes, 0, layout.pointer_width)
        });
    let Some(page_array_base) = page_array_base else {
        result.completed_checks =
            vec!["struct page array base could not be resolved from the exact profile".into()];
        return result;
    };
    let mut pages = Vec::new();
    let mut unreadable = 0usize;
    let mut page_struct_unreadable = 0usize;
    let mut invalid_page_layout = 0usize;
    let mut page_data_unreadable = 0usize;
    let mut diagnostics = Vec::new();
    let mut visited = HashSet::new();
    let radix_height = if layout.tree_kind == PageCacheTreeKind::RadixTree {
        let root_offset = layout.mapping_pages - layout.radix_root_node;
        read_pointer(
            &mapping_bytes,
            root_offset + layout.radix_root_height.unwrap_or(0),
            4,
        )
        .unwrap_or(0)
        .min(0xfff) as i16
    } else {
        0
    };
    let initial_level = match layout.tree_kind {
        PageCacheTreeKind::XArray => -1,
        PageCacheTreeKind::RadixTree if head & 1 != 0 => radix_height.max(1),
        PageCacheTreeKind::RadixTree => 0,
    };
    let initial_entry = if layout.tree_kind == PageCacheTreeKind::RadixTree {
        head & !1
    } else {
        head
    };
    let mut pending = vec![(initial_entry, 0u64, initial_level)];
    while let Some((entry, base_index, level)) = pending.pop() {
        if entry == 0 {
            continue;
        }
        let is_node = match layout.tree_kind {
            PageCacheTreeKind::XArray => entry & 3 == 2,
            PageCacheTreeKind::RadixTree => level > 0,
        };
        if is_node {
            let node_address = if layout.tree_kind == PageCacheTreeKind::XArray {
                entry & !3
            } else {
                entry
            };
            if !visited.insert(node_address) {
                unreadable += 1;
                continue;
            }
            if visited.len() > MAX_XARRAY_NODES {
                result.truncated = true;
                break;
            }
            let node_size = if layout.tree_kind == PageCacheTreeKind::XArray {
                layout.xa_node_size
            } else {
                layout.radix_node_size
            };
            let Some(node) = read_virtual(node_address, node_size) else {
                unreadable += 1;
                continue;
            };
            let shift = if layout.tree_kind == PageCacheTreeKind::XArray {
                let Some(shift) = node.get(layout.xa_node_shift).copied() else {
                    unreadable += 1;
                    continue;
                };
                shift as u32
            } else {
                if let Some(offset) = layout.radix_node_shift {
                    read_pointer(&node, offset, 4).unwrap_or(0).min(63) as u32
                } else {
                    let height = layout
                        .radix_node_height
                        .and_then(|offset| read_pointer(&node, offset, 4))
                        .unwrap_or(level.max(1) as u64)
                        .min(0xfff) as u32;
                    if height == 0 { 0 } else { (height - 1) * 6 }
                }
            };
            if shift >= 63 {
                unreadable += 1;
                continue;
            }
            let slots_offset = if layout.tree_kind == PageCacheTreeKind::XArray {
                layout.xa_node_slots
            } else {
                layout.radix_node_slots
            };
            let mut children = Vec::new();
            for slot in 0..64usize {
                let Some(slot_offset) = slots_offset.checked_add(slot * layout.pointer_width)
                else {
                    continue;
                };
                let Some(child) = read_pointer(&node, slot_offset, layout.pointer_width) else {
                    unreadable += 1;
                    continue;
                };
                if child == 0 {
                    continue;
                }
                let Some(index) = base_index.checked_add((slot as u64) << shift) else {
                    continue;
                };
                let child_level = match layout.tree_kind {
                    PageCacheTreeKind::XArray => -1,
                    PageCacheTreeKind::RadixTree if level > 1 && child & 1 != 0 => level - 1,
                    PageCacheTreeKind::RadixTree if level == 1 => 0,
                    PageCacheTreeKind::RadixTree => {
                        unreadable += 1;
                        continue;
                    }
                };
                let child = if layout.tree_kind == PageCacheTreeKind::RadixTree {
                    child & !1
                } else {
                    child
                };
                children.push((child, index, child_level));
            }
            for child in children.into_iter().rev() {
                pending.push(child);
            }
            continue;
        }
        // XArray value and exceptional entries carry low-bit tags; only aligned
        // pointers are treated as struct page addresses.
        if (layout.tree_kind == PageCacheTreeKind::XArray && entry & 3 != 0)
            || (layout.tree_kind == PageCacheTreeKind::RadixTree && entry & 1 != 0)
        {
            continue;
        }
        if pages.len() >= result_limit {
            result.truncated = true;
            break;
        }
        let page_address = entry;
        let Some(page) = read_virtual(page_address, layout.page_size) else {
            unreadable += 1;
            page_struct_unreadable += 1;
            if diagnostics.len() < 16 {
                diagnostics.push(format!(
                    "struct page at kernel virtual address 0x{page_address:x} is unreadable"
                ));
            }
            continue;
        };
        let index =
            read_pointer(&page, layout.page_index, layout.pointer_width).unwrap_or(base_index);
        let page_mapping =
            read_pointer(&page, layout.page_mapping, layout.pointer_width).unwrap_or(0) & !3;
        if page_mapping != mapping {
            invalid_page_layout += 1;
            unreadable += 1;
            if diagnostics.len() < 16 {
                diagnostics.push(format!("struct page 0x{page_address:x} points to mapping 0x{page_mapping:x}, expected 0x{mapping:x}"));
            }
            continue;
        }
        let Some(page_delta) = page_address.checked_sub(page_array_base) else {
            unreadable += 1;
            invalid_page_layout += 1;
            continue;
        };
        if layout.struct_page_size == 0 || page_delta % layout.struct_page_size as u64 != 0 {
            unreadable += 1;
            invalid_page_layout += 1;
            continue;
        }
        let pfn = page_delta / layout.struct_page_size as u64;
        let Some(physical) = pfn.checked_mul(PAGE_SIZE) else {
            unreadable += 1;
            invalid_page_layout += 1;
            continue;
        };
        let Ok(contents) = image.read_physical_range(physical, PAGE_SIZE as usize) else {
            unreadable += 1;
            page_data_unreadable += 1;
            continue;
        };
        pages.push(LinuxCachedPage {
            index,
            physical_address: Some(physical),
            source_file_offset: image.page_frame_to_file_offset(physical),
            preview_hex: contents
                .iter()
                .take(32)
                .map(|byte| format!("{byte:02x}"))
                .collect::<Vec<_>>()
                .join(""),
            data: contents,
        });
    }
    pages.sort_by_key(|page| page.index);
    result.cached_page_count = pages.len();
    result.unreadable_page_count = unreadable;
    result.diagnostics = diagnostics;
    result.cached_pages = pages;
    result.status = if unreadable > 0 || result.truncated {
        "incomplete"
    } else if result.cached_page_count > 0 {
        "found"
    } else {
        "not_found"
    };
    result.completed_checks = vec![
        format!("Resolved kernel symbol physical offsets from {symbol_anchor}"),
        format!(
            "{page_table_source} page-table root physical=0x{root_pgd:x}; direct-map base=0x{direct_map_base:x}; struct_page_base=0x{page_array_base:x}; LA57={use_la57}"
        ),
        "Read the selected inode and its address_space through resolved kernel page tables".into(),
        format!(
            "Walked the {:?} page tree and validated each page's mapping pointer",
            layout.tree_kind
        ),
        format!(
            "Recovered {} resident pages; {unreadable} reads unavailable (page structs={page_struct_unreadable}, page metadata={invalid_page_layout}, page data={page_data_unreadable})",
            result.cached_page_count,
        ),
    ];
    result
}

fn find_validated_process_page_table(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    profile: &LinuxProfile,
    direct_map_base: u64,
    use_la57: bool,
) -> Option<u64> {
    let layout = parse_process_memory_layout(profile)?;
    for task in tasks.tasks.iter().filter(|task| {
        task.pid == task.tgid && task.pid != 0 && task.active_list_member == Some(true)
    }) {
        let Some(mm) = read_pointer_at_file(
            image,
            task.file_offset + layout.task_mm as u64,
            layout.pointer_width,
        ) else {
            continue;
        };
        if mm == 0 {
            continue;
        }
        let Some(mm_physical) = mm.checked_sub(direct_map_base) else {
            continue;
        };
        let Ok(mm_bytes) = image.read_page_frame_range(mm_physical, layout.mm_size) else {
            continue;
        };
        let Some(pgd_virtual) = read_pointer(&mm_bytes, layout.pgd, layout.pointer_width) else {
            continue;
        };
        let Some(root) = pgd_virtual.checked_sub(direct_map_base) else {
            continue;
        };
        if image.read_physical_range(root, 8).is_err() {
            continue;
        }
        let (Some(kernel_virtual), Some(expected_physical)) =
            (task.kernel_virtual_address, task.physical_address)
        else {
            continue;
        };
        let translated = if use_la57 {
            translate_x86_64_la57(image, root, kernel_virtual)
        } else {
            translate_x86_64(image, root, kernel_virtual)
        }
        .ok()
        .flatten();
        if translated == Some(expected_physical) {
            return Some(root);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{
        PageCacheTreeKind, manifest_path, missing_page_ranges, select_page_cache_tree_kind,
    };
    use std::path::Path;

    #[test]
    fn coalesces_missing_pages_and_clips_the_last_extent() {
        let missing = missing_page_ranges(10_000, 3, &[0]);
        assert_eq!(missing.len(), 1);
        assert_eq!(missing[0].start_offset, 4096);
        assert_eq!(missing[0].end_offset, 10_000);
    }

    #[test]
    fn reports_separated_missing_page_runs() {
        let missing = missing_page_ranges(4 * 4096, 4, &[0, 2]);
        assert_eq!(
            missing
                .iter()
                .map(|range| (range.start_offset, range.end_offset))
                .collect::<Vec<_>>(),
            [(4096, 8192), (12_288, 16_384)]
        );
    }

    #[test]
    fn sidecar_path_preserves_the_destination_name() {
        assert_eq!(
            manifest_path(Path::new("/tmp/recovered.bin")),
            Path::new("/tmp/recovered.bin.mae.json")
        );
    }

    #[test]
    fn selects_page_tree_from_profile_fields_instead_of_pointer_width() {
        assert_eq!(
            select_page_cache_tree_kind(4, true, true),
            Some(PageCacheTreeKind::XArray)
        );
        assert_eq!(
            select_page_cache_tree_kind(4, false, true),
            Some(PageCacheTreeKind::RadixTree)
        );
        assert_eq!(
            select_page_cache_tree_kind(8, false, true),
            Some(PageCacheTreeKind::RadixTree)
        );
        assert_eq!(select_page_cache_tree_kind(2, true, true), None);
        assert_eq!(select_page_cache_tree_kind(8, false, false), None);
    }
}
