use anyhow::{Context, Result};
use pdb::{
    FallibleIterator, PDB, PdbInternalSectionOffset, StreamIndex, SymbolData, TypeData, TypeIndex,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;
use uuid::Uuid;

use crate::image::MemoryImage;
use crate::x86_paging::{read_virtual_range_windows_x86_64, translate_windows_x86_64};

const CODEVIEW_SIGNATURE: &[u8; 4] = b"RSDS";
const MAX_PDB_PATH: usize = 4096;
const MAX_REPORTED_RECORDS: usize = 2048;
const MAX_PDB_DOWNLOAD_BYTES: u64 = 128 * 1024 * 1024;
const DBI_STREAM_INDEX: u16 = 3;
const S_PUB32: u16 = 0x110e;
const GSI_HEADER_VERSION: u32 = 0xf12f_091a;
const MAX_PUBLIC_SYMBOL_ADDRESS_ENTRIES: usize = 2_000_000;
const MAX_PDB_FUNCTION_SYMBOLS_SCANNED: usize = 5_000_000;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct WindowsCodeViewRecord {
    pub file_offset: u64,
    pub pdb_path: String,
    pub guid: String,
    pub age: u32,
    pub symbol_server_key: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsPdbVerification {
    pub pdb_path: PathBuf,
    pub pdb_guid: String,
    pub pdb_information_age: u32,
    pub pdb_original_age: Option<u32>,
    pub machine_type: String,
    pub matches_image: bool,
    pub diagnostic: String,
    pub eprocess_layout: Option<WindowsEprocessLayout>,
    pub peb_layout: Option<WindowsPdbPebLayout>,
    pub vad_layout: Option<WindowsPdbVadLayout>,
    pub ps_active_process_head_rva: Option<u32>,
    pub kernel_module_layout: Option<WindowsPdbKernelModuleLayout>,
    pub ps_loaded_module_list_rva: Option<u32>,
    pub thread_layout: Option<WindowsPdbThreadLayout>,
    pub handle_layout: Option<WindowsPdbHandleLayout>,
    pub registry_layout: Option<WindowsPdbRegistryLayout>,
}

#[derive(Clone, Debug)]
pub struct WindowsPdbNamedTypeLayout {
    pub size: u64,
    pub members: std::collections::HashMap<String, u64>,
    pub bitfields: std::collections::HashMap<String, (u64, u64, u64)>,
}

type PdbMemberOffsets = std::collections::HashMap<String, u64>;
type PdbMemberBitfields = std::collections::HashMap<String, (u64, u64, u64)>;

/// Read requested complete class layouts from an already identity-verified PDB.
pub fn read_windows_pdb_type_layouts(
    path: &Path,
    requested_names: &[&str],
) -> Result<std::collections::HashMap<String, WindowsPdbNamedTypeLayout>> {
    let file = File::open(path).with_context(|| format!("cannot open PDB {}", path.display()))?;
    let mut pdb =
        PDB::open(file).with_context(|| format!("cannot parse PDB {}", path.display()))?;
    let info = pdb
        .type_information()
        .context("cannot read PDB type information")?;
    let mut finder = info.finder();
    let mut iterator = info.iter();
    let mut candidates = std::collections::HashMap::<String, (u64, TypeIndex)>::new();
    while let Some(item) = iterator.next()? {
        finder.update(&iterator);
        let Ok(TypeData::Class(class)) = item.parse() else {
            continue;
        };
        let name = class.name.to_string().into_owned();
        if !requested_names.contains(&name.as_str())
            || class.properties.forward_reference()
            || class.fields.is_none()
            || candidates
                .get(&name)
                .is_some_and(|(size, _)| *size >= class.size)
        {
            continue;
        }
        candidates.insert(name, (class.size, class.fields.expect("checked above")));
    }
    let mut output = std::collections::HashMap::new();
    for (name, (size, fields)) in candidates {
        let (members, bitfields) = collect_named_members(&finder, fields)?;
        output.insert(
            name,
            WindowsPdbNamedTypeLayout {
                size,
                members,
                bitfields,
            },
        );
    }
    Ok(output)
}

/// Read named PDB enumerations from an already identity-verified PDB.
pub fn read_windows_pdb_enum_values(
    path: &Path,
    requested_names: &[&str],
) -> Result<std::collections::HashMap<String, std::collections::HashMap<u64, String>>> {
    let file = File::open(path).with_context(|| format!("cannot open PDB {}", path.display()))?;
    let mut pdb =
        PDB::open(file).with_context(|| format!("cannot parse PDB {}", path.display()))?;
    let info = pdb
        .type_information()
        .context("cannot read PDB type information")?;
    let mut finder = info.finder();
    let mut iterator = info.iter();
    let mut candidates = std::collections::HashMap::<String, (u16, TypeIndex)>::new();
    while let Some(item) = iterator.next()? {
        finder.update(&iterator);
        let Ok(TypeData::Enumeration(enumeration)) = item.parse() else {
            continue;
        };
        let name = enumeration.name.to_string().into_owned();
        if requested_names.contains(&name.as_str()) && !enumeration.properties.forward_reference() {
            if candidates
                .get(&name)
                .is_none_or(|(count, _)| enumeration.count > *count)
            {
                candidates.insert(name, (enumeration.count, enumeration.fields));
            }
        }
    }

    let mut output = std::collections::HashMap::new();
    for (name, (_, mut fields)) in candidates {
        let mut values = std::collections::HashMap::new();
        let mut visited = std::collections::HashSet::new();
        for _ in 0..128 {
            if !visited.insert(fields) {
                break;
            }
            let TypeData::FieldList(list) = finder.find(fields)?.parse()? else {
                break;
            };
            for field in list.fields {
                if let TypeData::Enumerate(enumerate) = field
                    && let Some(value) = enum_variant_u64(enumerate.value)
                {
                    values.insert(value, enumerate.name.to_string().into_owned());
                }
            }
            let Some(next) = list.continuation else {
                break;
            };
            fields = next;
        }
        output.insert(name, values);
    }
    Ok(output)
}

/// Read the element count of a fixed-size array member from a complete PDB type.
pub fn read_windows_pdb_array_member_count(
    path: &Path,
    owner_name: &str,
    member_name: &str,
    element_size: u64,
) -> Result<Option<u64>> {
    if element_size == 0 {
        return Ok(None);
    }
    let file = File::open(path).with_context(|| format!("cannot open PDB {}", path.display()))?;
    let mut pdb =
        PDB::open(file).with_context(|| format!("cannot parse PDB {}", path.display()))?;
    let info = pdb
        .type_information()
        .context("cannot read PDB type information")?;
    let mut finder = info.finder();
    let mut iterator = info.iter();
    let mut candidate = None::<(u64, TypeIndex)>;
    while let Some(item) = iterator.next()? {
        finder.update(&iterator);
        let Ok(TypeData::Class(class)) = item.parse() else {
            continue;
        };
        if class.name.to_string() == owner_name
            && !class.properties.forward_reference()
            && let Some(fields) = class.fields
            && candidate.is_none_or(|(size, _)| class.size > size)
        {
            candidate = Some((class.size, fields));
        }
    }
    let Some((_, mut fields)) = candidate else {
        return Ok(None);
    };
    let mut visited = std::collections::HashSet::new();
    for _ in 0..128 {
        if !visited.insert(fields) {
            break;
        }
        let TypeData::FieldList(list) = finder.find(fields)?.parse()? else {
            break;
        };
        for field in list.fields {
            if let TypeData::Member(member) = field
                && member.name.to_string() == member_name
                && let Ok(TypeData::Array(array)) = finder
                    .find(member.field_type)
                    .and_then(|member_type| member_type.parse())
                && let Some(total_size) = array.dimensions.last().copied()
            {
                let total_size = u64::from(total_size);
                if total_size % element_size == 0 {
                    return Ok(Some(total_size / element_size));
                }
            }
        }
        let Some(next) = list.continuation else {
            break;
        };
        fields = next;
    }
    Ok(None)
}

/// Read the size in bytes of a fixed-array member's element type.
pub fn read_windows_pdb_array_member_element_size(
    path: &Path,
    owner_name: &str,
    member_name: &str,
) -> Result<Option<u64>> {
    let file = File::open(path).with_context(|| format!("cannot open PDB {}", path.display()))?;
    let mut pdb =
        PDB::open(file).with_context(|| format!("cannot parse PDB {}", path.display()))?;
    let info = pdb
        .type_information()
        .context("cannot read PDB type information")?;
    let mut finder = info.finder();
    let mut iterator = info.iter();
    let mut candidate = None::<(u64, TypeIndex)>;
    while let Some(item) = iterator.next()? {
        finder.update(&iterator);
        let Ok(TypeData::Class(class)) = item.parse() else {
            continue;
        };
        if class.name.to_string() == owner_name
            && !class.properties.forward_reference()
            && let Some(fields) = class.fields
            && candidate.is_none_or(|(size, _)| class.size > size)
        {
            candidate = Some((class.size, fields));
        }
    }
    let Some((_, mut fields)) = candidate else {
        return Ok(None);
    };
    let mut visited = std::collections::HashSet::new();
    for _ in 0..128 {
        if !visited.insert(fields) {
            break;
        }
        let TypeData::FieldList(list) = finder.find(fields)?.parse()? else {
            break;
        };
        for field in list.fields {
            if let TypeData::Member(member) = field
                && member.name.to_string() == member_name
                && let Ok(TypeData::Array(array)) = finder
                    .find(member.field_type)
                    .and_then(|member_type| member_type.parse())
            {
                return pdb_type_size(&finder, array.element_type);
            }
        }
        let Some(next) = list.continuation else {
            break;
        };
        fields = next;
    }
    Ok(None)
}

fn pdb_type_size(finder: &pdb::TypeFinder<'_>, index: TypeIndex) -> Result<Option<u64>> {
    if index.0 < 0x1000 {
        let size = match index.0 & 0xff {
            0x10 | 0x20 | 0x68 | 0x69 => 1,
            0x11 | 0x21 | 0x72 | 0x73 => 2,
            0x12 | 0x22 | 0x74 | 0x75 => 4,
            0x13 | 0x23 | 0x76 | 0x77 => 8,
            _ => return Ok(None),
        };
        return Ok(Some(size));
    }
    let data = finder.find(index)?.parse()?;
    match data {
        TypeData::Class(class) => Ok(Some(class.size)),
        TypeData::Union(union) => Ok(Some(union.size)),
        TypeData::Enumeration(enumeration) => pdb_type_size(finder, enumeration.underlying_type),
        TypeData::Modifier(modifier) => pdb_type_size(finder, modifier.underlying_type),
        _ => Ok(None),
    }
}

fn enum_variant_u64(value: pdb::Variant) -> Option<u64> {
    match value {
        pdb::Variant::U8(value) => Some(u64::from(value)),
        pdb::Variant::U16(value) => Some(u64::from(value)),
        pdb::Variant::U32(value) => Some(u64::from(value)),
        pdb::Variant::U64(value) => Some(value),
        pdb::Variant::I8(value) => u64::try_from(value).ok(),
        pdb::Variant::I16(value) => u64::try_from(value).ok(),
        pdb::Variant::I32(value) => u64::try_from(value).ok(),
        pdb::Variant::I64(value) => u64::try_from(value).ok(),
    }
}

fn collect_named_members(
    finder: &pdb::TypeFinder<'_>,
    mut field_index: TypeIndex,
) -> Result<(PdbMemberOffsets, PdbMemberBitfields)> {
    let mut members = std::collections::HashMap::new();
    let mut bitfields = std::collections::HashMap::new();
    let mut visited = std::collections::HashSet::new();
    for _ in 0..128 {
        if !visited.insert(field_index) {
            break;
        }
        let TypeData::FieldList(list) = finder.find(field_index)?.parse()? else {
            break;
        };
        for field in list.fields {
            if let TypeData::Member(member) = field {
                let name = member.name.to_string().into_owned();
                if let Ok(TypeData::Bitfield(bitfield)) =
                    finder.find(member.field_type).and_then(|ty| ty.parse())
                {
                    bitfields.insert(
                        name,
                        (
                            member.offset,
                            u64::from(bitfield.position),
                            u64::from(bitfield.length),
                        ),
                    );
                } else {
                    members.insert(name, member.offset);
                }
            }
        }
        let Some(next) = list.continuation else {
            break;
        };
        field_index = next;
    }
    Ok((members, bitfields))
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsEprocessLayout {
    pub structure_size: u64,
    pub pid: Option<u64>,
    pub parent_pid: Option<u64>,
    pub create_time: Option<u64>,
    pub exit_time: Option<u64>,
    pub active_threads: Option<u64>,
    pub wow64_process: Option<u64>,
    pub active_links: Option<u64>,
    pub thread_list_head: Option<u64>,
    pub object_table: Option<u64>,
    pub directory_table_base: Option<u64>,
    pub directory_table_base_source: Option<String>,
    pub peb: Option<u64>,
    pub image_name: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsPdbPebLayout {
    pub peb_size: u64,
    pub process_parameters: Option<u64>,
    pub process_parameters_size: u64,
    pub image_path: Option<u64>,
    pub command_line: Option<u64>,
    pub environment: Option<u64>,
    pub environment_size: Option<u64>,
    pub ldr: Option<u64>,
    pub ldr_data_size: Option<u64>,
    pub ldr_length: Option<u64>,
    pub ldr_initialized: Option<u64>,
    pub load_order_module_list: Option<u64>,
    pub memory_order_module_list: Option<u64>,
    pub initialization_order_module_list: Option<u64>,
    pub ldr_entry_size: Option<u64>,
    pub load_order_links: Option<u64>,
    pub memory_order_links: Option<u64>,
    pub initialization_order_links: Option<u64>,
    pub dll_base: Option<u64>,
    pub entry_point: Option<u64>,
    pub size_of_image: Option<u64>,
    pub full_dll_name: Option<u64>,
    pub base_dll_name: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsPdbVadLayout {
    pub source: &'static str,
    pub eprocess_vad_root: Option<u64>,
    pub eprocess_image_file_pointer: Option<u64>,
    pub eprocess_section_base_address: Option<u64>,
    pub rtl_avl_tree_root: Option<u64>,
    pub vad_short_size: Option<u64>,
    pub node_left: Option<u64>,
    pub node_right: Option<u64>,
    pub node_parent_value: Option<u64>,
    pub allow_parent_mismatch: bool,
    pub starting_vpn: Option<u64>,
    pub ending_vpn: Option<u64>,
    pub starting_vpn_high: Option<u64>,
    pub ending_vpn_high: Option<u64>,
    pub commit_charge_high: Option<u64>,
    pub flags: Option<u64>,
    pub mem_commit_flags: Option<u64>,
    pub protection_bit: Option<u64>,
    pub protection_width: Option<u64>,
    pub vad_type_bit: Option<u64>,
    pub vad_type_width: Option<u64>,
    pub private_memory_bit: Option<u64>,
    pub mem_commit_bit: Option<u64>,
    pub commit_charge: Option<u64>,
    pub commit_charge_mask: Option<u32>,
    pub full_vad_size: Option<u64>,
    pub subsection: Option<u64>,
    pub subsection_control_area: Option<u64>,
    pub control_area_file_pointer: Option<u64>,
    pub control_area_delete_on_close: Option<(u64, u64, u64)>,
    pub file_object: Option<u64>,
    pub file_object_type: Option<u64>,
    pub file_object_name: Option<u64>,
    pub file_object_delete_pending: Option<u64>,
    pub pool_header_size: Option<u64>,
    pub pool_tag_offset: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsPdbKernelModuleLayout {
    pub structure_size: u64,
    pub load_order_links: Option<u64>,
    pub dll_base: Option<u64>,
    pub entry_point: Option<u64>,
    pub size_of_image: Option<u64>,
    pub full_name: Option<u64>,
    pub base_name: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsPdbThreadLayout {
    pub eprocess_thread_list_head: Option<u64>,
    pub structure_size: u64,
    pub thread_list_entry: Option<u64>,
    pub cid: Option<u64>,
    pub cid_process: Option<u64>,
    pub cid_thread: Option<u64>,
    pub start_address: Option<u64>,
    pub win32_start_address: Option<u64>,
    pub create_time: Option<u64>,
    pub exit_time: Option<u64>,
    pub suspend_count: Option<u64>,
    pub thread_state: Option<u64>,
    pub trap_frame: Option<u64>,
    pub trap_frame_size: u64,
    pub debug_registers: [Option<u64>; 5],
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsPdbHandleLayout {
    pub eprocess_object_table: Option<u64>,
    pub handle_table_size: u64,
    pub table_code: Option<u64>,
    pub handle_count: Option<u64>,
    pub next_handle_needing_pool: Option<u64>,
    pub object_header_size: u64,
    pub pointer_count: Option<u64>,
    pub object_type_index: Option<u64>,
    pub info_mask: Option<u64>,
    pub body: Option<u64>,
    pub object_type_name: Option<u64>,
    pub file_object_size: Option<u64>,
    pub file_name: Option<u64>,
    pub ob_header_cookie_rva: Option<u32>,
    pub ob_type_index_table_rva: Option<u32>,
    pub handle_entry_size: u64,
    pub object_pointer_bit: u64,
    pub granted_access_mask: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsPdbRegistryLayout {
    pub cmhive_size: u64,
    pub cmhive_hive: Option<u64>,
    pub cmhive_file_full_path: Option<u64>,
    pub cmhive_file_user_name: Option<u64>,
    pub cmhive_hive_root_path: Option<u64>,
    pub cmhive_hive_list: Option<u64>,
    pub hhive_size: u64,
    pub hhive_base_block: Option<u64>,
    pub hhive_flat_offset: Option<u64>,
    pub hhive_flat_bit: Option<u64>,
    pub hhive_version: Option<u64>,
    pub hhive_storage: Option<u64>,
    pub dual_size: u64,
    pub dual_map: Option<u64>,
    pub hmap_entry_size: u64,
    pub hmap_entry_address: Option<u64>,
    pub hmap_entry_block_offset: Option<u64>,
    pub pool_big_page_table_rva: Option<u32>,
    pub pool_big_page_table_size_rva: Option<u32>,
    pub cmp_hive_list_head_rva: Option<u32>,
    pub pool_tracker_big_pages_size: Option<u64>,
    pub pool_tracker_big_pages_va: Option<u64>,
    pub pool_tracker_big_pages_key: Option<u64>,
    pub pool_tracker_big_pages_number_of_bytes: Option<u64>,
    pub cm_key_body_size: Option<u64>,
    pub cm_key_body_key_control_block: Option<u64>,
    pub cm_key_body_has_trans: bool,
    pub cm_key_control_block_size: Option<u64>,
    pub cm_key_control_block_parent: Option<u64>,
    pub cm_key_control_block_name_block: Option<u64>,
    pub cm_key_control_block_flags: Option<u64>,
    pub cm_key_control_block_flags_bit_position: Option<u64>,
    pub cm_key_control_block_flags_bit_length: Option<u64>,
    pub cm_name_control_block_size: Option<u64>,
    pub cm_name_control_block_name_length: Option<u64>,
    pub cm_name_control_block_name: Option<u64>,
    pub cm_name_control_block_compressed_bit: Option<u64>,
    pub cm_name_control_block_compressed_position: Option<u64>,
    pub cm_name_control_block_compressed_length: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsSymbolsResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub records_total: usize,
    pub truncated: bool,
    pub records: Vec<WindowsCodeViewRecord>,
    pub verification: Option<WindowsPdbVerification>,
    pub limitations: Vec<&'static str>,
}

/// Find bounded CodeView RSDS records and optionally verify a local PDB against them.
pub fn inspect_windows_symbols(
    image: &MemoryImage,
    pdb_path: Option<&Path>,
) -> Result<WindowsSymbolsResult> {
    inspect_windows_symbols_for_records(scan_codeview_records(image)?, pdb_path)
}

/// Inspect the kernel CodeView identity directly from a Windows crash dump's
/// mapped kernel image. This avoids scanning and hashing every byte of a large
/// dump when a caller only needs the kernel PDB.
pub fn inspect_windows_crash_dump_kernel_symbols(
    image: &MemoryImage,
    pdb_path: Option<&Path>,
) -> Result<Option<WindowsSymbolsResult>> {
    let Some(records) = crash_dump_kernel_codeview_records(image)? else {
        return Ok(None);
    };
    inspect_windows_symbols_for_records(records, pdb_path).map(Some)
}

/// Resolve a verified kernel PDB using the crash dump's mapped kernel image.
/// Unsupported or incomplete dumps return `None`, allowing callers to use the
/// general CodeView scanner.
pub fn resolve_windows_crash_dump_kernel_pdb(image: &MemoryImage) -> Result<Option<PathBuf>> {
    let Some(records) = crash_dump_kernel_codeview_records(image)? else {
        return Ok(None);
    };
    resolve_windows_kernel_pdb_from_records(&records)
}

fn resolve_windows_kernel_pdb_from_records(
    records: &[WindowsCodeViewRecord],
) -> Result<Option<PathBuf>> {
    let candidates = kernel_pdb_candidates(records);
    if candidates.is_empty() {
        return Ok(None);
    }
    let mut diagnostics = Vec::new();
    for record in candidates {
        let path = match resolve_windows_pdb_record(record) {
            Ok(path) => path,
            Err(error) => {
                diagnostics.push(format!("{}: {error:#}", record.pdb_path));
                continue;
            }
        };
        let verification = match verify_pdb(&path, std::slice::from_ref(record)) {
            Ok(verification) => verification,
            Err(error) => {
                diagnostics.push(format!("{}: {error:#}", record.pdb_path));
                continue;
            }
        };
        let usable_eprocess = verification.machine_type == "Amd64"
            && verification.eprocess_layout.as_ref().is_some_and(|layout| {
                layout.pid.is_some()
                    && layout.parent_pid.is_some()
                    && layout.active_links.is_some()
                    && layout.image_name.is_some()
            });
        if usable_eprocess {
            return Ok(Some(path));
        }
        diagnostics.push(format!(
            "{}: verified PDB lacks a usable AMD64 _EPROCESS layout",
            record.pdb_path
        ));
    }
    anyhow::bail!(
        "no usable kernel PDB could be resolved: {}",
        diagnostics.join("; ")
    )
}

fn crash_dump_kernel_codeview_records(
    image: &MemoryImage,
) -> Result<Option<Vec<WindowsCodeViewRecord>>> {
    let Some(dump) = image
        .windows_crash_dump_info()
        .filter(|dump| dump.architecture == "x64")
    else {
        return Ok(None);
    };
    let dtb = dump.directory_table_base & !0xfff;
    let Ok(kdbg) = read_virtual_range_windows_x86_64(image, dtb, dump.debugger_data_block, 0x340)
    else {
        return Ok(None);
    };
    if read_u32_at(&kdbg, 0x10) != Some(u32::from_le_bytes(*b"KDBG"))
        || !read_u32_at(&kdbg, 0x14).is_some_and(|size| (0x340..=0x1000).contains(&size))
    {
        return Ok(None);
    }
    let Some(kernel_base) = read_u64_at(&kdbg, 0x18).filter(|base| *base >= 0xffff_8000_0000_0000)
    else {
        return Ok(None);
    };
    let Ok(headers) = read_virtual_range_windows_x86_64(image, dtb, kernel_base, 0x1000) else {
        return Ok(None);
    };
    if headers.get(0..2) != Some(b"MZ") {
        return Ok(None);
    }
    let Some(pe_offset) = read_u32_at(&headers, 0x3c).map(|value| value as usize) else {
        return Ok(None);
    };
    let Some(pe_end) = pe_offset.checked_add(24) else {
        return Ok(None);
    };
    if pe_end > headers.len() || headers.get(pe_offset..pe_offset + 4) != Some(b"PE\0\0") {
        return Ok(None);
    }
    if read_u16_at(&headers, pe_offset + 4) != Some(0x8664) {
        return Ok(None);
    }
    let Some(optional_size) = read_u16_at(&headers, pe_offset + 20).map(usize::from) else {
        return Ok(None);
    };
    let optional_offset = pe_offset + 24;
    let Some(optional_end) = optional_offset.checked_add(optional_size) else {
        return Ok(None);
    };
    if optional_size < 240
        || optional_end > headers.len()
        || read_u16_at(&headers, optional_offset) != Some(0x20b)
    {
        return Ok(None);
    }
    let directory_count = read_u32_at(&headers, optional_offset + 108).unwrap_or(0);
    if directory_count <= 6 {
        return Ok(None);
    }
    let debug_directory = optional_offset + 112 + 6 * 8;
    let Some(debug_rva) = read_u32_at(&headers, debug_directory) else {
        return Ok(None);
    };
    let Some(debug_size) = read_u32_at(&headers, debug_directory + 4) else {
        return Ok(None);
    };
    if debug_rva == 0 || debug_size < 28 || debug_size > 28 * 4096 || debug_size % 28 != 0 {
        return Ok(None);
    }
    let Ok(entries) = read_virtual_range_windows_x86_64(
        image,
        dtb,
        kernel_base.checked_add(u64::from(debug_rva)).unwrap_or(0),
        debug_size as usize,
    ) else {
        return Ok(None);
    };
    let mut records = Vec::new();
    for entry in entries.chunks_exact(28) {
        if read_u32_at(entry, 12) != Some(2) {
            continue;
        }
        let Some(data_size) = read_u32_at(entry, 16).map(|size| size as usize) else {
            continue;
        };
        let Some(data_rva) = read_u32_at(entry, 20) else {
            continue;
        };
        if !(24..=MAX_PDB_PATH + 24).contains(&data_size) {
            continue;
        }
        let Some(data_va) = kernel_base.checked_add(u64::from(data_rva)) else {
            continue;
        };
        let Ok(data) = read_virtual_range_windows_x86_64(image, dtb, data_va, data_size) else {
            continue;
        };
        if data.get(0..4) != Some(CODEVIEW_SIGNATURE) {
            continue;
        }
        let path_bytes = &data[24..];
        let path_end = path_bytes
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(path_bytes.len());
        let Ok(path) = std::str::from_utf8(&path_bytes[..path_end]) else {
            continue;
        };
        let Ok(Some(physical)) = translate_windows_x86_64(image, dtb, data_va) else {
            continue;
        };
        let Some(file_offset) = image.physical_to_file_offset(physical) else {
            continue;
        };
        if let Some(record) = parse_codeview(file_offset as usize, &data[4..24], path) {
            records.push(record);
        }
    }
    if records.is_empty() {
        Ok(None)
    } else {
        Ok(Some(records))
    }
}

fn inspect_windows_symbols_for_records(
    mut records: Vec<WindowsCodeViewRecord>,
    pdb_path: Option<&Path>,
) -> Result<WindowsSymbolsResult> {
    let records_total = records.len();
    let verification = match pdb_path {
        Some(path) => {
            let pdb_info = verify_pdb(path, &records)?;
            Some(pdb_info)
        }
        None => None,
    };
    let status = if verification
        .as_ref()
        .is_some_and(|verification| verification.matches_image)
    {
        "verified"
    } else if verification.is_some() {
        "mismatch"
    } else if records.is_empty() {
        "not_found"
    } else {
        "found"
    };
    records.truncate(MAX_REPORTED_RECORDS);
    Ok(WindowsSymbolsResult {
        extractor: "windows_symbols",
        status,
        records_total,
        truncated: records_total > records.len(),
        records,
        verification,
        limitations: vec![
            "CodeView identity discovery does not establish that a PDB is trusted or safe to parse.",
            "Matching PDB layouts feed selected deterministic Windows extractors; other structures may remain unsupported.",
            "Automatic symbol downloads use Microsoft's public symbol server and write verified PDBs into the MAE user cache.",
        ],
    })
}

/// Find or download the image's kernel PDB from Microsoft's public symbol
/// server. A downloaded PDB is cached only after its GUID and age are checked.
pub fn resolve_windows_kernel_pdb(image: &MemoryImage) -> Result<Option<PathBuf>> {
    if image
        .windows_crash_dump_info()
        .is_some_and(|dump| dump.architecture == "x64")
        && let Ok(Some(path)) = resolve_windows_crash_dump_kernel_pdb(image)
    {
        return Ok(Some(path));
    }
    let records = scan_codeview_records(image)?;
    let candidates = kernel_pdb_candidates(&records);
    if candidates.is_empty() {
        return Ok(None);
    }

    let mut diagnostics = Vec::new();
    for record in candidates {
        let path = match resolve_windows_pdb_record(record) {
            Ok(path) => path,
            Err(error) => {
                diagnostics.push(format!("{}: {error:#}", record.pdb_path));
                continue;
            }
        };
        let verification = match verify_pdb(&path, std::slice::from_ref(record)) {
            Ok(verification) => verification,
            Err(error) => {
                diagnostics.push(format!("{}: {error:#}", record.pdb_path));
                continue;
            }
        };
        let usable_eprocess = verification.machine_type == "Amd64"
            && verification.eprocess_layout.as_ref().is_some_and(|layout| {
                layout.pid.is_some()
                    && layout.parent_pid.is_some()
                    && layout.active_links.is_some()
                    && layout.image_name.is_some()
            });
        if usable_eprocess {
            return Ok(Some(path));
        }
        diagnostics.push(format!(
            "{}: verified PDB lacks a usable AMD64 _EPROCESS layout",
            record.pdb_path
        ));
    }

    anyhow::bail!(
        "no embedded kernel PDB supplied a usable AMD64 _EPROCESS layout ({})",
        diagnostics.join("; ")
    )
}

fn kernel_pdb_candidates(records: &[WindowsCodeViewRecord]) -> Vec<&WindowsCodeViewRecord> {
    let mut candidates: Vec<_> = records
        .iter()
        .filter(|record| is_kernel_pdb(&record.pdb_path))
        .collect();
    candidates.sort_by_key(|record| {
        let name = record
            .pdb_path
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        let rank = if name == "ntkrnlmp.pdb" {
            0
        } else if name == "ntoskrnl.pdb" {
            1
        } else {
            2
        };
        (rank, record.file_offset)
    });
    candidates.dedup_by(|left, right| left.symbol_server_key == right.symbol_server_key);
    candidates
}

/// Resolve a named component PDB from its in-image CodeView identity.
pub fn resolve_windows_pdb_named(
    image: &MemoryImage,
    pdb_basename: &str,
) -> Result<Option<PathBuf>> {
    let records = scan_codeview_records(image)?;
    let Some(record) = records.iter().find(|record| {
        record
            .pdb_path
            .rsplit(['\\', '/'])
            .next()
            .is_some_and(|name| name.eq_ignore_ascii_case(pdb_basename))
    }) else {
        return Ok(None);
    };
    resolve_windows_pdb_record(record).map(Some)
}

/// Resolve a PDB using one CodeView RSDS record recovered from a specific
/// loaded image. This keeps similarly named PDBs from other image modules
/// from being mistaken for the driver's symbol file.
pub fn resolve_windows_pdb_from_codeview_record(record_bytes: &[u8]) -> Result<Option<PathBuf>> {
    if record_bytes.get(..4) != Some(CODEVIEW_SIGNATURE)
        || record_bytes.len() < 25
        || record_bytes.len() > MAX_PDB_PATH + 24
    {
        return Ok(None);
    }
    let path_bytes = &record_bytes[24..];
    let Some(path_end) = path_bytes.iter().position(|byte| *byte == 0) else {
        return Ok(None);
    };
    let Ok(path) = std::str::from_utf8(&path_bytes[..path_end]) else {
        return Ok(None);
    };
    if !Path::new(path)
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("pdb"))
    {
        return Ok(None);
    }
    let Some(record) = parse_codeview(0, &record_bytes[4..24], path) else {
        return Ok(None);
    };
    resolve_windows_pdb_record(&record).map(Some)
}

fn resolve_windows_pdb_record(record: &WindowsCodeViewRecord) -> Result<PathBuf> {
    let basename =
        safe_pdb_basename(&record.pdb_path).context("CodeView record has an unsafe PDB path")?;
    let cache_dir = windows_symbol_cache_dir()?.join(&record.symbol_server_key);
    fs::create_dir_all(&cache_dir)
        .with_context(|| format!("cannot create Windows symbol cache {}", cache_dir.display()))?;
    let cached = cache_dir.join(basename);
    if cached.exists() {
        let verification = verify_pdb(&cached, std::slice::from_ref(record))?;
        if verification.matches_image {
            return Ok(cached);
        }
        anyhow::bail!(
            "cached PDB {} failed identity verification: {}",
            cached.display(),
            verification.diagnostic
        );
    }

    let url = format!(
        "https://msdl.microsoft.com/download/symbols/{}/{}/{}",
        basename, record.symbol_server_key, basename
    );
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(10))
        .timeout_read(Duration::from_secs(60))
        .build();
    let response = agent
        .get(&url)
        .call()
        .with_context(|| format!("Microsoft symbol-server request failed for {basename}"))?;
    let mut bytes = Vec::new();
    response
        .into_reader()
        .take(MAX_PDB_DOWNLOAD_BYTES + 1)
        .read_to_end(&mut bytes)
        .context("cannot read Microsoft symbol-server response")?;
    if bytes.is_empty() || bytes.len() as u64 > MAX_PDB_DOWNLOAD_BYTES {
        anyhow::bail!("downloaded PDB is empty or exceeds the 128 MiB size limit");
    }

    let temporary = create_symbol_temp_file(&cache_dir, basename)?;
    let temporary_path = temporary.path;
    let mut file = temporary.file;
    if let Err(error) = file.write_all(&bytes).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&temporary_path);
        return Err(error).context("cannot write downloaded PDB to the symbol cache");
    }
    drop(file);
    let verification = match verify_pdb(&temporary_path, std::slice::from_ref(record)) {
        Ok(verification) => verification,
        Err(error) => {
            let _ = fs::remove_file(&temporary_path);
            return Err(error).context("downloaded PDB failed to parse");
        }
    };
    if !verification.matches_image {
        let _ = fs::remove_file(&temporary_path);
        anyhow::bail!(
            "Microsoft symbol-server PDB failed identity verification: {}",
            verification.diagnostic
        );
    }
    match fs::rename(&temporary_path, &cached) {
        Ok(()) => Ok(cached),
        Err(error) if cached.exists() => {
            let _ = fs::remove_file(&temporary_path);
            let cached_verification = verify_pdb(&cached, std::slice::from_ref(record))?;
            if cached_verification.matches_image {
                Ok(cached)
            } else {
                Err(error)
                    .context("symbol cache destination exists but failed identity verification")
            }
        }
        Err(error) => {
            let _ = fs::remove_file(&temporary_path);
            Err(error)
                .with_context(|| format!("cannot install verified PDB at {}", cached.display()))
        }
    }
}

fn is_kernel_pdb(path: &str) -> bool {
    let name = path.rsplit(['\\', '/']).next().unwrap_or_default();
    let name = name.to_ascii_lowercase();
    name.starts_with("ntkrnl") || name.starts_with("ntoskrnl")
}

fn safe_pdb_basename(path: &str) -> Option<&str> {
    let basename = path.rsplit(['\\', '/']).next()?;
    if basename.is_empty()
        || basename.len() > 128
        || !basename
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        || !basename.to_ascii_lowercase().ends_with(".pdb")
    {
        return None;
    }
    Some(basename)
}

fn windows_symbol_cache_dir() -> Result<PathBuf> {
    if let Some(path) = std::env::var_os("XDG_CACHE_HOME") {
        return Ok(PathBuf::from(path).join("mae/windows-symbols"));
    }
    let home_dir = std::env::var_os("HOME")
        .context("cannot locate a cache directory: XDG_CACHE_HOME and HOME are unset")?;
    Ok(PathBuf::from(home_dir).join(".cache/mae/windows-symbols"))
}

struct SymbolTempFile {
    path: PathBuf,
    file: File,
}

fn create_symbol_temp_file(directory: &Path, basename: &str) -> Result<SymbolTempFile> {
    for attempt in 0..100u32 {
        let path = directory.join(format!(
            ".{basename}.{}.{}.part",
            std::process::id(),
            attempt
        ));
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => return Ok(SymbolTempFile { path, file }),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(error).with_context(|| format!("cannot create {}", path.display()));
            }
        }
    }
    anyhow::bail!("could not allocate a unique temporary PDB cache file")
}

fn scan_codeview_records(image: &MemoryImage) -> Result<Vec<WindowsCodeViewRecord>> {
    image
        .windows_codeview_records
        .get_or_init(|| scan_codeview_records_uncached(image).map_err(|error| error.to_string()))
        .clone()
        .map_err(anyhow::Error::msg)
}

fn scan_codeview_records_uncached(image: &MemoryImage) -> Result<Vec<WindowsCodeViewRecord>> {
    let mut records = Vec::new();
    let mut image_hasher = Sha256::new();
    image.scan_chunks_while(MAX_PDB_PATH + 24, |start, end, bytes| {
        let owned_len = end - start;
        image_hasher.update(&bytes[..owned_len]);
        let mut cursor = 0usize;
        while cursor + 24 <= bytes.len() {
            let Some(relative) = memchr::memmem::find(&bytes[cursor..], CODEVIEW_SIGNATURE) else {
                break;
            };
            let offset = cursor + relative;
            if offset >= owned_len {
                break;
            }
            let data_start = offset + 4;
            let path_start = data_start + 20;
            let path_end_limit = path_start.saturating_add(MAX_PDB_PATH).min(bytes.len());
            if path_end_limit > path_start
                && let Some(path_end_rel) = bytes[path_start..path_end_limit]
                    .iter()
                    .position(|byte| *byte == 0)
            {
                let path_bytes = &bytes[path_start..path_start + path_end_rel];
                if let Ok(path) = std::str::from_utf8(path_bytes)
                    && Path::new(path)
                        .extension()
                        .is_some_and(|extension| extension.eq_ignore_ascii_case("pdb"))
                    && let Some(record) =
                        parse_codeview(start + offset, &bytes[data_start..path_start], path)
                {
                    records.push(record);
                }
            }
            cursor = offset + CODEVIEW_SIGNATURE.len();
        }
        Ok(true)
    })?;
    let image_digest = format!("{:x}", image_hasher.finalize());
    let _ = image.content_sha256.set(Ok(image_digest));
    records.sort_by_key(|record| {
        (
            record.pdb_path.to_ascii_lowercase(),
            record.guid.clone(),
            record.age,
            record.file_offset,
        )
    });
    records.dedup_by(|left, right| {
        left.pdb_path.eq_ignore_ascii_case(&right.pdb_path)
            && left.guid == right.guid
            && left.age == right.age
    });
    records.sort_by_key(|record| {
        let name = Path::new(&record.pdb_path)
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        let priority = if name.starts_with("ntkrnl") || name.starts_with("ntoskrnl") {
            0
        } else {
            1
        };
        (priority, record.file_offset)
    });
    Ok(records)
}

fn parse_codeview(offset: usize, identifier: &[u8], path: &str) -> Option<WindowsCodeViewRecord> {
    if identifier.len() != 20 {
        return None;
    }
    let guid = Uuid::from_fields(
        u32::from_le_bytes(identifier[0..4].try_into().ok()?),
        u16::from_le_bytes(identifier[4..6].try_into().ok()?),
        u16::from_le_bytes(identifier[6..8].try_into().ok()?),
        identifier[8..16].try_into().ok()?,
    );
    let age = u32::from_le_bytes(identifier[16..20].try_into().ok()?);
    let symbol_server_key = format!("{}{:X}", guid.simple().to_string().to_uppercase(), age);
    Some(WindowsCodeViewRecord {
        file_offset: offset as u64,
        pdb_path: path.to_string(),
        guid: guid.to_string(),
        age,
        symbol_server_key,
    })
}

fn verify_pdb(path: &Path, records: &[WindowsCodeViewRecord]) -> Result<WindowsPdbVerification> {
    let file = File::open(path).with_context(|| format!("cannot open PDB {}", path.display()))?;
    let mut pdb =
        PDB::open(file).with_context(|| format!("cannot parse PDB {}", path.display()))?;
    let info = pdb
        .pdb_information()
        .with_context(|| format!("cannot read PDB identity from {}", path.display()))?;
    let dbi = pdb
        .debug_information()
        .with_context(|| format!("cannot read PDB DBI metadata from {}", path.display()))?;
    let pdb_guid = info.guid.to_string();
    let pdb_information_age = info.age;
    let pdb_original_age = dbi.age();
    let machine_type = format!("{:?}", dbi.machine_type()?);
    let matching_record = records.iter().find(|record| record.guid == pdb_guid);
    let mut matched_age = None;
    let (matches_image, diagnostic) = match matching_record {
        None => (
            false,
            "PDB GUID does not match any image CodeView record".to_string(),
        ),
        Some(record) => {
            matched_age = Some(record.age);
            if record.age > pdb_information_age {
                (
                    false,
                    format!(
                        "image age {} exceeds PDB information age {}",
                        record.age, pdb_information_age
                    ),
                )
            } else if pdb_original_age.is_some_and(|age| age != record.age) {
                (
                    false,
                    format!(
                        "PDB original age {:?} does not match image age {}",
                        pdb_original_age, record.age
                    ),
                )
            } else {
                (
                    true,
                    format!(
                        "GUID matches and PDB age metadata is compatible with image age {}",
                        record.age
                    ),
                )
            }
        }
    };
    let eprocess_layout = if matches_image {
        matched_age
            .map(|_| parse_eprocess_layout(&mut pdb))
            .transpose()?
            .flatten()
    } else {
        None
    };
    let peb_layout = if matches_image {
        parse_peb_layout(&mut pdb).ok().flatten()
    } else {
        None
    };
    let mut vad_layout = if matches_image {
        parse_vad_layout(&mut pdb)
            .ok()
            .flatten()
            .or_else(|| compatibility_vad_layout(&pdb_guid))
    } else {
        None
    };
    // The verified Windows 10 build 15063 and 17134 captures each have a
    // root-reachable VAD whose backlink is torn. Their fields and descendants
    // match independent Volatility walks, so retain those nodes while keeping
    // the result incomplete. Tie this exception to the tested PDB identities.
    if [
        "0c9cc659-2100-46ec-8423-1597dadfdb3b",
        "1e158a60-4109-4205-be17-f93e54dd5e51",
    ]
    .iter()
    .any(|guid| pdb_guid.eq_ignore_ascii_case(guid))
        && let Some(layout) = vad_layout.as_mut()
    {
        layout.allow_parent_mismatch = true;
    }
    let kernel_module_layout = if matches_image {
        parse_kernel_module_layout(&mut pdb).ok().flatten()
    } else {
        None
    };
    let ps_active_process_head_rva = if matches_image {
        find_data_symbol_rva(&mut pdb, "PsActiveProcessHead")
            .ok()
            .flatten()
    } else {
        None
    };
    let ps_loaded_module_list_rva = if matches_image {
        find_data_symbol_rva(&mut pdb, "PsLoadedModuleList")
            .ok()
            .flatten()
    } else {
        None
    };
    let thread_layout = if matches_image {
        parse_thread_layout(&mut pdb).ok().flatten()
    } else {
        None
    };
    let handle_layout = if matches_image {
        parse_handle_layout(&mut pdb).ok().flatten()
    } else {
        None
    };
    let registry_layout = if matches_image {
        parse_registry_layout(&mut pdb).ok().flatten()
    } else {
        None
    };
    Ok(WindowsPdbVerification {
        pdb_path: path.to_path_buf(),
        pdb_guid,
        pdb_information_age,
        pdb_original_age,
        machine_type,
        matches_image,
        diagnostic,
        eprocess_layout,
        peb_layout,
        vad_layout,
        ps_active_process_head_rva,
        kernel_module_layout,
        ps_loaded_module_list_rva,
        thread_layout,
        handle_layout,
        registry_layout,
    })
}

fn parse_registry_layout<'a, S: std::io::Read + std::io::Seek + std::fmt::Debug + 'a>(
    pdb: &mut PDB<'a, S>,
) -> Result<Option<WindowsPdbRegistryLayout>> {
    let type_information = pdb
        .type_information()
        .context("cannot read PDB registry type information")?;
    let mut finder = type_information.finder();
    let mut iterator = type_information.iter();
    let mut types = std::collections::HashMap::<String, PdbNamedTypeLayout>::new();
    while let Some(item) = iterator.next()? {
        finder.update(&iterator);
        let (name, size, fields) = match item.parse()? {
            TypeData::Class(class) if !class.properties.forward_reference() => {
                let Some(fields) = class.fields else { continue };
                (class.name.to_string().into_owned(), class.size, fields)
            }
            TypeData::Union(union) if !union.properties.forward_reference() => (
                union.name.to_string().into_owned(),
                union.size,
                union.fields,
            ),
            _ => continue,
        };
        if !matches!(
            name.as_str(),
            "_CMHIVE"
                | "_HHIVE"
                | "_DUAL"
                | "_HMAP_ENTRY"
                | "_POOL_TRACKER_BIG_PAGES"
                | "_CM_KEY_BODY"
                | "_CM_KEY_CONTROL_BLOCK"
                | "_CM_NAME_CONTROL_BLOCK"
        ) {
            continue;
        }
        let mut candidate = PdbNamedTypeLayout {
            size,
            ..PdbNamedTypeLayout::default()
        };
        let mut field_index = fields;
        let mut visited = std::collections::HashSet::new();
        for _ in 0..128 {
            if !visited.insert(field_index) {
                break;
            }
            let TypeData::FieldList(list) = finder.find(field_index)?.parse()? else {
                break;
            };
            for field in list.fields {
                if let TypeData::Member(member) = field {
                    let member_name = member.name.to_string().into_owned();
                    if let Ok(TypeData::Bitfield(bitfield)) =
                        finder.find(member.field_type).and_then(|ty| ty.parse())
                    {
                        candidate.bitfields.insert(
                            member_name,
                            (
                                member.offset,
                                u64::from(bitfield.position),
                                u64::from(bitfield.length),
                            ),
                        );
                    } else {
                        candidate.members.insert(member_name, member.offset);
                    }
                }
            }
            let Some(next) = list.continuation else { break };
            field_index = next;
        }
        let existing = types.entry(name).or_default();
        if size >= existing.size {
            *existing = candidate;
        }
    }

    let (Some(cmhive), Some(hhive), Some(dual), Some(hmap_entry)) = (
        types.get("_CMHIVE"),
        types.get("_HHIVE"),
        types.get("_DUAL"),
        types.get("_HMAP_ENTRY"),
    ) else {
        return Ok(None);
    };
    let cmhive_hive = cmhive.members.get("Hive").copied();
    let cmhive_file_full_path = cmhive.members.get("FileFullPath").copied();
    let cmhive_file_user_name = cmhive.members.get("FileUserName").copied();
    let cmhive_hive_root_path = cmhive.members.get("HiveRootPath").copied();
    let cmhive_hive_list = cmhive.members.get("HiveList").copied();
    let hhive_base_block = hhive.members.get("BaseBlock").copied();
    let hhive_flat = hhive.bitfields.get("Flat").copied();
    let hhive_version = hhive.members.get("Version").copied();
    let hhive_storage = hhive.members.get("Storage").copied();
    let dual_map = dual.members.get("Map").copied();
    let hmap_entry_address = hmap_entry.members.get("PermanentBinAddress").copied();
    let hmap_entry_block_offset = hmap_entry.members.get("BlockOffset").copied();
    let Some((hhive_flat_offset, hhive_flat_bit, flat_width)) = hhive_flat else {
        return Ok(None);
    };
    if flat_width != 1
        || !member_fits(cmhive.size, cmhive_hive, hhive.size)
        || !member_fits(cmhive.size, cmhive_file_full_path, 16)
        || !member_fits(cmhive.size, cmhive_file_user_name, 16)
        || !member_fits(cmhive.size, cmhive_hive_root_path, 16)
        || !member_fits(cmhive.size, cmhive_hive_list, 16)
        || !member_fits(hhive.size, hhive_base_block, 8)
        || !member_fits(hhive.size, Some(hhive_flat_offset), 1)
        || !member_fits(hhive.size, hhive_version, 4)
        || !member_fits(hhive.size, hhive_storage, dual.size * 2)
        || !member_fits(dual.size, dual_map, 8)
        || !member_fits(hmap_entry.size, hmap_entry_address, 8)
        || !member_fits(hmap_entry.size, hmap_entry_block_offset, 4)
    {
        return Ok(None);
    }
    let _ = cmhive_hive;
    let key_body = types.get("_CM_KEY_BODY");
    let key_control_block = types.get("_CM_KEY_CONTROL_BLOCK");
    let name_control_block = types.get("_CM_NAME_CONTROL_BLOCK");
    let kcb_flags = key_control_block.and_then(|ty| ty.bitfields.get("Flags").copied());
    let name_compressed = name_control_block.and_then(|ty| ty.bitfields.get("Compressed").copied());
    Ok(Some(WindowsPdbRegistryLayout {
        cmhive_size: cmhive.size,
        cmhive_hive,
        cmhive_file_full_path,
        cmhive_file_user_name,
        cmhive_hive_root_path,
        cmhive_hive_list,
        hhive_size: hhive.size,
        hhive_base_block,
        hhive_flat_offset: Some(hhive_flat_offset),
        hhive_flat_bit: Some(hhive_flat_bit),
        hhive_version,
        hhive_storage,
        dual_size: dual.size,
        dual_map,
        hmap_entry_size: hmap_entry.size,
        hmap_entry_address,
        hmap_entry_block_offset,
        pool_big_page_table_rva: find_data_symbol_rva(pdb, "PoolBigPageTable")?,
        pool_big_page_table_size_rva: find_data_symbol_rva(pdb, "PoolBigPageTableSize")?,
        cmp_hive_list_head_rva: find_data_symbol_rva(pdb, "CmpHiveListHead")?,
        pool_tracker_big_pages_size: types.get("_POOL_TRACKER_BIG_PAGES").map(|ty| ty.size),
        pool_tracker_big_pages_va: types
            .get("_POOL_TRACKER_BIG_PAGES")
            .and_then(|ty| ty.members.get("Va").copied()),
        pool_tracker_big_pages_key: types
            .get("_POOL_TRACKER_BIG_PAGES")
            .and_then(|ty| ty.members.get("Key").copied()),
        pool_tracker_big_pages_number_of_bytes: types
            .get("_POOL_TRACKER_BIG_PAGES")
            .and_then(|ty| ty.members.get("NumberOfBytes").copied()),
        cm_key_body_size: key_body.map(|ty| ty.size),
        cm_key_body_key_control_block: key_body
            .and_then(|ty| ty.members.get("KeyControlBlock").copied()),
        cm_key_body_has_trans: key_body.is_some_and(|ty| ty.members.contains_key("Trans")),
        cm_key_control_block_size: key_control_block.map(|ty| ty.size),
        cm_key_control_block_parent: key_control_block
            .and_then(|ty| ty.members.get("ParentKcb").copied()),
        cm_key_control_block_name_block: key_control_block
            .and_then(|ty| ty.members.get("NameBlock").copied()),
        cm_key_control_block_flags: key_control_block
            .and_then(|ty| ty.members.get("Flags").copied())
            .or_else(|| kcb_flags.map(|(offset, _, _)| offset)),
        cm_key_control_block_flags_bit_position: kcb_flags.map(|(_, position, _)| position),
        cm_key_control_block_flags_bit_length: kcb_flags.map(|(_, _, length)| length),
        cm_name_control_block_size: name_control_block.map(|ty| ty.size),
        cm_name_control_block_name_length: name_control_block
            .and_then(|ty| ty.members.get("NameLength").copied()),
        cm_name_control_block_name: name_control_block
            .and_then(|ty| ty.members.get("Name").copied()),
        cm_name_control_block_compressed_bit: name_control_block
            .and_then(|ty| ty.bitfields.get("Compressed").map(|(offset, _, _)| *offset)),
        cm_name_control_block_compressed_position: name_compressed.map(|(_, position, _)| position),
        cm_name_control_block_compressed_length: name_compressed.map(|(_, _, length)| length),
    }))
}

fn parse_peb_layout<'a, S: std::io::Read + std::io::Seek + std::fmt::Debug + 'a>(
    pdb: &mut PDB<'a, S>,
) -> Result<Option<WindowsPdbPebLayout>> {
    let type_information = pdb
        .type_information()
        .context("cannot read PDB type information")?;
    let mut finder = type_information.finder();
    let mut iterator = type_information.iter();
    let mut layouts = std::collections::HashMap::new();
    while let Some(item) = iterator.next()? {
        finder.update(&iterator);
        let Ok(TypeData::Class(class)) = item.parse() else {
            continue;
        };
        if class.properties.forward_reference() {
            continue;
        }
        let name = class.name.to_string();
        if name != "_PEB"
            && name != "_RTL_USER_PROCESS_PARAMETERS"
            && name != "_PEB_LDR_DATA"
            && name != "_LDR_DATA_TABLE_ENTRY"
        {
            continue;
        }
        let Some(fields) = class.fields else { continue };
        let offsets = collect_member_offsets(&finder, fields)?;
        let entry = layouts
            .entry(name.into_owned())
            .or_insert((0u64, offsets.clone()));
        if class.size >= entry.0 {
            *entry = (class.size, offsets);
        }
    }
    let Some((peb_size, peb_fields)) = layouts.remove("_PEB") else {
        return Ok(None);
    };
    let Some((parameters_size, parameter_fields)) = layouts.remove("_RTL_USER_PROCESS_PARAMETERS")
    else {
        return Ok(None);
    };
    let process_parameters = peb_fields.get("ProcessParameters").copied();
    let image_path = parameter_fields.get("ImagePathName").copied();
    let command_line = parameter_fields.get("CommandLine").copied();
    let environment = parameter_fields.get("Environment").copied();
    let environment_size = parameter_fields.get("EnvironmentSize").copied();
    if !member_fits(peb_size, process_parameters, 8)
        || !member_fits(parameters_size, command_line, 16)
        || image_path.is_some_and(|offset| !member_fits(parameters_size, Some(offset), 16))
        || environment.is_some_and(|offset| !member_fits(parameters_size, Some(offset), 8))
        || environment_size.is_some_and(|offset| !member_fits(parameters_size, Some(offset), 4))
    {
        return Ok(None);
    }
    let ldr = peb_fields.get("Ldr").copied();
    let mut ldr_data_size = None;
    let mut ldr_length = None;
    let mut ldr_initialized = None;
    let mut load_order_module_list = None;
    let mut memory_order_module_list = None;
    let mut initialization_order_module_list = None;
    if let Some((size, fields)) = layouts.remove("_PEB_LDR_DATA") {
        let length = fields.get("Length").copied();
        let initialized = fields.get("Initialized").copied();
        let list = fields.get("InLoadOrderModuleList").copied();
        let memory_list = fields.get("InMemoryOrderModuleList").copied();
        let initialization_list = fields.get("InInitializationOrderModuleList").copied();
        if member_fits(size, length, 4)
            && member_fits(size, initialized, 1)
            && member_fits(size, list, 16)
            && member_fits(size, memory_list, 16)
            && member_fits(size, initialization_list, 16)
        {
            ldr_data_size = Some(size);
            ldr_length = length;
            ldr_initialized = initialized;
            load_order_module_list = list;
        }
        if member_fits(size, memory_list, 16) {
            memory_order_module_list = memory_list;
        }
        if member_fits(size, initialization_list, 16) {
            initialization_order_module_list = initialization_list;
        }
    }
    let mut ldr_entry_size = None;
    let mut load_order_links = None;
    let mut memory_order_links = None;
    let mut initialization_order_links = None;
    let mut dll_base = None;
    let mut entry_point = None;
    let mut size_of_image = None;
    let mut full_dll_name = None;
    let mut base_dll_name = None;
    if let Some((size, fields)) = layouts.remove("_LDR_DATA_TABLE_ENTRY") {
        let links = fields.get("InLoadOrderLinks").copied();
        let memory_links = fields.get("InMemoryOrderLinks").copied();
        let initialization_links = fields.get("InInitializationOrderLinks").copied();
        let base = fields.get("DllBase").copied();
        let point = fields.get("EntryPoint").copied();
        let image_size = fields.get("SizeOfImage").copied();
        let full_name = fields.get("FullDllName").copied();
        let base_name = fields.get("BaseDllName").copied();
        if member_fits(size, links, 16)
            && member_fits(size, memory_links, 16)
            && member_fits(size, initialization_links, 16)
            && member_fits(size, base, 8)
            && member_fits(size, point, 8)
            && member_fits(size, image_size, 4)
            && member_fits(size, full_name, 16)
            && member_fits(size, base_name, 16)
        {
            ldr_entry_size = Some(size);
            load_order_links = links;
            memory_order_links = memory_links;
            initialization_order_links = initialization_links;
            dll_base = base;
            entry_point = point;
            size_of_image = image_size;
            full_dll_name = full_name;
            base_dll_name = base_name;
        }
    }
    let ldr = ldr.filter(|offset| member_fits(peb_size, Some(*offset), 8));
    Ok(Some(WindowsPdbPebLayout {
        peb_size,
        process_parameters,
        process_parameters_size: parameters_size,
        image_path,
        command_line,
        environment,
        environment_size,
        ldr,
        ldr_data_size,
        ldr_length,
        ldr_initialized,
        load_order_module_list,
        memory_order_module_list,
        initialization_order_module_list,
        ldr_entry_size,
        load_order_links,
        memory_order_links,
        initialization_order_links,
        dll_base,
        entry_point,
        size_of_image,
        full_dll_name,
        base_dll_name,
    }))
}

#[derive(Default)]
struct PdbNamedTypeLayout {
    size: u64,
    members: std::collections::HashMap<String, u64>,
    bitfields: std::collections::HashMap<String, (u64, u64, u64)>,
}

fn parse_vad_layout<'a, S: std::io::Read + std::io::Seek + std::fmt::Debug + 'a>(
    pdb: &mut PDB<'a, S>,
) -> Result<Option<WindowsPdbVadLayout>> {
    let type_information = pdb
        .type_information()
        .context("cannot read PDB type information")?;
    let mut finder = type_information.finder();
    let mut iterator = type_information.iter();
    let mut types = std::collections::HashMap::<String, PdbNamedTypeLayout>::new();
    while let Some(item) = iterator.next()? {
        finder.update(&iterator);
        let (name, size, fields) = match item.parse()? {
            TypeData::Class(class) if !class.properties.forward_reference() => {
                let Some(fields) = class.fields else { continue };
                (class.name.to_string().into_owned(), class.size, fields)
            }
            TypeData::Union(union) if !union.properties.forward_reference() => (
                union.name.to_string().into_owned(),
                union.size,
                union.fields,
            ),
            _ => continue,
        };
        if !matches!(
            name.as_str(),
            "_EPROCESS"
                | "_RTL_AVL_TREE"
                | "_RTL_BALANCED_NODE"
                | "_MMVAD_SHORT"
                | "_MMVAD"
                | "_MMVAD_FLAGS"
                | "_MMVAD_FLAGS1"
                | "_MM_PRIVATE_VAD_FLAGS"
                | "_FILE_OBJECT"
                | "_SUBSECTION"
                | "_CONTROL_AREA"
                | "_MMSECTION_FLAGS"
                | "_POOL_HEADER"
        ) {
            continue;
        }
        let mut candidate = PdbNamedTypeLayout {
            size,
            ..PdbNamedTypeLayout::default()
        };
        let mut field_index = fields;
        let mut visited = std::collections::HashSet::new();
        for _ in 0..128 {
            if !visited.insert(field_index) {
                break;
            }
            let TypeData::FieldList(list) = finder.find(field_index)?.parse()? else {
                break;
            };
            for field in list.fields {
                if let TypeData::Member(member) = field {
                    let member_name = member.name.to_string().into_owned();
                    if let Ok(TypeData::Bitfield(bitfield)) =
                        finder.find(member.field_type).and_then(|ty| ty.parse())
                    {
                        candidate.bitfields.insert(
                            member_name,
                            (
                                member.offset,
                                u64::from(bitfield.position),
                                u64::from(bitfield.length),
                            ),
                        );
                    } else {
                        candidate.members.insert(member_name, member.offset);
                    }
                }
            }
            let Some(next) = list.continuation else { break };
            field_index = next;
        }
        let existing = types.entry(name).or_default();
        if size >= existing.size {
            *existing = candidate;
        }
    }

    let get = |ty: &str, member: &str| types.get(ty)?.members.get(member).copied();
    let bit = |ty: &str, member: &str| types.get(ty)?.bitfields.get(member).copied();
    let eprocess_vad_root = get("_EPROCESS", "VadRoot");
    let rtl_avl_tree_root = get("_RTL_AVL_TREE", "Root");
    let vad_short_size = types.get("_MMVAD_SHORT").map(|ty| ty.size);
    let node_left = get("_RTL_BALANCED_NODE", "Left");
    let node_right = get("_RTL_BALANCED_NODE", "Right");
    let node_parent_value = get("_RTL_BALANCED_NODE", "ParentValue");
    let starting_vpn = get("_MMVAD_SHORT", "StartingVpn");
    let ending_vpn = get("_MMVAD_SHORT", "EndingVpn");
    let starting_vpn_high = get("_MMVAD_SHORT", "StartingVpnHigh");
    let ending_vpn_high = get("_MMVAD_SHORT", "EndingVpnHigh");
    let commit_charge_high = get("_MMVAD_SHORT", "CommitChargeHigh");
    let flags = get("_MMVAD_SHORT", "u");
    let protection = bit("_MMVAD_FLAGS", "Protection");
    let vad_type = bit("_MMVAD_FLAGS", "VadType");
    let private_memory = bit("_MMVAD_FLAGS", "PrivateMemory");
    let legacy_mem_commit = bit("_MM_PRIVATE_VAD_FLAGS", "MemCommit");
    let flags1_mem_commit = bit("_MMVAD_FLAGS1", "MemCommit");
    let mem_commit = legacy_mem_commit.or(flags1_mem_commit);
    let direct_commit_charge = get("_MMVAD_SHORT", "CommitCharge");
    let flags1_commit_charge = bit("_MMVAD_FLAGS1", "CommitCharge");
    let split_commit_charge = flags1_commit_charge.and_then(|(field_offset, position, width)| {
        let base = get("_MMVAD_SHORT", "u1")?;
        if position != 0 || !(1..32).contains(&width) {
            return None;
        }
        Some((
            base.checked_add(field_offset)?,
            (1u32.checked_shl(width as u32)?).wrapping_sub(1),
        ))
    });
    let commit_charge = direct_commit_charge.or(split_commit_charge.map(|(offset, _)| offset));
    let full_vad_size = types.get("_MMVAD").map(|ty| ty.size);
    let subsection = get("_MMVAD", "Subsection");
    let subsection_control_area = get("_SUBSECTION", "ControlArea");
    let control_area_file_pointer = get("_CONTROL_AREA", "FilePointer");
    let control_area_delete_on_close = get("_CONTROL_AREA", "u").and_then(|flags_offset| {
        bit("_MMSECTION_FLAGS", "DeleteOnClose")
            .and_then(|(offset, bit, width)| Some((flags_offset.checked_add(offset)?, bit, width)))
    });
    let file_object = get("_MMVAD", "FileObject");
    let file_object_type = get("_FILE_OBJECT", "Type");
    let file_object_name = get("_FILE_OBJECT", "FileName");
    let pool_header_size = types.get("_POOL_HEADER").map(|ty| ty.size);
    let pool_tag_offset = get("_POOL_HEADER", "PoolTag");

    let required = [
        eprocess_vad_root,
        rtl_avl_tree_root,
        vad_short_size,
        node_left,
        node_right,
        node_parent_value,
        starting_vpn,
        ending_vpn,
        starting_vpn_high,
        ending_vpn_high,
        commit_charge_high,
        flags,
        commit_charge,
    ];
    let eprocess_size = types.get("_EPROCESS").map_or(0, |ty| ty.size);
    let file_object_size = types.get("_FILE_OBJECT").map_or(0, |ty| ty.size);
    let control_area_size = types.get("_CONTROL_AREA").map_or(0, |ty| ty.size);
    let subsection_size = types.get("_SUBSECTION").map_or(0, |ty| ty.size);
    let mmvad_size = types.get("_MMVAD").map_or(0, |ty| ty.size);
    let eprocess_image_file_pointer = get("_EPROCESS", "ImageFilePointer")
        .filter(|offset| member_fits(eprocess_size, Some(*offset), 8));
    let eprocess_section_base_address = get("_EPROCESS", "SectionBaseAddress")
        .filter(|offset| member_fits(eprocess_size, Some(*offset), 8));
    let file_object_delete_pending = get("_FILE_OBJECT", "DeletePending")
        .filter(|offset| member_fits(file_object_size, Some(*offset), 1));
    let subsection = subsection.filter(|offset| member_fits(mmvad_size, Some(*offset), 8));
    let subsection_control_area =
        subsection_control_area.filter(|offset| member_fits(subsection_size, Some(*offset), 8));
    let control_area_file_pointer =
        control_area_file_pointer.filter(|offset| member_fits(control_area_size, Some(*offset), 8));
    let control_area_delete_on_close =
        control_area_delete_on_close.filter(|(offset, bit, width)| {
            *width > 0
                && bit.checked_add(*width).is_some_and(|end| end <= 32)
                && member_fits(control_area_size, Some(*offset), 4)
        });
    let balanced_node_size = types.get("_RTL_BALANCED_NODE").map_or(0, |ty| ty.size);
    let short_size = vad_short_size.unwrap_or(0);
    let pool_size = pool_header_size.unwrap_or(0);
    if required.iter().any(Option::is_none)
        || !member_fits(eprocess_size, eprocess_vad_root, 8)
        || !member_fits(8, rtl_avl_tree_root, 8)
        || !member_fits(balanced_node_size, node_left, 8)
        || !member_fits(balanced_node_size, node_right, 8)
        || !member_fits(balanced_node_size, node_parent_value, 8)
        || !member_fits(short_size, starting_vpn, 4)
        || !member_fits(short_size, ending_vpn, 4)
        || !member_fits(short_size, starting_vpn_high, 1)
        || !member_fits(short_size, ending_vpn_high, 1)
        || !member_fits(short_size, commit_charge_high, 1)
        || !member_fits(short_size, flags, 4)
        || !member_fits(short_size, commit_charge, 4)
        || !pool_tag_offset.is_some_and(|offset| member_fits(pool_size, Some(offset), 4))
        || !protection.is_some_and(|(_, position, width)| position + width <= 32)
        || !vad_type.is_some_and(|(_, position, width)| position + width <= 32)
        || !private_memory.is_some_and(|(_, position, width)| position < 32 && width == 1)
        || !mem_commit.is_some_and(|(_, position, width)| position < 32 && width == 1)
    {
        return Ok(None);
    }
    Ok(Some(WindowsPdbVadLayout {
        source: "verified Microsoft kernel PDB type information",
        eprocess_vad_root,
        eprocess_image_file_pointer,
        eprocess_section_base_address,
        rtl_avl_tree_root,
        vad_short_size,
        node_left,
        node_right,
        node_parent_value,
        allow_parent_mismatch: false,
        starting_vpn,
        ending_vpn,
        starting_vpn_high,
        ending_vpn_high,
        commit_charge_high,
        flags,
        mem_commit_flags: if legacy_mem_commit.is_some() {
            flags
        } else if flags1_mem_commit.is_some() {
            get("_MMVAD_SHORT", "u1").and_then(|offset| {
                flags1_mem_commit.and_then(|(field_offset, _, _)| offset.checked_add(field_offset))
            })
        } else {
            flags
        },
        protection_bit: protection.map(|(_, position, _)| position),
        protection_width: protection.map(|(_, _, width)| width),
        vad_type_bit: vad_type.map(|(_, position, _)| position),
        vad_type_width: vad_type.map(|(_, _, width)| width),
        private_memory_bit: private_memory.map(|(_, position, _)| position),
        mem_commit_bit: mem_commit.map(|(_, position, _)| position),
        commit_charge,
        commit_charge_mask: split_commit_charge.map(|(_, mask)| mask),
        full_vad_size,
        subsection,
        subsection_control_area,
        control_area_file_pointer,
        control_area_delete_on_close,
        file_object,
        file_object_type,
        file_object_name,
        file_object_delete_pending,
        pool_header_size,
        pool_tag_offset,
    }))
}

fn compatibility_vad_layout(pdb_guid: &str) -> Option<WindowsPdbVadLayout> {
    // Microsoft omits _MMVAD types from the public Windows 10 build 15063 PDB.
    // These offsets come from Volatility 2's Win10x64_15063 profile and are
    // selected only when the image's verified kernel PDB has this exact GUID.
    if !pdb_guid.eq_ignore_ascii_case("0c9cc659-2100-46ec-8423-1597dadfdb3b") {
        return None;
    }
    Some(WindowsPdbVadLayout {
        source: "verified Windows 10 build 15063 PDB GUID compatibility layout",
        eprocess_vad_root: Some(0x628),
        eprocess_image_file_pointer: None,
        eprocess_section_base_address: None,
        rtl_avl_tree_root: Some(0),
        vad_short_size: Some(0x40),
        node_left: Some(0),
        node_right: Some(8),
        node_parent_value: Some(0x10),
        allow_parent_mismatch: true,
        starting_vpn: Some(0x18),
        ending_vpn: Some(0x1c),
        starting_vpn_high: Some(0x20),
        ending_vpn_high: Some(0x21),
        commit_charge_high: Some(0x22),
        flags: Some(0x30),
        mem_commit_flags: Some(0x34),
        protection_bit: Some(3),
        protection_width: Some(5),
        vad_type_bit: Some(0),
        vad_type_width: Some(3),
        private_memory_bit: Some(15),
        mem_commit_bit: Some(31),
        commit_charge: Some(0x34),
        commit_charge_mask: Some(0x7fff_ffff),
        full_vad_size: Some(0x88),
        subsection: Some(0x48),
        subsection_control_area: Some(0),
        control_area_file_pointer: Some(0x40),
        control_area_delete_on_close: None,
        file_object: Some(0x80),
        file_object_type: Some(0),
        file_object_name: Some(0x58),
        file_object_delete_pending: None,
        pool_header_size: Some(0x10),
        pool_tag_offset: Some(4),
    })
}

fn collect_member_offsets(
    finder: &pdb::TypeFinder<'_>,
    mut field_index: TypeIndex,
) -> Result<std::collections::HashMap<String, u64>> {
    let mut offsets = std::collections::HashMap::new();
    let mut visited = std::collections::HashSet::new();
    for _ in 0..128 {
        if !visited.insert(field_index) {
            break;
        }
        let TypeData::FieldList(list) = finder.find(field_index)?.parse()? else {
            break;
        };
        for field in list.fields {
            if let TypeData::Member(member) = field {
                offsets.insert(member.name.to_string().into_owned(), member.offset);
            }
        }
        let Some(next) = list.continuation else {
            break;
        };
        field_index = next;
    }
    Ok(offsets)
}

fn member_fits(structure_size: u64, offset: Option<u64>, width: u64) -> bool {
    offset.is_some_and(|offset| {
        offset
            .checked_add(width)
            .is_some_and(|end| end <= structure_size)
    })
}

fn find_data_symbol_rva<'a, S: std::io::Read + std::io::Seek + std::fmt::Debug + 'a>(
    pdb: &mut PDB<'a, S>,
    requested_name: &str,
) -> Result<Option<u32>> {
    let address_map = pdb.address_map().context("cannot read PDB address map")?;
    let symbols = pdb
        .global_symbols()
        .context("cannot read PDB global symbols")?;
    let mut iterator = symbols.iter();
    let mut rvas = std::collections::BTreeSet::new();
    while let Some(symbol) = iterator.next()? {
        let Ok(data) = symbol.parse() else {
            continue;
        };
        let (name, offset) = match data {
            SymbolData::Data(data) => (data.name.to_string(), data.offset),
            SymbolData::Public(data) => (data.name.to_string(), data.offset),
            _ => continue,
        };
        if name == requested_name
            && let Some(rva) = offset.to_rva(&address_map)
        {
            rvas.insert(rva.0);
        }
    }
    if rvas.len() == 1 {
        return Ok(rvas.first().copied());
    }
    if rvas.is_empty() {
        return find_public_symbol_rva(pdb, requested_name);
    }
    Ok(None)
}

/// Resolve one global data/public symbol RVA from an already image-matched PDB.
pub fn read_windows_pdb_symbol_rva(path: &Path, requested_name: &str) -> Result<Option<u32>> {
    let file = File::open(path).with_context(|| format!("cannot open PDB {}", path.display()))?;
    let mut pdb =
        PDB::open(file).with_context(|| format!("cannot parse PDB {}", path.display()))?;
    find_data_symbol_rva(&mut pdb, requested_name)
}

/// Resolve several global data/public symbol RVAs with a single PDB symbol scan.
pub fn read_windows_pdb_symbol_rvas(
    path: &Path,
    requested_names: &[&str],
) -> Result<std::collections::HashMap<String, Option<u32>>> {
    let file = File::open(path).with_context(|| format!("cannot open PDB {}", path.display()))?;
    let mut pdb =
        PDB::open(file).with_context(|| format!("cannot parse PDB {}", path.display()))?;
    let address_map = pdb.address_map().context("cannot read PDB address map")?;
    let symbols = pdb
        .global_symbols()
        .context("cannot read PDB global symbols")?;
    let requested = requested_names
        .iter()
        .copied()
        .collect::<std::collections::HashSet<_>>();
    let mut matches = requested_names
        .iter()
        .map(|name| (*name, std::collections::BTreeSet::new()))
        .collect::<std::collections::HashMap<_, _>>();
    let mut iterator = symbols.iter();
    while let Some(symbol) = iterator.next()? {
        let Ok(data) = symbol.parse() else {
            continue;
        };
        let (name, offset) = match data {
            SymbolData::Data(data) => (data.name.to_string(), data.offset),
            SymbolData::Public(data) => (data.name.to_string(), data.offset),
            _ => continue,
        };
        if requested.contains(name.as_ref())
            && let Some(rva) = offset.to_rva(&address_map)
            && let Some(values) = matches.get_mut(name.as_ref())
        {
            values.insert(rva.0);
        }
    }
    let mut output = std::collections::HashMap::new();
    for name in requested_names {
        let values = matches.get(name).expect("requested name inserted");
        let rva = if values.len() == 1 {
            values.first().copied()
        } else if values.is_empty() {
            find_public_symbol_rva(&mut pdb, name)?
        } else {
            None
        };
        output.insert((*name).to_string(), rva);
    }
    Ok(output)
}

/// Build a bounded exact-address index of public code and global procedures
/// from an image-matched PDB.
pub fn read_windows_pdb_function_names(
    path: &Path,
    requested_rvas: &[u32],
) -> Result<(std::collections::HashMap<u32, String>, bool)> {
    let file = File::open(path).with_context(|| format!("cannot open PDB {}", path.display()))?;
    let mut pdb =
        PDB::open(file).with_context(|| format!("cannot parse PDB {}", path.display()))?;
    let address_map = pdb.address_map().context("cannot read PDB address map")?;
    let symbols = pdb
        .global_symbols()
        .context("cannot read PDB global symbols")?;
    let mut iterator = symbols.iter();
    let requested = requested_rvas
        .iter()
        .copied()
        .collect::<std::collections::HashSet<_>>();
    let mut functions = std::collections::HashMap::new();
    let mut scanned = 0usize;
    while scanned < MAX_PDB_FUNCTION_SYMBOLS_SCANNED
        && functions.len() < requested.len()
        && let Some(symbol) = iterator.next()?
    {
        scanned += 1;
        let Ok(data) = symbol.parse() else {
            continue;
        };
        let symbol = match data {
            SymbolData::Public(data) if data.code || data.function => {
                Some((data.name.to_string().into_owned(), data.offset))
            }
            SymbolData::Procedure(data) if data.global => {
                Some((data.name.to_string().into_owned(), data.offset))
            }
            _ => None,
        };
        let Some((name, offset)) = symbol.filter(|(name, _)| !name.is_empty()) else {
            continue;
        };
        if let Some(rva) = offset.to_rva(&address_map)
            && requested.contains(&rva.0)
        {
            functions.entry(rva.0).or_insert(name);
        }
    }
    let truncated =
        scanned == MAX_PDB_FUNCTION_SYMBOLS_SCANNED && functions.len() < requested.len();
    Ok((functions, truncated))
}

/// Resolve a public symbol through the PDB public address map. `pdb`'s public
/// API exposes the global symbol records but not this separate index; the
/// format is bounds-checked here and each indexed record is validated before
/// its section-relative address is translated.
fn find_public_symbol_rva<'a, S: std::io::Read + std::io::Seek + std::fmt::Debug + 'a>(
    pdb: &mut PDB<'a, S>,
    requested_name: &str,
) -> Result<Option<u32>> {
    let dbi = pdb
        .raw_stream(StreamIndex(DBI_STREAM_INDEX))?
        .context("PDB has no DBI stream")?;
    let dbi_bytes = dbi.as_slice();
    let Some(public_stream_index) = read_u16_at(dbi_bytes, 16) else {
        return Ok(None);
    };
    let Some(symbol_stream_index) = read_u16_at(dbi_bytes, 20) else {
        return Ok(None);
    };
    if public_stream_index == u16::MAX || symbol_stream_index == u16::MAX {
        return Ok(None);
    }
    let Some(public_stream) = pdb.raw_stream(StreamIndex(public_stream_index))? else {
        return Ok(None);
    };
    let Some(symbol_stream) = pdb.raw_stream(StreamIndex(symbol_stream_index))? else {
        return Ok(None);
    };
    let public_bytes = public_stream.as_slice();
    let symbol_bytes = symbol_stream.as_slice();
    let Some(address_map_size) = read_u32_at(public_bytes, 4).map(|value| value as usize) else {
        return Ok(None);
    };
    let gsi_header_offset = 28usize;
    let Some(signature) = read_u32_at(public_bytes, gsi_header_offset) else {
        return Ok(None);
    };
    let Some(version) = read_u32_at(public_bytes, gsi_header_offset + 4) else {
        return Ok(None);
    };
    let Some(hash_records_size) =
        read_u32_at(public_bytes, gsi_header_offset + 8).map(|value| value as usize)
    else {
        return Ok(None);
    };
    let Some(bucket_count) = read_u32_at(public_bytes, gsi_header_offset + 12) else {
        return Ok(None);
    };
    if signature != u32::MAX
        || version != GSI_HEADER_VERSION
        || hash_records_size % 8 != 0
        || bucket_count > 4097
    {
        return Ok(None);
    }
    let bitmap_words = 129usize; // ceil((4096 + 1) / 32), per the PDB GSI format.
    let Some(bitmap_offset) = gsi_header_offset
        .checked_add(16)
        .and_then(|offset| offset.checked_add(hash_records_size))
    else {
        return Ok(None);
    };
    let Some(bitmap_size) = bitmap_words.checked_mul(4) else {
        return Ok(None);
    };
    let Some(bitmap) = public_bytes.get(bitmap_offset..bitmap_offset + bitmap_size) else {
        return Ok(None);
    };
    let mut set_buckets = 0usize;
    for word_index in 0..bitmap_words {
        let Some(word) = read_u32_at(bitmap, word_index * 4) else {
            return Ok(None);
        };
        set_buckets = set_buckets.saturating_add(word.count_ones() as usize);
    }
    if set_buckets != bucket_count as usize {
        return Ok(None);
    }
    let Some(address_map_offset) = bitmap_offset
        .checked_add(bitmap_size)
        .and_then(|offset| offset.checked_add(set_buckets.checked_mul(4)?))
    else {
        return Ok(None);
    };
    if address_map_size % 4 != 0 {
        return Ok(None);
    }
    let address_entries = address_map_size / 4;
    if address_entries == 0 || address_entries > MAX_PUBLIC_SYMBOL_ADDRESS_ENTRIES {
        return Ok(None);
    }
    let Some(address_map_end) = address_map_offset.checked_add(address_map_size) else {
        return Ok(None);
    };
    if address_map_end > public_bytes.len() {
        return Ok(None);
    }
    let address_map = pdb.address_map()?;
    let mut rvas = std::collections::BTreeSet::new();
    for index in 0..address_entries {
        let Some(record_offset) =
            read_u32_at(public_bytes, address_map_offset + index * 4).map(|value| value as usize)
        else {
            return Ok(None);
        };
        let Some(header_end) = record_offset.checked_add(4) else {
            continue;
        };
        let Some(length) = read_u16_at(symbol_bytes, record_offset).map(usize::from) else {
            continue;
        };
        let Some(record_end) = record_offset
            .checked_add(2)
            .and_then(|x| x.checked_add(length))
        else {
            continue;
        };
        if record_end > symbol_bytes.len() || header_end > record_end {
            continue;
        }
        if read_u16_at(symbol_bytes, record_offset + 2) != Some(S_PUB32) || length < 14 {
            continue;
        }
        let Some(name_bytes) = symbol_bytes.get(record_offset + 14..record_end) else {
            continue;
        };
        let Some(name_end) = name_bytes.iter().position(|byte| *byte == 0) else {
            continue;
        };
        if name_bytes.get(..name_end) != Some(requested_name.as_bytes()) {
            continue;
        }
        let (Some(offset), Some(section)) = (
            read_u32_at(symbol_bytes, record_offset + 8),
            read_u16_at(symbol_bytes, record_offset + 12),
        ) else {
            continue;
        };
        if let Some(rva) = (PdbInternalSectionOffset { offset, section }).to_rva(&address_map) {
            rvas.insert(rva.0);
        }
    }
    Ok((rvas.len() == 1).then(|| *rvas.first().expect("one public RVA")))
}

fn read_u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn read_u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn read_u64_at(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?,
    ))
}

fn parse_eprocess_layout<'a, S: std::io::Read + std::io::Seek + std::fmt::Debug + 'a>(
    pdb: &mut PDB<'a, S>,
) -> Result<Option<WindowsEprocessLayout>> {
    let type_information = pdb
        .type_information()
        .context("cannot read PDB type information")?;
    let mut finder = type_information.finder();
    let mut iterator = type_information.iter();
    let mut candidates = Vec::new();
    let mut kprocess_candidates = Vec::new();
    while let Some(item) = iterator.next()? {
        finder.update(&iterator);
        let Ok(TypeData::Class(class)) = item.parse() else {
            continue;
        };
        if !class.properties.forward_reference()
            && let Some(fields) = class.fields
        {
            let class_name = class.name.to_string();
            match &class_name[..] {
                "_EPROCESS" => candidates.push((class.size, fields)),
                "_KPROCESS" => kprocess_candidates.push((class.size, fields)),
                _ => {}
            }
        }
    }
    candidates.sort_by_key(|(size, _)| *size);
    let Some((structure_size, mut field_index)) = candidates.pop() else {
        return Ok(None);
    };
    let mut offsets = std::collections::HashMap::new();
    let mut pcb_member = None;
    let mut visited = std::collections::HashSet::new();
    for _ in 0..128 {
        if !visited.insert(field_index) {
            break;
        }
        let TypeData::FieldList(list) = finder.find(field_index)?.parse()? else {
            break;
        };
        for field in list.fields {
            if let TypeData::Member(member) = field {
                let name = member.name.to_string();
                if name == "Pcb" {
                    pcb_member = Some((member.offset, member.field_type));
                }
                offsets.insert(name, member.offset);
            }
        }
        let Some(next) = list.continuation else {
            break;
        };
        field_index = next;
    }
    let direct_dtb = offsets.get("DirectoryTableBase").copied();
    let nested_dtb = if direct_dtb.is_none() {
        pcb_member.and_then(|(pcb_offset, _type_index)| {
            kprocess_candidates.sort_by_key(|(size, _)| *size);
            let (_, fields) = kprocess_candidates.last()?;
            find_member_offset(&finder, *fields, "DirectoryTableBase")
                .map(|offset| pcb_offset + offset)
        })
    } else {
        None
    };
    Ok(Some(WindowsEprocessLayout {
        structure_size,
        pid: offsets.get("UniqueProcessId").copied(),
        parent_pid: offsets.get("InheritedFromUniqueProcessId").copied(),
        create_time: offsets.get("CreateTime").copied(),
        exit_time: offsets.get("ExitTime").copied(),
        active_threads: offsets.get("ActiveThreads").copied(),
        wow64_process: offsets.get("Wow64Process").copied(),
        active_links: offsets.get("ActiveProcessLinks").copied(),
        thread_list_head: offsets.get("ThreadListHead").copied(),
        object_table: offsets.get("ObjectTable").copied(),
        directory_table_base: direct_dtb.or(nested_dtb),
        directory_table_base_source: if direct_dtb.is_some() {
            Some("DirectoryTableBase".to_string())
        } else if nested_dtb.is_some() {
            Some("Pcb.DirectoryTableBase".to_string())
        } else {
            None
        },
        peb: offsets.get("Peb").copied(),
        image_name: offsets.get("ImageFileName").copied(),
    }))
}

fn parse_kernel_module_layout<'a, S: std::io::Read + std::io::Seek + std::fmt::Debug + 'a>(
    pdb: &mut PDB<'a, S>,
) -> Result<Option<WindowsPdbKernelModuleLayout>> {
    let type_information = pdb
        .type_information()
        .context("cannot read PDB type information")?;
    let mut finder = type_information.finder();
    let mut iterator = type_information.iter();
    let mut candidate: Option<(u64, TypeIndex)> = None;
    while let Some(item) = iterator.next()? {
        finder.update(&iterator);
        let Ok(TypeData::Class(class)) = item.parse() else {
            continue;
        };
        if class.name.to_string() == "_KLDR_DATA_TABLE_ENTRY"
            && !class.properties.forward_reference()
            && let Some(fields) = class.fields
            && candidate.is_none_or(|(size, _)| class.size >= size)
        {
            candidate = Some((class.size, fields));
        }
    }
    let Some((structure_size, fields)) = candidate else {
        return Ok(None);
    };
    let offsets = collect_member_offsets(&finder, fields)?;
    let load_order_links = offsets.get("InLoadOrderLinks").copied();
    let dll_base = offsets.get("DllBase").copied();
    let entry_point = offsets.get("EntryPoint").copied();
    let size_of_image = offsets.get("SizeOfImage").copied();
    let full_name = offsets.get("FullDllName").copied();
    let base_name = offsets.get("BaseDllName").copied();
    if !member_fits(structure_size, load_order_links, 16)
        || !member_fits(structure_size, dll_base, 8)
        || !member_fits(structure_size, entry_point, 8)
        || !member_fits(structure_size, size_of_image, 4)
        || !member_fits(structure_size, full_name, 16)
        || !member_fits(structure_size, base_name, 16)
    {
        return Ok(None);
    }
    Ok(Some(WindowsPdbKernelModuleLayout {
        structure_size,
        load_order_links,
        dll_base,
        entry_point,
        size_of_image,
        full_name,
        base_name,
    }))
}

fn parse_thread_layout<'a, S: std::io::Read + std::io::Seek + std::fmt::Debug + 'a>(
    pdb: &mut PDB<'a, S>,
) -> Result<Option<WindowsPdbThreadLayout>> {
    let type_information = pdb
        .type_information()
        .context("cannot read PDB type information")?;
    let mut finder = type_information.finder();
    let mut iterator = type_information.iter();
    let mut candidates: Vec<(u64, TypeIndex)> = Vec::new();
    let mut process_candidates: Vec<(u64, TypeIndex)> = Vec::new();
    let mut client_id_candidates: Vec<(u64, TypeIndex)> = Vec::new();
    while let Some(item) = iterator.next()? {
        finder.update(&iterator);
        let Ok(TypeData::Class(class)) = item.parse() else {
            continue;
        };
        if class.name.to_string() == "_ETHREAD"
            && !class.properties.forward_reference()
            && let Some(fields) = class.fields
        {
            candidates.push((class.size, fields));
        } else if class.name.to_string() == "_EPROCESS"
            && !class.properties.forward_reference()
            && let Some(fields) = class.fields
        {
            process_candidates.push((class.size, fields));
        } else if class.name.to_string() == "_CLIENT_ID"
            && !class.properties.forward_reference()
            && let Some(fields) = class.fields
        {
            client_id_candidates.push((class.size, fields));
        }
    }
    candidates.sort_by_key(|(size, _)| *size);
    let Some((structure_size, fields)) = candidates.pop() else {
        return Ok(None);
    };
    let offsets = collect_member_offsets(&finder, fields)?;
    process_candidates.sort_by_key(|(size, _)| *size);
    let eprocess_thread_list_head = process_candidates
        .last()
        .and_then(|(_, fields)| collect_member_offsets(&finder, *fields).ok())
        .and_then(|offsets| offsets.get("ThreadListHead").copied());
    client_id_candidates.sort_by_key(|(size, _)| *size);
    let cid_offsets = client_id_candidates
        .last()
        .and_then(|(_, fields)| collect_member_offsets(&finder, *fields).ok());
    let thread_list_entry = offsets.get("ThreadListEntry").copied();
    let cid = offsets.get("Cid").copied();
    let start_address = offsets.get("StartAddress").copied();
    let win32_start_address = offsets.get("Win32StartAddress").copied();
    let create_time = offsets.get("CreateTime").copied();
    let exit_time = offsets.get("ExitTime").copied();
    let (suspend_count, thread_state, trap_frame, trap_frame_size, debug_registers) =
        find_member_type(&finder, fields, "Tcb")
            .and_then(|(tcb_offset, tcb_type)| {
                let (tcb_size, tcb_fields) = find_struct_member_offsets(&finder, tcb_type)?;
                let suspend = tcb_fields
                    .get("SuspendCount")
                    .map(|offset| tcb_offset + offset);
                let state = tcb_fields.get("State").map(|offset| tcb_offset + offset);
                let (trap_frame, trap_frame_size, debug_registers) =
                    find_struct_member_type(&finder, tcb_type, "TrapFrame")
                        .and_then(|(trap_offset, trap_type)| {
                            let (size, offsets) = find_struct_member_offsets(&finder, trap_type)?;
                            let regs = ["Dr0", "Dr1", "Dr2", "Dr3", "Dr7"]
                                .map(|name| offsets.get(name).copied());
                            let trap_offset = trap_offset.checked_add(tcb_offset)?;
                            Some((trap_offset, size, regs))
                        })
                        .unwrap_or((0, 0, [None; 5]));
                if tcb_size == 0 {
                    return None;
                }
                Some((
                    suspend,
                    state,
                    (trap_frame != 0).then_some(trap_frame),
                    trap_frame_size,
                    debug_registers,
                ))
            })
            .unwrap_or((None, None, None, 0, [None; 5]));
    let cid_process = cid_offsets
        .as_ref()
        .and_then(|fields| fields.get("UniqueProcess").copied());
    let cid_thread = cid_offsets
        .as_ref()
        .and_then(|fields| fields.get("UniqueThread").copied());
    if structure_size > 0x4000
        || !eprocess_thread_list_head.is_some_and(|offset| offset <= 0x10000)
        || !member_fits(structure_size, thread_list_entry, 16)
        || !member_fits(structure_size, cid, 16)
        || !member_fits(structure_size, start_address, 8)
        || !member_fits(structure_size, win32_start_address, 8)
        || !member_fits(structure_size, create_time, 8)
        || !member_fits(structure_size, exit_time, 8)
        || !member_fits(16, cid_process, 8)
        || !member_fits(16, cid_thread, 8)
    {
        return Ok(None);
    }
    Ok(Some(WindowsPdbThreadLayout {
        eprocess_thread_list_head,
        structure_size,
        thread_list_entry,
        cid,
        cid_process,
        cid_thread,
        start_address,
        win32_start_address,
        create_time,
        exit_time,
        suspend_count,
        thread_state,
        trap_frame,
        trap_frame_size,
        debug_registers,
    }))
}

fn parse_handle_layout<'a, S: std::io::Read + std::io::Seek + std::fmt::Debug + 'a>(
    pdb: &mut PDB<'a, S>,
) -> Result<Option<WindowsPdbHandleLayout>> {
    let Some(eprocess) = parse_eprocess_layout(pdb)? else {
        return Ok(None);
    };
    let Some((handle_table_size, handle_table)) = find_named_class_layout(pdb, "_HANDLE_TABLE")?
    else {
        return Ok(None);
    };
    let Some((object_header_size, object_header)) = find_named_class_layout(pdb, "_OBJECT_HEADER")?
    else {
        return Ok(None);
    };
    let object_type = find_named_class_layout(pdb, "_OBJECT_TYPE")?;
    let file_object = find_named_class_layout(pdb, "_FILE_OBJECT")?;
    let table_code = handle_table.get("TableCode").copied();
    let handle_count = handle_table.get("HandleCount").copied();
    let next_handle_needing_pool = handle_table.get("NextHandleNeedingPool").copied();
    let pointer_count = object_header.get("PointerCount").copied();
    let object_type_index = object_header.get("TypeIndex").copied();
    let info_mask = object_header.get("InfoMask").copied();
    let body = object_header.get("Body").copied();
    let object_type_name = object_type
        .as_ref()
        .and_then(|(_, fields)| fields.get("Name").copied());
    let (file_object_size, file_name) = file_object.map_or((None, None), |(size, fields)| {
        (Some(size), fields.get("FileName").copied())
    });
    if handle_table_size > 0x1000
        || object_header_size > 0x1000
        || !member_fits(handle_table_size, table_code, 8)
        || handle_count.is_some_and(|offset| !member_fits(handle_table_size, Some(offset), 4))
        || !member_fits(handle_table_size, next_handle_needing_pool, 4)
        || !member_fits(object_header_size, pointer_count, 8)
        || !member_fits(object_header_size, object_type_index, 1)
        || !member_fits(object_header_size, info_mask, 1)
        || !member_fits(object_header_size, body, 8)
        || !member_fits(
            object_type.as_ref().map_or(0, |(size, _)| *size),
            object_type_name,
            16,
        )
        || !file_object_size.is_none_or(|size| member_fits(size, file_name, 16))
        || !eprocess
            .object_table
            .is_some_and(|offset| offset < eprocess.structure_size)
    {
        return Ok(None);
    }
    Ok(Some(WindowsPdbHandleLayout {
        eprocess_object_table: eprocess.object_table,
        handle_table_size,
        table_code,
        handle_count,
        next_handle_needing_pool,
        object_header_size,
        pointer_count,
        object_type_index,
        info_mask,
        body,
        object_type_name,
        file_object_size,
        file_name,
        ob_header_cookie_rva: find_data_symbol_rva(pdb, "ObHeaderCookie").ok().flatten(),
        ob_type_index_table_rva: find_data_symbol_rva(pdb, "ObTypeIndexTable").ok().flatten(),
        // The public PDB omits _HANDLE_TABLE_ENTRY on this build. These
        // documented AMD64 bit positions are used only for the verified x64
        // handle-table shape and remain disclosed as a compatibility fallback.
        handle_entry_size: 0x10,
        object_pointer_bit: 20,
        granted_access_mask: 0x01ff_ffff,
    }))
}

fn find_named_class_layout<'a, S: std::io::Read + std::io::Seek + std::fmt::Debug + 'a>(
    pdb: &mut PDB<'a, S>,
    requested_name: &str,
) -> Result<Option<(u64, std::collections::HashMap<String, u64>)>> {
    let type_information = pdb
        .type_information()
        .context("cannot read PDB type information")?;
    let mut finder = type_information.finder();
    let mut iterator = type_information.iter();
    let mut candidate: Option<(u64, TypeIndex)> = None;
    while let Some(item) = iterator.next()? {
        finder.update(&iterator);
        let Ok(TypeData::Class(class)) = item.parse() else {
            continue;
        };
        if class.name.to_string() == requested_name
            && !class.properties.forward_reference()
            && let Some(fields) = class.fields
            && candidate.is_none_or(|(size, _)| class.size >= size)
        {
            candidate = Some((class.size, fields));
        }
    }
    let Some((size, fields)) = candidate else {
        return Ok(None);
    };
    Ok(Some((size, collect_member_offsets(&finder, fields)?)))
}

fn find_member_offset(
    finder: &pdb::TypeFinder<'_>,
    mut field_index: TypeIndex,
    member_name: &str,
) -> Option<u64> {
    let mut visited = std::collections::HashSet::new();
    for _ in 0..128 {
        if !visited.insert(field_index) {
            return None;
        }
        let TypeData::FieldList(list) = finder.find(field_index).ok()?.parse().ok()? else {
            return None;
        };
        for field in list.fields {
            if let TypeData::Member(member) = field
                && member.name.to_string() == member_name
            {
                return Some(member.offset);
            }
        }
        let Some(next) = list.continuation else {
            break;
        };
        field_index = next;
    }
    None
}

fn find_member_type(
    finder: &pdb::TypeFinder<'_>,
    mut field_index: TypeIndex,
    member_name: &str,
) -> Option<(u64, TypeIndex)> {
    let mut visited = std::collections::HashSet::new();
    for _ in 0..128 {
        if !visited.insert(field_index) {
            return None;
        }
        let TypeData::FieldList(list) = finder.find(field_index).ok()?.parse().ok()? else {
            return None;
        };
        for field in list.fields {
            if let TypeData::Member(member) = field
                && member.name.to_string() == member_name
            {
                return Some((member.offset, member.field_type));
            }
        }
        let Some(next) = list.continuation else {
            break;
        };
        field_index = next;
    }
    None
}

fn find_struct_member_offsets(
    finder: &pdb::TypeFinder<'_>,
    mut type_index: TypeIndex,
) -> Option<(u64, std::collections::HashMap<String, u64>)> {
    for _ in 0..16 {
        match finder.find(type_index).ok()?.parse().ok()? {
            TypeData::Class(class) if !class.properties.forward_reference() => {
                let fields = collect_member_offsets(finder, class.fields?).ok()?;
                return Some((class.size, fields));
            }
            TypeData::Pointer(pointer) => type_index = pointer.underlying_type,
            TypeData::Modifier(modifier) => type_index = modifier.underlying_type,
            _ => return None,
        }
    }
    None
}

fn find_struct_member_type(
    finder: &pdb::TypeFinder<'_>,
    type_index: TypeIndex,
    member_name: &str,
) -> Option<(u64, TypeIndex)> {
    find_struct_member_offsets(finder, type_index)?;
    // Re-obtain the field-list index while peeling the same pointer/modifier chain.
    let mut current = type_index;
    for _ in 0..16 {
        match finder.find(current).ok()?.parse().ok()? {
            TypeData::Class(class) if !class.properties.forward_reference() => {
                return find_member_type(finder, class.fields?, member_name);
            }
            TypeData::Pointer(pointer) => current = pointer.underlying_type,
            TypeData::Modifier(modifier) => current = modifier.underlying_type,
            _ => return None,
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selects_win10_15063_vad_compatibility_layout_only_for_matching_pdb() {
        let layout = compatibility_vad_layout("0c9cc659-2100-46ec-8423-1597dadfdb3b").unwrap();
        assert_eq!(
            layout.source,
            "verified Windows 10 build 15063 PDB GUID compatibility layout"
        );
        assert_eq!(layout.eprocess_vad_root, Some(0x628));
        assert_eq!(layout.flags, Some(0x30));
        assert_eq!(layout.mem_commit_flags, Some(0x34));
        assert!(layout.allow_parent_mismatch);
        assert_eq!(layout.mem_commit_bit, Some(31));
        assert_eq!(layout.commit_charge_mask, Some(0x7fff_ffff));
        assert!(compatibility_vad_layout("00000000-0000-0000-0000-000000000000").is_none());
    }

    #[test]
    fn parses_rsds_guid_using_windows_little_endian_fields() {
        let mut identifier = Vec::new();
        identifier.extend_from_slice(&0xee7f_3589u32.to_le_bytes());
        identifier.extend_from_slice(&0x470bu16.to_le_bytes());
        identifier.extend_from_slice(&0xe2a4u16.to_le_bytes());
        identifier.extend_from_slice(&[0x4a, 0xe3, 0x8d, 0x55, 0xf7, 0xab, 0xc1, 0x0e]);
        identifier.extend_from_slice(&1u32.to_le_bytes());
        let record = parse_codeview(0x1000, &identifier, "ntkrnlmp.pdb").unwrap();
        assert_eq!(record.guid, "ee7f3589-470b-e2a4-4ae3-8d55f7abc10e");
        assert_eq!(record.age, 1);
        assert_eq!(
            record.symbol_server_key,
            "EE7F3589470BE2A44AE38D55F7ABC10E1"
        );
    }

    #[test]
    fn handles_windows_paths_when_selecting_kernel_pdb_names() {
        assert!(is_kernel_pdb(r"C:\symbols\ntkrnlmp.pdb"));
        assert!(is_kernel_pdb("ntoskrnl.pdb"));
        assert!(!is_kernel_pdb("win32kbase.pdb"));
        assert_eq!(
            safe_pdb_basename(r"C:\symbols\ntkrnlmp.pdb"),
            Some("ntkrnlmp.pdb")
        );
        assert_eq!(
            safe_pdb_basename("../../ntkrnlmp.pdb"),
            Some("ntkrnlmp.pdb")
        );
        assert_eq!(safe_pdb_basename("bad name.pdb"), None);
    }

    #[test]
    fn kernel_pdb_candidates_prioritize_multiprocessor_kernel_and_dedupe_identities() {
        let make_record =
            |file_offset, pdb_path: &str, symbol_server_key: &str| WindowsCodeViewRecord {
                file_offset,
                pdb_path: pdb_path.to_string(),
                guid: format!("guid-{symbol_server_key}"),
                age: 1,
                symbol_server_key: symbol_server_key.to_string(),
            };
        let records = vec![
            make_record(100, "ntoskrnl.pdb", "generic-late"),
            make_record(10, "ntkrnlmp.pdb", "mp-first"),
            make_record(20, "ntkrnlmp.pdb", "mp-first"),
            make_record(5, "ntkrnlpa.pdb", "pa-early"),
        ];
        let candidates = kernel_pdb_candidates(&records);
        assert_eq!(
            candidates
                .iter()
                .map(|record| record.symbol_server_key.as_str())
                .collect::<Vec<_>>(),
            ["mp-first", "generic-late", "pa-early"]
        );
    }
}
