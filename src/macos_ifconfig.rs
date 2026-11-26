use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

use crate::image::MemoryImage;
use crate::macos_processes::{
    load_isf, read_virtual_bytes, read_virtual_u64, scan_macos_processes,
};

const MAX_INTERFACES: usize = 10_000;
const MAX_ADDRESSES: usize = 100_000;

#[derive(Clone, Debug, Serialize)]
pub struct MacosInterfaceAddress {
    pub kernel_virtual_address: u64,
    pub family: u8,
    pub address: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosInterface {
    pub kernel_virtual_address: u64,
    pub name: String,
    pub unit: i16,
    pub promiscuous: bool,
    pub mac_address: Option<String>,
    pub addresses: Vec<MacosInterfaceAddress>,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosIfconfigResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_banner: Option<String>,
    pub symbol_source: Option<String>,
    pub interfaces: Vec<MacosInterface>,
    pub interface_count: usize,
    pub address_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

/// Recover XNU network interfaces and their addresses from the exact-banner ISF.
pub fn scan_macos_ifconfig(
    image: &MemoryImage,
    max_results: usize,
    symbols_path: Option<&Path>,
) -> Result<MacosIfconfigResult> {
    let max_results = max_results.clamp(1, MAX_INTERFACES);
    let process_scan = scan_macos_processes(image, 100_000, symbols_path)?;
    let (Some(symbol_source), Some(kernel_root), Some(slide)) = (
        process_scan.symbol_source.clone(),
        process_scan.kernel_page_table_root,
        process_scan.kaslr_slide,
    ) else {
        return Ok(empty_result(
            process_scan.status,
            process_scan.kernel_banner,
            max_results,
            process_scan.limitations,
        ));
    };
    let isf = load_isf(Path::new(&symbol_source))?;
    let fields = isf
        .pointer("/user_types/ifnet/fields")
        .context("ISF does not describe the XNU ifnet structure")?;
    let ifname_offset = field_offset(fields, "if_name")?;
    let ifunit_offset = field_offset(fields, "if_unit")?;
    let flags_offset = field_offset(fields, "if_flags")?;
    let iflink_next = nested_member_offset(&isf, fields, "if_link", "tqe_next")?;
    let ifaddrhead_first = nested_member_offset(&isf, fields, "if_addrhead", "tqh_first")?;
    let ifaddr_fields = isf
        .pointer("/user_types/ifaddr/fields")
        .context("ISF does not describe the XNU ifaddr structure")?;
    let ifa_addr_offset = field_offset(ifaddr_fields, "ifa_addr")?;
    let ifa_next = nested_member_offset(&isf, ifaddr_fields, "ifa_link", "tqe_next")?;
    let ifnet_size = type_size(&isf, "ifnet")?;
    let ifaddr_size = type_size(&isf, "ifaddr")?;
    let sockaddr_layout = SockaddrLayout::derive(&isf)?;
    let mac_layout = MacAddressLayout::derive(&isf)?;

    let head_symbol = if isf.pointer("/symbols/ifnet_head/address").is_some() {
        "ifnet_head"
    } else if isf.pointer("/symbols/dlil_ifnet_head/address").is_some() {
        "dlil_ifnet_head"
    } else {
        return Ok(incomplete_result(
            process_scan.kernel_banner,
            Some(symbol_source),
            max_results,
            process_scan.limitations,
            "ISF contains neither ifnet_head nor dlil_ifnet_head".into(),
        ));
    };
    let Some(head) = isf
        .pointer(&format!("/symbols/{head_symbol}/address"))
        .and_then(Value::as_u64)
        .and_then(|address| address.checked_add(slide))
    else {
        return Ok(incomplete_result(
            process_scan.kernel_banner,
            Some(symbol_source),
            max_results,
            process_scan.limitations,
            format!("cannot resolve slid {head_symbol} address"),
        ));
    };
    let mut current = match read_virtual_u64(image, kernel_root, head) {
        Ok(address) => address,
        Err(error) => {
            return Ok(incomplete_result(
                process_scan.kernel_banner,
                Some(symbol_source),
                max_results,
                process_scan.limitations,
                format!("cannot read {head_symbol} list head: {error:#}"),
            ));
        }
    };
    let mut interfaces = Vec::new();
    let mut visited_interfaces = HashSet::new();
    let mut diagnostics = Vec::new();
    let mut truncated = false;
    while current != 0 {
        if !visited_interfaces.insert(current) {
            diagnostics.push(format!("ifnet list repeated address 0x{current:x}"));
            break;
        }
        if visited_interfaces.len() > MAX_INTERFACES {
            diagnostics.push("ifnet list exceeded the 10,000 interface safety bound".into());
            break;
        }
        if current.checked_add(ifnet_size).is_none() {
            diagnostics.push(format!(
                "ifnet address 0x{current:x} overflows its ISF size"
            ));
            break;
        }
        let record = match read_interface(
            image,
            kernel_root,
            current,
            ifname_offset,
            ifunit_offset,
            flags_offset,
            ifaddrhead_first,
            ifa_addr_offset,
            ifa_next,
            ifaddr_size,
            &sockaddr_layout,
            &mac_layout,
        ) {
            Ok(record) => record,
            Err(error) => {
                diagnostics.push(format!("cannot read ifnet at 0x{current:x}: {error:#}"));
                break;
            }
        };
        interfaces.push(record);
        if interfaces.len() >= max_results {
            truncated = read_virtual_u64(image, kernel_root, current + iflink_next)
                .is_ok_and(|next| next != 0);
            break;
        }
        current = match read_virtual_u64(image, kernel_root, current + iflink_next) {
            Ok(next) => next,
            Err(error) => {
                diagnostics.push(format!("cannot read next ifnet pointer: {error:#}"));
                break;
            }
        };
    }

    let address_count = interfaces.iter().map(|item| item.addresses.len()).sum();
    let mut limitations = process_scan.limitations;
    limitations.extend(diagnostics);
    if truncated {
        limitations.push(format!(
            "result limit {max_results} truncated the interface list"
        ));
    }
    if address_count > MAX_ADDRESSES {
        limitations.push(format!(
            "recovered addresses exceed the {MAX_ADDRESSES} record safety bound"
        ));
    }
    if process_scan.status != "complete" {
        limitations.push(format!(
            "supporting macOS kernel/process discovery reported status={}",
            process_scan.status
        ));
    }
    let status = if limitations.is_empty() && !truncated {
        "complete"
    } else {
        "incomplete"
    };
    Ok(MacosIfconfigResult {
        extractor: "macos_ifconfig",
        status,
        kernel_banner: process_scan.kernel_banner,
        symbol_source: Some(symbol_source),
        interface_count: interfaces.len(),
        address_count,
        interfaces,
        result_limit: max_results,
        truncated,
        completed_checks: vec![
            "matched the exact in-image Darwin banner to an ISF".into(),
            "derived the kernel KASLR slide and captured kernel page-table root".into(),
            format!("walked the {head_symbol} network interface queue"),
            "recovered interface names, flags, link addresses, and socket addresses".into(),
        ],
        limitations,
    })
}

#[allow(clippy::too_many_arguments)]
fn read_interface(
    image: &MemoryImage,
    root: u64,
    address: u64,
    name_offset: u64,
    unit_offset: u64,
    flags_offset: u64,
    address_head_offset: u64,
    ifa_addr_offset: u64,
    ifa_next_offset: u64,
    ifaddr_size: u64,
    sockaddr: &SockaddrLayout,
    mac: &MacAddressLayout,
) -> Result<MacosInterface> {
    let name_pointer = read_virtual_u64(image, root, address + name_offset)?;
    let name = if name_pointer == 0 {
        "<null>".to_string()
    } else {
        let bytes = read_virtual_bytes(image, root, name_pointer, 32)?;
        let end = bytes
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(bytes.len());
        String::from_utf8_lossy(&bytes[..end]).into_owned()
    };
    let unit = read_virtual_bytes(image, root, address + unit_offset, 2)?;
    let unit = i16::from_le_bytes([unit[0], unit[1]]);
    let flags = read_virtual_bytes(image, root, address + flags_offset, 2)?;
    let flags = u16::from_le_bytes([flags[0], flags[1]]);
    let mut addresses = Vec::new();
    let mut seen = HashSet::new();
    let mut mac_address = read_link_address(image, root, address, mac)?;
    let mut ifaddr = read_virtual_u64(image, root, address + address_head_offset)?;
    while ifaddr != 0 {
        if !seen.insert(ifaddr) || seen.len() > MAX_ADDRESSES {
            break;
        }
        if ifaddr.checked_add(ifaddr_size).is_none() {
            break;
        }
        let sockaddr_pointer = read_virtual_u64(image, root, ifaddr + ifa_addr_offset)?;
        if sockaddr_pointer != 0 {
            let family_bytes =
                read_virtual_bytes(image, root, sockaddr_pointer + sockaddr.family, 1)?;
            let family = family_bytes[0];
            let decoded = decode_sockaddr(image, root, sockaddr_pointer, family, sockaddr)?;
            if family == 18 {
                if mac_address.is_none() {
                    mac_address = decoded.clone();
                }
                if decoded.is_some() {
                    addresses.push(MacosInterfaceAddress {
                        kernel_virtual_address: sockaddr_pointer,
                        family,
                        address: decoded,
                    });
                }
            } else if family == 2 || family == 30 {
                addresses.push(MacosInterfaceAddress {
                    kernel_virtual_address: sockaddr_pointer,
                    family,
                    address: decoded,
                });
            }
        }
        ifaddr = read_virtual_u64(image, root, ifaddr + ifa_next_offset)?;
    }
    Ok(MacosInterface {
        kernel_virtual_address: address,
        name,
        unit,
        promiscuous: flags & 0x100 != 0,
        mac_address,
        addresses,
    })
}

fn decode_sockaddr(
    image: &MemoryImage,
    root: u64,
    address: u64,
    family: u8,
    layout: &SockaddrLayout,
) -> Result<Option<String>> {
    match family {
        2 => {
            let bytes = read_virtual_bytes(image, root, address + layout.v4_address, 4)?;
            Ok(Some(
                Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).to_string(),
            ))
        }
        30 => {
            let bytes = read_virtual_bytes(image, root, address + layout.v6_address, 16)?;
            let octets: [u8; 16] = bytes.try_into().expect("16-byte IPv6 address");
            Ok(Some(Ipv6Addr::from(octets).to_string()))
        }
        18 => read_mac_address(image, root, address, &layout.mac),
        _ => Ok(None),
    }
}

fn read_mac_address(
    image: &MemoryImage,
    root: u64,
    address: u64,
    layout: &MacAddressLayout,
) -> Result<Option<String>> {
    let lengths = read_virtual_bytes(image, root, address + layout.name_length, 2)?;
    let name_length = lengths[0] as usize;
    let address_length = lengths[1] as usize;
    if address_length == 0 || address_length > 14 || name_length as u64 > layout.data_size {
        return Ok(None);
    }
    let available_length = address_length.min((layout.data_size - name_length as u64) as usize);
    let mut bytes = read_virtual_bytes(
        image,
        root,
        address + layout.data + name_length as u64,
        available_length,
    )?;
    // Volatility 2's sockaddr_dl.v() reads from the fixed sdl_data array and
    // substitutes zero when an advertised link address extends past it.
    bytes.resize(address_length, 0);
    Ok(Some(
        bytes
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<Vec<_>>()
            .join(":"),
    ))
}

fn read_link_address(
    image: &MemoryImage,
    root: u64,
    ifnet: u64,
    layout: &MacAddressLayout,
) -> Result<Option<String>> {
    let fields = layout.ifnet_fields;
    let lladdr_pointer = read_virtual_u64(image, root, ifnet + fields.lladdr)?;
    if lladdr_pointer != 0 {
        let addr_pointer = read_virtual_u64(image, root, lladdr_pointer + fields.ifa_addr)?;
        if addr_pointer != 0 {
            return read_mac_address(image, root, addr_pointer, layout);
        }
    }
    let first_ifa = read_virtual_u64(image, root, ifnet + fields.address_head)?;
    if first_ifa == 0 {
        return Ok(None);
    }
    let addr_pointer = read_virtual_u64(image, root, first_ifa + fields.ifa_addr)?;
    if addr_pointer == 0 {
        return Ok(None);
    }
    read_mac_address(image, root, addr_pointer, layout)
}

#[derive(Clone, Copy)]
struct SockaddrLayout {
    family: u64,
    v4_address: u64,
    v6_address: u64,
    mac: MacAddressLayout,
}

impl SockaddrLayout {
    fn derive(isf: &Value) -> Result<Self> {
        let sockaddr_fields = type_fields(isf, "sockaddr")?;
        let v4_fields = type_fields(isf, "sockaddr_in")?;
        let v6_fields = type_fields(isf, "sockaddr_in6")?;
        let v4_inner = field_type_name(v4_fields, "sin_addr")?;
        let v6_inner = field_type_name(v6_fields, "sin6_addr")?;
        let v4_inner_fields = type_fields(isf, v4_inner)?;
        let v6_inner_fields = type_fields(isf, v6_inner)?;
        let v4_address =
            field_offset(v4_fields, "sin_addr")? + field_offset(v4_inner_fields, "s_addr")?;
        let v6_address =
            field_offset(v6_fields, "sin6_addr")? + field_offset(v6_inner_fields, "__u6_addr")?;
        Ok(Self {
            family: field_offset(sockaddr_fields, "sa_family")?,
            v4_address,
            v6_address,
            mac: MacAddressLayout::derive(isf)?,
        })
    }
}

#[derive(Clone, Copy)]
struct MacAddressLayout {
    name_length: u64,
    data: u64,
    data_size: u64,
    ifnet_fields: IfnetAddressFields,
}

#[derive(Clone, Copy)]
struct IfnetAddressFields {
    lladdr: u64,
    address_head: u64,
    ifa_addr: u64,
}

impl MacAddressLayout {
    fn derive(isf: &Value) -> Result<Self> {
        let dl_fields = type_fields(isf, "sockaddr_dl")?;
        let ifnet_fields = type_fields(isf, "ifnet")?;
        let ifaddr_fields = type_fields(isf, "ifaddr")?;
        let data_size = dl_fields
            .pointer("/sdl_data/type/count")
            .and_then(Value::as_u64)
            .context("ISF does not describe sockaddr_dl.sdl_data length")?;
        Ok(Self {
            name_length: field_offset(dl_fields, "sdl_nlen")?,
            data: field_offset(dl_fields, "sdl_data")?,
            data_size,
            ifnet_fields: IfnetAddressFields {
                lladdr: field_offset(ifnet_fields, "if_lladdr")?,
                address_head: nested_member_offset(isf, ifnet_fields, "if_addrhead", "tqh_first")?,
                ifa_addr: field_offset(ifaddr_fields, "ifa_addr")?,
            },
        })
    }
}

fn type_fields<'a>(isf: &'a Value, name: &str) -> Result<&'a Value> {
    isf.pointer(&format!("/user_types/{name}/fields"))
        .with_context(|| format!("ISF does not describe {name}"))
}

fn type_size(isf: &Value, name: &str) -> Result<u64> {
    isf.pointer(&format!("/user_types/{name}/size"))
        .and_then(Value::as_u64)
        .with_context(|| format!("ISF does not provide the {name} structure size"))
}

fn field_offset(fields: &Value, field: &str) -> Result<u64> {
    fields
        .get(field)
        .and_then(|entry| entry.get("offset"))
        .and_then(Value::as_u64)
        .with_context(|| format!("ISF does not describe field {field}"))
}

fn field_type_name<'a>(fields: &'a Value, field: &str) -> Result<&'a str> {
    fields
        .pointer(&format!("/{field}/type/name"))
        .and_then(Value::as_str)
        .with_context(|| format!("ISF does not describe the type of {field}"))
}

fn nested_member_offset(isf: &Value, fields: &Value, field: &str, member: &str) -> Result<u64> {
    let base = field_offset(fields, field)?;
    let type_name = field_type_name(fields, field)?;
    let nested = field_offset(type_fields(isf, type_name)?, member)?;
    base.checked_add(nested)
        .context("ISF nested member offset overflows")
}

fn empty_result(
    status: &'static str,
    kernel_banner: Option<String>,
    max_results: usize,
    limitations: Vec<String>,
) -> MacosIfconfigResult {
    MacosIfconfigResult {
        extractor: "macos_ifconfig",
        status,
        kernel_banner,
        symbol_source: None,
        interfaces: Vec::new(),
        interface_count: 0,
        address_count: 0,
        result_limit: max_results,
        truncated: false,
        completed_checks: Vec::new(),
        limitations,
    }
}

fn incomplete_result(
    kernel_banner: Option<String>,
    symbol_source: Option<String>,
    max_results: usize,
    mut limitations: Vec<String>,
    reason: String,
) -> MacosIfconfigResult {
    limitations.push(reason);
    MacosIfconfigResult {
        extractor: "macos_ifconfig",
        status: "incomplete",
        kernel_banner,
        symbol_source,
        interfaces: Vec::new(),
        interface_count: 0,
        address_count: 0,
        result_limit: max_results,
        truncated: false,
        completed_checks: Vec::new(),
        limitations,
    }
}
