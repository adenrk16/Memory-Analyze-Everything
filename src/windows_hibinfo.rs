use serde::Serialize;

use crate::image::{ImageFormat, MemoryImage};

const HIBER_HEADER_SIZE: usize = 168;
const PAGE_SIZE: u32 = 0x1000;
const XPRESS_SIGNATURE: &[u8; 8] = b"\x81\x81xpress";

#[derive(Clone, Debug, Serialize)]
pub struct WindowsHibInfoResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub signature: Option<String>,
    pub version: Option<u32>,
    pub checksum: Option<u32>,
    pub header_length: Option<u32>,
    pub page_size: Option<u32>,
    pub image_type: Option<u32>,
    pub system_time_filetime: Option<u64>,
    pub system_time: Option<String>,
    pub interrupt_time: Option<u64>,
    pub feature_flags: Option<u32>,
    pub hiber_flags: Option<u8>,
    pub total_pages: Option<u32>,
    pub first_table_page: Option<u32>,
    pub last_file_page: Option<u32>,
    pub xpress_header_offset: Option<u64>,
    pub processor_state_page: Option<u32>,
    pub cr0: Option<u64>,
    pub cr3: Option<u64>,
    pub cr4: Option<u64>,
    pub windows_version: Option<String>,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Inspect the PO_MEMORY_IMAGE header and its first Xpress table marker.
/// Hibernation page decompression and the processor-state/PEB walks are separate
/// work; this extractor reports only fields directly validated in the file.
pub fn scan_windows_hibinfo(image: &MemoryImage) -> WindowsHibInfoResult {
    let bytes = image.bytes();
    if image.format() != ImageFormat::WindowsHibernation {
        return empty_result(
            "not_found",
            None,
            vec!["image does not start with a hibr or wake PO_MEMORY_IMAGE signature".into()],
        );
    }
    if bytes.len() < HIBER_HEADER_SIZE {
        return empty_result(
            "incomplete",
            None,
            vec![format!(
                "hibernation image has {} bytes; the PO_MEMORY_IMAGE header requires {HIBER_HEADER_SIZE}",
                bytes.len()
            )],
        );
    }
    let signature = String::from_utf8_lossy(&bytes[0..4]).into_owned();
    let version = read_u32(bytes, 4);
    let checksum = read_u32(bytes, 8);
    let header_length = read_u32(bytes, 0x0c);
    let page_size = read_u32(bytes, 0x14);
    let image_type = read_u32(bytes, 0x18);
    let system_time_filetime = read_u64(bytes, 0x20);
    let interrupt_time = read_u64(bytes, 0x28);
    let feature_flags = read_u32(bytes, 0x30);
    let hiber_flags = bytes.get(0x34).copied();
    let total_pages = read_u32(bytes, 0x54);
    let first_table_page = read_u32(bytes, 0x58);
    let last_file_page = read_u32(bytes, 0x5c);
    let system_time = system_time_filetime.map(crate::windows_threads::format_filetime);
    let mut diagnostics = Vec::new();
    if page_size != Some(PAGE_SIZE) {
        diagnostics.push(format!(
            "PO_MEMORY_IMAGE PageSize is {:?}; expected 0x{PAGE_SIZE:x}",
            page_size
        ));
    }
    if header_length.is_some_and(|length| length < HIBER_HEADER_SIZE as u32) {
        diagnostics.push(format!(
            "PO_MEMORY_IMAGE LengthSelf is smaller than the known {HIBER_HEADER_SIZE}-byte header"
        ));
    }
    let xpress_header_offset = first_table_page
        .filter(|page| *page <= 10)
        .and_then(|page| u64::from(page).checked_add(1))
        .and_then(|page| page.checked_mul(u64::from(PAGE_SIZE)))
        .filter(|offset| {
            usize::try_from(*offset)
                .ok()
                .and_then(|offset| bytes.get(offset..offset.saturating_add(XPRESS_SIGNATURE.len())))
                .is_some_and(|header| header.starts_with(XPRESS_SIGNATURE))
        });
    if xpress_header_offset.is_none() {
        diagnostics.push(
            "the expected Xpress marker was not validated immediately after FirstTablePage".into(),
        );
    }
    let status = if diagnostics.is_empty() {
        "partial"
    } else {
        "incomplete"
    };
    WindowsHibInfoResult {
        extractor: "windows_hibinfo",
        status,
        signature: Some(signature),
        version,
        checksum,
        header_length,
        page_size,
        image_type,
        system_time_filetime,
        system_time,
        interrupt_time,
        feature_flags,
        hiber_flags,
        total_pages,
        first_table_page,
        last_file_page,
        xpress_header_offset,
        processor_state_page: None,
        cr0: None,
        cr3: None,
        cr4: None,
        windows_version: None,
        diagnostics,
        completed_checks: vec![
            "validated hibr/wake signature and bounded PO_MEMORY_IMAGE header fields".into(),
            "checked the Xpress marker at FirstTablePage + 1 when FirstTablePage is within the Volatility 2 header bound".into(),
        ],
        limitations: vec![
            "Reports hibernation metadata only; Xpress page decompression and physical memory mapping are not implemented.",
            "Processor-state page discovery, CR0/CR3/CR4, process PEB, and Windows version fields are pending.",
            "Zeroed-header brute-force recovery and Windows 8+ hibernation layouts are not implemented.",
        ],
    }
}

fn empty_result(
    status: &'static str,
    signature: Option<String>,
    diagnostics: Vec<String>,
) -> WindowsHibInfoResult {
    WindowsHibInfoResult {
        extractor: "windows_hibinfo",
        status,
        signature,
        version: None,
        checksum: None,
        header_length: None,
        page_size: None,
        image_type: None,
        system_time_filetime: None,
        system_time: None,
        interrupt_time: None,
        feature_flags: None,
        hiber_flags: None,
        total_pages: None,
        first_table_page: None,
        last_file_page: None,
        xpress_header_offset: None,
        processor_state_page: None,
        cr0: None,
        cr3: None,
        cr4: None,
        windows_version: None,
        diagnostics,
        completed_checks: Vec::new(),
        limitations: vec![
            "Reports hibernation metadata only; Xpress page decompression and physical memory mapping are not implemented.",
            "Processor-state page discovery, CR0/CR3/CR4, process PEB, and Windows version fields are pending.",
            "Zeroed-header brute-force recovery and Windows 8+ hibernation layouts are not implemented.",
        ],
    }
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?,
    ))
}
