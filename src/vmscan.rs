use serde::Serialize;

use crate::image::MemoryImage;

const PAGE_SIZE: u64 = 0x1000;
const MAX_RESULTS: usize = 100_000;
const INVALID_LINK_POINTER: u64 = u64::MAX;
const RESERVED_GUEST_CR4_MASK: u64 = 0xFFFFFFFFFF889000;

#[derive(Clone, Copy)]
struct VmcsLayout {
    revision_id: u32,
    architecture: &'static str,
    ept_offset: usize,
    guest_cr3_offset: usize,
    guest_cr4_offset: usize,
    host_cr3_offset: usize,
    host_cr4_offset: usize,
    vmcs_link_ptr_offset: usize,
}

const VMCS_LAYOUTS: [VmcsLayout; 5] = [
    VmcsLayout {
        revision_id: 14385,
        architecture: "haswell-architecture",
        ept_offset: 320,
        guest_cr3_offset: 528,
        guest_cr4_offset: 536,
        host_cr3_offset: 816,
        host_cr4_offset: 824,
        vmcs_link_ptr_offset: 248,
    },
    VmcsLayout {
        revision_id: 13361,
        architecture: "nehalem-architecture",
        ept_offset: 232,
        guest_cr3_offset: 736,
        guest_cr4_offset: 744,
        host_cr3_offset: 832,
        host_cr4_offset: 840,
        vmcs_link_ptr_offset: 248,
    },
    VmcsLayout {
        revision_id: 13873,
        architecture: "sandybridge-architecture",
        ept_offset: 232,
        guest_cr3_offset: 736,
        guest_cr4_offset: 744,
        host_cr3_offset: 832,
        host_cr4_offset: 840,
        vmcs_link_ptr_offset: 248,
    },
    VmcsLayout {
        revision_id: 52,
        architecture: "skylake-architecture",
        ept_offset: 320,
        guest_cr3_offset: 528,
        guest_cr4_offset: 536,
        host_cr3_offset: 816,
        host_cr4_offset: 824,
        vmcs_link_ptr_offset: 248,
    },
    VmcsLayout {
        revision_id: 13617,
        architecture: "westmere-architecture",
        ept_offset: 320,
        guest_cr3_offset: 736,
        guest_cr4_offset: 744,
        host_cr3_offset: 832,
        host_cr4_offset: 840,
        vmcs_link_ptr_offset: 248,
    },
];

#[derive(Clone, Debug, Serialize)]
pub struct VmcsHit {
    pub architecture: &'static str,
    pub revision_id: u32,
    pub physical_offset: u64,
    pub ept: u64,
    pub guest_cr3: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct VmScanResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub page_size: u64,
    pub scanned_pages: u64,
    pub hit_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub hits: Vec<VmcsHit>,
    pub diagnostics: Vec<String>,
    pub limitations: Vec<String>,
}

/// Scan the start of every mapped physical page for known Intel VMCS revisions.
/// Candidate pages are validated against the same register and link-pointer
/// criteria as Volatility 3's `vmscan` plugin.
pub fn scan_vmscan(image: &MemoryImage, max_results: usize) -> VmScanResult {
    let max_results = max_results.clamp(1, MAX_RESULTS);
    let mut result = VmScanResult {
        extractor: "vmscan",
        status: "complete",
        page_size: PAGE_SIZE,
        scanned_pages: 0,
        hit_count: 0,
        result_limit: max_results,
        truncated: false,
        hits: Vec::new(),
        diagnostics: Vec::new(),
        limitations: vec![
            "Only the five VMCS layouts and revision IDs bundled with Volatility 3 Framework 2.28.2 are recognized.",
            "Scanning checks physical page starts only, as in Volatility vmscan; signatures at other offsets are not considered.",
            "The page checks reduce false positives but do not prove that a VMCS was active or belonged to a running guest at capture time.",
        ]
        .into_iter()
        .map(str::to_string)
        .collect(),
    };

    if image.memory_regions().is_empty() {
        result.status = "unsupported";
        result
            .diagnostics
            .push("physical memory ranges are unavailable for this image format".into());
        return result;
    }

    for region in image.memory_regions() {
        let Some(region_end) = region.physical_start.checked_add(region.length) else {
            result.status = "incomplete";
            result
                .diagnostics
                .push("a physical memory range overflows its address space".into());
            continue;
        };
        let Some(first_page) = region
            .physical_start
            .checked_add(PAGE_SIZE - 1)
            .map(|address| address & !(PAGE_SIZE - 1))
        else {
            result.status = "incomplete";
            result
                .diagnostics
                .push("a physical memory range start overflows".into());
            continue;
        };
        let Ok(file_start) = usize::try_from(region.file_offset) else {
            result.status = "incomplete";
            result
                .diagnostics
                .push("a physical range file offset is too large for this host".into());
            continue;
        };
        let Ok(region_length) = usize::try_from(region.length) else {
            result.status = "incomplete";
            result
                .diagnostics
                .push("a physical range is too large for this host".into());
            continue;
        };
        let Some(file_end) = file_start.checked_add(region_length) else {
            result.status = "incomplete";
            result
                .diagnostics
                .push("a physical range file extent overflows".into());
            continue;
        };
        let Some(region_bytes) = image.bytes().get(file_start..file_end) else {
            result.status = "incomplete";
            result
                .diagnostics
                .push("a mapped physical range extends beyond the image file".into());
            continue;
        };
        let mut physical_offset = first_page;
        while physical_offset
            .checked_add(PAGE_SIZE)
            .is_some_and(|page_end| page_end <= region_end)
        {
            result.scanned_pages = result.scanned_pages.saturating_add(1);
            let relative_offset =
                usize::try_from(physical_offset - region.physical_start).unwrap_or(usize::MAX);
            if let Some(page) = relative_offset
                .checked_add(PAGE_SIZE as usize)
                .and_then(|end| region_bytes.get(relative_offset..end))
            {
                if let Some(hit) = inspect_page(page, physical_offset) {
                    if result.hits.len() >= max_results {
                        result.truncated = true;
                        result.status = "incomplete";
                        break;
                    }
                    result.hits.push(hit);
                }
            } else {
                result.status = "incomplete";
                result.diagnostics.push(format!(
                    "physical page 0x{physical_offset:x} is not fully mapped"
                ));
            }
            physical_offset = physical_offset.saturating_add(PAGE_SIZE);
        }
        if result.truncated {
            break;
        }
    }
    result.hit_count = result.hits.len();
    result
}

fn inspect_page(page: &[u8], physical_offset: u64) -> Option<VmcsHit> {
    let revision_id = read_u32(&page, 0)?;
    let layout = VMCS_LAYOUTS
        .iter()
        .find(|layout| layout.revision_id == revision_id)?;
    if read_u32(&page, 4)? != 0
        || read_u64(&page, layout.vmcs_link_ptr_offset)? != INVALID_LINK_POINTER
    {
        return None;
    }
    let host_cr4 = read_u64(&page, layout.host_cr4_offset)?;
    let guest_cr4 = read_u64(&page, layout.guest_cr4_offset)?;
    let guest_cr3 = read_u64(&page, layout.guest_cr3_offset)?;
    let host_cr3 = read_u64(&page, layout.host_cr3_offset)?;
    if host_cr4 & (1 << 13) == 0
        || guest_cr3 == 0
        || host_cr3 == 0
        || guest_cr4 & RESERVED_GUEST_CR4_MASK != 0
    {
        return None;
    }
    Some(VmcsHit {
        architecture: layout.architecture,
        revision_id,
        physical_offset,
        ept: read_u64(&page, layout.ept_offset)?,
        guest_cr3,
    })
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
