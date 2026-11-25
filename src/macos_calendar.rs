use memchr::memmem;
use serde::Serialize;
use std::collections::HashSet;

use crate::image::MemoryImage;

const MARKER: &[u8] = b"local_";
const ACCEPTED: &[u8] = b"ACCEPTED";
const GUID_LENGTH: usize = 36;
const RECORD_SCAN_LENGTH: usize = 512;
const MAX_RESULTS: usize = 100_000;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct MacosCalendarEvent {
    /// Byte offset in the supplied memory image, not a virtual address.
    pub image_offset: u64,
    pub description: String,
    pub location: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct MacosCalendarResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub events: Vec<MacosCalendarEvent>,
    pub result_limit: usize,
    pub candidate_count: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Recover accepted local Calendar event records from captured image bytes.
/// The byte scan is bounded by the number of results and record length.
pub fn scan_macos_calendar(image: &MemoryImage, max_results: usize) -> MacosCalendarResult {
    let max_results = max_results.clamp(1, MAX_RESULTS);
    let data = image.bytes();
    let mut events = Vec::new();
    let mut seen = HashSet::new();
    let mut candidate_count = 0usize;
    let mut truncated = false;
    for offset in memmem::find_iter(data, MARKER) {
        candidate_count = candidate_count.saturating_add(1);
        let Some(end) = offset
            .checked_add(RECORD_SCAN_LENGTH)
            .map(|end| end.min(data.len()))
        else {
            continue;
        };
        let record = &data[offset..end];
        let record_end = record
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(record.len());
        let record = &record[..record_end];
        if !memmem::find(record, ACCEPTED).is_some() {
            continue;
        }
        let first_guid_start = MARKER.len();
        let Some(first_guid_end) = first_guid_start.checked_add(GUID_LENGTH) else {
            continue;
        };
        if first_guid_end > record.len() || !is_guid(&record[first_guid_start..first_guid_end]) {
            continue;
        }
        let rest = &record[first_guid_end..];
        let Some(second_relative) = find_guid(rest) else {
            continue;
        };
        let second_start = first_guid_end + second_relative;
        let description = if second_relative == 0 {
            String::new()
        } else {
            printable_text(&rest[..second_relative])
        };
        let location_start = second_start + GUID_LENGTH;
        let location_end = record[location_start..]
            .windows(ACCEPTED.len())
            .position(|window| window == ACCEPTED)
            .map(|relative| location_start + relative)
            .unwrap_or(record.len());
        let location = printable_text(&record[location_start..location_end]);
        if !seen.insert((description.clone(), location.clone())) {
            continue;
        }
        if events.len() >= max_results {
            truncated = true;
            break;
        }
        events.push(MacosCalendarEvent {
            image_offset: offset as u64,
            description,
            location,
        });
    }
    let status = if truncated {
        "incomplete"
    } else if events.is_empty() {
        "not_found"
    } else {
        "found"
    };
    MacosCalendarResult {
        extractor: "macos_calendar",
        status,
        events,
        result_limit: max_results,
        candidate_count,
        truncated,
        completed_checks: vec![
            format!("scanned captured image bytes for {candidate_count} local_ markers"),
            "validated event GUID fields and accepted status marker".into(),
            "deduplicated recovered description/location pairs".into(),
        ],
        limitations: vec![
            "Recovers accepted local Calendar records from bytes present in the supplied image; the reported offset is a file offset, not a kernel or process virtual address.",
            "Calendar process-private shared/global events are not scanned, and carved strings may be stale or incomplete. Other layouts and image comparison remain pending.",
        ],
    }
}

fn find_guid(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < GUID_LENGTH {
        return None;
    }
    (0..=bytes.len().saturating_sub(GUID_LENGTH))
        .find(|start| is_guid(&bytes[*start..*start + GUID_LENGTH]))
}

fn is_guid(bytes: &[u8]) -> bool {
    if bytes.len() != GUID_LENGTH {
        return false;
    }
    bytes.iter().enumerate().all(|(index, byte)| {
        if matches!(index, 8 | 13 | 18 | 23) {
            *byte == b'-'
        } else {
            byte.is_ascii_hexdigit() && !byte.is_ascii_lowercase()
        }
    })
}

fn printable_text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .chars()
        .filter(|character| !character.is_control())
        .collect::<String>()
        .trim()
        .to_owned()
}
