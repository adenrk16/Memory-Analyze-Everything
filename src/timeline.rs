use anyhow::Result;
use serde::Serialize;

use crate::image::MemoryImage;
use crate::windows_mftscan::scan_windows_mft;

const MAX_EVENTS: usize = 100_000;

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum TimelineEventType {
    Created,
    Modified,
    Accessed,
    Changed,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct TimelineEvent {
    pub timestamp_filetime: u64,
    pub timestamp_unix_microseconds: i64,
    pub timestamp_utc: String,
    pub event_type: TimelineEventType,
    pub source: &'static str,
    pub description: String,
    pub record_number: u32,
    pub record_file_offset: u64,
    pub attribute_file_offset: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct TimelineResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub source_count: usize,
    pub source_records: usize,
    pub event_count: usize,
    pub events: Vec<TimelineEvent>,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Build a time-ordered Windows timeline from recovered resident NTFS MFT
/// timestamp attributes.
pub fn scan_windows_timeline(image: &MemoryImage, max_events: usize) -> Result<TimelineResult> {
    let max_events = max_events.clamp(1, MAX_EVENTS);
    let mft = scan_windows_mft(image, max_events)?;
    let mut events = Vec::new();
    let mut truncated = false;

    for row in &mft.rows {
        let description = format!(
            "MFT record {} {}/{}{}",
            row.record_number,
            row.record_type,
            row.attribute_type,
            row.filename
                .as_deref()
                .map(|name| format!(" name={name:?}"))
                .unwrap_or_default()
        );
        for (event_type, value) in [
            (TimelineEventType::Created, row.created_filetime),
            (TimelineEventType::Modified, row.modified_filetime),
            (TimelineEventType::Changed, row.updated_filetime),
            (TimelineEventType::Accessed, row.accessed_filetime),
        ] {
            let Some(timestamp_filetime) = value.filter(|value| *value != 0) else {
                continue;
            };
            if events.len() == max_events {
                truncated = true;
                break;
            }
            let Some(timestamp_unix_microseconds) =
                filetime_to_unix_microseconds(timestamp_filetime)
            else {
                continue;
            };
            events.push(TimelineEvent {
                timestamp_filetime,
                timestamp_unix_microseconds,
                timestamp_utc: crate::windows_threads::format_filetime(timestamp_filetime),
                event_type,
                source: "windows.mftscan",
                description: description.clone(),
                record_number: row.record_number,
                record_file_offset: row.record_file_offset,
                attribute_file_offset: row.attribute_file_offset,
            });
        }
        if truncated {
            break;
        }
    }
    events.sort_unstable_by_key(|event| {
        (
            event.timestamp_filetime,
            event.event_type,
            event.record_file_offset,
            event.attribute_file_offset,
        )
    });
    let event_count = events.len();
    let truncated = truncated || mft.truncated;
    let status = if truncated || mft.status == "incomplete" {
        "incomplete"
    } else if events.is_empty() {
        "not_found_after_completed_checks"
    } else {
        "found"
    };
    Ok(TimelineResult {
        extractor: "timeliner",
        status,
        source_count: 1,
        source_records: mft.valid_records,
        event_count,
        events,
        result_limit: max_events,
        truncated,
        completed_checks: vec![
            "bounded MFT carving completed".into(),
            "resident NTFS STANDARD_INFORMATION and FILE_NAME timestamps were converted to ordered timeline events".into(),
        ],
        limitations: vec![
            "This initial timeline source covers carved resident NTFS MFT metadata only; process, registry, module, network, Linux, and macOS timeline sources are not yet included.",
            "Carved MFT records may be stale, duplicated, or smeared and do not establish that a file was accessed successfully.",
            "FILETIME display follows Volatility's whole-second UTC rendering; the raw FILETIME and Unix microseconds retain the stored subsecond value.",
        ],
    })
}

fn filetime_to_unix_microseconds(filetime: u64) -> Option<i64> {
    const WINDOWS_TO_UNIX_EPOCH_SECONDS: i128 = 11_644_473_600;
    const TICKS_PER_SECOND: i128 = 10_000_000;
    const MAX_VALID_FILETIME: u64 = 2_650_467_743_999_999_990;
    if filetime > MAX_VALID_FILETIME {
        return None;
    }
    let ticks = i128::from(filetime);
    let microseconds = (ticks - WINDOWS_TO_UNIX_EPOCH_SECONDS * TICKS_PER_SECOND).div_euclid(10);
    i64::try_from(microseconds).ok()
}
