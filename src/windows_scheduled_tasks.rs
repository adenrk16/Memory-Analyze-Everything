use anyhow::Result;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};

use crate::image::MemoryImage;
use crate::windows_processes::scan_windows_processes;
use crate::windows_registry::{
    WindowsRegistryKey, WindowsRegistryValue, extract_windows_registry_from_hives,
};
use crate::windows_registry_hives::extract_windows_registry_hives;

const MAX_TASKS: usize = 100_000;
const TREE_KEY: &str = "Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tree";
const TASKS_KEY: &str = "Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tasks";

#[derive(Clone, Debug, Serialize)]
pub struct WindowsScheduledTask {
    pub task_path: String,
    pub guid: Option<String>,
    pub tree_key_path: Option<String>,
    pub tree_key_file_offset: Option<u64>,
    pub tree_last_write_filetime: Option<u64>,
    pub task_key_path: String,
    pub task_key_file_offset: u64,
    pub task_last_write_filetime: u64,
    pub task_values: Vec<WindowsRegistryValue>,
    pub tree_values: Vec<WindowsRegistryValue>,
    pub principal_id: Option<String>,
    pub display_name: Option<String>,
    pub actions: Vec<ScheduledTaskAction>,
    pub triggers: Vec<ScheduledTaskTrigger>,
    pub creation_time_filetime: Option<u64>,
    pub creation_time: Option<String>,
    pub last_run_time_filetime: Option<u64>,
    pub last_run_time: Option<String>,
    pub last_successful_run_time_filetime: Option<u64>,
    pub last_successful_run_time: Option<String>,
    pub decode_diagnostics: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ScheduledTaskAction {
    pub action_type: String,
    pub action: Option<String>,
    pub arguments: Option<String>,
    pub working_directory: Option<String>,
    pub context: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ScheduledTaskTrigger {
    pub trigger_type: String,
    pub enabled: Option<bool>,
    pub start_time_filetime: Option<u64>,
    pub start_time: Option<String>,
    pub end_time_filetime: Option<u64>,
    pub end_time: Option<String>,
    pub repetition_interval_seconds: Option<u32>,
    pub description: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsScheduledTasksResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub selected_layout: Option<&'static str>,
    pub page_frame_source: &'static str,
    pub software_hives_found: usize,
    pub tree_registry_status: &'static str,
    pub tasks_registry_status: &'static str,
    pub tasks: Vec<WindowsScheduledTask>,
    pub result_limit: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

pub fn scan_windows_scheduled_tasks(
    image: &MemoryImage,
    max_results: usize,
) -> Result<WindowsScheduledTasksResult> {
    let processes = scan_windows_processes(image, 100_000)?;
    let hives = extract_windows_registry_hives(image, &processes, 100_000)?;
    extract_windows_scheduled_tasks(image, &processes, &hives, max_results)
}

pub fn extract_windows_scheduled_tasks(
    image: &MemoryImage,
    processes: &crate::windows_processes::WindowsProcessResult,
    hives: &crate::windows_registry_hives::WindowsRegistryHiveResult,
    max_results: usize,
) -> Result<WindowsScheduledTasksResult> {
    let max_results = max_results.clamp(1, MAX_TASKS);
    let mut selected_hives = hives.clone();
    if hives.active_list_status == "complete" {
        selected_hives
            .hives
            .retain(|hive| hive.active_list_member == Some(true));
    }
    let software_hives_found = selected_hives
        .hives
        .iter()
        .filter(|hive| {
            hive.name
                .as_deref()
                .is_some_and(|name| name.to_ascii_lowercase().contains("software"))
        })
        .count();
    let tree = extract_windows_registry_from_hives(
        image,
        processes,
        &selected_hives,
        Some("software"),
        Some(TREE_KEY),
        MAX_TASKS,
        32,
    )?;
    let task_keys = extract_windows_registry_from_hives(
        image,
        processes,
        &selected_hives,
        Some("software"),
        Some(TASKS_KEY),
        MAX_TASKS,
        2,
    )?;

    let mut tree_map = HashMap::<String, &WindowsRegistryKey>::new();
    for key in &tree.keys {
        let values = value_map(&key.values);
        let Some(guid) = values
            .get("id")
            .and_then(|value| value.data_display.as_deref())
            .map(|value| normalize_guid(value))
            .filter(|value| !value.is_empty())
        else {
            continue;
        };
        tree_map.insert(guid, key);
    }
    let mut rows = BTreeMap::<(u64, String), WindowsScheduledTask>::new();
    let mut truncated = tree.truncated || task_keys.truncated;
    for key in &task_keys.keys {
        if rows.len() >= max_results {
            truncated = true;
            break;
        }
        let Some(guid) = key.path.rsplit('\\').next().map(normalize_guid) else {
            continue;
        };
        if guid.is_empty() || !guid.contains('-') {
            continue;
        }
        let matched_tree = tree_map.get(&guid).copied();
        let task_path = matched_tree
            .and_then(|tree_key| {
                tree_key
                    .path
                    .split_once("\\TaskCache\\Tree\\")
                    .map(|(_, path)| format!("\\{path}"))
            })
            .unwrap_or_else(|| guid.clone());
        let mut task = WindowsScheduledTask {
            task_path,
            guid: Some(guid.clone()),
            tree_key_path: matched_tree.map(|tree_key| tree_key.path.clone()),
            tree_key_file_offset: matched_tree.map(|tree_key| tree_key.hive_file_offset),
            tree_last_write_filetime: matched_tree.map(|tree_key| tree_key.last_write_filetime),
            task_key_path: key.path.clone(),
            task_key_file_offset: key.hive_file_offset,
            task_last_write_filetime: key.last_write_filetime,
            task_values: key.values.clone(),
            tree_values: matched_tree.map_or_else(Vec::new, |tree_key| tree_key.values.clone()),
            principal_id: None,
            display_name: None,
            actions: Vec::new(),
            triggers: Vec::new(),
            creation_time_filetime: None,
            creation_time: None,
            last_run_time_filetime: None,
            last_run_time: None,
            last_successful_run_time_filetime: None,
            last_successful_run_time: None,
            decode_diagnostics: Vec::new(),
        };
        decode_task_values(&mut task);
        rows.insert((key.hive_file_offset, guid), task);
    }
    let mut diagnostics = Vec::new();
    if software_hives_found == 0 {
        diagnostics.push(
            "no recovered hive name contains 'software'; TaskCache could not be confirmed".into(),
        );
    }
    if hives.active_list_status != "complete" {
        diagnostics.push(format!(
            "active HiveList status is {}; stale or unlinked SOFTWARE hive candidates may be included",
            hives.active_list_status
        ));
    }
    if hives.active_list_status == "complete" && selected_hives.hives.len() < hives.hives.len() {
        diagnostics.push(format!(
            "excluded {} registry hive candidates outside the completely validated active HiveList",
            hives.hives.len() - selected_hives.hives.len()
        ));
    }
    if tree.status == "not_found" {
        diagnostics.push("TaskCache\\Tree was not recovered from a named SOFTWARE hive".into());
    }
    if task_keys.status == "not_found" {
        diagnostics.push("TaskCache\\Tasks was not recovered from a named SOFTWARE hive".into());
    }
    diagnostics.extend(tree.hive_diagnostics.iter().cloned());
    diagnostics.extend(task_keys.hive_diagnostics.iter().cloned());
    let rows = rows.into_values().collect::<Vec<_>>();
    let decode_incomplete = rows.iter().any(|task| !task.decode_diagnostics.is_empty());
    if decode_incomplete {
        diagnostics.push(format!(
            "{} task record(s) have one or more binary decoding diagnostics",
            rows.iter()
                .filter(|task| !task.decode_diagnostics.is_empty())
                .count()
        ));
    }
    let status = if tree.status == "blocked" || task_keys.status == "blocked" {
        "blocked"
    } else if software_hives_found == 0
        || tree.status == "incomplete"
        || task_keys.status == "incomplete"
        || tree.status == "not_found"
        || truncated
        || decode_incomplete
    {
        "incomplete"
    } else if rows.is_empty() {
        "not_found"
    } else {
        "found"
    };
    Ok(WindowsScheduledTasksResult {
        extractor: "windows-scheduled-tasks",
        status,
        selected_layout: tree.selected_layout.or(task_keys.selected_layout),
        page_frame_source: image.page_frame_source(),
        software_hives_found,
        tree_registry_status: tree.status,
        tasks_registry_status: task_keys.status,
        tasks: rows,
        result_limit: max_results,
        truncated,
        diagnostics,
        completed_checks: vec![
            "bounded traversal of SOFTWARE TaskCache\\Tree and TaskCache\\Tasks registry subtrees".into(),
            "linked task tree entries to TaskCache records by the recovered Id GUID when available".into(),
            "preserved raw and decoded registry values with hive file offsets and key last-write times".into(),
            "decoded supported Actions, Triggers, and DynamicInfo fields only when their binary records validated".into(),
        ],
        limitations: vec![
            "Some unusual action payloads and specialized trigger variants may remain undecoded; raw values and task-level diagnostics are retained.",
            "TaskCache task values are not cross-checked against recovered task XML files or runtime scheduler state.",
            "Only SOFTWARE hives with a recovered matching name are queried; hive image comparison with Volatility is pending.",
        ],
    })
}

fn value_map(values: &[WindowsRegistryValue]) -> HashMap<String, &WindowsRegistryValue> {
    values
        .iter()
        .map(|value| (value.name.to_ascii_lowercase(), value))
        .collect()
}

fn decode_task_values(task: &mut WindowsScheduledTask) {
    let values = value_map(&task.task_values);
    if let Some(value) = values.get("actions") {
        match value.data_hex.as_deref().and_then(decode_hex) {
            Some(bytes) => match decode_actions(&bytes) {
                Ok((context, actions)) => {
                    task.actions = actions;
                    for action in &mut task.actions {
                        action.context = context.clone();
                    }
                }
                Err(error) => task.decode_diagnostics.push(format!("Actions: {error}")),
            },
            None => task
                .decode_diagnostics
                .push("Actions value is unavailable or not valid hex".into()),
        }
    }
    if let Some(value) = values.get("triggers") {
        match value.data_hex.as_deref().and_then(decode_hex) {
            Some(bytes) => match decode_triggers(&bytes) {
                Ok(decoded) => {
                    task.principal_id = decoded.principal_id;
                    task.display_name = decoded.display_name;
                    task.triggers = decoded.triggers;
                    task.decode_diagnostics.extend(decoded.diagnostics);
                }
                Err(error) => task.decode_diagnostics.push(format!("Triggers: {error}")),
            },
            None => task
                .decode_diagnostics
                .push("Triggers value is unavailable or not valid hex".into()),
        }
    }
    if let Some(value) = values.get("dynamicinfo") {
        match value.data_hex.as_deref().and_then(decode_hex) {
            Some(bytes) => match decode_dynamic_info(&bytes) {
                Some(info) => {
                    task.creation_time_filetime = info.creation;
                    task.creation_time = info.creation.and_then(format_filetime);
                    task.last_run_time_filetime = info.last_run;
                    task.last_run_time = info.last_run.and_then(format_filetime);
                    task.last_successful_run_time_filetime = info.last_success;
                    task.last_successful_run_time = info.last_success.and_then(format_filetime);
                }
                None => task
                    .decode_diagnostics
                    .push("DynamicInfo signature or required fields did not validate".into()),
            },
            None => task
                .decode_diagnostics
                .push("DynamicInfo value is unavailable or not valid hex".into()),
        }
    }
}

fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    if hex.len() % 2 != 0 {
        return None;
    }
    hex.as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let hi = (pair[0] as char).to_digit(16)? as u8;
            let lo = (pair[1] as char).to_digit(16)? as u8;
            Some((hi << 4) | lo)
        })
        .collect()
}

#[derive(Default)]
struct TriggerDecode {
    principal_id: Option<String>,
    display_name: Option<String>,
    triggers: Vec<ScheduledTaskTrigger>,
    diagnostics: Vec<String>,
}

fn decode_actions(bytes: &[u8]) -> Result<(Option<String>, Vec<ScheduledTaskAction>), String> {
    if bytes.len() > 64 * 1024 {
        return Err("payload exceeds the 64 KiB parser bound".into());
    }
    let mut reader = BinaryReader::new(bytes);
    let version = reader.read_u16().ok_or("missing version")?;
    let context = if matches!(version, 2 | 3) {
        reader.read_bstring().ok_or("truncated action context")?
    } else {
        None
    };
    let mut actions = Vec::new();
    for _ in 0..1024 {
        let Some(kind) = reader.read_u16() else { break };
        if kind == 0 {
            break;
        }
        let _identifier = reader.read_bstring().ok_or("truncated action identifier")?;
        match kind {
            0x6666 => {
                let action = reader.read_bstring().ok_or("truncated executable path")?;
                let arguments = reader
                    .read_bstring()
                    .ok_or("truncated executable arguments")?;
                let working_directory =
                    reader.read_bstring().ok_or("truncated working directory")?;
                if version == 3 && reader.read_u16().is_none() {
                    return Err("truncated version 3 executable flags".into());
                }
                actions.push(ScheduledTaskAction {
                    action_type: "Exe".into(),
                    action,
                    arguments,
                    working_directory,
                    context: context.clone(),
                });
            }
            0x7777 => {
                let clsid = reader.read_bytes(16).ok_or("truncated COM handler CLSID")?;
                let action =
                    uuid::Uuid::from_bytes_le(clsid.try_into().map_err(|_| "invalid CLSID")?)
                        .to_string();
                let arguments = reader
                    .read_bstring()
                    .ok_or("truncated COM handler arguments")?;
                actions.push(ScheduledTaskAction {
                    action_type: "ComHandler".into(),
                    action: Some(action),
                    arguments,
                    working_directory: None,
                    context: context.clone(),
                });
            }
            0x8888 => {
                let labels = [
                    "From", "To", "Cc", "Bcc", "ReplyTo", "Server", "Subject", "Body",
                ];
                let mut fields = Vec::new();
                for label in labels {
                    if let Some(value) = reader.read_bstring().ok_or("truncated email action")? {
                        fields.push(format!("{label}: {value}"));
                    }
                }
                let attachment_count = reader.read_u32().ok_or("missing attachment count")?;
                if attachment_count > 1024 {
                    return Err("email attachment count exceeds bound".into());
                }
                let mut attachments = Vec::new();
                for _ in 0..attachment_count {
                    if let Some(path) = reader.read_bstring().ok_or("truncated attachment path")? {
                        attachments.push(path);
                    }
                }
                if !attachments.is_empty() {
                    fields.push(format!("Attachments: {}", attachments.join(", ")));
                }
                let header_count = reader.read_u32().ok_or("missing email header count")?;
                if header_count > 1024 {
                    return Err("email header count exceeds bound".into());
                }
                for _ in 0..header_count {
                    let name = reader.read_bstring().ok_or("truncated email header name")?;
                    let value = reader
                        .read_bstring()
                        .ok_or("truncated email header value")?;
                    if let (Some(name), Some(value)) = (name, value) {
                        fields.push(format!("Header {name}: {value}"));
                    }
                }
                actions.push(ScheduledTaskAction {
                    action_type: "Email".into(),
                    action: Some(fields.join(", ")),
                    arguments: None,
                    working_directory: None,
                    context: context.clone(),
                });
            }
            0x9999 => {
                let caption = reader
                    .read_bstring()
                    .ok_or("truncated message-box caption")?;
                let content = reader
                    .read_bstring()
                    .ok_or("truncated message-box content")?;
                actions.push(ScheduledTaskAction {
                    action_type: "MessageBox".into(),
                    action: Some(format!(
                        "{}: {}",
                        caption.as_deref().unwrap_or("<Unknown>"),
                        content.as_deref().unwrap_or("<Unknown>")
                    )),
                    arguments: None,
                    working_directory: None,
                    context: context.clone(),
                });
            }
            other => {
                return Err(format!(
                    "unsupported action type 0x{other:04x}; remaining bytes preserved in registry values"
                ));
            }
        }
    }
    if actions.len() == 1024 {
        return Err("action count reached the 1,024-record bound".into());
    }
    Ok((context, actions))
}

fn decode_triggers(bytes: &[u8]) -> Result<TriggerDecode, String> {
    if bytes.len() > 64 * 1024 {
        return Err("payload exceeds the 64 KiB parser bound".into());
    }
    let mut reader = BinaryReader::new(bytes);
    let version = reader.read_aligned_u8().ok_or("missing version")?;
    reader.read_task_time().ok_or("truncated set start time")?;
    reader.read_task_time().ok_or("truncated set end time")?;
    reader
        .read_aligned_u32()
        .ok_or("truncated job bucket flags")?;
    reader
        .read_aligned_u32()
        .ok_or("truncated job bucket checksum")?;
    let mut result = TriggerDecode::default();
    if version >= 0x16 {
        result.principal_id = reader
            .read_bstring_aligned()
            .ok_or("truncated principal ID")?;
    }
    if version >= 0x17 {
        result.display_name = reader
            .read_bstring_aligned()
            .ok_or("truncated display name")?;
    }
    reader
        .skip_user_info()
        .ok_or("truncated task user information")?;
    let optional_settings = reader
        .read_aligned_u32()
        .ok_or("missing optional settings length")? as usize;
    if optional_settings > 0x1000 || !reader.skip(optional_settings) {
        return Err("invalid or truncated optional settings".into());
    }

    for _ in 0..1024 {
        let Some(magic) = reader.read_aligned_u32() else {
            break;
        };
        if magic == 0 {
            break;
        }
        let kind = match magic {
            0x6666 => "WindowsNotificationFacility",
            0x7777 => "Session",
            0x8888 => "Registration",
            0xaaaa => "Logon",
            0xcccc => "Event",
            0xdddd => "Time",
            0xeeee => "Idle",
            0xffff => "Boot",
            other => {
                result
                    .diagnostics
                    .push(format!("stopped at unsupported trigger type 0x{other:04x}"));
                break;
            }
        };
        let trigger = if magic == 0xdddd {
            decode_time_trigger(&mut reader, version).ok_or("truncated time trigger")?
        } else {
            decode_generic_trigger(&mut reader, version, kind).ok_or("truncated generic trigger")?
        };
        result.triggers.push(trigger);
        match magic {
            0xaaaa => {
                reader
                    .skip_user_info()
                    .ok_or("truncated logon trigger user info")?;
            }
            0x7777 => {
                reader.read_u32().ok_or("truncated session state")?;
                if !reader.skip(4) || reader.skip_user_info().is_none() {
                    return Err("truncated session trigger data".into());
                }
            }
            0xcccc => {
                let subscription = reader
                    .read_expanded_string_aligned()
                    .ok_or("truncated event subscription")?;
                if !reader.skip(8) {
                    return Err("truncated event trigger fields".into());
                }
                let _ = reader
                    .read_expanded_string_aligned()
                    .ok_or("truncated event trigger metadata")?;
                let count = reader
                    .read_aligned_u32()
                    .ok_or("truncated event query count")?;
                if count > 1024 {
                    return Err("event query count exceeds bound".into());
                }
                for _ in 0..count {
                    reader
                        .read_expanded_string_aligned()
                        .ok_or("truncated event query path")?;
                    reader
                        .read_expanded_string_aligned()
                        .ok_or("truncated event query value")?;
                }
                result.triggers.last_mut().unwrap().description =
                    Some(format!("Event subscription: {subscription}"));
            }
            0x6666 => {
                if !reader.skip(8) {
                    return Err("truncated WNF state name".into());
                }
                let length = reader
                    .read_aligned_u32()
                    .ok_or("truncated WNF data length")? as usize;
                if length > 64 * 1024 || !reader.skip(length) {
                    return Err("invalid or truncated WNF data".into());
                }
            }
            _ => {}
        }
    }
    if result.triggers.len() == 1024 {
        result
            .diagnostics
            .push("trigger count reached the 1,024-record bound".into());
    }
    Ok(result)
}

fn decode_generic_trigger(
    reader: &mut BinaryReader<'_>,
    version: u8,
    kind: &str,
) -> Option<ScheduledTaskTrigger> {
    let (start, end) = (reader.read_task_time()?, reader.read_task_time()?);
    reader.read_u32()?; // delay
    reader.read_u32()?; // timeout
    let repetition = reader.read_u32()?;
    reader.read_u32()?;
    reader.read_u32()?;
    reader.read_u8()?; // stop at duration end
    reader.skip(3).then_some(())?;
    let enabled = reader.read_aligned_u8().map(|value| value != 0);
    reader.skip(8).then_some(())?;
    if version >= 0x16 {
        let initial = reader.position();
        reader.read_bstring()?;
        let consumed = reader.position().checked_sub(initial)?;
        reader.skip((8 - consumed % 8) % 8).then_some(())?;
    }
    Some(ScheduledTaskTrigger {
        trigger_type: kind.into(),
        enabled,
        start_time_filetime: start,
        start_time: start.and_then(format_filetime),
        end_time_filetime: end,
        end_time: end.and_then(format_filetime),
        repetition_interval_seconds: Some(repetition),
        description: Some(format!("{kind} trigger")),
    })
}

fn decode_time_trigger(reader: &mut BinaryReader<'_>, version: u8) -> Option<ScheduledTaskTrigger> {
    let (start, end) = (reader.read_task_time()?, reader.read_task_time()?);
    reader.read_task_time()?;
    let repetition = reader.read_u32()?;
    reader.read_u32()?;
    reader.read_u32()?;
    let mode = reader.read_u32()?;
    reader.read_u16()?;
    reader.read_u16()?;
    reader.read_u16()?;
    reader.skip(2).then_some(())?;
    reader.read_u8()?;
    let enabled = reader.read_u8().map(|value| value != 0);
    reader.skip(6).then_some(())?;
    reader.read_u32()?;
    reader.skip(4).then_some(())?;
    if version >= 0x16 {
        let initial = reader.position();
        reader.read_bstring()?;
        let consumed = reader.position().checked_sub(initial)?;
        reader.skip((8 - consumed % 8) % 8).then_some(())?;
    }
    Some(ScheduledTaskTrigger {
        trigger_type: "Time".into(),
        enabled,
        start_time_filetime: start,
        start_time: start.and_then(format_filetime),
        end_time_filetime: end,
        end_time: end.and_then(format_filetime),
        repetition_interval_seconds: Some(repetition),
        description: Some(format!("Time schedule mode {mode}")),
    })
}

struct DynamicInfo {
    creation: Option<u64>,
    last_run: Option<u64>,
    last_success: Option<u64>,
}

fn decode_dynamic_info(bytes: &[u8]) -> Option<DynamicInfo> {
    if bytes.len() > 64 * 1024 {
        return None;
    }
    let mut reader = BinaryReader::new(bytes);
    if reader.read_u32()? != 3 {
        return None;
    }
    let creation_raw = reader.read_u64()?;
    let creation = (creation_raw != 0 && creation_raw != u64::MAX).then_some(creation_raw);
    let last_run_raw = reader.read_u64()?;
    let last_run = (last_run_raw != 0 && last_run_raw != u64::MAX).then_some(last_run_raw);
    reader.read_u32()?; // deprecated task state
    reader.read_u32()?; // last error
    let last_success_raw = reader.read_u64()?;
    let last_success =
        (last_success_raw != 0 && last_success_raw != u64::MAX).then_some(last_success_raw);
    Some(DynamicInfo {
        creation,
        last_run,
        last_success,
    })
}

fn format_filetime(value: u64) -> Option<String> {
    let formatted = crate::windows_threads::format_filetime(value);
    (!formatted.is_empty()).then_some(formatted)
}

struct BinaryReader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> BinaryReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }
    fn position(&self) -> usize {
        self.offset
    }
    fn read_bytes(&mut self, length: usize) -> Option<&'a [u8]> {
        let end = self.offset.checked_add(length)?;
        let bytes = self.bytes.get(self.offset..end)?;
        self.offset = end;
        Some(bytes)
    }
    fn skip(&mut self, length: usize) -> bool {
        self.read_bytes(length).is_some()
    }
    fn align(&mut self, alignment: usize) -> bool {
        let amount = (alignment - (self.offset % alignment)) % alignment;
        self.skip(amount)
    }
    fn read_u8(&mut self) -> Option<u8> {
        Some(*self.read_bytes(1)?.first()?)
    }
    fn read_u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.read_bytes(2)?.try_into().ok()?))
    }
    fn read_u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.read_bytes(4)?.try_into().ok()?))
    }
    fn read_u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.read_bytes(8)?.try_into().ok()?))
    }
    fn read_aligned_u8(&mut self) -> Option<u8> {
        let value = self.read_u8()?;
        self.skip(7).then_some(value)
    }
    fn read_aligned_u32(&mut self) -> Option<u32> {
        let value = self.read_u32()?;
        self.skip(4).then_some(value)
    }
    fn read_task_time(&mut self) -> Option<Option<u64>> {
        self.read_aligned_u8()?;
        let value = self.read_u64()?;
        Some((value != 0 && value != u64::MAX).then_some(value))
    }
    fn read_bstring(&mut self) -> Option<Option<String>> {
        let length = self.read_u32()? as usize;
        if length > 64 * 1024 || length % 2 != 0 {
            return None;
        }
        let bytes = self.read_bytes(length)?;
        let value = String::from_utf16_lossy(
            &bytes
                .chunks_exact(2)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .collect::<Vec<_>>(),
        )
        .trim_end_matches('\0')
        .to_string();
        Some((!value.is_empty()).then_some(value))
    }
    fn read_bstring_aligned(&mut self) -> Option<Option<String>> {
        let length = self.read_aligned_u32()? as usize;
        if length > 64 * 1024 || length % 2 != 0 {
            return None;
        }
        let bytes = self.read_bytes(length)?;
        let value = String::from_utf16_lossy(
            &bytes
                .chunks_exact(2)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .collect::<Vec<_>>(),
        )
        .trim_end_matches('\0')
        .to_string();
        self.align(8)
            .then_some((!value.is_empty()).then_some(value))
    }
    fn read_expanded_string_aligned(&mut self) -> Option<String> {
        let characters = self.read_aligned_u32()? as usize;
        let bytes_len = characters.checked_mul(2)?.checked_add(2)?;
        if bytes_len > 64 * 1024 {
            return None;
        }
        let bytes = self.read_bytes(bytes_len)?;
        let value = String::from_utf16_lossy(
            &bytes
                .chunks_exact(2)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .collect::<Vec<_>>(),
        )
        .trim_end_matches('\0')
        .to_string();
        self.align(8).then_some(value)
    }
    fn skip_user_info(&mut self) -> Option<()> {
        let skip_user = self.read_aligned_u8()? != 0;
        let skip_sid = if skip_user {
            true
        } else {
            self.read_aligned_u8()? != 0
        };
        if !skip_user && !skip_sid {
            self.read_aligned_u32()?;
            let length = self.read_aligned_u32()? as usize;
            if length > 1024 || !self.skip(length) || !self.align(8) {
                return None;
            }
        }
        if !skip_user {
            self.read_bstring_aligned()?;
        }
        Some(())
    }
}

fn normalize_guid(value: &str) -> String {
    value
        .trim_matches('\0')
        .trim()
        .trim_matches('{')
        .trim_matches('}')
        .to_ascii_lowercase()
}
