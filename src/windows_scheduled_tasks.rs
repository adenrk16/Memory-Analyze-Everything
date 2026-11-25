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
        let task = WindowsScheduledTask {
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
        };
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
    let status = if tree.status == "blocked" || task_keys.status == "blocked" {
        "blocked"
    } else if software_hives_found == 0
        || tree.status == "incomplete"
        || task_keys.status == "incomplete"
        || tree.status == "not_found"
        || truncated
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
        ],
        limitations: vec![
            "Scheduled-task binary Actions and Triggers payloads are preserved as registry values but are not decoded into Volatility's action/trigger schema.",
            "TaskCache registry data is not cross-checked against recovered task XML files or runtime scheduler state.",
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

fn normalize_guid(value: &str) -> String {
    value
        .trim_matches('\0')
        .trim()
        .trim_matches('{')
        .trim_matches('}')
        .to_ascii_lowercase()
}
