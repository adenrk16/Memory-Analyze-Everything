use anyhow::Result;
use serde::Serialize;
use std::collections::{HashMap, HashSet};

use crate::image::MemoryImage;
use crate::linux_processes::{scan_linux_processes, scan_linux_processes_with_threads};
use crate::macos_processes::scan_macos_processes;
use crate::windows_processes::scan_windows_processes;

const MAX_TREE_ROWS: usize = 100_000;
const PF_KTHREAD: u32 = 0x0020_0000;

#[derive(Clone, Debug, Serialize)]
pub struct ProcessTreeEntry {
    pub level: usize,
    pub pid: i64,
    pub tid: Option<i64>,
    pub parent_pid: Option<i64>,
    pub name: String,
    pub kernel_virtual_address: Option<u64>,
    pub file_offset: Option<u64>,
    pub active_list_member: Option<bool>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ProcessTreeResult {
    pub extractor: &'static str,
    pub operating_system: &'static str,
    pub status: &'static str,
    pub source_status: &'static str,
    pub source_layout: Option<String>,
    pub symbol_source: Option<String>,
    pub entries: Vec<ProcessTreeEntry>,
    pub entry_count: usize,
    pub candidate_count: usize,
    pub displayed_root_count: usize,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Clone)]
struct ProcessNode {
    tree_id: i64,
    parent_id: Option<i64>,
    pid: i64,
    tid: Option<i64>,
    parent_pid: Option<i64>,
    name: String,
    kernel_virtual_address: Option<u64>,
    file_offset: Option<u64>,
    active_list_member: Option<bool>,
}

/// Render recovered Linux task candidates as a parent/child hierarchy.
pub fn scan_linux_process_tree(
    image: &MemoryImage,
    max_results: usize,
) -> Result<ProcessTreeResult> {
    scan_linux_process_tree_with_options(image, max_results, &[], false, false)
}

/// Render Linux process and optional user-thread rows in a parent/child tree.
pub fn scan_linux_process_tree_with_options(
    image: &MemoryImage,
    max_results: usize,
    pid_filter: &[u32],
    include_threads: bool,
    decorate_comm: bool,
) -> Result<ProcessTreeResult> {
    let max_results = max_results.clamp(1, MAX_TREE_ROWS);
    let source = if include_threads {
        scan_linux_processes_with_threads(image, MAX_TREE_ROWS)?
    } else {
        scan_linux_processes(image, MAX_TREE_ROWS)?
    };
    let limitations = source
        .limitations
        .iter()
        .map(|item| (*item).to_string())
        .collect::<Vec<_>>();
    let mut nodes = source
        .tasks
        .iter()
        .filter(|task| {
            (task.pid == task.tgid && task.active_list_member == Some(true))
                || (include_threads
                    && task.pid != task.tgid
                    && task.thread_group_member == Some(true)
                    && task.flags.is_some_and(|flags| flags & PF_KTHREAD == 0))
        })
        .filter(|task| {
            pid_filter.is_empty()
                || pid_filter.contains(&task.pid)
                || include_threads && pid_filter.contains(&task.tgid)
        })
        .map(|task| {
            let kernel_thread = task.flags.is_some_and(|flags| flags & PF_KTHREAD != 0);
            let thread =
                task.pid != task.tgid && task.flags.is_some_and(|flags| flags & PF_KTHREAD == 0);
            let name = if decorate_comm && kernel_thread {
                format!("[{}]", task.comm)
            } else if decorate_comm && thread {
                format!("{{{}}}", task.comm)
            } else {
                task.comm.clone()
            };
            ProcessNode {
                tree_id: i64::from(task.pid),
                parent_id: if thread {
                    Some(i64::from(task.tgid))
                } else {
                    task.parent_pid.map(i64::from)
                },
                pid: i64::from(task.tgid),
                tid: Some(i64::from(task.pid)),
                parent_pid: if thread {
                    Some(i64::from(task.tgid))
                } else {
                    task.parent_pid.map(i64::from)
                },
                name,
                kernel_virtual_address: task.kernel_virtual_address,
                file_offset: Some(task.file_offset),
                active_list_member: task.active_list_member,
            }
        })
        .collect::<Vec<_>>();
    nodes.sort_by_key(|node| (node.pid, node.tid, node.file_offset));
    let source_truncated = source.truncated;
    let source_status = source.status;
    let mut result = build_tree(
        "linux_pstree",
        "Linux",
        source_status,
        source.kernel_release,
        source.profile_source,
        nodes,
        max_results,
        source_truncated,
        limitations,
    );
    if source.active_list_status != "complete" {
        result.limitations.push(format!(
            "Linux active-task cross-check status={}",
            source.active_list_status
        ));
        if result.status == "complete" {
            result.status = "incomplete";
        }
    }
    if include_threads && source.thread_list_status != "complete" {
        result.limitations.push(format!(
            "Linux user-thread list status={}: {}",
            source.thread_list_status,
            source
                .thread_list_diagnostic
                .as_deref()
                .unwrap_or("no diagnostic available")
        ));
        result.status = "incomplete";
    }
    if !pid_filter.is_empty() {
        result
            .completed_checks
            .push("applied the requested PID filter to recovered task candidates".into());
    }
    let flags_unavailable_count = source
        .tasks
        .iter()
        .filter(|task| task.flags.is_none())
        .count();
    if include_threads {
        result.completed_checks.push(if flags_unavailable_count == 0 {
            "included recovered user-thread task_struct entries and attached each to its TGID leader".into()
        } else {
            "included user-thread entries only where task_struct.flags was readable and PF_KTHREAD was clear".into()
        });
    }
    if (include_threads || decorate_comm) && flags_unavailable_count > 0 {
        result.limitations.push(format!(
            "task_struct.flags was unavailable for {flags_unavailable_count} recovered tasks; user-thread inclusion and user/kernel comm decoration are incomplete"
        ));
        result.status = "incomplete";
    }
    Ok(result)
}

/// Render recovered Windows EPROCESS candidates as a parent/child hierarchy.
pub fn scan_windows_process_tree(
    image: &MemoryImage,
    max_results: usize,
) -> Result<ProcessTreeResult> {
    let max_results = max_results.clamp(1, MAX_TREE_ROWS);
    let source = scan_windows_processes(image, max_results)?;
    let limitations = source
        .limitations
        .iter()
        .map(|item| (*item).to_string())
        .collect();
    let mut nodes = source
        .processes
        .iter()
        .map(|process| ProcessNode {
            tree_id: process.pid as i64,
            parent_id: Some(process.parent_pid as i64),
            pid: process.pid as i64,
            tid: None,
            parent_pid: Some(process.parent_pid as i64),
            name: process.image_name.clone(),
            kernel_virtual_address: process.kernel_virtual_address,
            file_offset: Some(process.file_offset),
            active_list_member: process.active_list_member,
        })
        .collect::<Vec<_>>();
    nodes.sort_by_key(|node| (node.pid, node.file_offset));
    Ok(build_tree(
        "windows_pstree",
        "Windows",
        source.status,
        source.selected_layout.map(str::to_string),
        source.symbol_source,
        nodes,
        max_results,
        source.truncated,
        limitations,
    ))
}

/// Render recovered macOS allproc records as a parent/child hierarchy.
pub fn scan_macos_process_tree(
    image: &MemoryImage,
    max_results: usize,
) -> Result<ProcessTreeResult> {
    let max_results = max_results.clamp(1, MAX_TREE_ROWS);
    let source = scan_macos_processes(image, max_results, None)?;
    let limitations = source.limitations.clone();
    let nodes = source
        .processes
        .iter()
        .map(|process| ProcessNode {
            tree_id: i64::from(process.pid),
            parent_id: Some(i64::from(process.parent_pid)),
            pid: i64::from(process.pid),
            tid: None,
            parent_pid: Some(i64::from(process.parent_pid)),
            name: process.name.clone(),
            kernel_virtual_address: Some(process.kernel_virtual_address),
            file_offset: None,
            active_list_member: Some(true),
        })
        .collect::<Vec<_>>();
    Ok(build_tree(
        "macos_pstree",
        "macOS",
        source.status,
        None,
        source.symbol_source,
        nodes,
        max_results,
        source.truncated,
        limitations,
    ))
}

fn build_tree(
    extractor: &'static str,
    operating_system: &'static str,
    source_status: &'static str,
    source_layout: Option<String>,
    symbol_source: Option<String>,
    nodes: Vec<ProcessNode>,
    max_results: usize,
    source_truncated: bool,
    mut limitations: Vec<String>,
) -> ProcessTreeResult {
    let candidate_count = nodes.len();
    let mut pid_indexes: HashMap<i64, Vec<usize>> = HashMap::new();
    for (index, node) in nodes.iter().enumerate() {
        pid_indexes.entry(node.tree_id).or_default().push(index);
    }
    for (pid, indexes) in &pid_indexes {
        if indexes.len() > 1 {
            limitations.push(format!(
                "Task ID {pid} occurs {} times; its parent/child relationships are ambiguous",
                indexes.len()
            ));
        }
    }
    let mut children: Vec<Vec<usize>> = vec![Vec::new(); nodes.len()];
    let mut roots = Vec::new();
    for (index, node) in nodes.iter().enumerate() {
        let Some(parent_pid) = node.parent_id else {
            roots.push(index);
            limitations.push(format!(
                "PID {} parent PID could not be recovered; shown as a root",
                node.pid
            ));
            continue;
        };
        if parent_pid == 0 || parent_pid == node.tree_id {
            roots.push(index);
            continue;
        }
        match pid_indexes.get(&parent_pid) {
            Some(parent_indexes) if parent_indexes.len() == 1 => {
                children[parent_indexes[0]].push(index);
            }
            Some(_) => roots.push(index),
            None => {
                roots.push(index);
                if !source_truncated {
                    limitations.push(format!(
                        "PID {} references parent PID {}, which was not recovered",
                        node.pid, parent_pid
                    ));
                }
            }
        }
    }
    for indexes in &mut children {
        indexes.sort_by_key(|index| (nodes[*index].pid, nodes[*index].file_offset));
    }
    roots.sort_by_key(|index| (nodes[*index].pid, nodes[*index].file_offset));
    let displayed_root_count = roots.len();
    let mut entries = Vec::new();
    let mut visited = HashSet::new();
    let mut stack = Vec::new();
    for root in roots.into_iter().rev() {
        stack.push((root, 0usize));
    }
    while let Some((index, level)) = stack.pop() {
        if !visited.insert(index) {
            continue;
        }
        if entries.len() == max_results {
            break;
        }
        let node = &nodes[index];
        entries.push(ProcessTreeEntry {
            level,
            pid: node.pid,
            tid: node.tid,
            parent_pid: node.parent_pid,
            name: node.name.clone(),
            kernel_virtual_address: node.kernel_virtual_address,
            file_offset: node.file_offset,
            active_list_member: node.active_list_member,
        });
        for child in children[index].iter().rev() {
            stack.push((*child, level.saturating_add(1)));
        }
    }
    let mut disconnected = 0usize;
    for index in 0..nodes.len() {
        if visited.contains(&index) {
            continue;
        }
        disconnected += 1;
        if entries.len() == max_results {
            break;
        }
        if disconnected == 1 {
            limitations.push(
                "one or more candidate relationships form a cycle or unresolved disconnected component; remaining entries are shown as roots".into(),
            );
        }
        let mut component_stack = vec![(index, 0usize)];
        while let Some((current, level)) = component_stack.pop() {
            if !visited.insert(current) {
                continue;
            }
            if entries.len() == max_results {
                break;
            }
            let node = &nodes[current];
            entries.push(ProcessTreeEntry {
                level,
                pid: node.pid,
                tid: node.tid,
                parent_pid: node.parent_pid,
                name: node.name.clone(),
                kernel_virtual_address: node.kernel_virtual_address,
                file_offset: node.file_offset,
                active_list_member: node.active_list_member,
            });
            for child in children[current].iter().rev() {
                component_stack.push((*child, level.saturating_add(1)));
            }
        }
    }
    let truncated = source_truncated || entries.len() < candidate_count;
    if truncated {
        limitations.push(format!(
            "process tree is bounded to {max_results} rows or its source scan was truncated"
        ));
    }
    let status = if source_status == "complete" && limitations.is_empty() && !truncated {
        "complete"
    } else {
        "incomplete"
    };
    ProcessTreeResult {
        extractor,
        operating_system,
        status,
        source_status,
        source_layout,
        symbol_source,
        entry_count: entries.len(),
        candidate_count,
        displayed_root_count,
        result_limit: max_results,
        truncated,
        entries,
        completed_checks: vec![
            "collected supported process or task candidates and parent IDs".into(),
            "built a cycle-bounded parent/child tree with ambiguous relationships retained as roots".into(),
        ],
        limitations,
    }
}
