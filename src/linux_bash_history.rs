use anyhow::Result;
use serde::Serialize;
use std::collections::{HashMap, HashSet};

use crate::image::MemoryImage;
use crate::linux_banner::extract_linux_banners;
use crate::linux_process_memory::{
    ProcessMemoryLayout, infer_direct_map_base, parse_process_memory_layout, read_pointer,
    read_pointer_at_file, read_user_range,
};
use crate::linux_processes::{
    LinuxProcessResult, LinuxTask, scan_linux_processes, visit_linux_profiles_with,
};

const PAGE_SIZE: u64 = 4096;
const MAX_HEAP_BYTES: usize = 64 * 1024 * 1024;
const MAX_HISTORY_LINE_BYTES: usize = 4096;
const MAX_HISTORY_ENTRIES: usize = 20_000;
const MAX_BASH_HASH_ENTRIES: usize = 20_000;

#[derive(Clone, Debug, Serialize)]
pub struct LinuxBashHistoryEntry {
    pub pid: u32,
    pub process_name: String,
    pub timestamp_unix_seconds: u64,
    pub command: String,
    pub entry_virtual_address: u64,
    pub line_virtual_address: u64,
    pub timestamp_virtual_address: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxBashHashEntry {
    pub pid: u32,
    pub process_name: String,
    pub command: String,
    pub path: String,
    pub times_found: u32,
    pub flags: u32,
    pub table_virtual_address: u64,
    pub bucket_virtual_address: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxBashHistoryProcess {
    pub pid: u32,
    pub comm: String,
    pub active_list_member: Option<bool>,
    pub status: &'static str,
    pub heap_range: Option<[u64; 2]>,
    pub unreadable_pages: usize,
    pub entry_scan_truncated: bool,
    pub command_hash_entries: Vec<LinuxBashHashEntry>,
    pub command_hash_scan_truncated: bool,
    pub entries: Vec<LinuxBashHistoryEntry>,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxBashHistoryResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub active_list_status: &'static str,
    pub active_list_count: Option<usize>,
    pub pid_filter: Option<u32>,
    pub processes_scanned: usize,
    pub total_entry_count: usize,
    pub processes: Vec<LinuxBashHistoryProcess>,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxBashHashProcess {
    pub pid: u32,
    pub comm: String,
    pub active_list_member: Option<bool>,
    pub status: &'static str,
    pub heap_range: Option<[u64; 2]>,
    pub unreadable_pages: usize,
    pub entries: Vec<LinuxBashHashEntry>,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxBashHashResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub active_list_status: &'static str,
    pub active_list_count: Option<usize>,
    pub pid_filter: Option<u32>,
    pub processes_scanned: usize,
    pub total_entry_count: usize,
    pub processes: Vec<LinuxBashHashProcess>,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// Recover validated Bash history-list records from process heaps.
pub fn scan_linux_bash_history(
    image: &MemoryImage,
    pid_filter: Option<u32>,
    max_results: usize,
) -> Result<LinuxBashHistoryResult> {
    let tasks = scan_linux_processes(image, 100_000)?;
    scan_linux_bash_history_with_tasks(image, &tasks, pid_filter, max_results)
}

/// Recover Bash's command-to-executable hash table from validated process heaps.
pub fn scan_linux_bash_hash(
    image: &MemoryImage,
    pid_filter: Option<u32>,
    max_results: usize,
) -> Result<LinuxBashHashResult> {
    let max_results = max_results.clamp(1, 100_000);
    let history = scan_linux_bash_history(image, pid_filter, 100_000)?;
    let bash_process_count = history
        .processes
        .iter()
        .filter(|process| process.comm == "bash")
        .count();
    let total_entry_count = history
        .processes
        .iter()
        .filter(|process| process.comm == "bash")
        .map(|process| process.command_hash_entries.len())
        .sum();
    let truncated = total_entry_count > max_results
        || history
            .processes
            .iter()
            .filter(|process| process.comm == "bash")
            .any(|process| process.command_hash_scan_truncated);
    let mut remaining = max_results;
    let processes = history
        .processes
        .into_iter()
        .filter(|process| process.comm == "bash")
        .map(|mut process| {
            process.command_hash_entries.truncate(remaining);
            remaining = remaining.saturating_sub(process.command_hash_entries.len());
            LinuxBashHashProcess {
                pid: process.pid,
                comm: process.comm,
                active_list_member: process.active_list_member,
                status: if process.command_hash_scan_truncated {
                    "incomplete"
                } else {
                    process.status
                },
                heap_range: process.heap_range,
                unreadable_pages: process.unreadable_pages,
                entries: process.command_hash_entries,
                diagnostic: process.diagnostic,
            }
        })
        .collect::<Vec<_>>();
    let partial = processes
        .iter()
        .any(|process| process.status == "incomplete");
    let status = if truncated
        || partial
        || history.status == "incomplete"
        || history.active_list_status != "complete"
    {
        "incomplete"
    } else if total_entry_count > 0 {
        "found"
    } else {
        "not_found_after_completed_checks"
    };
    Ok(LinuxBashHashResult {
        extractor: "linux_bash_hash",
        status,
        kernel_release: history.kernel_release,
        profile_source: history.profile_source,
        active_list_status: history.active_list_status,
        active_list_count: history.active_list_count,
        pid_filter,
        processes_scanned: bash_process_count,
        total_entry_count,
        processes,
        result_limit: max_results,
        truncated,
        completed_checks: vec![
            "exact-profile Bash processes and user heaps were read through validated process page tables".into(),
            "hash tables require 64 buckets, a positive entry count, bounded chains, valid paths, and recognized flags".into(),
        ],
        limitations: vec![
            "Only process leaders named bash and command hash records resident in the start_brk..brk heap are checked.",
            "A Bash hash table records command lookup paths, not proof that a command ran or succeeded.",
            "Unreadable heap pages and heaps over 64 MiB remain incomplete.",
            "The current structure layout supports x86 and x86_64 pointer widths; other architectures are unsupported.",
        ],
    })
}

pub fn scan_linux_bash_history_with_tasks(
    image: &MemoryImage,
    tasks: &LinuxProcessResult,
    pid_filter: Option<u32>,
    max_results: usize,
) -> Result<LinuxBashHistoryResult> {
    let max_results = max_results.clamp(1, 100_000);
    let Some(release) = tasks.kernel_release.clone() else {
        return Ok(blocked(
            max_results,
            pid_filter,
            tasks,
            "Linux kernel release is unavailable",
        ));
    };
    let Some(profile_source) = tasks.profile_source.clone() else {
        return Ok(blocked(
            max_results,
            pid_filter,
            tasks,
            "Linux process scan did not resolve an exact compatible profile",
        ));
    };
    let banner = extract_linux_banners(image, 100)?;
    let Some(banner) = banner.banners.first() else {
        return Ok(blocked(
            max_results,
            pid_filter,
            tasks,
            "Linux kernel banner is unavailable",
        ));
    };
    let direct_map_base = infer_direct_map_base(&tasks.tasks);
    let mut result = None;
    visit_linux_profiles_with(
        &release,
        &banner.banner,
        parse_process_memory_layout,
        |profile, layout| {
            if profile.source != profile_source {
                return Ok(false);
            }
            let mut processes = Vec::new();
            for task in tasks
                .tasks
                .iter()
                .filter(|task| {
                    task.pid == task.tgid && matches!(task.comm.as_str(), "bash" | "sh" | "dash")
                })
                .filter(|task| pid_filter.is_none_or(|pid| pid == task.pid))
            {
                processes.push(scan_process_heap(image, task, &layout, direct_map_base));
            }
            let total_entry_count = processes.iter().map(|process| process.entries.len()).sum();
            let truncated = total_entry_count > max_results;
            let mut remaining = max_results;
            for process in &mut processes {
                let keep = process.entries.len().min(remaining);
                process.entries.truncate(keep);
                remaining -= keep;
            }
            let available = processes.iter().any(|process| !process.entries.is_empty());
            let partial = processes
                .iter()
                .any(|process| process.status == "incomplete" || process.entry_scan_truncated);
            let status = if truncated
                || partial
                || tasks.truncated
                || tasks.status != "found"
                || tasks.active_list_status != "complete"
            {
                "incomplete"
            } else if available {
                "found"
            } else {
                "not_found_after_completed_checks"
            };
            let mut completed_checks = vec![
                "exact-release Linux profile resolved task_struct, mm_struct, and process page-table fields".into(),
                "bash, sh, and dash process heap ranges were read through their user page tables".into(),
                "history entries require a heap pointer to a #timestamp string and a readable command string".into(),
            ];
            if tasks.status != "found" || tasks.truncated {
                completed_checks.push(format!(
                    "process inventory status={} truncated={}; Bash process coverage may be incomplete",
                    tasks.status, tasks.truncated
                ));
            }
            result = Some(LinuxBashHistoryResult {
                extractor: "linux_bash_history",
                status,
                kernel_release: Some(release.clone()),
                profile_source: Some(profile.source.clone()),
                active_list_status: tasks.active_list_status,
                active_list_count: tasks.active_list_count,
                pid_filter,
                processes_scanned: processes.len(),
                total_entry_count,
                processes,
                result_limit: max_results,
                truncated,
                completed_checks,
                limitations: vec![
                    "The scan targets process leaders named bash, sh, and dash and the mm_struct start_brk..brk heap range; history outside that heap is not checked.",
                    "A history record can be stale and does not establish that a command completed successfully.",
                    "Heap scans are capped at 64 MiB per process; unreadable pages and capped ranges remain incomplete.",
                    "History candidates are capped at 20,000 per process; reaching the cap marks that process incomplete.",
                    "The history-list layout is validated for the supported x86 and x86_64 pointer widths; other architectures are unsupported.",
                ],
            });
            Ok(true)
        },
    )?;
    Ok(result.unwrap_or_else(|| {
        blocked(
            max_results,
            pid_filter,
            tasks,
            "no compatible profile exposed the Bash history heap layout",
        )
    }))
}

fn scan_process_heap(
    image: &MemoryImage,
    task: &LinuxTask,
    layout: &ProcessMemoryLayout,
    direct_map_base: Option<u64>,
) -> LinuxBashHistoryProcess {
    let mut process = LinuxBashHistoryProcess {
        pid: task.pid,
        comm: task.comm.clone(),
        active_list_member: task.active_list_member,
        status: "incomplete",
        heap_range: None,
        unreadable_pages: 0,
        entry_scan_truncated: false,
        command_hash_entries: Vec::new(),
        command_hash_scan_truncated: false,
        entries: Vec::new(),
        diagnostic: None,
    };
    let Some((heap_start_offset, heap_end_offset)) = layout.heap_start.zip(layout.heap_end) else {
        process.diagnostic = Some("profile lacks mm_struct.start_brk or mm_struct.brk".into());
        return process;
    };
    let Some(direct_map_base) = direct_map_base else {
        process.diagnostic =
            Some("kernel direct-map base is unavailable for mm_struct translation".into());
        return process;
    };
    let Some(mm_pointer) = read_pointer_at_file(
        image,
        task.file_offset + layout.task_mm as u64,
        layout.pointer_width,
    ) else {
        process.diagnostic = Some("task_struct.mm is unreadable".into());
        return process;
    };
    if mm_pointer == 0 {
        process.status = "not_applicable";
        process.diagnostic = Some("Bash task has no user mm_struct".into());
        return process;
    }
    let Some(mm_physical) = mm_pointer.checked_sub(direct_map_base) else {
        process.diagnostic =
            Some("mm_struct pointer is outside the verified kernel direct map".into());
        return process;
    };
    let Ok(mm) = image.read_page_frame_range(mm_physical, layout.mm_size) else {
        process.diagnostic = Some("mm_struct bytes are unavailable".into());
        return process;
    };
    let Some(root_virtual) = read_pointer(&mm, layout.pgd, layout.pointer_width) else {
        process.diagnostic = Some("mm_struct.pgd is unreadable".into());
        return process;
    };
    let Some(root) = root_virtual.checked_sub(direct_map_base) else {
        process.diagnostic =
            Some("process page-table root is outside the verified direct map".into());
        return process;
    };
    let (Some(heap_start), Some(heap_end)) = (
        read_pointer(&mm, heap_start_offset, layout.pointer_width),
        read_pointer(&mm, heap_end_offset, layout.pointer_width),
    ) else {
        process.diagnostic = Some("mm_struct heap bounds are unreadable".into());
        return process;
    };
    if heap_end <= heap_start {
        process.status = "complete";
        process.heap_range = Some([heap_start, heap_end]);
        process.diagnostic = Some("mm_struct reports an empty or reversed heap range".into());
        return process;
    }
    let scan_start = heap_start & !(PAGE_SIZE - 1);
    let Some(scan_end) = heap_end
        .checked_add(PAGE_SIZE - 1)
        .map(|end| end & !(PAGE_SIZE - 1))
    else {
        process.diagnostic = Some("heap end overflows page alignment".into());
        return process;
    };
    let Some(heap_len) = scan_end
        .checked_sub(scan_start)
        .and_then(|size| usize::try_from(size).ok())
    else {
        process.diagnostic = Some("heap range size is invalid".into());
        return process;
    };
    process.heap_range = Some([scan_start, scan_end]);
    if heap_len > MAX_HEAP_BYTES {
        process.diagnostic = Some(format!(
            "heap range is {heap_len} bytes; scan limit is {MAX_HEAP_BYTES}"
        ));
        return process;
    }
    let mut heap = vec![0u8; heap_len];
    for page_index in 0..(heap_len / PAGE_SIZE as usize) {
        let address = scan_start + page_index as u64 * PAGE_SIZE;
        match read_user_range(
            image,
            root,
            layout.pointer_width,
            address,
            address + PAGE_SIZE,
            PAGE_SIZE as usize,
            task.kernel_virtual_address.zip(task.physical_address),
        ) {
            Some(page) if page.len() == PAGE_SIZE as usize => {
                let start = page_index * PAGE_SIZE as usize;
                heap[start..start + PAGE_SIZE as usize].copy_from_slice(&page);
            }
            _ => process.unreadable_pages += 1,
        }
    }
    let (entries, entry_scan_truncated) =
        find_history_entries(&heap, scan_start, layout.pointer_width, task);
    process.entries = entries;
    process.entry_scan_truncated = entry_scan_truncated;
    let (command_hash_entries, command_hash_scan_truncated) = if task.comm == "bash" {
        find_bash_hash_entries(&heap, scan_start, layout.pointer_width, task)
    } else {
        (Vec::new(), false)
    };
    process.command_hash_entries = command_hash_entries;
    process.command_hash_scan_truncated = command_hash_scan_truncated;
    process.status =
        if process.unreadable_pages == 0 && !entry_scan_truncated && !command_hash_scan_truncated {
            "complete"
        } else {
            "incomplete"
        };
    if process.unreadable_pages > 0 {
        process.diagnostic = Some(format!(
            "{} heap pages were unavailable through the process page tables",
            process.unreadable_pages
        ));
    } else if entry_scan_truncated {
        process.diagnostic = Some(format!(
            "history candidate count reached the {} entry scan bound",
            MAX_HISTORY_ENTRIES
        ));
    } else if command_hash_scan_truncated {
        process.diagnostic = Some(format!(
            "Bash command hash candidate count reached the {} entry scan bound",
            MAX_BASH_HASH_ENTRIES
        ));
    }
    process
}

fn find_history_entries(
    heap: &[u8],
    heap_address: u64,
    pointer_width: usize,
    task: &LinuxTask,
) -> (Vec<LinuxBashHistoryEntry>, bool) {
    if !matches!(pointer_width, 4 | 8) {
        return (Vec::new(), false);
    }
    let mut timestamp_pointers = HashMap::<Vec<u8>, (u64, u64)>::new();
    for (offset, byte) in heap.iter().enumerate() {
        if *byte != b'#' {
            continue;
        }
        let Some(timestamp_bytes) = c_string(&heap[offset + 1..], 32) else {
            continue;
        };
        if timestamp_bytes.len() < 10 || !timestamp_bytes.iter().all(u8::is_ascii_digit) {
            continue;
        }
        let Ok(timestamp) = std::str::from_utf8(timestamp_bytes)
            .ok()
            .and_then(|text| text.parse::<u64>().ok())
            .ok_or(())
        else {
            continue;
        };
        let Some(timestamp_address) = heap_address.checked_add(offset as u64) else {
            continue;
        };
        let pointer = match pointer_width {
            4 => u32::try_from(timestamp_address)
                .ok()
                .map(|value| value.to_le_bytes().to_vec()),
            8 => Some(timestamp_address.to_le_bytes().to_vec()),
            _ => None,
        };
        let Some(pointer) = pointer else { continue };
        timestamp_pointers
            .entry(pointer)
            .or_insert((timestamp, timestamp_address));
    }
    let mut candidates = Vec::new();
    for (field_offset, pointer_bytes) in heap.windows(pointer_width).enumerate() {
        if field_offset < pointer_width {
            continue;
        }
        let Some(&(timestamp, timestamp_address)) = timestamp_pointers.get(pointer_bytes) else {
            continue;
        };
        let entry_offset = field_offset - pointer_width;
        let Some(line_pointer) = read_pointer(heap, entry_offset, pointer_width) else {
            continue;
        };
        let Some(line_offset) =
            usize::try_from(line_pointer.checked_sub(heap_address).unwrap_or(u64::MAX)).ok()
        else {
            continue;
        };
        let Some(line) = heap
            .get(line_offset..)
            .and_then(|bytes| c_string(bytes, MAX_HISTORY_LINE_BYTES))
        else {
            continue;
        };
        if line.is_empty()
            || line
                .iter()
                .any(|byte| *byte == 0 || *byte == b'\n' || *byte == b'\r')
        {
            continue;
        }
        let Some(entry_address) = heap_address.checked_add(entry_offset as u64) else {
            continue;
        };
        candidates.push(LinuxBashHistoryEntry {
            pid: task.pid,
            process_name: task.comm.clone(),
            timestamp_unix_seconds: timestamp,
            command: String::from_utf8_lossy(line).into_owned(),
            entry_virtual_address: entry_address,
            line_virtual_address: line_pointer,
            timestamp_virtual_address: timestamp_address,
        });
    }
    candidates.sort_by_key(|entry| (entry.timestamp_unix_seconds, entry.entry_virtual_address));
    let mut seen = HashSet::new();
    candidates.retain(|entry| seen.insert((entry.pid, entry.entry_virtual_address)));
    let truncated = candidates.len() > MAX_HISTORY_ENTRIES;
    candidates.truncate(MAX_HISTORY_ENTRIES);
    (candidates, truncated)
}

fn c_string(bytes: &[u8], limit: usize) -> Option<&[u8]> {
    let end = bytes.iter().take(limit).position(|byte| *byte == 0)?;
    Some(&bytes[..end])
}

fn find_bash_hash_entries(
    heap: &[u8],
    heap_address: u64,
    pointer_width: usize,
    task: &LinuxTask,
) -> (Vec<LinuxBashHashEntry>, bool) {
    if !matches!(pointer_width, 4 | 8) {
        return (Vec::new(), false);
    }
    let marker = 64u32.to_le_bytes();
    let bucket_count_offset = pointer_width;
    let entries_offset = pointer_width * 2;
    let table_header_size = entries_offset + 4;
    let bucket_size = pointer_width * 3 + 8;
    let times_found_offset = pointer_width * 3 + 4;
    let mut tables = HashSet::new();
    let mut candidates = Vec::new();
    for (marker_offset, window) in heap.windows(marker.len()).enumerate() {
        if window != marker {
            continue;
        }
        let Some(table_offset) = marker_offset.checked_sub(bucket_count_offset) else {
            continue;
        };
        let Some(table_bytes) =
            heap.get(table_offset..table_offset.saturating_add(table_header_size))
        else {
            continue;
        };
        let Some(table_address) = heap_address.checked_add(table_offset as u64) else {
            continue;
        };
        if !tables.insert(table_address)
            || read_u32(table_bytes, bucket_count_offset) != Some(64)
            || read_u32(table_bytes, entries_offset)
                .is_none_or(|count| count <= 1 || count > 1_000_000)
        {
            continue;
        }
        let Some(bucket_array) = read_pointer(table_bytes, 0, pointer_width) else {
            continue;
        };
        let Some(bucket_array_offset) = heap_pointer_offset(heap, heap_address, bucket_array)
        else {
            continue;
        };
        let Some(bucket_array_end) = bucket_array_offset.checked_add(64 * pointer_width) else {
            continue;
        };
        if bucket_array_end > heap.len() {
            continue;
        }
        let mut seen_buckets = HashSet::new();
        for index in 0..64 {
            let pointer_offset = bucket_array_offset + index * pointer_width;
            let Some(mut bucket_address) = read_pointer(heap, pointer_offset, pointer_width) else {
                continue;
            };
            for _ in 0..MAX_BASH_HASH_ENTRIES {
                if bucket_address == 0 || !seen_buckets.insert(bucket_address) {
                    break;
                }
                let Some(bucket_offset) = heap_pointer_offset(heap, heap_address, bucket_address)
                else {
                    break;
                };
                let Some(bucket) =
                    heap.get(bucket_offset..bucket_offset.saturating_add(bucket_size))
                else {
                    break;
                };
                let Some(next) = read_pointer(bucket, 0, pointer_width) else {
                    break;
                };
                let Some(key_address) = read_pointer(bucket, pointer_width, pointer_width) else {
                    break;
                };
                let Some(data_address) = read_pointer(bucket, pointer_width * 2, pointer_width)
                else {
                    break;
                };
                let Some(times_found) =
                    read_i32(bucket, times_found_offset).filter(|count| *count > 0)
                else {
                    break;
                };
                let Some(key_offset) = heap_pointer_offset(heap, heap_address, key_address) else {
                    break;
                };
                let Some(command) = heap
                    .get(key_offset..)
                    .and_then(|bytes| c_string(bytes, MAX_HISTORY_LINE_BYTES))
                    .filter(|command| !command.is_empty())
                else {
                    break;
                };
                let Some(data_offset) = heap_pointer_offset(heap, heap_address, data_address)
                else {
                    break;
                };
                let Some(data) =
                    heap.get(data_offset..data_offset.saturating_add(pointer_width + 4))
                else {
                    break;
                };
                let Some(path_address) = read_pointer(data, 0, pointer_width) else {
                    break;
                };
                let Some(flags) =
                    read_i32(data, pointer_width).filter(|flags| (0..=2).contains(flags))
                else {
                    break;
                };
                let Some(path_offset) = heap_pointer_offset(heap, heap_address, path_address)
                else {
                    break;
                };
                let Some(path) = heap
                    .get(path_offset..)
                    .and_then(|bytes| c_string(bytes, MAX_HISTORY_LINE_BYTES))
                    .filter(|path| !path.is_empty())
                else {
                    break;
                };
                candidates.push(LinuxBashHashEntry {
                    pid: task.pid,
                    process_name: task.comm.clone(),
                    command: String::from_utf8_lossy(command).into_owned(),
                    path: String::from_utf8_lossy(path).into_owned(),
                    times_found: times_found as u32,
                    flags: flags as u32,
                    table_virtual_address: table_address,
                    bucket_virtual_address: bucket_address,
                });
                bucket_address = next;
            }
        }
    }
    candidates.sort_by(|left, right| {
        (&left.command, &left.path, left.bucket_virtual_address).cmp(&(
            &right.command,
            &right.path,
            right.bucket_virtual_address,
        ))
    });
    candidates.dedup_by(|left, right| {
        left.table_virtual_address == right.table_virtual_address
            && left.bucket_virtual_address == right.bucket_virtual_address
    });
    let truncated = candidates.len() > MAX_BASH_HASH_ENTRIES;
    candidates.truncate(MAX_BASH_HASH_ENTRIES);
    (candidates, truncated)
}

fn heap_pointer_offset(heap: &[u8], heap_address: u64, pointer: u64) -> Option<usize> {
    let offset = usize::try_from(pointer.checked_sub(heap_address)?).ok()?;
    (offset < heap.len()).then_some(offset)
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn read_i32(bytes: &[u8], offset: usize) -> Option<i32> {
    Some(i32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn blocked(
    max_results: usize,
    pid_filter: Option<u32>,
    tasks: &LinuxProcessResult,
    reason: &'static str,
) -> LinuxBashHistoryResult {
    LinuxBashHistoryResult {
        extractor: "linux_bash_history",
        status: "blocked",
        kernel_release: tasks.kernel_release.clone(),
        profile_source: tasks.profile_source.clone(),
        active_list_status: tasks.active_list_status,
        active_list_count: tasks.active_list_count,
        pid_filter,
        processes_scanned: 0,
        total_entry_count: 0,
        processes: Vec::new(),
        result_limit: max_results,
        truncated: false,
        completed_checks: vec![reason.into()],
        limitations: vec![
            "No Bash history records are reported unless the exact kernel profile and process address-space reads validate.",
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_history_records_from_heap_pointer_pairs_and_sorts_by_time() {
        let base = 0x1000u64;
        let mut heap = vec![0u8; 0x100];
        let put_ptr = |bytes: &mut [u8], offset: usize, value: u32| {
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        };
        heap[0x20..0x28].copy_from_slice(b"ls -la\0\0");
        heap[0x30..0x3c].copy_from_slice(b"#1297010000\0");
        put_ptr(&mut heap, 0x10, (base + 0x20) as u32);
        put_ptr(&mut heap, 0x14, (base + 0x30) as u32);
        put_ptr(&mut heap, 0x18, 0);
        let task = LinuxTask {
            pid: 7,
            tgid: 7,
            flags: None,
            start_time_ns: None,
            exit_state: None,
            comm: "bash".into(),
            parent_pid: None,
            file_offset: 0,
            physical_address: None,
            kernel_virtual_address: None,
            active_list_member: Some(true),
            thread_group_member: None,
            validation: "valid",
            credentials: None,
            credentials_status: "not_checked",
            real_parent_pointer: 0,
            task_links: [0, 0],
        };
        let (found, truncated) = find_history_entries(&heap, base, 4, &task);
        assert!(!truncated);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].command, "ls -la");
        assert_eq!(found[0].timestamp_unix_seconds, 1_297_010_000);
        assert_eq!(found[0].entry_virtual_address, base + 0x10);
    }

    #[test]
    fn rejects_unreferenced_timestamps_and_non_decimal_time_strings() {
        let mut heap = vec![0u8; 128];
        heap[32..44].copy_from_slice(b"#not-a-time\0");
        let task = LinuxTask {
            pid: 7,
            tgid: 7,
            flags: None,
            start_time_ns: None,
            exit_state: None,
            comm: "bash".into(),
            parent_pid: None,
            file_offset: 0,
            physical_address: None,
            kernel_virtual_address: None,
            active_list_member: Some(true),
            thread_group_member: None,
            validation: "valid",
            credentials: None,
            credentials_status: "not_checked",
            real_parent_pointer: 0,
            task_links: [0, 0],
        };
        assert!(find_history_entries(&heap, 0x1000, 4, &task).0.is_empty());
    }

    #[test]
    fn decodes_64_bit_heap_pointer_layout() {
        let base = 0x1_0000_0000u64;
        let mut heap = vec![0u8; 0x100];
        let put_ptr = |bytes: &mut [u8], offset: usize, value: u64| {
            bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        };
        heap[0x40..0x48].copy_from_slice(b"id\0\0\0\0\0\0");
        heap[0x50..0x5c].copy_from_slice(b"#1700000000\0");
        put_ptr(&mut heap, 0, base + 0x40);
        put_ptr(&mut heap, 8, base + 0x50);
        put_ptr(&mut heap, 16, 0);
        let task = LinuxTask {
            pid: 12,
            tgid: 12,
            flags: None,
            start_time_ns: None,
            exit_state: None,
            comm: "bash".into(),
            parent_pid: None,
            file_offset: 0,
            physical_address: None,
            kernel_virtual_address: None,
            active_list_member: Some(true),
            thread_group_member: None,
            validation: "valid",
            credentials: None,
            credentials_status: "not_checked",
            real_parent_pointer: 0,
            task_links: [0, 0],
        };
        let (found, truncated) = find_history_entries(&heap, base, 8, &task);
        assert!(!truncated);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].command, "id");
        assert_eq!(found[0].entry_virtual_address, base);
        assert_eq!(found[0].timestamp_unix_seconds, 1_700_000_000);
    }

    #[test]
    fn decodes_32_and_64_bit_bash_command_hash_tables() {
        for pointer_width in [4usize, 8] {
            let base = if pointer_width == 4 {
                0x1000u64
            } else {
                0x1_0000_0000u64
            };
            let (table, bucket_array, bucket, key, data, path, heap_size) = if pointer_width == 4 {
                (
                    0x10usize, 0x40usize, 0x180usize, 0x220usize, 0x240usize, 0x260usize,
                    0x400usize,
                )
            } else {
                (
                    0x10usize, 0x40usize, 0x280usize, 0x320usize, 0x340usize, 0x360usize,
                    0x500usize,
                )
            };
            let mut heap = vec![0u8; heap_size];
            let put_ptr = |bytes: &mut [u8], offset: usize, value: u64| {
                if pointer_width == 4 {
                    bytes[offset..offset + 4].copy_from_slice(&(value as u32).to_le_bytes());
                } else {
                    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
                }
            };
            put_ptr(&mut heap, table, base + bucket_array as u64);
            heap[table + pointer_width..table + pointer_width + 4]
                .copy_from_slice(&64u32.to_le_bytes());
            heap[table + pointer_width * 2..table + pointer_width * 2 + 4]
                .copy_from_slice(&2u32.to_le_bytes());
            put_ptr(&mut heap, bucket_array, base + bucket as u64);
            put_ptr(&mut heap, bucket, 0);
            put_ptr(&mut heap, bucket + pointer_width, base + key as u64);
            put_ptr(&mut heap, bucket + pointer_width * 2, base + data as u64);
            heap[bucket + pointer_width * 3 + 4..bucket + pointer_width * 3 + 8]
                .copy_from_slice(&1i32.to_le_bytes());
            heap[key..key + 9].copy_from_slice(b"ifconfig\0");
            put_ptr(&mut heap, data, base + path as u64);
            heap[data + pointer_width..data + pointer_width + 4]
                .copy_from_slice(&1i32.to_le_bytes());
            heap[path..path + 16].copy_from_slice(b"/sbin/ifconfig\0\0");
            let task = LinuxTask {
                pid: 7,
                tgid: 7,
                flags: None,
                start_time_ns: None,
                exit_state: None,
                comm: "bash".into(),
                parent_pid: None,
                file_offset: 0,
                physical_address: None,
                kernel_virtual_address: None,
                active_list_member: Some(true),
                thread_group_member: None,
                validation: "valid",
                credentials: None,
                credentials_status: "not_checked",
                real_parent_pointer: 0,
                task_links: [0, 0],
            };
            let (found, truncated) = find_bash_hash_entries(&heap, base, pointer_width, &task);
            assert!(!truncated, "pointer width {pointer_width}");
            assert_eq!(found.len(), 1, "pointer width {pointer_width}");
            assert_eq!(found[0].command, "ifconfig");
            assert_eq!(found[0].path, "/sbin/ifconfig");
            assert_eq!(found[0].times_found, 1);
            assert_eq!(found[0].flags, 1);
        }
    }
}
