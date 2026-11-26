use anyhow::Result;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::path::PathBuf;
use std::time::Duration;
use xz2::read::XzDecoder;
use zip::ZipArchive;

use crate::image::MemoryImage;
use crate::linux_banner::extract_linux_banners;
use crate::linux_credentials::{LinuxCredentialLayout, LinuxCredentials, read_linux_credentials};
use crate::linux_process_memory::{
    dwarf_member_offset, dwarf_structure_size, infer_direct_map_base, isf_member_offset,
    isf_structure_size,
};

const MAX_PID: u32 = 1_000_000;
const MAX_LOCAL_PROFILE_CANDIDATES: usize = 64;
const MAX_LOCAL_PROFILE_SCAN_ATTEMPTS: usize = 2;
const MAX_REMOTE_PROFILE_SCAN_ATTEMPTS: usize = 2;
const MAX_SYSTEM_MAP_SIZE: u64 = 64 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct LinuxTask {
    pub file_offset: u64,
    pub physical_address: Option<u64>,
    pub pid: u32,
    pub tgid: u32,
    #[serde(skip)]
    pub(crate) flags: Option<u32>,
    #[serde(skip)]
    pub(crate) start_time_ns: Option<u64>,
    pub exit_state: Option<u32>,
    pub parent_pid: Option<u32>,
    pub comm: String,
    pub credentials: Option<LinuxCredentials>,
    pub credentials_status: &'static str,
    pub validation: &'static str,
    pub real_parent_pointer: u64,
    pub task_links: [u64; 2],
    pub kernel_virtual_address: Option<u64>,
    /// Membership in the global `init_task.tasks` process list.
    pub active_list_member: Option<bool>,
    /// Membership in the leader's `thread_group` or `signal.thread_head` list.
    pub thread_group_member: Option<bool>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LinuxProcessResult {
    pub extractor: &'static str,
    pub status: &'static str,
    pub kernel_release: Option<String>,
    pub profile_source: Option<String>,
    pub tasks: Vec<LinuxTask>,
    pub process_groups: Vec<LinuxProcessGroup>,
    pub active_list_status: &'static str,
    pub active_list_count: Option<usize>,
    pub active_list_diagnostic: Option<String>,
    pub thread_list_status: &'static str,
    pub thread_list_diagnostic: Option<String>,
    pub result_limit: usize,
    pub truncated: bool,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<&'static str>,
}

/// A process-oriented view grouped by the profile-derived Linux TGID field.
/// It includes only tasks recovered by this result's bounded scan.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct LinuxProcessGroup {
    pub tgid: u32,
    pub leader_pid: Option<u32>,
    pub leader_comm: Option<String>,
    pub thread_pids: Vec<u32>,
    pub task_count: usize,
    pub active_task_count: usize,
    pub inactive_task_count: usize,
    pub unknown_task_count: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TaskLayout {
    pub(crate) size: usize,
    pub(crate) alignment: usize,
    pub(crate) pointer_width: usize,
    state: usize,
    stack: usize,
    tasks: usize,
    pid: usize,
    tgid: usize,
    flags: Option<usize>,
    start_time_ns: Option<usize>,
    exit_state: Option<usize>,
    real_parent: usize,
    pub(crate) comm: usize,
    comm_len: usize,
}

#[derive(Clone, Debug)]
pub(crate) struct LinuxProfile {
    pub(crate) source: String,
    pub(crate) dwarf: String,
    pub(crate) isf: Option<serde_json::Value>,
    pub(crate) system_map: Option<String>,
}

/// Recover Linux task_struct candidates using an automatically matched local
/// Volatility-style DWARF profile. The profile is read-only and MAE does not
/// invoke Volatility.
pub fn scan_linux_processes(image: &MemoryImage, max_results: usize) -> Result<LinuxProcessResult> {
    scan_linux_processes_inner(image, max_results, false)
}

/// Recover Linux task candidates and enumerate user threads through each verified leader's
/// profile-described thread-group list.
pub fn scan_linux_processes_with_threads(
    image: &MemoryImage,
    max_results: usize,
) -> Result<LinuxProcessResult> {
    scan_linux_processes_inner(image, max_results, true)
}

fn scan_linux_processes_inner(
    image: &MemoryImage,
    max_results: usize,
    include_threads: bool,
) -> Result<LinuxProcessResult> {
    let max_results = max_results.clamp(1, 100_000);
    let banner_result = extract_linux_banners(image, 100)?;
    let Some(banner) = banner_result.banners.first() else {
        return Ok(result_without_scan(
            "blocked",
            None,
            None,
            max_results,
            vec!["Linux kernel version banner was not recovered".to_string()],
        ));
    };
    let release = banner
        .banner
        .split_whitespace()
        .nth(2)
        .unwrap_or_default()
        .to_string();
    if release.is_empty() {
        return Ok(result_without_scan(
            "blocked",
            None,
            None,
            max_results,
            vec!["Linux banner did not include a parseable kernel release".to_string()],
        ));
    }

    let mut attempts = 0usize;
    let mut last_result = None;
    let mut attempt_history = Vec::new();
    visit_linux_profiles_with(
        &release,
        &banner.banner,
        parse_task_layout_from_profile,
        |profile, layout| {
            attempts += 1;
            let acquired_isf = profile.isf.is_some();
            let mut tasks = Vec::new();
            let mut truncated = false;
            image.scan_image_chunks_while(
                layout.size,
                |physical_start, file_start, owned_len, bytes| {
                    let alignment_base = physical_start.unwrap_or(file_start);
                    let mut relative = (layout.alignment as u64
                        - alignment_base % layout.alignment as u64)
                        % layout.alignment as u64;
                    while relative < owned_len as u64 {
                        let local = relative as usize;
                        if let Some(task) = parse_task_candidate(
                            bytes,
                            local,
                            file_start + relative,
                            physical_start.map(|start| start + relative),
                            &layout,
                        ) {
                            if tasks.len() == max_results {
                                truncated = true;
                                return Ok(false);
                            }
                            tasks.push(task);
                        }
                        relative += layout.alignment as u64;
                    }
                    Ok(true)
                },
            )?;
            let la57_layout =
                layout.pointer_width == 8 && has_la57_init_task_evidence(&profile, &layout, &tasks);
            if layout.pointer_width == 8 && !la57_layout {
                // Accept five-level kernel pointers only when the exact-profile
                // init_task candidate provides direct evidence of LA57. Without
                // that evidence, keep the four-level candidate rules so broad
                // pointer acceptance cannot perturb ordinary x86_64 scans.
                tasks.retain(|task| {
                    is_x64_48_bit_kernel_pointer(task.real_parent_pointer)
                        && task
                            .task_links
                            .iter()
                            .all(|pointer| is_x64_48_bit_kernel_pointer(*pointer))
                });
            }
            let active_list = validate_active_task_list(
                image,
                &profile,
                &layout,
                &mut tasks,
                max_results,
                truncated,
            );
            let thread_list = if include_threads {
                enumerate_active_threads(image, &profile, &layout, &mut tasks, max_results)
            } else {
                ThreadListCheck {
                    status: "not_requested",
                    count: 0,
                    diagnostic: "user thread enumeration was not requested".into(),
                }
            };
            let credential_layout = LinuxCredentialLayout::parse(&profile, &layout);
            let direct_map_base = tasks.iter().find_map(|task| {
                task.kernel_virtual_address?
                    .checked_sub(task.physical_address?)
            });
            let mut credentials_found = 0usize;
            for task in &mut tasks {
                match credential_layout.as_ref() {
                    Some(credential_layout) => {
                        task.credentials = read_linux_credentials(
                            image,
                            task,
                            credential_layout,
                            direct_map_base,
                            &release,
                        );
                        task.credentials_status = if task.credentials.is_some() {
                            credentials_found += 1;
                            "found"
                        } else {
                            "incomplete"
                        };
                    }
                    None => task.credentials_status = "unsupported",
                }
            }
            tasks.sort_unstable_by_key(|task| (task.tgid, task.pid, task.file_offset));
            let process_groups = group_linux_tasks(&tasks);

            let found = truncated || !tasks.is_empty();
            attempt_history.push(format!(
                "task profile scan source={} candidates={} truncated={}",
                profile.source,
                tasks.len(),
                truncated
            ));
            let status = if truncated
                || tasks.is_empty()
                || (include_threads && thread_list.status != "complete")
            {
                "incomplete"
            } else {
                "found"
            };
            let task_count = tasks.len();
            last_result = Some(LinuxProcessResult {
                extractor: "linux_processes",
                status,
                kernel_release: Some(release.clone()),
                profile_source: Some(profile.source),
                tasks,
                process_groups,
                active_list_status: active_list.status,
                active_list_count: active_list.count,
                active_list_diagnostic: Some(active_list.diagnostic.clone()),
                thread_list_status: thread_list.status,
                thread_list_diagnostic: Some(thread_list.diagnostic.clone()),
                result_limit: max_results,
                truncated,
                completed_checks: vec![
                    "Linux kernel banner detection".to_string(),
                    if acquired_isf {
                        "extractor-compatible exact-banner Linux ISF loaded from the MAE symbol cache or trusted profile source".to_string()
                    } else {
                        "extractor-compatible exact-release local profile selected by kernel release".to_string()
                    },
                    "complete aligned task_struct candidate scan with profile-derived offsets".to_string(),
                    "PID, TGID, task state, comm, stack, parent pointer, and task-list pointer validation".to_string(),
                    format!("active task list status={} count={}: {}", active_list.status, active_list.count.map_or_else(|| "unknown".to_string(), |count| count.to_string()), active_list.diagnostic),
                    format!("user thread list status={} count={}: {}", thread_list.status, thread_list.count, thread_list.diagnostic),
                    "parent PIDs resolved only through exact active-task virtual-address matches".to_string(),
                    format!("profile-described Linux credentials recovered for {credentials_found} of {task_count} task candidates"),
                    "task_struct candidates grouped by TGID; each group reports its recovered leader, thread IDs, and active-list membership counts".to_string(),
                ],
                limitations: vec![
                    "Process groups are derived from recovered task_struct TGID values and contain only tasks present in this bounded scan; a missing leader or truncated scan can leave a group partial.",
                    "Parent PIDs are resolved only when the exact parent task appears in the verified active-task list; other parent relationships remain null.",
                    "An active-list true flag requires the exact-profile init_task walk to reach and validate that task; false requires a fully closed list walk and an untruncated candidate scan.",
                    "Candidates with a missing kernel stack pointer are returned with partial validation and may be stale objects.",
                    "UID/GID values are raw kernel credential IDs; user-namespace ID translation is not performed. Per-task credential status distinguishes unreadable objects from unsupported profile layouts.",
                    "Object locations include source-file offsets and mapped physical addresses when the image format provides them; verified active Linux tasks also include kernel virtual addresses.",
                    "MAE checks exact-release local profiles first and can acquire exact-banner-matched x86/x86_64 Linux ISFs when the remote index has an entry; other kernels or unavailable network sources may still require local symbols.",
                    "User-thread enumeration follows each verified leader's profile-described thread_group or signal.thread_head list; unsupported layouts and incomplete walks are reported.",
                ],
            });
            Ok(found)
        },
    )?;

    if let Some(mut result) = last_result {
        if attempts > 1 {
            result.completed_checks.push(format!(
                "retried {attempts} extractor-compatible profile layouts after earlier scans found no task candidates"
            ));
        }
        result.completed_checks.extend(attempt_history);
        if result.tasks.is_empty() && !result.truncated {
            result.completed_checks.push(format!(
                "no task candidates recovered after {attempts} compatible profile layout scans; absence is not established"
            ));
        }
        return Ok(result);
    }
    Ok(result_without_scan(
        "blocked",
        Some(release),
        None,
        max_results,
        vec![
            "no exact-release local profile or exact-banner ISF provided the required task_struct fields"
                .to_string(),
        ],
    ))
}

fn result_without_scan(
    status: &'static str,
    release: Option<String>,
    source: Option<String>,
    max_results: usize,
    completed_checks: Vec<String>,
) -> LinuxProcessResult {
    LinuxProcessResult {
        extractor: "linux_processes",
        status,
        kernel_release: release,
        profile_source: source,
        tasks: Vec::new(),
        process_groups: Vec::new(),
        active_list_status: "not_attempted",
        active_list_count: None,
        active_list_diagnostic: None,
        thread_list_status: "not_attempted",
        thread_list_diagnostic: None,
        result_limit: max_results,
        truncated: false,
        completed_checks,
        limitations: vec![
            "Linux task enumeration requires an exact-release local profile or a matching x86/x86_64 Linux ISF in the configured remote index.",
            "No task candidates are returned when profile matching or parsing is blocked.",
        ],
    }
}

fn group_linux_tasks(tasks: &[LinuxTask]) -> Vec<LinuxProcessGroup> {
    let mut groups = std::collections::BTreeMap::<u32, LinuxProcessGroup>::new();
    for task in tasks {
        let group = groups
            .entry(task.tgid)
            .or_insert_with(|| LinuxProcessGroup {
                tgid: task.tgid,
                leader_pid: None,
                leader_comm: None,
                thread_pids: Vec::new(),
                task_count: 0,
                active_task_count: 0,
                inactive_task_count: 0,
                unknown_task_count: 0,
            });
        group.task_count += 1;
        match task.active_list_member {
            Some(true) => group.active_task_count += 1,
            Some(false) if task.thread_group_member == Some(true) => group.active_task_count += 1,
            Some(false) => group.inactive_task_count += 1,
            None if task.thread_group_member == Some(true) => group.active_task_count += 1,
            None => group.unknown_task_count += 1,
        }
        if task.pid == task.tgid {
            group.leader_pid = Some(task.pid);
            group.leader_comm = Some(task.comm.clone());
        } else {
            group.thread_pids.push(task.pid);
        }
    }
    groups.into_values().collect()
}

struct ActiveTaskListCheck {
    status: &'static str,
    count: Option<usize>,
    diagnostic: String,
}

struct ThreadListCheck {
    status: &'static str,
    count: usize,
    diagnostic: String,
}

#[derive(Clone, Copy)]
enum ThreadListLayout {
    Legacy {
        task_thread_group: usize,
    },
    Signal {
        task_signal: usize,
        signal_thread_head: usize,
        task_thread_node: usize,
        signal_size: usize,
    },
}

fn enumerate_active_threads(
    image: &MemoryImage,
    profile: &LinuxProfile,
    layout: &TaskLayout,
    tasks: &mut Vec<LinuxTask>,
    max_results: usize,
) -> ThreadListCheck {
    let Some(direct_map_base) = infer_direct_map_base(tasks) else {
        return ThreadListCheck {
            status: "incomplete",
            count: 0,
            diagnostic: "could not infer a direct-map base from verified active tasks".into(),
        };
    };
    let Some(thread_layout) = parse_thread_list_layout(profile, layout) else {
        return ThreadListCheck {
            status: "unsupported",
            count: 0,
            diagnostic: "exact profile does not provide a supported task_struct thread_group or signal.thread_head layout".into(),
        };
    };
    let leaders = tasks
        .iter()
        .filter(|task| task.active_list_member == Some(true) && task.pid == task.tgid)
        .cloned()
        .collect::<Vec<_>>();
    let mut seen_tasks = tasks
        .iter()
        .filter_map(|task| {
            task.kernel_virtual_address
                .map(|address| (address, task.pid))
        })
        .collect::<HashMap<_, _>>();
    let mut recovered = 0usize;
    let mut incomplete_groups = Vec::new();
    for leader in &leaders {
        let Some(leader_address) = leader.kernel_virtual_address else {
            incomplete_groups.push(format!(
                "PID {} has no verified kernel virtual address",
                leader.pid
            ));
            continue;
        };
        let (head_address, node_offset) = match thread_layout {
            ThreadListLayout::Legacy { task_thread_group } => {
                let Some(head) = leader_address.checked_add(task_thread_group as u64) else {
                    incomplete_groups.push(format!(
                        "PID {} thread_group head address overflowed",
                        leader.pid
                    ));
                    continue;
                };
                (head, task_thread_group)
            }
            ThreadListLayout::Signal {
                task_signal,
                signal_thread_head,
                task_thread_node,
                signal_size,
            } => {
                let Some(signal_pointer_bytes) = read_virtual_bytes(
                    image,
                    direct_map_base,
                    match leader_address.checked_add(task_signal as u64) {
                        Some(address) => address,
                        None => {
                            incomplete_groups.push(format!(
                                "PID {} signal field address overflowed",
                                leader.pid
                            ));
                            continue;
                        }
                    },
                    layout.pointer_width,
                ) else {
                    incomplete_groups
                        .push(format!("PID {} signal pointer is unreadable", leader.pid));
                    continue;
                };
                let Some(signal) = read_pointer(&signal_pointer_bytes, 0, layout.pointer_width)
                    .filter(|pointer| {
                        *pointer != 0 && is_kernel_pointer(*pointer, layout.pointer_width)
                    })
                else {
                    // Kernel threads have no signal_struct and therefore no user-thread list.
                    if leader.flags.is_some_and(|flags| flags & 0x0020_0000 != 0) {
                        continue;
                    }
                    incomplete_groups.push(format!(
                        "PID {} signal pointer is null or invalid",
                        leader.pid
                    ));
                    continue;
                };
                if signal_thread_head
                    .checked_add(layout.pointer_width * 2)
                    .is_none_or(|end| end > signal_size)
                {
                    incomplete_groups.push(format!(
                        "PID {} signal.thread_head exceeds signal_struct",
                        leader.pid
                    ));
                    continue;
                }
                let Some(head) = signal.checked_add(signal_thread_head as u64) else {
                    incomplete_groups.push(format!(
                        "PID {} signal.thread_head address overflowed",
                        leader.pid
                    ));
                    continue;
                };
                (head, task_thread_node)
            }
        };
        let walk = walk_thread_group(
            image,
            direct_map_base,
            head_address,
            node_offset,
            layout,
            leader,
            &mut seen_tasks,
            max_results.saturating_sub(recovered),
        );
        recovered = recovered.saturating_add(walk.tasks.len());
        for thread in walk.tasks {
            if let Some(existing) = tasks.iter_mut().find(|task| {
                task.kernel_virtual_address == thread.kernel_virtual_address
                    || (task.physical_address.is_some()
                        && task.physical_address == thread.physical_address)
            }) {
                existing.kernel_virtual_address = thread.kernel_virtual_address;
                existing.flags = thread.flags;
                existing.start_time_ns = thread.start_time_ns;
                existing.thread_group_member = Some(true);
            } else if tasks.len() < max_results {
                let mut thread = thread;
                thread.thread_group_member = Some(true);
                tasks.push(thread);
            } else {
                incomplete_groups.push(format!(
                    "PID {}: task candidate result limit prevented adding a recovered user thread",
                    leader.pid
                ));
            }
        }
        if let Some(diagnostic) = walk.diagnostic {
            incomplete_groups.push(format!("PID {}: {diagnostic}", leader.pid));
        }
    }
    if incomplete_groups.is_empty() {
        ThreadListCheck {
            status: "complete",
            count: recovered,
            diagnostic: format!(
                "enumerated {recovered} user threads from verified process thread-group lists"
            ),
        }
    } else {
        let shown = incomplete_groups
            .iter()
            .take(8)
            .cloned()
            .collect::<Vec<_>>();
        ThreadListCheck {
            status: "incomplete",
            count: recovered,
            diagnostic: format!(
                "enumerated {recovered} user threads; {} process thread-group walk(s) were incomplete: {}{}",
                incomplete_groups.len(),
                shown.join("; "),
                if incomplete_groups.len() > shown.len() {
                    "; more omitted"
                } else {
                    ""
                }
            ),
        }
    }
}

struct ThreadGroupWalk {
    tasks: Vec<LinuxTask>,
    diagnostic: Option<String>,
}

fn walk_thread_group(
    image: &MemoryImage,
    direct_map_base: u64,
    head: u64,
    node_offset: usize,
    layout: &TaskLayout,
    leader: &LinuxTask,
    seen_tasks: &mut HashMap<u64, u32>,
    remaining: usize,
) -> ThreadGroupWalk {
    const MAX_THREADS_PER_GROUP: usize = 65_536;
    let Some(head_bytes) =
        read_virtual_bytes(image, direct_map_base, head, layout.pointer_width * 2)
    else {
        return ThreadGroupWalk {
            tasks: Vec::new(),
            diagnostic: Some("list head is unreadable".into()),
        };
    };
    let Some(mut cursor) = read_pointer(&head_bytes, 0, layout.pointer_width) else {
        return ThreadGroupWalk {
            tasks: Vec::new(),
            diagnostic: Some("list head forward pointer is unreadable".into()),
        };
    };
    let Some(tail) = read_pointer(&head_bytes, layout.pointer_width, layout.pointer_width) else {
        return ThreadGroupWalk {
            tasks: Vec::new(),
            diagnostic: Some("list head backward pointer is unreadable".into()),
        };
    };
    let mut previous = head;
    let mut visited = HashSet::new();
    let mut threads = Vec::new();
    while cursor != head {
        if threads.len() >= remaining || visited.len() >= MAX_THREADS_PER_GROUP {
            return ThreadGroupWalk {
                tasks: threads,
                diagnostic: Some("thread-list safety or result bound reached".into()),
            };
        }
        if !is_kernel_pointer(cursor, layout.pointer_width) || !visited.insert(cursor) {
            return ThreadGroupWalk {
                tasks: threads,
                diagnostic: Some(format!("invalid or repeated list node 0x{cursor:x}")),
            };
        }
        let Some(node_bytes) =
            read_virtual_bytes(image, direct_map_base, cursor, layout.pointer_width * 2)
        else {
            return ThreadGroupWalk {
                tasks: threads,
                diagnostic: Some(format!("list node 0x{cursor:x} is unreadable")),
            };
        };
        let Some(next) = read_pointer(&node_bytes, 0, layout.pointer_width) else {
            return ThreadGroupWalk {
                tasks: threads,
                diagnostic: Some("thread-list forward pointer is unreadable".into()),
            };
        };
        let Some(back) = read_pointer(&node_bytes, layout.pointer_width, layout.pointer_width)
        else {
            return ThreadGroupWalk {
                tasks: threads,
                diagnostic: Some("thread-list backward pointer is unreadable".into()),
            };
        };
        if back != previous || !is_kernel_pointer(next, layout.pointer_width) {
            return ThreadGroupWalk {
                tasks: threads,
                diagnostic: Some(format!("list links at 0x{cursor:x} are inconsistent")),
            };
        }
        let Some(task_address) = cursor.checked_sub(node_offset as u64) else {
            return ThreadGroupWalk {
                tasks: threads,
                diagnostic: Some("thread object address underflowed".into()),
            };
        };
        if task_address != leader.kernel_virtual_address.unwrap_or_default()
            && !seen_tasks.contains_key(&task_address)
        {
            let Some(bytes) = read_virtual_bytes(image, direct_map_base, task_address, layout.size)
            else {
                return ThreadGroupWalk {
                    tasks: threads,
                    diagnostic: Some(format!("task_struct at 0x{task_address:x} is unreadable")),
                };
            };
            let physical = task_address.checked_sub(direct_map_base);
            let file_offset = physical
                .and_then(|address| image.physical_to_file_offset(address))
                .unwrap_or_else(|| physical.unwrap_or_default());
            let Some(mut task) = parse_task_candidate(&bytes, 0, file_offset, physical, layout)
            else {
                return ThreadGroupWalk {
                    tasks: threads,
                    diagnostic: Some(format!(
                        "task_struct at 0x{task_address:x} failed profile validation"
                    )),
                };
            };
            if task.tgid != leader.pid
                || task.pid == leader.pid
                || task.flags.is_none_or(|flags| flags & 0x0020_0000 != 0)
            {
                return ThreadGroupWalk {
                    tasks: threads,
                    diagnostic: Some(format!(
                        "task_struct at 0x{task_address:x} does not validate as a user thread of TGID {}",
                        leader.pid
                    )),
                };
            }
            task.kernel_virtual_address = Some(task_address);
            task.thread_group_member = Some(true);
            seen_tasks.insert(task_address, task.pid);
            threads.push(task);
        }
        previous = cursor;
        cursor = next;
    }
    if tail != previous {
        return ThreadGroupWalk {
            tasks: threads,
            diagnostic: Some("thread-list tail does not match the final node".into()),
        };
    }
    ThreadGroupWalk {
        tasks: threads,
        diagnostic: None,
    }
}

fn read_virtual_bytes(
    image: &MemoryImage,
    direct_map_base: u64,
    address: u64,
    length: usize,
) -> Option<Vec<u8>> {
    let physical = address.checked_sub(direct_map_base)?;
    image.read_physical_range(physical, length).ok()
}

fn parse_thread_list_layout(
    profile: &LinuxProfile,
    layout: &TaskLayout,
) -> Option<ThreadListLayout> {
    let task_size = profile_structure_size(profile, "task_struct")?;
    let task_offset = |member| profile_member_offset(profile, "task_struct", member);
    let list_size = layout.pointer_width.checked_mul(2)?;
    if let (Some(task_signal), Some(task_thread_node), Some(signal_size), Some(signal_thread_head)) = (
        task_offset("signal"),
        task_offset("thread_node"),
        profile_structure_size(profile, "signal_struct"),
        profile_member_offset(profile, "signal_struct", "thread_head"),
    ) && task_signal.checked_add(layout.pointer_width)? <= task_size
        && task_thread_node.checked_add(list_size)? <= task_size
        && signal_thread_head.checked_add(list_size)? <= signal_size
    {
        return Some(ThreadListLayout::Signal {
            task_signal,
            signal_thread_head,
            task_thread_node,
            signal_size,
        });
    }
    let thread_group = task_offset("thread_group")?;
    (thread_group.checked_add(list_size)? <= task_size).then_some(ThreadListLayout::Legacy {
        task_thread_group: thread_group,
    })
}

fn profile_structure_size(profile: &LinuxProfile, structure: &str) -> Option<usize> {
    profile.isf.as_ref().map_or_else(
        || dwarf_structure_size(&profile.dwarf, structure),
        |isf| isf_structure_size(isf, structure),
    )
}

fn profile_member_offset(profile: &LinuxProfile, structure: &str, member: &str) -> Option<usize> {
    profile.isf.as_ref().map_or_else(
        || dwarf_member_offset(&profile.dwarf, structure, member),
        |isf| isf_member_offset(isf, structure, member),
    )
}

fn validate_active_task_list(
    image: &MemoryImage,
    profile: &LinuxProfile,
    layout: &TaskLayout,
    tasks: &mut Vec<LinuxTask>,
    max_results: usize,
    truncated: bool,
) -> ActiveTaskListCheck {
    if layout.pointer_width == 8 {
        return validate_active_task_list_x64(
            image,
            profile,
            layout,
            tasks,
            max_results,
            truncated,
        );
    }
    if layout.pointer_width != 4 {
        return ActiveTaskListCheck {
            status: "not_attempted",
            count: None,
            diagnostic:
                "active task-list address translation currently supports 32-bit Linux profiles only"
                    .into(),
        };
    }
    let Some(init_task) = linux_symbol_address(profile, "init_task") else {
        return ActiveTaskListCheck {
            status: "not_attempted",
            count: None,
            diagnostic: "the matched profile does not provide the init_task global symbol".into(),
        };
    };
    let page_offsets = [0xc000_0000u64, 0xb000_0000, 0x8000_0000, 0x4000_0000];
    let mut last_error = "init_task list head was not present in the image".to_string();
    for page_offset in page_offsets {
        let Some(init_physical) = init_task.checked_sub(page_offset) else {
            continue;
        };
        let Ok(init_bytes) = image.read_physical_range(init_physical, layout.size) else {
            continue;
        };
        let init_file_offset = image
            .physical_to_file_offset(init_physical)
            .unwrap_or(init_physical);
        let Some(init) = parse_task_candidate(
            &init_bytes,
            0,
            init_file_offset,
            Some(init_physical),
            layout,
        ) else {
            continue;
        };
        if init.pid != 0 || init.tgid != 0 || !init.comm.starts_with("swapper") {
            last_error =
                format!("init_task candidate did not validate for PAGE_OFFSET 0x{page_offset:x}");
            continue;
        }
        let Some(head_virtual) = init_task.checked_add(layout.tasks as u64) else {
            continue;
        };
        let Some(head_physical) = head_virtual.checked_sub(page_offset) else {
            continue;
        };
        let Ok(head_bytes) = image.read_physical_range(head_physical, layout.pointer_width * 2)
        else {
            continue;
        };
        let Some(head_next) = read_pointer(&head_bytes, 0, layout.pointer_width) else {
            continue;
        };
        let Some(head_previous) =
            read_pointer(&head_bytes, layout.pointer_width, layout.pointer_width)
        else {
            continue;
        };
        if !is_kernel_pointer(head_next, layout.pointer_width)
            || !is_kernel_pointer(head_previous, layout.pointer_width)
        {
            last_error =
                format!("init_task list links are implausible for PAGE_OFFSET 0x{page_offset:x}");
            continue;
        }
        let active = walk_active_task_nodes(
            head_virtual,
            head_next,
            head_previous,
            layout,
            |object_virtual| {
                let physical = object_virtual.checked_sub(page_offset)?;
                let bytes = image.read_physical_range(physical, layout.size).ok()?;
                let file_offset = image.physical_to_file_offset(physical).unwrap_or(physical);
                let mut task =
                    parse_task_candidate(&bytes, 0, file_offset, Some(physical), layout)?;
                task.kernel_virtual_address = Some(object_virtual);
                Some(task)
            },
        );
        let Some(active) = active else {
            last_error = format!(
                "task list did not form a complete backlink-consistent cycle for PAGE_OFFSET 0x{page_offset:x}"
            );
            continue;
        };
        apply_active_task_membership(tasks, &active, init_task, max_results, true, truncated);
        return ActiveTaskListCheck {
            status: "complete",
            count: Some(active.len()),
            diagnostic: format!(
                "walked init_task.tasks using PAGE_OFFSET 0x{page_offset:x}; forward/back links closed consistently{}",
                if truncated {
                    "; inactive membership left unknown because the structure scan was truncated"
                } else {
                    ""
                }
            ),
        };
    }
    ActiveTaskListCheck {
        status: "incomplete",
        count: None,
        diagnostic: last_error,
    }
}

fn validate_active_task_list_x64(
    image: &MemoryImage,
    profile: &LinuxProfile,
    layout: &TaskLayout,
    tasks: &mut Vec<LinuxTask>,
    max_results: usize,
    truncated: bool,
) -> ActiveTaskListCheck {
    let Some(init_task_symbol) = linux_symbol_address(profile, "init_task") else {
        return ActiveTaskListCheck {
            status: "not_attempted",
            count: None,
            diagnostic: "the matched profile does not provide the init_task global symbol".into(),
        };
    };
    let roots = tasks
        .iter()
        .filter(|task| {
            task.pid == 0
                && task.tgid == 0
                && task.comm == "swapper/0"
                && is_kernel_pointer(task.real_parent_pointer, layout.pointer_width)
        })
        .cloned()
        .collect::<Vec<_>>();
    let Some(root) = roots
        .into_iter()
        .find(|task| linux_symbol_runtime_matches(init_task_symbol, task.real_parent_pointer))
    else {
        return ActiveTaskListCheck {
            status: "incomplete",
            count: None,
            diagnostic: "no scanned swapper/0 task matched the exact init_task symbol and a 2 MiB-aligned kernel relocation".into(),
        };
    };
    let init_task = root.real_parent_pointer;
    let Some(head_virtual) = init_task.checked_add(layout.tasks as u64) else {
        return ActiveTaskListCheck {
            status: "incomplete",
            count: None,
            diagnostic: "init_task list-head address overflowed".into(),
        };
    };
    let head_next = root.task_links[0];
    let head_previous = root.task_links[1];
    if !is_kernel_pointer(head_next, layout.pointer_width)
        || !is_kernel_pointer(head_previous, layout.pointer_width)
    {
        return ActiveTaskListCheck {
            status: "incomplete",
            count: None,
            diagnostic: "init_task task-list links are not canonical kernel pointers".into(),
        };
    }

    let mut direct_map_bases = HashSet::new();
    for first in tasks
        .iter()
        .filter(|task| task.task_links[1] == head_virtual)
    {
        let Some(physical) = first.physical_address else {
            continue;
        };
        if let Some(base) = x64_direct_map_base(head_next, layout.tasks, physical) {
            direct_map_bases.insert(base);
        }
    }
    if direct_map_bases.is_empty() {
        return ActiveTaskListCheck {
            status: "incomplete",
            count: None,
            diagnostic: "could not derive an aligned x86_64 direct-map base from the init_task successor candidates".into(),
        };
    }

    let mut last_error =
        "no candidate direct-map base produced a complete task-list cycle".to_string();
    let mut direct_map_bases = direct_map_bases.into_iter().collect::<Vec<_>>();
    direct_map_bases.sort_unstable();
    for direct_map_base in direct_map_bases {
        let mut walk = walk_active_task_nodes_partial(
            head_virtual,
            head_next,
            head_previous,
            layout,
            |object_virtual| {
                let physical = object_virtual.checked_sub(direct_map_base)?;
                let bytes = image.read_physical_range(physical, layout.size).ok()?;
                let file_offset = image.physical_to_file_offset(physical).unwrap_or(physical);
                let mut task =
                    parse_task_candidate(&bytes, 0, file_offset, Some(physical), layout)?;
                task.kernel_virtual_address = Some(object_virtual);
                Some(task)
            },
        );
        let search = search_active_task_list_x64(
            image,
            tasks,
            head_virtual,
            head_next,
            head_previous,
            layout,
            direct_map_base,
        );
        let (active_tasks, list_complete, walk_diagnostic) = if !search.limit_hit
            && !search.solutions.is_empty()
        {
            let common = common_task_prefix(&search.solutions);
            if search.solutions.len() == 1 {
                (
                    search.solutions.into_iter().next().unwrap_or_default(),
                    true,
                    format!(
                        "one complete reciprocal task-list cycle validated after {} bounded search states",
                        search.states
                    ),
                )
            } else {
                let common_count = common.len();
                (
                    common,
                    false,
                    format!(
                        "{} complete reciprocal task-list cycles were possible; their common prefix contains {} tasks after {} bounded search states",
                        search.solutions.len(),
                        common_count,
                        search.states
                    ),
                )
            }
        } else {
            if !walk.complete && !walk.tasks.is_empty() {
                walk = extend_active_task_walk_from_candidates(
                    walk,
                    image,
                    tasks,
                    head_virtual,
                    head_previous,
                    layout,
                    direct_map_base,
                );
            }
            (
                walk.tasks,
                walk.complete,
                if search.limit_hit {
                    format!(
                        "candidate path search reached its safety bound after {} states; {}",
                        search.states, walk.diagnostic
                    )
                } else {
                    walk.diagnostic
                },
            )
        };
        if active_tasks.is_empty() {
            last_error = format!("direct-map base 0x{direct_map_base:016x}: {walk_diagnostic}");
            continue;
        }
        apply_active_task_membership(
            tasks,
            &active_tasks,
            init_task,
            max_results,
            list_complete,
            truncated,
        );
        if !list_complete {
            return ActiveTaskListCheck {
                status: "incomplete",
                count: None,
                diagnostic: format!(
                    "validated {} common active task entries with direct-map base 0x{direct_map_base:016x}: {walk_diagnostic}",
                    active_tasks.len()
                ),
            };
        }
        return ActiveTaskListCheck {
            status: "complete",
            count: Some(active_tasks.len()),
            diagnostic: format!(
                "walked init_task.tasks using exact-profile symbol relocation and inferred direct-map base 0x{direct_map_base:016x}; forward/back links closed consistently{}",
                if truncated {
                    "; inactive membership left unknown because the structure scan was truncated"
                } else {
                    ""
                }
            ),
        };
    }
    ActiveTaskListCheck {
        status: "incomplete",
        count: None,
        diagnostic: last_error,
    }
}

fn has_la57_init_task_evidence(
    profile: &LinuxProfile,
    layout: &TaskLayout,
    tasks: &[LinuxTask],
) -> bool {
    let Some(init_task_symbol) = linux_symbol_address(profile, "init_task") else {
        return false;
    };
    tasks.iter().any(|task| {
        task.pid == 0
            && task.tgid == 0
            && task.comm == "swapper/0"
            && linux_symbol_runtime_matches(init_task_symbol, task.real_parent_pointer)
            && task.task_links.iter().any(|pointer| {
                *pointer >= 0xff00_0000_0000_0000
                    && *pointer < 0xffff_8000_0000_0000
                    && *pointer & (layout.pointer_width as u64 - 1) == 0
            })
    })
}

fn is_x64_48_bit_kernel_pointer(pointer: u64) -> bool {
    pointer >= 0xffff_8000_0000_0000 && pointer & 7 == 0
}

pub(crate) fn linux_symbol_runtime_matches(symbol_address: u64, runtime_address: u64) -> bool {
    is_kernel_pointer(runtime_address, 8)
        && runtime_address
            .checked_sub(symbol_address)
            .is_some_and(|slide| slide % (2 * 1024 * 1024) == 0)
}

fn x64_direct_map_base(task_node_virtual: u64, tasks_offset: usize, physical: u64) -> Option<u64> {
    const DIRECT_MAP_ALIGNMENT: u64 = 1 << 30;
    const X64_DIRECT_MAP_START: u64 = 0xffff_8000_0000_0000;
    const X64_DIRECT_MAP_END: u64 = 0xffff_c000_0000_0000;
    const LA57_DIRECT_MAP_START: u64 = 0xff00_0000_0000_0000;
    const LA57_DIRECT_MAP_END: u64 = 0xff80_0000_0000_0000;
    let object_virtual = task_node_virtual.checked_sub(tasks_offset as u64)?;
    let base = object_virtual.checked_sub(physical)?;
    let supported_range = (X64_DIRECT_MAP_START..X64_DIRECT_MAP_END).contains(&base)
        || (LA57_DIRECT_MAP_START..LA57_DIRECT_MAP_END).contains(&base);
    (supported_range && base % DIRECT_MAP_ALIGNMENT == 0).then_some(base)
}

fn apply_active_task_membership(
    tasks: &mut Vec<LinuxTask>,
    active: &[LinuxTask],
    init_task_virtual_address: u64,
    max_results: usize,
    list_complete: bool,
    truncated: bool,
) {
    for task in tasks.iter_mut() {
        task.active_list_member = if truncated || !list_complete {
            None
        } else {
            Some(false)
        };
    }
    let mut task_virtual_addresses = HashMap::from([(init_task_virtual_address, 0)]);
    for active_task in active {
        if let Some(address) = active_task.kernel_virtual_address {
            task_virtual_addresses.insert(address, active_task.pid);
        }
    }
    for mut active_task in active.iter().cloned() {
        active_task.active_list_member = Some(true);
        if let Some(existing) = tasks
            .iter_mut()
            .find(|task| task.physical_address == active_task.physical_address)
        {
            existing.active_list_member = Some(true);
            existing.kernel_virtual_address = active_task.kernel_virtual_address;
        } else if tasks.len() < max_results {
            tasks.push(active_task);
        }
    }
    resolve_parent_pids(tasks, &task_virtual_addresses);
}

struct TaskListWalk {
    tasks: Vec<LinuxTask>,
    complete: bool,
    diagnostic: String,
}

fn extend_active_task_walk_from_candidates(
    mut walk: TaskListWalk,
    image: &MemoryImage,
    candidates: &[LinuxTask],
    head: u64,
    head_previous: u64,
    layout: &TaskLayout,
    direct_map_base: u64,
) -> TaskListWalk {
    const MAX_ACTIVE_TASKS: usize = 1_000_000;
    let mut used_offsets = walk
        .tasks
        .iter()
        .map(|task| task.file_offset)
        .collect::<HashSet<_>>();
    let mut visited_nodes = walk
        .tasks
        .iter()
        .filter_map(|task| task.kernel_virtual_address)
        .filter_map(|address| address.checked_add(layout.tasks as u64))
        .collect::<HashSet<_>>();
    while let Some(last) = walk.tasks.last() {
        let current = last.task_links[0];
        if current == head {
            walk.complete = last
                .kernel_virtual_address
                .and_then(|address| address.checked_add(layout.tasks as u64))
                == Some(head_previous);
            walk.diagnostic = if walk.complete {
                "candidate-backed task list closed with consistent forward/back links".into()
            } else {
                "candidate-backed task list reached the head with an inconsistent tail link".into()
            };
            return walk;
        }
        if walk.tasks.len() >= MAX_ACTIVE_TASKS
            || !is_kernel_pointer(current, layout.pointer_width)
            || !visited_nodes.insert(current)
        {
            walk.complete = false;
            walk.diagnostic = format!(
                "candidate-backed task list cycled or exceeded its safety bound at 0x{current:x}"
            );
            return walk;
        }
        let Some(previous) = last
            .kernel_virtual_address
            .and_then(|address| address.checked_add(layout.tasks as u64))
        else {
            walk.complete = false;
            walk.diagnostic = "the preceding task has no verified kernel virtual address".into();
            return walk;
        };
        if let Some(mut task) = read_x64_task_at_virtual(image, current, layout, direct_map_base) {
            if task.task_links[1] != previous {
                walk.complete = false;
                walk.diagnostic = format!(
                    "memory-backed task at 0x{current:x} has a backlink inconsistent with its predecessor"
                );
                return walk;
            }
            task.kernel_virtual_address = current.checked_sub(layout.tasks as u64);
            if used_offsets.insert(task.file_offset) {
                walk.tasks.push(task);
                continue;
            }
            walk.complete = false;
            walk.diagnostic = "memory-backed list traversal revisited a task object".into();
            return walk;
        }
        let matches = candidates
            .iter()
            .filter(|task| {
                task.task_links[1] == previous && !used_offsets.contains(&task.file_offset)
            })
            .collect::<Vec<_>>();
        if matches.len() != 1 {
            walk.complete = false;
            walk.diagnostic = format!(
                "candidate-backed task list stopped at 0x{current:x}: {} scanned candidates matched the preceding list link",
                matches.len()
            );
            return walk;
        }
        let Some(object_virtual) = current.checked_sub(layout.tasks as u64) else {
            walk.complete = false;
            walk.diagnostic = "candidate task object address underflowed".into();
            return walk;
        };
        let mut task = matches[0].clone();
        task.kernel_virtual_address = Some(object_virtual);
        used_offsets.insert(task.file_offset);
        walk.tasks.push(task);
    }
    walk.complete = false;
    walk.diagnostic = "candidate-backed task list has no starting entry".into();
    walk
}

fn read_x64_task_at_virtual(
    image: &MemoryImage,
    task_node_virtual: u64,
    layout: &TaskLayout,
    direct_map_base: u64,
) -> Option<LinuxTask> {
    let object_virtual = task_node_virtual.checked_sub(layout.tasks as u64)?;
    let physical = object_virtual.checked_sub(direct_map_base)?;
    let bytes = image.read_physical_range(physical, layout.size).ok()?;
    let file_offset = image.physical_to_file_offset(physical).unwrap_or(physical);
    let mut task = parse_task_candidate(&bytes, 0, file_offset, Some(physical), layout)?;
    task.kernel_virtual_address = Some(object_virtual);
    Some(task)
}

struct TaskListSearch {
    solutions: Vec<Vec<LinuxTask>>,
    states: usize,
    limit_hit: bool,
}

fn search_active_task_list_x64(
    image: &MemoryImage,
    candidates: &[LinuxTask],
    head: u64,
    head_next: u64,
    head_previous: u64,
    layout: &TaskLayout,
    direct_map_base: u64,
) -> TaskListSearch {
    const MAX_SEARCH_STATES: usize = 100_000;
    const MAX_SOLUTIONS: usize = 128;
    const MAX_TASK_LIST_DEPTH: usize = 4096;
    let mut by_previous: HashMap<u64, Vec<LinuxTask>> = HashMap::new();
    for task in candidates {
        by_previous
            .entry(task.task_links[1])
            .or_default()
            .push(task.clone());
    }
    let mut search = TaskListSearch {
        solutions: Vec::new(),
        states: 0,
        limit_hit: false,
    };
    search_active_task_list_x64_from(
        image,
        layout,
        direct_map_base,
        head,
        head_next,
        head_previous,
        &by_previous,
        Vec::new(),
        HashSet::new(),
        HashSet::new(),
        &mut search,
        MAX_SEARCH_STATES,
        MAX_SOLUTIONS,
        MAX_TASK_LIST_DEPTH,
    );
    search
}

#[allow(clippy::too_many_arguments)]
fn search_active_task_list_x64_from(
    image: &MemoryImage,
    layout: &TaskLayout,
    direct_map_base: u64,
    head: u64,
    current: u64,
    head_previous: u64,
    by_previous: &HashMap<u64, Vec<LinuxTask>>,
    path: Vec<LinuxTask>,
    mut visited_nodes: HashSet<u64>,
    mut used_offsets: HashSet<u64>,
    search: &mut TaskListSearch,
    max_states: usize,
    max_solutions: usize,
    max_depth: usize,
) {
    if search.states >= max_states || search.solutions.len() >= max_solutions {
        search.limit_hit = true;
        return;
    }
    search.states += 1;
    let previous = path
        .last()
        .and_then(|task| task.kernel_virtual_address)
        .and_then(|address| address.checked_add(layout.tasks as u64))
        .unwrap_or(head);
    if current == head {
        if !path.is_empty()
            && previous == head_previous
            && !search
                .solutions
                .iter()
                .any(|existing| same_task_path(existing, &path))
        {
            search.solutions.push(path);
        }
        return;
    }
    if path.len() >= max_depth
        || current < layout.tasks as u64
        || !is_kernel_pointer(current, layout.pointer_width)
        || !visited_nodes.insert(current)
    {
        if path.len() >= max_depth {
            search.limit_hit = true;
        }
        return;
    }

    if let Some(task) = read_x64_task_at_virtual(image, current, layout, direct_map_base)
        && task.task_links[1] == previous
        && !used_offsets.contains(&task.file_offset)
    {
        let mut next_path = path;
        let next = task.task_links[0];
        used_offsets.insert(task.file_offset);
        next_path.push(task);
        search_active_task_list_x64_from(
            image,
            layout,
            direct_map_base,
            head,
            next,
            head_previous,
            by_previous,
            next_path,
            visited_nodes,
            used_offsets,
            search,
            max_states,
            max_solutions,
            max_depth,
        );
        return;
    }

    let Some(matches) = by_previous.get(&previous) else {
        return;
    };
    let eligible = matches
        .iter()
        .filter(|candidate| {
            !used_offsets.contains(&candidate.file_offset)
                && is_kernel_pointer(candidate.task_links[0], layout.pointer_width)
        })
        .collect::<Vec<_>>();
    for candidate in eligible {
        let Some(object_virtual) = current.checked_sub(layout.tasks as u64) else {
            continue;
        };
        let mut task = candidate.clone();
        task.kernel_virtual_address = Some(object_virtual);
        let next = task.task_links[0];
        let mut next_path = path.clone();
        next_path.push(task);
        let mut next_used_offsets = used_offsets.clone();
        next_used_offsets.insert(candidate.file_offset);
        search_active_task_list_x64_from(
            image,
            layout,
            direct_map_base,
            head,
            next,
            head_previous,
            by_previous,
            next_path,
            visited_nodes.clone(),
            next_used_offsets,
            search,
            max_states,
            max_solutions,
            max_depth,
        );
        if search.limit_hit {
            return;
        }
    }
}

fn same_task_path(left: &[LinuxTask], right: &[LinuxTask]) -> bool {
    left.len() == right.len()
        && left.iter().zip(right).all(|(left, right)| {
            left.file_offset == right.file_offset
                && left.pid == right.pid
                && left.tgid == right.tgid
                && left.comm == right.comm
                && left.task_links == right.task_links
        })
}

fn common_task_prefix(paths: &[Vec<LinuxTask>]) -> Vec<LinuxTask> {
    let Some(first) = paths.first() else {
        return Vec::new();
    };
    let mut shared_len = first.len();
    for path in paths.iter().skip(1) {
        shared_len = shared_len.min(path.len());
        let mut index = 0;
        while index < shared_len
            && same_task_path(
                std::slice::from_ref(&first[index]),
                std::slice::from_ref(&path[index]),
            )
        {
            index += 1;
        }
        shared_len = index;
    }
    first[..shared_len].to_vec()
}

fn walk_active_task_nodes_partial(
    head: u64,
    head_next: u64,
    head_previous: u64,
    layout: &TaskLayout,
    mut read_task: impl FnMut(u64) -> Option<LinuxTask>,
) -> TaskListWalk {
    const MAX_ACTIVE_TASKS: usize = 1_000_000;
    let mut active = Vec::new();
    let mut visited = HashSet::new();
    let mut previous = head;
    let mut current = head_next;
    while current != head {
        if active.len() >= MAX_ACTIVE_TASKS {
            return TaskListWalk {
                tasks: active,
                complete: false,
                diagnostic: format!("task list exceeded the {MAX_ACTIVE_TASKS} entry safety bound"),
            };
        }
        if !visited.insert(current) || current < layout.tasks as u64 {
            return TaskListWalk {
                tasks: active,
                complete: false,
                diagnostic: format!(
                    "task list cycled or contained an invalid node at 0x{current:x}"
                ),
            };
        }
        let Some(object_virtual) = current.checked_sub(layout.tasks as u64) else {
            return TaskListWalk {
                tasks: active,
                complete: false,
                diagnostic: "task object address underflowed".into(),
            };
        };
        let Some(task) = read_task(object_virtual) else {
            return TaskListWalk {
                tasks: active,
                complete: false,
                diagnostic: format!(
                    "task object at virtual address 0x{object_virtual:x} could not be read or validated"
                ),
            };
        };
        if task.task_links[1] != previous {
            return TaskListWalk {
                tasks: active,
                complete: false,
                diagnostic: format!(
                    "task at 0x{object_virtual:x} has a backlink inconsistent with the preceding list node"
                ),
            };
        }
        previous = current;
        current = task.task_links[0];
        active.push(task);
    }
    let complete = previous == head_previous;
    TaskListWalk {
        tasks: active,
        complete,
        diagnostic: if complete {
            "forward/back links closed consistently".into()
        } else {
            "the list returned to its head with a tail link inconsistent with the head backlink"
                .into()
        },
    }
}

fn walk_active_task_nodes(
    head: u64,
    head_next: u64,
    head_previous: u64,
    layout: &TaskLayout,
    mut read_task: impl FnMut(u64) -> Option<LinuxTask>,
) -> Option<Vec<LinuxTask>> {
    const MAX_ACTIVE_TASKS: usize = 1_000_000;
    let mut active = Vec::new();
    let mut visited = HashSet::new();
    let mut previous = head;
    let mut current = head_next;
    while current != head {
        if active.len() >= MAX_ACTIVE_TASKS
            || !visited.insert(current)
            || current < layout.tasks as u64
        {
            return None;
        }
        let object_virtual = current.checked_sub(layout.tasks as u64)?;
        let task = read_task(object_virtual)?;
        if task.task_links[1] != previous || task.task_links[0] == 0 {
            return None;
        }
        previous = current;
        current = task.task_links[0];
        active.push(task);
    }
    (previous == head_previous).then_some(active)
}

fn resolve_parent_pids(tasks: &mut [LinuxTask], task_virtual_addresses: &HashMap<u64, u32>) {
    for task in tasks {
        task.parent_pid = task_virtual_addresses
            .get(&task.real_parent_pointer)
            .copied();
    }
}

pub(crate) fn linux_symbol_address(profile: &LinuxProfile, symbol: &str) -> Option<u64> {
    if let Some(system_map) = &profile.system_map
        && let Some(address) = system_map.lines().find_map(|line| {
            let mut fields = line.split_whitespace();
            let address = fields.next()?;
            let _kind = fields.next()?;
            (fields.next()? == symbol)
                .then(|| u64::from_str_radix(address, 16).ok())
                .flatten()
        })
    {
        return Some(address);
    }
    profile
        .isf
        .as_ref()?
        .pointer(&format!("/symbols/{symbol}/address"))?
        .as_u64()
}

pub(crate) fn visit_linux_profiles_with<T>(
    release: &str,
    banner: &str,
    mut compatible: impl FnMut(&LinuxProfile) -> Option<T>,
    mut visit: impl FnMut(LinuxProfile, T) -> Result<bool>,
) -> Result<bool>
where
    T: PartialEq + Clone,
{
    let mut roots = Vec::new();
    if let Some(paths) = std::env::var_os("MAE_SYMBOLS_DIRS") {
        roots.extend(std::env::split_paths(&paths));
    }
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        roots.push(home.join(".local/share/mae/symbols"));
        roots.push(home.join("profiles"));
    }
    roots.push(PathBuf::from("/usr/share/mae/symbols"));
    roots.sort();
    roots.dedup();

    let mut candidates = Vec::new();
    for root in &roots {
        collect_profile_candidates(root, 0, 4, &mut candidates);
    }
    candidates.sort();
    candidates.dedup();
    let mut seen_layouts = Vec::new();
    if visit_cached_linux_isf_with(
        release,
        banner,
        &mut compatible,
        &mut visit,
        &mut seen_layouts,
    )? {
        return Ok(true);
    }
    let mut local_attempts = 0;
    for candidate in candidates.into_iter().take(MAX_LOCAL_PROFILE_CANDIDATES) {
        let Some(profile) = load_local_profile_candidate(&candidate, release) else {
            continue;
        };
        let Some(layout) = compatible(&profile) else {
            continue;
        };
        if seen_layouts.contains(&layout) {
            continue;
        }
        seen_layouts.push(layout.clone());
        local_attempts += 1;
        if visit(profile, layout)? {
            return Ok(true);
        }
        if local_attempts >= MAX_LOCAL_PROFILE_SCAN_ATTEMPTS {
            break;
        }
    }
    visit_remote_linux_isfs_with(
        release,
        banner,
        &mut compatible,
        &mut visit,
        &mut seen_layouts,
    )
}

fn visit_cached_linux_isf_with<T>(
    release: &str,
    banner: &str,
    compatible: &mut impl FnMut(&LinuxProfile) -> Option<T>,
    visit: &mut impl FnMut(LinuxProfile, T) -> Result<bool>,
    seen_layouts: &mut Vec<T>,
) -> Result<bool>
where
    T: PartialEq + Clone,
{
    let cache_dir = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".local/share/mae/symbols/remote-linux");
    let banner_id = sha256_hex(banner.as_bytes());
    let cache_path = cache_dir.join(format!("{banner_id}.json.xz"));
    let metadata_path = cache_dir.join(format!("{banner_id}.source.json"));
    let Some(profile) = load_cached_isf(&cache_path, &metadata_path, release, banner)? else {
        return Ok(false);
    };
    let Some(layout) = compatible(&profile) else {
        return Ok(false);
    };
    if seen_layouts.contains(&layout) {
        return Ok(false);
    }
    seen_layouts.push(layout.clone());
    visit(profile, layout)
}

#[cfg(test)]
fn visit_profiles_until<T>(
    profiles: impl IntoIterator<Item = LinuxProfile>,
    compatible: &mut impl FnMut(&LinuxProfile) -> Option<T>,
    visit: &mut impl FnMut(LinuxProfile, T) -> Result<bool>,
) -> Result<bool> {
    for profile in profiles {
        if let Some(layout) = compatible(&profile)
            && visit(profile, layout)?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
fn select_compatible_profile<T>(
    profiles: impl IntoIterator<Item = LinuxProfile>,
    compatible: &mut impl FnMut(&LinuxProfile) -> Option<T>,
) -> Option<(LinuxProfile, T)> {
    for profile in profiles {
        if let Some(layout) = compatible(&profile) {
            return Some((profile, layout));
        }
    }
    None
}

fn visit_remote_linux_isfs_with<T>(
    release: &str,
    banner: &str,
    compatible: &mut impl FnMut(&LinuxProfile) -> Option<T>,
    visit: &mut impl FnMut(LinuxProfile, T) -> Result<bool>,
    seen_layouts: &mut Vec<T>,
) -> Result<bool>
where
    T: PartialEq + Clone,
{
    let cache_dir = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".local/share/mae/symbols/remote-linux");
    let banner_id = sha256_hex(banner.as_bytes());
    let cache_path = cache_dir.join(format!("{banner_id}.json.xz"));
    let metadata_path = cache_dir.join(format!("{banner_id}.source.json"));
    let mut attempted_urls = std::collections::HashSet::new();
    let mut remote_attempts = 0;
    if let Some(profile) = load_cached_isf(&cache_path, &metadata_path, release, banner)? {
        let cached_source = profile.source.clone();
        if let Some((_, source_url)) = cached_source.split_once(" (source: ")
            && let Some(source_url) = source_url.strip_suffix(')')
        {
            attempted_urls.insert(source_url.to_string());
        }
        if let Some(layout) = compatible(&profile)
            && !seen_layouts.contains(&layout)
        {
            seen_layouts.push(layout.clone());
            remote_attempts += 1;
            if visit(profile, layout)? {
                return Ok(true);
            }
        }
    }
    if std::env::var_os("MAE_DISABLE_SYMBOL_DOWNLOAD").is_some() {
        return Ok(false);
    }

    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(10))
        .timeout_read(Duration::from_secs(30))
        .timeout_write(Duration::from_secs(30))
        .build();
    let index_url = "https://raw.githubusercontent.com/Abyss-W4tcher/volatility3-symbols/master/banners/banners_plain.json";
    let Some(index_bytes) = get_limited(&agent, index_url, 16 * 1024 * 1024) else {
        return Ok(false);
    };
    let Ok(index) = serde_json::from_slice::<serde_json::Value>(&index_bytes) else {
        return Ok(false);
    };
    let Some(urls) = index.get(banner).and_then(serde_json::Value::as_array) else {
        return Ok(false);
    };
    fs::create_dir_all(&cache_dir)?;
    for (candidate_index, url) in urls
        .iter()
        .filter_map(serde_json::Value::as_str)
        .enumerate()
        .take(16)
    {
        if remote_attempts >= MAX_REMOTE_PROFILE_SCAN_ATTEMPTS {
            break;
        }
        if !url
            .starts_with("https://github.com/Abyss-W4tcher/volatility3-symbols/releases/download/")
            || !attempted_urls.insert(url.to_string())
        {
            continue;
        }
        let Some(compressed) = get_limited(&agent, url, 64 * 1024 * 1024) else {
            continue;
        };
        let temporary_path = cache_path.with_extension(format!(
            "{}.{}.json.xz.tmp",
            std::process::id(),
            candidate_index
        ));
        fs::write(&temporary_path, &compressed)?;
        let Some(mut profile) = load_isf_profile(&temporary_path, release)? else {
            let _ = fs::remove_file(&temporary_path);
            continue;
        };
        let Some(layout) = compatible(&profile) else {
            let _ = fs::remove_file(&temporary_path);
            continue;
        };
        if seen_layouts.contains(&layout) {
            let _ = fs::remove_file(&temporary_path);
            continue;
        }
        seen_layouts.push(layout.clone());
        remote_attempts += 1;
        if fs::rename(&temporary_path, &cache_path).is_err() {
            let _ = fs::remove_file(&temporary_path);
            continue;
        }
        let metadata = serde_json::json!({
            "banner":banner,
            "source_url":url,
            "compressed_sha256":sha256_hex(&compressed),
        });
        let temporary_metadata = metadata_path.with_extension("source.json.tmp");
        fs::write(&temporary_metadata, serde_json::to_vec(&metadata)?)?;
        fs::rename(&temporary_metadata, &metadata_path)?;
        profile.source = format!("{} (source: {url})", cache_path.display());
        if visit(profile, layout)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn get_limited(agent: &ureq::Agent, url: &str, limit: usize) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    agent
        .get(url)
        .set("User-Agent", "MAE-memory-analysis")
        .call()
        .ok()?
        .into_reader()
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() <= limit).then_some(bytes)
}

fn load_cached_isf(
    path: &Path,
    metadata_path: &Path,
    release: &str,
    banner: &str,
) -> Result<Option<LinuxProfile>> {
    let Ok(metadata) = fs::read(metadata_path) else {
        return Ok(None);
    };
    let Ok(metadata) = serde_json::from_slice::<serde_json::Value>(&metadata) else {
        return Ok(None);
    };
    if metadata.get("banner").and_then(serde_json::Value::as_str) != Some(banner) {
        return Ok(None);
    }
    let Some(expected_hash) = metadata
        .get("compressed_sha256")
        .and_then(serde_json::Value::as_str)
    else {
        return Ok(None);
    };
    let Ok(compressed) = fs::read(path) else {
        return Ok(None);
    };
    if sha256_hex(&compressed) != expected_hash {
        return Ok(None);
    }
    let Some(mut profile) = load_isf_profile(path, release)? else {
        return Ok(None);
    };
    if let Some(source) = metadata
        .get("source_url")
        .and_then(serde_json::Value::as_str)
    {
        profile.source = format!("{} (source: {source})", path.display());
    }
    Ok(Some(profile))
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn load_isf_profile(path: &Path, release: &str) -> Result<Option<LinuxProfile>> {
    let Ok(file) = File::open(path) else {
        return Ok(None);
    };
    let decoder = XzDecoder::new(file);
    let mut limited = decoder.take(512 * 1024 * 1024 + 1);
    let mut contents = Vec::new();
    if limited.read_to_end(&mut contents).is_err() || contents.len() > 512 * 1024 * 1024 {
        return Ok(None);
    }
    let Ok(isf) = serde_json::from_slice::<serde_json::Value>(&contents) else {
        return Ok(None);
    };
    let expected_name = format!("vmlinux-{release}");
    let identity_matches = isf
        .pointer("/metadata/linux/types")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|types| {
            types.iter().any(|entry| {
                entry.get("name").and_then(serde_json::Value::as_str) == Some(&expected_name)
            })
        });
    if !identity_matches {
        return Ok(None);
    }
    Ok(Some(LinuxProfile {
        source: path.display().to_string(),
        dwarf: String::new(),
        isf: Some(isf),
        system_map: None,
    }))
}

#[cfg(test)]
fn find_profile_in_roots(release: &str, roots: &[PathBuf]) -> Result<Option<LinuxProfile>> {
    Ok(find_profiles_in_roots(release, roots)?.into_iter().next())
}

#[cfg(test)]
fn find_profiles_in_roots(release: &str, roots: &[PathBuf]) -> Result<Vec<LinuxProfile>> {
    let mut candidates = Vec::new();
    for root in roots {
        collect_profile_candidates(root, 0, 4, &mut candidates);
    }
    candidates.sort();
    candidates.dedup();

    Ok(candidates
        .into_iter()
        .take(MAX_LOCAL_PROFILE_CANDIDATES)
        .filter_map(|candidate| load_local_profile_candidate(&candidate, release))
        .collect())
}

fn load_local_profile_candidate(candidate: &Path, release: &str) -> Option<LinuxProfile> {
    if candidate.is_dir() {
        let entries = fs::read_dir(candidate)
            .ok()?
            .filter_map(|entry| entry.ok())
            .collect::<Vec<_>>();
        let expected_map = format!("System.map-{release}");
        if !entries
            .iter()
            .any(|entry| entry.file_name().to_str() == Some(expected_map.as_str()))
        {
            return None;
        }
        let dwarf_path = entries
            .iter()
            .find(|entry| entry.file_name() == "module.dwarf")?
            .path();
        return Some(LinuxProfile {
            source: candidate.display().to_string(),
            dwarf: fs::read_to_string(dwarf_path).ok()?,
            isf: None,
            system_map: entries
                .iter()
                .find(|entry| entry.file_name().to_str() == Some(expected_map.as_str()))
                .and_then(|entry| read_text_file_bounded(&entry.path(), MAX_SYSTEM_MAP_SIZE)),
        });
    }

    let file = File::open(candidate).ok()?;
    let mut archive = ZipArchive::new(file).ok()?;
    let entry_names = archive.file_names().map(str::to_string).collect::<Vec<_>>();
    let expected_map = format!("System.map-{release}");
    if !entry_names
        .iter()
        .any(|name| name.rsplit('/').next() == Some(expected_map.as_str()))
    {
        return None;
    }
    let dwarf_name = entry_names
        .iter()
        .find(|name| name.rsplit('/').next() == Some("module.dwarf"))?;
    let mut dwarf_file = archive.by_name(dwarf_name).ok()?;
    if dwarf_file.size() > 256 * 1024 * 1024 {
        return None;
    }
    let mut dwarf = String::new();
    dwarf_file.read_to_string(&mut dwarf).ok()?;
    drop(dwarf_file);
    let mut map_file = archive
        .by_name(
            entry_names
                .iter()
                .find(|name| name.rsplit('/').next() == Some(expected_map.as_str()))?,
        )
        .ok()?;
    if map_file.size() > MAX_SYSTEM_MAP_SIZE {
        return None;
    }
    let mut system_map = String::new();
    map_file.read_to_string(&mut system_map).ok()?;
    Some(LinuxProfile {
        source: candidate.display().to_string(),
        dwarf,
        isf: None,
        system_map: Some(system_map),
    })
}

fn read_text_file_bounded(path: &Path, max_size: u64) -> Option<String> {
    if fs::metadata(path).ok()?.len() > max_size {
        return None;
    }
    fs::read_to_string(path).ok()
}

fn collect_profile_candidates(root: &Path, depth: usize, max_depth: usize, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    let mut entries = entries.filter_map(|entry| entry.ok()).collect::<Vec<_>>();
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_file()
            && path
                .extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case("zip"))
        {
            out.push(path);
        } else if file_type.is_dir() && depth < max_depth {
            let has_profile_parts = path.join("module.dwarf").is_file();
            if has_profile_parts {
                out.push(path.clone());
            }
            collect_profile_candidates(&path, depth + 1, max_depth, out);
        }
    }
}

pub(crate) fn parse_task_layout_from_profile(profile: &LinuxProfile) -> Option<TaskLayout> {
    if let Some(isf) = &profile.isf {
        return parse_task_layout_isf(isf);
    }
    parse_task_layout(&profile.dwarf)
}

fn parse_task_layout_isf(isf: &serde_json::Value) -> Option<TaskLayout> {
    let task = isf.pointer("/user_types/task_struct")?;
    let get_offset = |name: &str| {
        task.get("fields")?
            .get(name)?
            .get("offset")?
            .as_u64()
            .and_then(|value| usize::try_from(value).ok())
    };
    let size = task
        .get("size")?
        .as_u64()
        .and_then(|v| usize::try_from(v).ok())?;
    let comm_type = task.get("fields")?.get("comm")?.get("type")?;
    let comm_len = comm_type
        .get("count")?
        .as_u64()
        .and_then(|v| usize::try_from(v).ok())?;
    let pointer_width = isf_pointer_width(isf)?;
    let layout = TaskLayout {
        size,
        alignment: if pointer_width == 8 { 64 } else { 8 },
        pointer_width,
        state: get_offset("__state").or_else(|| get_offset("state"))?,
        stack: get_offset("stack")?,
        tasks: get_offset("tasks")?,
        pid: get_offset("pid")?,
        tgid: get_offset("tgid")?,
        flags: get_offset("flags"),
        exit_state: get_offset("exit_state"),
        start_time_ns: ["start_boottime", "real_start_time", "start_time"]
            .into_iter()
            .find_map(|name| {
                let field = task.get("fields")?.get(name)?;
                let offset = field.get("offset")?.as_u64()?.try_into().ok()?;
                let type_name = field.get("type")?.get("name")?.as_str()?;
                let type_size = isf
                    .pointer(&format!("/base_types/{type_name}/size"))?
                    .as_u64()?;
                (type_size == 8).then_some(offset)
            }),
        real_parent: get_offset("real_parent")?,
        comm: get_offset("comm")?,
        comm_len,
    };
    if !matches!(layout.pointer_width, 4 | 8)
        || layout.size < 256
        || layout.size > 1024 * 1024
        || layout.comm_len == 0
        || layout.comm_len > 64
        || [
            layout.state,
            layout.stack,
            layout.tasks,
            layout.pid,
            layout.tgid,
            layout.real_parent,
            layout.comm,
        ]
        .into_iter()
        .any(|offset| offset >= layout.size)
        || layout
            .tasks
            .checked_add(layout.pointer_width.checked_mul(2)?)
            .is_none_or(|end| end > layout.size)
        || [layout.stack, layout.real_parent]
            .into_iter()
            .any(|offset| {
                offset
                    .checked_add(layout.pointer_width)
                    .is_none_or(|end| end > layout.size)
            })
        || layout
            .flags
            .is_some_and(|offset| offset.checked_add(4).is_none_or(|end| end > layout.size))
        || layout
            .start_time_ns
            .is_some_and(|offset| offset.checked_add(8).is_none_or(|end| end > layout.size))
        || layout
            .exit_state
            .is_some_and(|offset| offset.checked_add(4).is_none_or(|end| end > layout.size))
    {
        return None;
    }
    Some(layout)
}

pub(crate) fn isf_pointer_width(isf: &serde_json::Value) -> Option<usize> {
    [
        "long unsigned int",
        "unsigned long int",
        "long int",
        "unsigned long",
    ]
    .into_iter()
    .find_map(|name| {
        isf.pointer(&format!("/base_types/{name}/size"))
            .and_then(serde_json::Value::as_u64)
            .and_then(|width| usize::try_from(width).ok())
    })
    .filter(|width| matches!(width, 4 | 8))
}

fn parse_task_layout(dwarf: &str) -> Option<TaskLayout> {
    let lines = dwarf.lines().collect::<Vec<_>>();
    let mut in_task_struct = false;
    let mut size = None;
    let mut alignment = None;
    let mut fields = Vec::new();
    let mut comm_type = None;
    let mut stack_type = None;
    for line in &lines {
        if line.contains("DW_TAG_structure_type> DW_AT_name<task_struct>") {
            in_task_struct = true;
            size = attribute_usize(line, "DW_AT_byte_size");
            alignment = attribute_usize(line, "DW_AT_alignment");
            continue;
        }
        if in_task_struct && line.starts_with("<1>") {
            break;
        }
        if !in_task_struct || !line.contains("DW_TAG_member") {
            continue;
        }
        let Some(name) = attribute_text(line, "DW_AT_name") else {
            continue;
        };
        let Some(offset) = attribute_usize(line, "DW_AT_data_member_location") else {
            continue;
        };
        fields.push((name.to_string(), offset));
        if name == "comm" {
            comm_type = type_reference(line, "DW_AT_type");
        } else if name == "stack" {
            stack_type = type_reference(line, "DW_AT_type");
        }
    }

    let mut comm_len = None;
    if let Some(type_id) = comm_type {
        let type_id = format!("0x{type_id:x}");
        let mut in_array = false;
        for line in &lines {
            if line.starts_with("<1>") && line.contains("DW_TAG_array_type") {
                in_array = die_identifier(line) == Some(type_id.as_str());
                continue;
            }
            if in_array && line.starts_with("<1>") {
                in_array = false;
            }
            if in_array && let Some(upper) = attribute_usize(line, "DW_AT_upper_bound") {
                comm_len = Some(upper.saturating_add(1));
                break;
            }
        }
    }

    let field = |name: &str| {
        fields
            .iter()
            .find(|(field, _)| field == name)
            .map(|(_, offset)| *offset)
    };
    let pointer_width = dwarf_type_size(&lines, stack_type?, 0)?;
    let layout = TaskLayout {
        size: size?,
        alignment: alignment?,
        pointer_width,
        // Linux renamed task_struct.state to __state in newer kernels.
        // Older profiles (including 2.6.x) expose only the original name.
        state: field("__state").or_else(|| field("state"))?,
        stack: field("stack")?,
        tasks: field("tasks")?,
        pid: field("pid")?,
        tgid: field("tgid")?,
        flags: field("flags"),
        exit_state: field("exit_state"),
        start_time_ns: None,
        real_parent: field("real_parent")?,
        comm: field("comm")?,
        comm_len: comm_len?,
    };
    if !matches!(layout.pointer_width, 4 | 8)
        || layout.alignment == 0
        || !layout.alignment.is_power_of_two()
        || layout.comm_len == 0
        || layout.comm_len > 64
        || layout.size > 1024 * 1024
        || [
            layout.state,
            layout.stack,
            layout.tasks,
            layout.pid,
            layout.tgid,
            layout.real_parent,
            layout.comm,
        ]
        .into_iter()
        .any(|offset| offset >= layout.size)
        || layout
            .flags
            .is_some_and(|offset| offset.checked_add(4).is_none_or(|end| end > layout.size))
        || layout
            .exit_state
            .is_some_and(|offset| offset.checked_add(4).is_none_or(|end| end > layout.size))
        || layout
            .tasks
            .checked_add(layout.pointer_width.checked_mul(2)?)
            .is_none_or(|end| end > layout.size)
        || [layout.stack, layout.real_parent]
            .into_iter()
            .any(|offset| {
                offset
                    .checked_add(layout.pointer_width)
                    .is_none_or(|end| end > layout.size)
            })
    {
        return None;
    }
    Some(layout)
}

pub(crate) fn dwarf_type_size(lines: &[&str], type_id: usize, depth: usize) -> Option<usize> {
    if depth > 8 {
        return None;
    }
    let wanted = format!("0x{type_id:x}");
    let line = lines
        .iter()
        .find(|line| line.starts_with("<1>") && die_identifier(line) == Some(wanted.as_str()))?;
    attribute_usize(line, "DW_AT_byte_size").or_else(|| {
        type_reference(line, "DW_AT_type").and_then(|next| dwarf_type_size(lines, next, depth + 1))
    })
}

pub(crate) fn parse_task_candidate(
    bytes: &[u8],
    base: usize,
    file_offset: u64,
    physical_address: Option<u64>,
    layout: &TaskLayout,
) -> Option<LinuxTask> {
    let comm_bytes = bytes.get(base + layout.comm..base + layout.comm + layout.comm_len)?;
    let comm_len = comm_bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(comm_bytes.len());
    if comm_len == 0
        || !comm_bytes[..comm_len]
            .iter()
            .all(|byte| byte.is_ascii_graphic() || *byte == b' ')
    {
        return None;
    }
    let pid = read_u32(bytes, base + layout.pid)?;
    let tgid = read_u32(bytes, base + layout.tgid)?;
    if pid > MAX_PID || tgid > pid || (pid > 0 && tgid == 0) {
        return None;
    }
    let state = read_u32(bytes, base + layout.state)?;
    if state > 0x1_0000 {
        return None;
    }
    let flink = read_pointer(bytes, base + layout.tasks, layout.pointer_width)?;
    let blink = read_pointer(
        bytes,
        base + layout.tasks + layout.pointer_width,
        layout.pointer_width,
    )?;
    let parent = read_pointer(bytes, base + layout.real_parent, layout.pointer_width)?;
    let stack = read_pointer(bytes, base + layout.stack, layout.pointer_width)?;
    let flags = layout
        .flags
        .and_then(|offset| read_u32(bytes, base + offset));
    let start_time_ns = layout
        .start_time_ns
        .and_then(|offset| read_u64(bytes, base + offset));
    let exit_state = layout
        .exit_state
        .and_then(|offset| read_u32(bytes, base + offset));
    if !is_kernel_pointer(flink, layout.pointer_width)
        || !is_kernel_pointer(blink, layout.pointer_width)
        || !is_kernel_pointer(parent, layout.pointer_width)
    {
        return None;
    }
    let strong_stack_pointer = is_kernel_pointer(stack, layout.pointer_width) && stack & 0xf == 0;
    let partial_stack_pointer =
        stack == 0 && pid > 0 && comm_bytes[..comm_len].iter().any(u8::is_ascii_alphanumeric);
    if pid == 0 {
        if !comm_bytes[..comm_len].starts_with(b"swapper") || !strong_stack_pointer {
            return None;
        }
    } else if !strong_stack_pointer && !partial_stack_pointer {
        return None;
    }
    Some(LinuxTask {
        file_offset,
        physical_address,
        pid,
        tgid,
        flags,
        start_time_ns,
        exit_state,
        parent_pid: None,
        comm: String::from_utf8_lossy(&comm_bytes[..comm_len]).into_owned(),
        credentials: None,
        credentials_status: "not_attempted",
        validation: if strong_stack_pointer {
            "structure_validated"
        } else {
            "partial_stack_pointer_missing"
        },
        real_parent_pointer: parent,
        task_links: [flink, blink],
        kernel_virtual_address: None,
        active_list_member: None,
        thread_group_member: None,
    })
}

pub(crate) fn attribute_text<'a>(line: &'a str, attribute: &str) -> Option<&'a str> {
    line.split_once(&format!("{attribute}<"))?
        .1
        .split_once('>')
        .map(|(value, _)| value)
}

pub(crate) fn attribute_usize(line: &str, attribute: &str) -> Option<usize> {
    let value = attribute_text(line, attribute)?.split_whitespace().next()?;
    if let Some(hex) = value.strip_prefix("0x") {
        usize::from_str_radix(hex, 16).ok()
    } else {
        value.parse().ok()
    }
}

pub(crate) fn type_reference(line: &str, attribute: &str) -> Option<usize> {
    let value = line
        .split_once(&format!("{attribute}<<"))?
        .1
        .split_once('>')?
        .0;
    usize::from_str_radix(value.strip_prefix("0x")?, 16).ok()
}

pub(crate) fn die_identifier(line: &str) -> Option<&str> {
    Some(line.split_once("<1><")?.1.split_once('>')?.0)
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset + 8)?.try_into().ok()?,
    ))
}

fn read_pointer(bytes: &[u8], offset: usize, pointer_width: usize) -> Option<u64> {
    match pointer_width {
        4 => Some(read_u32(bytes, offset)? as u64),
        8 => read_u64(bytes, offset),
        _ => None,
    }
}

pub(crate) fn is_kernel_pointer(pointer: u64, pointer_width: usize) -> bool {
    match pointer_width {
        4 => pointer >= 0x8000_0000 && pointer <= u32::MAX as u64 && pointer & 3 == 0,
        8 => pointer >= 0xff00_0000_0000_0000 && pointer & 7 == 0,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn synthetic_list_task(pid: u32, next: u64, previous: u64) -> LinuxTask {
        LinuxTask {
            file_offset: pid as u64 * 0x1000,
            physical_address: Some(pid as u64 * 0x1000),
            pid,
            tgid: pid,
            flags: None,
            start_time_ns: None,
            exit_state: None,
            parent_pid: None,
            comm: format!("task{pid}"),
            credentials: None,
            credentials_status: "not_attempted",
            validation: "structure_validated",
            real_parent_pointer: 0x8000_1000,
            task_links: [next, previous],
            kernel_virtual_address: None,
            active_list_member: None,
            thread_group_member: None,
        }
    }

    #[test]
    fn groups_linux_tasks_by_tgid_without_hiding_partial_membership() {
        let mut leader = synthetic_list_task(10, 0, 0);
        leader.comm = "worker".into();
        leader.active_list_member = Some(true);
        let mut thread = synthetic_list_task(11, 0, 0);
        thread.tgid = 10;
        thread.active_list_member = Some(true);
        let mut stale_thread = synthetic_list_task(12, 0, 0);
        stale_thread.tgid = 10;
        stale_thread.active_list_member = Some(false);
        let mut missing_leader_group = synthetic_list_task(21, 0, 0);
        missing_leader_group.tgid = 20;

        let groups = group_linux_tasks(&[thread, missing_leader_group, stale_thread, leader]);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].tgid, 10);
        assert_eq!(groups[0].leader_pid, Some(10));
        assert_eq!(groups[0].leader_comm.as_deref(), Some("worker"));
        assert_eq!(groups[0].thread_pids, [11, 12]);
        assert_eq!(groups[0].task_count, 3);
        assert_eq!(groups[0].active_task_count, 2);
        assert_eq!(groups[0].inactive_task_count, 1);
        assert_eq!(groups[0].unknown_task_count, 0);
        assert_eq!(groups[1].tgid, 20);
        assert_eq!(groups[1].leader_pid, None);
        assert_eq!(groups[1].thread_pids, [21]);
        assert_eq!(groups[1].unknown_task_count, 1);
    }

    #[test]
    fn active_task_list_requires_a_closed_backlink_consistent_cycle() {
        let layout = TaskLayout {
            size: 64,
            alignment: 4,
            pointer_width: 4,
            state: 0,
            stack: 4,
            tasks: 8,
            pid: 16,
            tgid: 20,
            flags: None,
            start_time_ns: None,
            exit_state: None,
            real_parent: 24,
            comm: 32,
            comm_len: 16,
        };
        let head = 0x8000_1000;
        let first = 0x8000_2008;
        let second = 0x8000_3008;
        let mut records = HashMap::from([
            (first - 8, synthetic_list_task(1, second, head)),
            (second - 8, synthetic_list_task(2, head, first)),
        ]);
        let active = walk_active_task_nodes(head, first, second, &layout, |address| {
            records.get(&address).cloned()
        })
        .unwrap();
        assert_eq!(
            active.iter().map(|task| task.pid).collect::<Vec<_>>(),
            [1, 2]
        );

        records.get_mut(&(second - 8)).unwrap().task_links[1] = head;
        assert!(
            walk_active_task_nodes(head, first, second, &layout, |address| {
                records.get(&address).cloned()
            })
            .is_none()
        );
    }

    #[test]
    fn partial_task_list_walk_keeps_only_the_valid_prefix() {
        let layout = TaskLayout {
            size: 64,
            alignment: 8,
            pointer_width: 8,
            state: 0,
            stack: 8,
            tasks: 16,
            pid: 32,
            tgid: 36,
            flags: None,
            start_time_ns: None,
            exit_state: None,
            real_parent: 40,
            comm: 48,
            comm_len: 16,
        };
        let head = 0xffff_ffff_8000_1000;
        let first = 0xffff_8880_0000_2010;
        let second = 0xffff_8880_0000_3010;
        let first_task = synthetic_list_task(1, second, head);
        let walk = walk_active_task_nodes_partial(head, first, second, &layout, |address| {
            (address == first - 16).then(|| first_task.clone())
        });
        assert!(!walk.complete);
        assert_eq!(
            walk.tasks.iter().map(|task| task.pid).collect::<Vec<_>>(),
            [1]
        );
        assert!(walk.diagnostic.contains("could not be read or validated"));
    }

    #[test]
    fn candidate_crosswalk_extends_only_unique_reciprocal_links() {
        let layout = TaskLayout {
            size: 64,
            alignment: 8,
            pointer_width: 8,
            state: 0,
            stack: 8,
            tasks: 16,
            pid: 32,
            tgid: 36,
            flags: None,
            start_time_ns: None,
            exit_state: None,
            real_parent: 40,
            comm: 48,
            comm_len: 16,
        };
        let head = 0xffff_ffff_8000_1000;
        let first = 0xffff_8880_0000_2010;
        let second = 0xffff_8880_0000_3010;
        let mut prefix_task = synthetic_list_task(1, second, head);
        prefix_task.kernel_virtual_address = Some(first - 16);
        let prefix = TaskListWalk {
            tasks: vec![prefix_task],
            complete: false,
            diagnostic: "direct mapping stopped".into(),
        };
        let second_task = synthetic_list_task(2, head, first);
        let directory = tempfile::tempdir().unwrap();
        let image_path = directory.path().join("linux.raw");
        std::fs::write(&image_path, vec![0u8; 0x10_000]).unwrap();
        let image = MemoryImage::open(&image_path).unwrap();
        let direct_map_base = 0xffff_8880_0000_0000;
        let completed = extend_active_task_walk_from_candidates(
            prefix,
            &image,
            std::slice::from_ref(&second_task),
            head,
            second,
            &layout,
            direct_map_base,
        );
        assert!(completed.complete);
        assert_eq!(
            completed
                .tasks
                .iter()
                .map(|task| task.pid)
                .collect::<Vec<_>>(),
            [1, 2]
        );

        let ambiguous = extend_active_task_walk_from_candidates(
            TaskListWalk {
                tasks: vec![{
                    let mut task = synthetic_list_task(1, second, head);
                    task.kernel_virtual_address = Some(first - 16);
                    task
                }],
                complete: false,
                diagnostic: "direct mapping stopped".into(),
            },
            &image,
            &[second_task.clone(), second_task],
            head,
            second,
            &layout,
            direct_map_base,
        );
        assert!(!ambiguous.complete);
        assert_eq!(ambiguous.tasks.len(), 1);
    }

    #[test]
    fn x64_list_search_uses_successor_evidence_to_reject_a_decoy() {
        let layout = TaskLayout {
            size: 64,
            alignment: 8,
            pointer_width: 8,
            state: 0,
            stack: 8,
            tasks: 16,
            pid: 32,
            tgid: 36,
            flags: None,
            start_time_ns: None,
            exit_state: None,
            real_parent: 40,
            comm: 48,
            comm_len: 16,
        };
        let directory = tempfile::tempdir().unwrap();
        let image_path = directory.path().join("linux.raw");
        std::fs::write(&image_path, vec![0u8; 0x10_000]).unwrap();
        let image = MemoryImage::open(&image_path).unwrap();
        let head = 0xffff_ffff_8000_1000;
        let first = 0xffff_8880_0000_2010;
        let second = 0xffff_8880_0000_3010;
        let orphan = 0xffff_8880_0000_4010;
        let first_task = synthetic_list_task(1, second, head);
        let second_task = synthetic_list_task(2, head, first);
        let decoy_task = synthetic_list_task(99, orphan, head);
        let search = search_active_task_list_x64(
            &image,
            &[first_task, second_task, decoy_task],
            head,
            first,
            second,
            &layout,
            0xffff_8880_0000_0000,
        );
        assert!(!search.limit_hit);
        assert_eq!(search.solutions.len(), 1);
        assert_eq!(
            search.solutions[0]
                .iter()
                .map(|task| task.pid)
                .collect::<Vec<_>>(),
            [1, 2]
        );
    }

    #[test]
    fn resolves_linux_parent_pids_only_from_known_task_addresses() {
        let mut tasks = vec![
            LinuxTask {
                file_offset: 0,
                physical_address: Some(0),
                pid: 1,
                tgid: 1,
                flags: None,
                start_time_ns: None,
                exit_state: None,
                parent_pid: None,
                comm: "init".into(),
                credentials: None,
                credentials_status: "not_attempted",
                validation: "structure_validated",
                real_parent_pointer: 0x8000_1000,
                task_links: [0, 0],
                kernel_virtual_address: Some(0x8000_2000),
                active_list_member: Some(true),
                thread_group_member: None,
            },
            LinuxTask {
                file_offset: 1,
                physical_address: Some(1),
                pid: 2,
                tgid: 2,
                flags: None,
                start_time_ns: None,
                exit_state: None,
                parent_pid: None,
                comm: "child".into(),
                credentials: None,
                credentials_status: "not_attempted",
                validation: "structure_validated",
                real_parent_pointer: 0x8000_2000,
                task_links: [0, 0],
                kernel_virtual_address: Some(0x8000_3000),
                active_list_member: Some(true),
                thread_group_member: None,
            },
        ];
        resolve_parent_pids(
            &mut tasks,
            &HashMap::from([(0x8000_1000, 0), (0x8000_2000, 1)]),
        );
        assert_eq!(tasks[0].parent_pid, Some(0));
        assert_eq!(tasks[1].parent_pid, Some(1));
    }

    #[test]
    fn accepts_only_aligned_x64_kernel_and_direct_map_relocations() {
        assert!(linux_symbol_runtime_matches(
            0xffff_ffff_8320_fbc0,
            0xffff_ffff_8ba0_fbc0
        ));
        assert!(!linux_symbol_runtime_matches(
            0xffff_ffff_8320_fbc0,
            0xffff_ffff_8ba1_0000
        ));
        let base = 0xffff_9edf_4000_0000;
        let physical = 0xc027_b300;
        let tasks_offset = 2256;
        let object_virtual = base + physical;
        let node_virtual = object_virtual + tasks_offset as u64;
        assert_eq!(
            x64_direct_map_base(node_virtual, tasks_offset, physical),
            Some(base)
        );
        assert_eq!(
            x64_direct_map_base(node_virtual, tasks_offset, physical + 0x8000),
            None
        );

        let la57_base = 0xff11_0000_0000_0000;
        let la57_node_virtual = la57_base + physical + tasks_offset as u64;
        assert_eq!(
            x64_direct_map_base(la57_node_virtual, tasks_offset, physical),
            Some(la57_base)
        );
        assert!(is_kernel_pointer(0xff11_0000_0527_a9d0, 8));
        assert!(is_kernel_pointer(0xffff_ffff_8320_fbc0, 8));
        assert!(!is_kernel_pointer(0x0000_8000_0000_0000, 8));
        assert!(!is_kernel_pointer(0xff11_0000_0527_a9d1, 8));
    }

    const DWARF: &str = "\
<1><0x10><DW_TAG_structure_type> DW_AT_name<task_struct> DW_AT_byte_size<0x00001000> DW_AT_alignment<64>
<2><0x11><DW_TAG_member> DW_AT_name<__state> DW_AT_data_member_location<24>
<2><0x17><DW_TAG_member> DW_AT_name<stack> DW_AT_type<<0x30>> DW_AT_data_member_location<32>
<2><0x12><DW_TAG_member> DW_AT_name<tasks> DW_AT_data_member_location<2256>
<2><0x13><DW_TAG_member> DW_AT_name<pid> DW_AT_data_member_location<2456>
<2><0x14><DW_TAG_member> DW_AT_name<tgid> DW_AT_data_member_location<2460>
<2><0x15><DW_TAG_member> DW_AT_name<real_parent> DW_AT_data_member_location<2472>
<2><0x16><DW_TAG_member> DW_AT_name<comm> DW_AT_type<<0x00000020>> DW_AT_data_member_location<2960>
<1><0x20><DW_TAG_array_type> DW_AT_type<<0x00000044>>
<2><0x21><DW_TAG_subrange_type> DW_AT_upper_bound<15>
<1><0x30><DW_TAG_pointer_type> DW_AT_byte_size<8>
";

    #[test]
    fn parses_required_task_struct_fields_from_profile_dwarf() {
        let layout = parse_task_layout(DWARF).unwrap();
        assert_eq!(layout.size, 0x1000);
        assert_eq!(layout.alignment, 64);
        assert_eq!(layout.pointer_width, 8);
        assert_eq!(layout.state, 24);
        assert_eq!(layout.stack, 32);
        assert_eq!(layout.tasks, 2256);
        assert_eq!(layout.pid, 2456);
        assert_eq!(layout.tgid, 2460);
        assert_eq!(layout.real_parent, 2472);
        assert_eq!(layout.comm, 2960);
        assert_eq!(layout.comm_len, 16);
    }

    #[test]
    fn parses_legacy_task_struct_state_field_name() {
        let dwarf = DWARF.replace("DW_AT_name<__state>", "DW_AT_name<state>");
        let layout = parse_task_layout(&dwarf).unwrap();
        assert_eq!(layout.state, 24);
    }

    #[test]
    fn parses_task_layout_from_linux_isf() {
        let isf = serde_json::json!({
            "base_types":{"long unsigned int":{"size":8}},
            "user_types": {
                "task_struct": {
                    "size": 4096,
                    "fields": {
                        "__state": {"offset":24},
                        "stack": {"offset":32},
                        "tasks": {"offset":40},
                        "pid": {"offset":56},
                        "tgid": {"offset":60},
                        "real_parent": {"offset":64},
                        "comm": {"offset":128,"type":{"kind":"array","count":16}}
                    }
                }
            }
        });
        let layout = parse_task_layout_isf(&isf).unwrap();
        assert_eq!(layout.size, 4096);
        assert_eq!(layout.alignment, 64);
        assert_eq!(layout.pointer_width, 8);
        assert_eq!(layout.state, 24);
        assert_eq!(layout.comm, 128);
        assert_eq!(layout.comm_len, 16);
    }

    #[test]
    fn parses_32_bit_task_layout_and_pointer_candidates() {
        let isf = serde_json::json!({
            "base_types":{"long unsigned int":{"size":4}},
            "user_types":{"task_struct":{"size":2048,"fields":{
                "__state":{"offset":0},"stack":{"offset":4},"tasks":{"offset":8},
                "pid":{"offset":20},"tgid":{"offset":24},"real_parent":{"offset":28},
                "comm":{"offset":64,"type":{"kind":"array","count":16}}
            }}}
        });
        let layout = parse_task_layout_isf(&isf).unwrap();
        assert_eq!(layout.pointer_width, 4);
        assert_eq!(layout.alignment, 8);
        let mut bytes = vec![0; layout.size];
        bytes[0..4].copy_from_slice(&0u32.to_le_bytes());
        bytes[4..8].copy_from_slice(&0xc100_0000u32.to_le_bytes());
        bytes[8..12].copy_from_slice(&0xc100_1000u32.to_le_bytes());
        bytes[12..16].copy_from_slice(&0xc100_2000u32.to_le_bytes());
        bytes[20..24].copy_from_slice(&42u32.to_le_bytes());
        bytes[24..28].copy_from_slice(&42u32.to_le_bytes());
        bytes[28..32].copy_from_slice(&0xc100_3000u32.to_le_bytes());
        bytes[64..70].copy_from_slice(b"worker");
        let task = parse_task_candidate(&bytes, 0, 0x2000, Some(0x2000), &layout).unwrap();
        assert_eq!(task.pid, 42);
        assert_eq!(task.real_parent_pointer, 0xc100_3000);
        assert_eq!(task.task_links, [0xc100_1000, 0xc100_2000]);
    }

    #[test]
    fn accepts_only_isf_with_the_exact_kernel_release_identity() {
        use std::io::Write;
        use xz2::write::XzEncoder;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("kernel.json.xz");
        let value = serde_json::json!({
            "metadata":{"linux":{"types":[{"name":"vmlinux-6.5.0-41-generic"}]}},
            "user_types":{}
        });
        let file = File::create(&path).unwrap();
        let mut encoder = XzEncoder::new(file, 6);
        encoder
            .write_all(serde_json::to_string(&value).unwrap().as_bytes())
            .unwrap();
        encoder.finish().unwrap();
        assert!(
            load_isf_profile(&path, "6.5.0-41-generic")
                .unwrap()
                .is_some()
        );
        assert!(load_isf_profile(&path, "6.5.0-41-other").unwrap().is_none());
    }

    #[test]
    fn validates_cached_isf_banner_and_compressed_digest() {
        use std::io::Write;
        use xz2::write::XzEncoder;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile.json.xz");
        let metadata_path = directory.path().join("profile.source.json");
        let banner = "Linux version 6.5.0-41-generic test Ubuntu x86_64";
        let isf = serde_json::json!({
            "metadata":{"linux":{"types":[{"name":"vmlinux-6.5.0-41-generic"}]}},
            "user_types":{}
        });
        let file = File::create(&path).unwrap();
        let mut encoder = XzEncoder::new(file, 6);
        encoder
            .write_all(serde_json::to_string(&isf).unwrap().as_bytes())
            .unwrap();
        encoder.finish().unwrap();
        let compressed = fs::read(&path).unwrap();
        let metadata = serde_json::json!({
            "banner":banner,
            "source_url":"https://github.com/Abyss-W4tcher/volatility3-symbols/releases/download/test/profile.json.xz",
            "compressed_sha256":sha256_hex(&compressed)
        });
        fs::write(&metadata_path, serde_json::to_vec(&metadata).unwrap()).unwrap();
        let profile = load_cached_isf(&path, &metadata_path, "6.5.0-41-generic", banner)
            .unwrap()
            .unwrap();
        assert!(profile.source.contains("source: https://github.com/"));
        assert!(
            load_cached_isf(
                &path,
                &metadata_path,
                "6.5.0-41-generic",
                "Linux version 6.5.0-41-other"
            )
            .unwrap()
            .is_none()
        );

        fs::write(&path, b"altered").unwrap();
        assert!(
            load_cached_isf(&path, &metadata_path, "6.5.0-41-generic", banner)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn recovers_profile_matched_task_struct_candidates() {
        let layout = parse_task_layout(DWARF).unwrap();
        let mut bytes = vec![0; layout.size + 0x100];
        let base = 0x40;
        bytes[base + layout.state..base + layout.state + 4].copy_from_slice(&1u32.to_le_bytes());
        bytes[base + layout.stack..base + layout.stack + 8]
            .copy_from_slice(&0xffff_b165_c001_0000u64.to_le_bytes());
        bytes[base + layout.tasks..base + layout.tasks + 8]
            .copy_from_slice(&0xffff_9edf_da64_2250u64.to_le_bytes());
        bytes[base + layout.tasks + 8..base + layout.tasks + 16]
            .copy_from_slice(&0xffff_9edf_da64_2260u64.to_le_bytes());
        bytes[base + layout.pid..base + layout.pid + 4].copy_from_slice(&3166u32.to_le_bytes());
        bytes[base + layout.tgid..base + layout.tgid + 4].copy_from_slice(&3000u32.to_le_bytes());
        bytes[base + layout.real_parent..base + layout.real_parent + 8]
            .copy_from_slice(&0xffff_9edf_cc10_8000u64.to_le_bytes());
        bytes[base + layout.comm..base + layout.comm + 16].copy_from_slice(b"Worker Launcher\0");

        let task =
            parse_task_candidate(&bytes, base, base as u64, Some(base as u64), &layout).unwrap();
        assert_eq!(task.pid, 3166);
        assert_eq!(task.tgid, 3000);
        assert_eq!(task.comm, "Worker Launcher");
        assert_eq!(task.validation, "structure_validated");
    }

    #[test]
    fn marks_a_missing_stack_pointer_as_partial_and_rejects_weak_noise() {
        let layout = parse_task_layout(DWARF).unwrap();
        let mut bytes = vec![0; layout.size];
        let base = 0;
        bytes[base + layout.tasks..base + layout.tasks + 8]
            .copy_from_slice(&0xffff_9edf_da64_2250u64.to_le_bytes());
        bytes[base + layout.tasks + 8..base + layout.tasks + 16]
            .copy_from_slice(&0xffff_9edf_da64_2260u64.to_le_bytes());
        bytes[base + layout.pid..base + layout.pid + 4].copy_from_slice(&6279u32.to_le_bytes());
        bytes[base + layout.tgid..base + layout.tgid + 4].copy_from_slice(&6279u32.to_le_bytes());
        bytes[base + layout.real_parent..base + layout.real_parent + 8]
            .copy_from_slice(&0xffff_9edf_cc10_8000u64.to_le_bytes());
        bytes[base + layout.comm..base + layout.comm + 4].copy_from_slice(b"bash");

        let task =
            parse_task_candidate(&bytes, base, base as u64, Some(base as u64), &layout).unwrap();
        assert_eq!(task.validation, "partial_stack_pointer_missing");

        bytes[base + layout.pid..base + layout.pid + 4].copy_from_slice(&1u32.to_le_bytes());
        bytes[base + layout.tgid..base + layout.tgid + 4].copy_from_slice(&1u32.to_le_bytes());
        bytes[base + layout.comm..base + layout.comm + layout.comm_len].fill(0);
        bytes[base + layout.comm..base + layout.comm + 1].copy_from_slice(b"\"");
        assert!(
            parse_task_candidate(&bytes, base, base as u64, Some(base as u64), &layout).is_none()
        );
    }

    #[test]
    fn profile_selection_uses_release_names_and_reads_dwarf_from_archives() {
        let directory = tempfile::tempdir().unwrap();
        let archive_path = directory.path().join("Ubuntu_6.5.0-41_6.5.0-41.41.zip");
        let file = File::create(&archive_path).unwrap();
        let mut archive = zip::ZipWriter::new(file);
        archive
            .start_file("module.dwarf", zip::write::SimpleFileOptions::default())
            .unwrap();
        use std::io::Write as _;
        archive.write_all(DWARF.as_bytes()).unwrap();
        archive
            .start_file(
                "boot/System.map-6.5.0-41-generic",
                zip::write::SimpleFileOptions::default(),
            )
            .unwrap();
        archive.finish().unwrap();

        let profile = find_profile_in_roots("6.5.0-41-generic", &[directory.path().to_path_buf()])
            .unwrap()
            .unwrap();
        assert!(profile.source.contains("6.5.0-41"));
        assert_eq!(parse_task_layout(&profile.dwarf).unwrap().pid, 2456);
    }

    #[test]
    fn profile_selection_skips_exact_release_profiles_missing_required_fields() {
        use std::io::Write as _;

        let directory = tempfile::tempdir().unwrap();
        for (name, dwarf) in [
            (
                "A_incomplete.zip",
                "<1><0x1><DW_TAG_structure_type> DW_AT_name<unrelated>",
            ),
            ("B_compatible.zip", DWARF),
        ] {
            let file = File::create(directory.path().join(name)).unwrap();
            let mut archive = zip::ZipWriter::new(file);
            archive
                .start_file("module.dwarf", zip::write::SimpleFileOptions::default())
                .unwrap();
            archive.write_all(dwarf.as_bytes()).unwrap();
            archive
                .start_file(
                    "System.map-6.5.0-41-generic",
                    zip::write::SimpleFileOptions::default(),
                )
                .unwrap();
            archive.finish().unwrap();
        }

        let candidates =
            find_profiles_in_roots("6.5.0-41-generic", &[directory.path().to_path_buf()]).unwrap();
        assert_eq!(candidates.len(), 2);
        let selected =
            select_compatible_profile(candidates, &mut parse_task_layout_from_profile).unwrap();
        assert!(selected.0.source.ends_with("B_compatible.zip"));
        assert_eq!(selected.1.pid, 2456);
    }

    #[test]
    fn profile_visitation_retries_after_a_compatible_profile_finds_no_candidates() {
        let profiles = [
            LinuxProfile {
                source: "A_incomplete".into(),
                dwarf: "<1><0x1><DW_TAG_structure_type> DW_AT_name<unrelated> DW_AT_byte_size<8>"
                    .into(),
                isf: None,
                system_map: None,
            },
            LinuxProfile {
                source: "B_empty_scan".into(),
                dwarf: DWARF.into(),
                isf: None,
                system_map: None,
            },
            LinuxProfile {
                source: "C_recovery".into(),
                dwarf: DWARF.into(),
                isf: None,
                system_map: None,
            },
        ];
        let mut visited = Vec::new();
        let stopped = visit_profiles_until(
            profiles,
            &mut parse_task_layout_from_profile,
            &mut |profile, _layout| {
                let recovered = profile.source == "C_recovery";
                visited.push(profile.source);
                Ok(recovered)
            },
        )
        .unwrap();
        assert!(stopped);
        assert_eq!(visited, ["B_empty_scan", "C_recovery"]);
    }

    #[test]
    fn profile_selection_rejects_release_name_matches_without_exact_system_map() {
        let directory = tempfile::tempdir().unwrap();
        let archive_path = directory.path().join("Ubuntu_6.5.0-41-near-match.zip");
        let file = File::create(&archive_path).unwrap();
        let mut archive = zip::ZipWriter::new(file);
        archive
            .start_file("module.dwarf", zip::write::SimpleFileOptions::default())
            .unwrap();
        use std::io::Write as _;
        archive.write_all(DWARF.as_bytes()).unwrap();
        archive
            .start_file(
                "System.map-6.5.0-41-generic-other",
                zip::write::SimpleFileOptions::default(),
            )
            .unwrap();
        archive.finish().unwrap();

        let profile =
            find_profile_in_roots("6.5.0-41-generic", &[directory.path().to_path_buf()]).unwrap();
        assert!(profile.is_none());
    }
}
