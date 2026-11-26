use aho_corasick::{AhoCorasick, MatchKind};
use anyhow::{Context, Result};
use serde::Serialize;
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use crate::file_artifacts::scan_file_artifacts;
use crate::image::{ImageFormat, ImageInfo, MemoryImage};
use crate::linux_arp::scan_linux_arp_with_tasks;
use crate::linux_aslr_shift::scan_linux_aslr_shift_with_tasks;
use crate::linux_bash_history::scan_linux_bash_history_with_tasks;
use crate::linux_boottime::scan_linux_boottime_with_tasks;
use crate::linux_check_afinfo::scan_linux_check_afinfo_with_tasks;
use crate::linux_check_creds::scan_linux_check_credentials;
use crate::linux_check_fops::scan_linux_check_fops_with_context;
use crate::linux_check_idt::scan_linux_check_idt_with_tasks;
use crate::linux_check_modules::scan_linux_check_modules_with_context;
use crate::linux_check_syscall::scan_linux_check_syscall_with_tasks;
use crate::linux_check_tty::scan_linux_check_tty_with_context;
use crate::linux_cpuinfo::scan_linux_cpuinfo_with_tasks;
use crate::linux_dentry_cache::scan_linux_dentry_cache_with_tasks;
use crate::linux_dmesg::scan_linux_dmesg_with_tasks;
use crate::linux_elfs::elfs_from_regions;
use crate::linux_file_descriptors::scan_linux_file_descriptors;
use crate::linux_find_file::scan_linux_find_files;
use crate::linux_getcwd::scan_linux_getcwd_with_tasks;
use crate::linux_hidden_modules::scan_linux_hidden_modules_from_modules;
use crate::linux_info_regs::scan_linux_info_regs_with_tasks;
use crate::linux_iomem::scan_linux_iomem_with_tasks;
use crate::linux_kallsyms::scan_linux_kallsyms_with_tasks;
use crate::linux_keyboard_notifiers::scan_linux_keyboard_notifiers_with_tasks;
use crate::linux_kthreads::scan_linux_kthreads_with_context;
use crate::linux_ldrmodules::ldrmodules_from_regions;
use crate::linux_malfind::scan_linux_malfind;
use crate::linux_memory_regions::scan_linux_loader_views;
use crate::linux_modules::scan_linux_modules;
use crate::linux_netfilter::scan_linux_netfilter_with_context;
use crate::linux_network::scan_linux_network_with_context;
use crate::linux_network_interfaces::scan_linux_network_interfaces_with_tasks;
use crate::linux_pidhashtable::scan_linux_pidhashtable;
use crate::linux_process_memory::scan_linux_process_memory;
use crate::linux_process_spoofing::scan_linux_process_spoofing_with_context;
use crate::linux_processes::scan_linux_processes;
use crate::linux_pslist_cache::scan_linux_pslist_cache_with_tasks;
use crate::linux_psscan::scan_linux_psscan_with_tasks;
use crate::linux_psxview::compare_linux_process_views;
use crate::linux_route_cache::scan_linux_route_cache_with_tasks;
use crate::linux_slabinfo::scan_linux_slabinfo_with_tasks;
use crate::linux_unix_sockets::scan_linux_unix_sockets_with_descriptors;
use crate::linux_vmcoreinfo::scan_linux_vmcoreinfo;
use crate::macos_api_hooks::scan_macos_api_hooks;
use crate::macos_dmesg::scan_macos_dmesg;
use crate::macos_dyld_maps::scan_macos_dyld_maps;
use crate::macos_ifconfig::scan_macos_ifconfig;
use crate::macos_kernel_api_hooks::scan_macos_kernel_api_hooks;
use crate::macos_memory_regions::scan_macos_memory_regions;
use crate::macos_network::scan_macos_network;
use crate::macos_process_arguments::scan_macos_process_arguments;
use crate::macos_process_environment::scan_macos_process_environment;
use crate::macos_processes::scan_macos_processes;
use crate::search::SearchEncoding;
use crate::windows_atoms::extract_windows_atoms;
use crate::windows_auditpol::extract_windows_auditpol_from_hives;
use crate::windows_bigpools::extract_windows_bigpools;
use crate::windows_clipboard::scan_windows_clipboard;
use crate::windows_command_history::extract_windows_command_history;
use crate::windows_command_lines::extract_windows_command_lines;
use crate::windows_consoles::extract_windows_consoles_with_handles;
use crate::windows_driver_irp::extract_windows_driver_irp_from_scans;
use crate::windows_driver_objects::extract_windows_driver_objects;
use crate::windows_editbox::extract_windows_editbox;
use crate::windows_envars::extract_windows_envars;
use crate::windows_event_hooks::scan_windows_event_hooks;
use crate::windows_files::extract_windows_files;
use crate::windows_gahti::extract_windows_gahti;
use crate::windows_gdi_timers::scan_windows_gdi_timers;
use crate::windows_handles::extract_windows_handles;
use crate::windows_iehistory::extract_windows_iehistory;
use crate::windows_kernel_modules::extract_windows_kernel_modules;
use crate::windows_kpcrs::extract_windows_kpcrs;
use crate::windows_malfind::extract_windows_malfind_from_regions;
use crate::windows_mbrscan::scan_windows_mbrs;
use crate::windows_memory_regions::extract_windows_memory_regions;
use crate::windows_message_hooks::scan_windows_message_hooks;
use crate::windows_modules::extract_windows_modules;
use crate::windows_mutants::extract_windows_mutants;
use crate::windows_network::extract_windows_network;
use crate::windows_privileges::extract_windows_privileges;
use crate::windows_processes::scan_windows_processes;
use crate::windows_registry::extract_windows_registry_from_hives;
use crate::windows_registry_hives::extract_windows_registry_hives;
use crate::windows_services::extract_windows_services_with_hives;
use crate::windows_shellbags::extract_windows_shellbags_from_hives;
use crate::windows_shimcache::extract_windows_shimcache_from_hives;
use crate::windows_shutdown_time::extract_windows_shutdown_time_from_hives;
use crate::windows_sids::extract_windows_sids_with_hives;
use crate::windows_svc_diff::diff_windows_services;
use crate::windows_threads::extract_windows_threads;
use crate::windows_unloaded_modules::extract_windows_unloaded_modules;
use crate::windows_user_handles::extract_windows_user_handles;
use crate::windows_userassist::extract_windows_userassist_from_hives;
use crate::windows_windows::extract_windows_windows;

#[derive(Clone, Debug, Serialize)]
pub struct Evidence {
    pub family: String,
    pub source: String,
    pub offset: u64,
    pub physical_address: Option<u64>,
    pub matched: String,
    pub encoding: SearchEncoding,
}

#[derive(Clone, Debug, Serialize)]
pub struct OsAssessment {
    pub family: String,
    pub confidence: String,
    pub evidence: Vec<Evidence>,
}

#[derive(Debug, Serialize)]
pub struct AnalysisReport {
    pub schema_version: u32,
    pub image: ImageInfo,
    pub status: String,
    pub os_assessment: Option<OsAssessment>,
    pub unclassified_markers: Vec<Evidence>,
    pub observations: Vec<String>,
    pub artifact_summaries: Vec<ArtifactSummary>,
    pub completed_checks: Vec<String>,
    pub limitations: Vec<String>,
}

/// Save a versioned analysis report without replacing an existing file.
pub fn save_analysis_report(report: &AnalysisReport, path: impl AsRef<Path>) -> Result<()> {
    let path = path.as_ref();
    let bytes = serde_json::to_vec_pretty(report)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("cannot create analysis session {}", path.display()))?;
    let write_result = file
        .write_all(&bytes)
        .and_then(|()| file.write_all(b"\n"))
        .and_then(|()| file.sync_all());
    if let Err(error) = write_result {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(error)
            .with_context(|| format!("cannot save analysis session {}", path.display()));
    }
    Ok(())
}

#[derive(Debug, Serialize)]
pub struct ArtifactSummary {
    pub extractor: String,
    pub status: String,
    pub count: usize,
    pub partial_count: usize,
    pub truncated: bool,
    pub profile_source: Option<String>,
    pub examples: Vec<String>,
    pub limitations: Vec<String>,
}

pub fn analyze_image(path: impl AsRef<std::path::Path>) -> Result<AnalysisReport> {
    let image = MemoryImage::open(path)?;
    let image_info = ImageInfo {
        path: image.path().to_path_buf(),
        size_bytes: image.len(),
        format: image.format(),
        format_evidence: image.format_evidence().to_vec(),
        memory_regions: image.memory_regions().to_vec(),
        windows_crash_dump: image.windows_crash_dump_info(),
        read_only: true,
    };

    let marker_specs = [
        ("linux", "Linux version ", SearchEncoding::Ascii, true),
        ("linux", "Linux booted", SearchEncoding::Ascii, true),
        ("linux", "systemd[1]", SearchEncoding::Ascii, false),
        ("windows", "ntoskrnl.exe", SearchEncoding::Ascii, true),
        ("windows", "Windows NT", SearchEncoding::Ascii, false),
        ("windows", "Microsoft Windows", SearchEncoding::Ascii, false),
        (
            "macos",
            "Darwin Kernel Version ",
            SearchEncoding::Ascii,
            true,
        ),
        ("linux", "Linux version ", SearchEncoding::Utf16Le, true),
        ("linux", "Linux booted", SearchEncoding::Utf16Le, true),
        ("linux", "systemd[1]", SearchEncoding::Utf16Le, false),
        ("windows", "ntoskrnl.exe", SearchEncoding::Utf16Le, true),
        ("windows", "Windows NT", SearchEncoding::Utf16Le, false),
        (
            "windows",
            "Microsoft Windows",
            SearchEncoding::Utf16Le,
            false,
        ),
    ];
    let patterns: Vec<Vec<u8>> = marker_specs
        .iter()
        .map(|(_, marker, encoding, _)| match encoding {
            SearchEncoding::Ascii => marker.as_bytes().to_vec(),
            SearchEncoding::Utf16Le => marker.encode_utf16().flat_map(u16::to_le_bytes).collect(),
        })
        .collect();
    let scanner = AhoCorasick::builder()
        .match_kind(MatchKind::Standard)
        .build(patterns.iter().map(Vec::as_slice))?;
    let mut found: Vec<Vec<Evidence>> = vec![Vec::new(); marker_specs.len()];
    let max_pattern_len = patterns.iter().map(Vec::len).max().unwrap_or(1);
    image.scan_image_chunks_while(
        max_pattern_len.saturating_sub(1),
        |physical_start, file_start, owned_len, bytes| {
            for matched in scanner.find_iter(bytes) {
                if matched.start() >= owned_len {
                    continue;
                }
                let index = matched.pattern().as_usize();
                if found[index].len() < 4 {
                    found[index].push(Evidence {
                        family: marker_specs[index].0.to_string(),
                        source: "mapped memory signature scan".to_string(),
                        offset: file_start + matched.start() as u64,
                        physical_address: physical_start
                            .map(|start| start + matched.start() as u64),
                        matched: marker_specs[index].1.to_string(),
                        encoding: marker_specs[index].2,
                    });
                }
            }
            Ok(true)
        },
    )?;
    let mut candidates: Vec<OsAssessment> = Vec::new();
    let mut unclassified_markers = Vec::new();
    for family in ["linux", "windows", "macos"] {
        let family_indices: Vec<usize> = marker_specs
            .iter()
            .enumerate()
            .filter(|(_, marker)| marker.0 == family)
            .map(|(index, _)| index)
            .collect();
        let strong_matches: std::collections::HashSet<&str> = family_indices
            .iter()
            .filter(|&&index| marker_specs[index].3 && !found[index].is_empty())
            .map(|&index| marker_specs[index].1)
            .collect();
        let evidence: Vec<Evidence> = family_indices
            .iter()
            .flat_map(|&index| found[index].clone())
            .collect();
        if !strong_matches.is_empty() {
            let confidence = if strong_matches.len() > 1 {
                "high"
            } else {
                "medium"
            }
            .to_string();
            candidates.push(OsAssessment {
                family: family.to_string(),
                confidence,
                evidence,
            });
        } else {
            for index in family_indices {
                if !marker_specs[index].3 {
                    unclassified_markers.extend(found[index].clone());
                }
            }
        }
    }
    if let Some(dump) = image.windows_crash_dump_info() {
        let evidence = Evidence {
            family: "windows".to_string(),
            source: "Windows crash dump header".to_string(),
            offset: 0,
            physical_address: None,
            matched: format!(
                "PAGEDUMP/DU64 crash dump, version {}.{}, machine 0x{:x} ({}), dump type {}",
                dump.major_version,
                dump.minor_version,
                dump.machine_type,
                dump.architecture,
                dump.dump_type
            ),
            encoding: SearchEncoding::Ascii,
        };
        if let Some(candidate) = candidates
            .iter_mut()
            .find(|candidate| candidate.family == "windows")
        {
            candidate.confidence = "high".to_string();
            candidate.evidence.push(evidence);
        } else {
            candidates.push(OsAssessment {
                family: "windows".to_string(),
                confidence: "high".to_string(),
                evidence: vec![evidence],
            });
        }
    }
    let os_assessment = if candidates.len() == 1 {
        candidates.pop()
    } else {
        for candidate in candidates {
            unclassified_markers.extend(candidate.evidence);
        }
        None
    };

    let mut artifact_summaries = Vec::new();
    let mut bash_hash_summary = None;
    let mut completed_checks = vec![
        "container signature detection".to_string(),
        "single-pass Windows/Linux/macOS OS marker scan".to_string(),
    ];
    let mut limitations = vec![
        "Linux IPv4/IPv6 TCP/UDP/raw-IP and profile-described Unix socket candidates, supported Windows TCP/UDP pool scanning, Windows process command-line extraction, and bounded ELF/PE/PDF/ZIP/GZIP/SQLite candidate scanning are supported; Linux socket ownership is established only by exact descriptor pointer matches and otherwise is not established; active Unix socket-table membership is profile-dependent. Fragmented-file reconstruction remains unsupported.".to_string(),
    ];
    match os_assessment.as_ref().map(|assessment| assessment.family.as_str()) {
        Some("linux") => {
            let processes = scan_linux_processes(&image, 10_000)?;
            completed_checks.extend(processes.completed_checks.iter().cloned());
            let route_cache = scan_linux_route_cache_with_tasks(&image, &processes, 10_000)?;
            completed_checks.extend(route_cache.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: route_cache.extractor.to_string(),
                status: route_cache.status.to_string(),
                count: route_cache.route_count,
                partial_count: route_cache.diagnostics.len(),
                truncated: route_cache.truncated,
                profile_source: route_cache.profile_source.clone(),
                examples: route_cache
                    .entries
                    .iter()
                    .take(10)
                    .map(|entry| format!(
                        "device={} destination={} gateway={}",
                        entry.device.as_deref().unwrap_or("*"),
                        entry.destination,
                        entry.gateway
                    ))
                    .collect(),
                limitations: route_cache
                    .limitations
                    .iter()
                    .cloned()
                    .chain(route_cache.diagnostics.iter().cloned())
                    .collect(),
            });
            let info_regs = scan_linux_info_regs_with_tasks(&image, &processes, 10_000)?;
            completed_checks.extend(info_regs.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: info_regs.extractor.to_string(),
                status: info_regs.status.to_string(),
                count: info_regs.recovered_task_count,
                partial_count: info_regs.task_count.saturating_sub(info_regs.recovered_task_count),
                truncated: info_regs.truncated,
                profile_source: info_regs.profile_source.clone(),
                examples: info_regs
                    .tasks
                    .iter()
                    .filter(|task| task.status == "found")
                    .take(10)
                    .map(|task| format!(
                        "pid={} tgid={} comm={} rip={:#x} rsp={:#x}",
                        task.pid,
                        task.tgid,
                        task.comm,
                        task.registers.iter().find(|(name, _)| name == "rip").map_or(0, |(_, value)| *value),
                        task.registers.iter().find(|(name, _)| name == "rsp").map_or(0, |(_, value)| *value),
                    ))
                    .collect(),
                limitations: info_regs.limitations.clone(),
            });
            let arp = scan_linux_arp_with_tasks(&image, &processes, 10_000)?;
            completed_checks.extend(arp.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: arp.extractor.to_string(),
                status: arp.status.to_string(),
                count: arp.neighbor_count,
                partial_count: arp.diagnostics.len(),
                truncated: arp.truncated,
                profile_source: arp.profile_source.clone(),
                examples: arp
                    .entries
                    .iter()
                    .take(10)
                    .map(|entry| format!(
                        "{} at {} on {} ({})",
                        entry.ip_address, entry.mac_address, entry.device, entry.family
                    ))
                    .collect(),
                limitations: arp
                    .limitations
                    .iter()
                    .cloned()
                    .chain(arp.diagnostics.iter().cloned())
                    .collect(),
            });
            let cpuinfo = scan_linux_cpuinfo_with_tasks(&image, &processes, 256)?;
            completed_checks.extend(cpuinfo.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: cpuinfo.extractor.to_string(),
                status: cpuinfo.status.to_string(),
                count: cpuinfo.cpus.iter().filter(|cpu| cpu.status == "found").count(),
                partial_count: cpuinfo.cpus.iter().filter(|cpu| cpu.status != "found").count(),
                truncated: cpuinfo.online_cpu_count > cpuinfo.result_limit,
                profile_source: cpuinfo.profile_source.clone(),
                examples: cpuinfo
                    .cpus
                    .iter()
                    .filter(|cpu| cpu.status == "found")
                    .take(10)
                    .map(|cpu| format!(
                        "processor={} vendor={} model={}",
                        cpu.processor,
                        cpu.vendor.as_deref().unwrap_or("unknown"),
                        cpu.model.as_deref().unwrap_or("unknown")
                    ))
                    .collect(),
                limitations: cpuinfo.limitations.clone(),
            });
            let getcwd = scan_linux_getcwd_with_tasks(&image, &processes, 10_000)?;
            completed_checks.extend(getcwd.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: getcwd.extractor.to_string(),
                status: getcwd.status.to_string(),
                count: getcwd.resolved_count,
                partial_count: getcwd.candidate_count.saturating_sub(getcwd.resolved_count),
                truncated: getcwd.truncated,
                profile_source: getcwd.profile_source.clone(),
                examples: getcwd
                    .processes
                    .iter()
                    .filter_map(|process| {
                        process.cwd.as_ref().map(|cwd| {
                            format!("pid={} tgid={} comm={} cwd={}", process.pid, process.tgid, process.comm, cwd)
                        })
                    })
                    .take(10)
                    .collect(),
                limitations: getcwd.limitations.clone(),
            });
            let aslr = scan_linux_aslr_shift_with_tasks(&image, &processes)?;
            completed_checks.extend(aslr.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: aslr.extractor.to_string(),
                status: aslr.status.to_string(),
                count: usize::from(aslr.virtual_shift.is_some() && aslr.physical_shift.is_some()),
                partial_count: usize::from(aslr.status != "complete"),
                truncated: false,
                profile_source: aslr.profile_source.clone(),
                examples: aslr.virtual_shift.zip(aslr.physical_shift).map(|(virtual_shift, physical_shift)| vec![
                    format!("virtual_shift={virtual_shift:#x} physical_shift={physical_shift:#x} reference_base=0x{:x}", aslr.physical_shift_reference_virtual_base)
                ]).unwrap_or_default(),
                limitations: aslr.limitations.clone(),
            });
            let pid_table = scan_linux_pidhashtable(&image, &processes, 10_000)?;
            let task_cache =
                scan_linux_pslist_cache_with_tasks(&image, &[], 100_000, false, &processes)?;
            let psscan = scan_linux_psscan_with_tasks(&image, &processes, &[], 10_000)?;
            completed_checks.extend(psscan.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: psscan.extractor.to_string(),
                status: psscan.status.to_string(),
                count: psscan.task_count,
                partial_count: psscan
                    .tasks
                    .iter()
                    .filter(|task| task.active_list_member == Some(false))
                    .count(),
                truncated: psscan.truncated,
                profile_source: psscan.profile_source.clone(),
                examples: psscan
                    .tasks
                    .iter()
                    .take(10)
                    .map(|task| {
                        format!(
                            "pid={} tid={} comm={} offset={:?} exit_state={} active_list_member={:?}",
                            task.pid,
                            task.tid,
                            task.comm,
                            task.offset,
                            task.exit_state,
                            task.active_list_member
                        )
                    })
                    .collect(),
                limitations: psscan.limitations.clone(),
            });
            let psxview =
                compare_linux_process_views(&processes, &pid_table, &task_cache, &psscan, 10_000);
            completed_checks.extend(psxview.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: psxview.extractor.to_string(),
                status: psxview.status.to_string(),
                count: psxview.row_count,
                partial_count: psxview.candidate_absent_from_enumeration_views,
                truncated: psxview.truncated,
                profile_source: psxview.profile_source.clone(),
                examples: psxview.rows.iter().take(10).map(|row| format!(
                    "pid={:?} comm={:?} task={} candidate={} active={:?} pid_table={:?} init_pid_idr={:?} task_cache={:?} psscan={:?} parents={:?} leader={:?} view={}",
                    row.pid, row.comm,
                    row.task_address.map_or_else(|| "unknown".to_string(), |address| format!("0x{address:x}")),
                    row.task_scan_candidate, row.active_task_list_member,
                    row.pid_table_member, row.init_pid_namespace_idr_member, row.task_struct_cache_member,
                    row.scheduler_pointer_scan_member,
                    row.parent_pointer_view_member, row.thread_leader_view_member, row.view_state
                )).collect(),
                limitations: psxview.limitations.clone(),
            });
            let dmesg = scan_linux_dmesg_with_tasks(&image, &processes)?;
            completed_checks.extend(dmesg.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: dmesg.extractor.to_string(),
                status: dmesg.status.to_string(),
                count: dmesg.message_count.unwrap_or(0),
                partial_count: usize::from(dmesg.status == "incomplete"),
                truncated: false,
                profile_source: dmesg.profile_source.clone(),
                examples: dmesg
                    .text
                    .as_deref()
                    .into_iter()
                    .flat_map(str::lines)
                    .take(10)
                    .map(str::to_string)
                    .collect(),
                limitations: dmesg.limitations.iter().map(|item| (*item).to_string()).collect(),
            });
            let slabinfo = scan_linux_slabinfo_with_tasks(&image, &processes, 1000)?;
            completed_checks.extend(slabinfo.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: slabinfo.extractor.to_string(),
                status: slabinfo.status.to_string(),
                count: slabinfo.cache_count,
                partial_count: usize::from(slabinfo.status == "incomplete"),
                truncated: slabinfo.truncated,
                profile_source: slabinfo.profile_source.clone(),
                examples: slabinfo.caches.iter().take(10).map(|cache| format!(
                    "{} active={}/{} objects size={} objects_per_slab={} slabs={}/{}",
                    cache.name, cache.active_objects, cache.total_objects, cache.object_size,
                    cache.objects_per_slab, cache.active_slabs, cache.total_slabs
                )).collect(),
                limitations: slabinfo.limitations.clone(),
            });
            let dentries = scan_linux_dentry_cache_with_tasks(&image, &processes, 1000)?;
            completed_checks.extend(dentries.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: dentries.extractor.to_string(),
                status: dentries.status.to_string(),
                count: dentries.entry_count,
                partial_count: usize::from(dentries.status == "incomplete"),
                truncated: dentries.truncated,
                profile_source: dentries.profile_source.clone(),
                examples: dentries.entries.iter().take(10).map(|entry| format!(
                    "{} inode={:?} mode={:?} size={:?}",
                    entry.path.as_deref().unwrap_or("<partial path>"),
                    entry.inode_number, entry.mode, entry.size_bytes
                )).collect(),
                limitations: dentries.limitations.clone(),
            });
            let boottime = scan_linux_boottime_with_tasks(&image, &processes)?;
            completed_checks.extend(boottime.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: boottime.extractor.to_string(),
                status: boottime.status.to_string(),
                count: boottime.boot_times.len(),
                partial_count: usize::from(boottime.status != "complete"),
                truncated: false,
                profile_source: boottime.profile_source.clone(),
                examples: boottime
                    .boot_times
                    .iter()
                    .map(|entry| {
                        format!(
                            "time_ns={:?} pid={:?} boot={}",
                            entry.time_namespace_id,
                            entry.representative_pid,
                            entry.boot_time_utc
                        )
                    })
                    .take(10)
                    .collect(),
                limitations: boottime.limitations.iter().map(|item| (*item).to_string()).collect(),
            });
            let modules = scan_linux_modules(&image, 10_000)?;
            let tty = scan_linux_check_tty_with_context(&image, &processes, &modules, 10_000)?;
            completed_checks.extend(tty.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: tty.extractor.to_string(),
                status: tty.status.to_string(),
                count: tty.callback_count,
                partial_count: tty.review_candidate_count,
                truncated: tty.truncated,
                profile_source: tty.profile_source.clone(),
                examples: tty
                    .callbacks
                    .iter()
                    .filter(|callback| callback.outside_known_ranges == Some(true))
                    .take(10)
                    .map(|callback| format!(
                        "tty={} driver={} callback=0x{:x} resolution={}",
                        callback.tty_name.as_deref().unwrap_or("unknown"),
                        callback.driver_name.as_deref().unwrap_or("unknown"),
                        callback.callback_address,
                        callback.resolution
                    ))
                    .collect(),
                limitations: tty
                    .limitations
                    .iter()
                    .cloned()
                    .chain(tty.diagnostics.iter().cloned())
                    .collect(),
            });
            let kthreads =
                scan_linux_kthreads_with_context(&image, &processes, &modules, 10_000)?;
            completed_checks.extend(kthreads.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: kthreads.extractor.to_string(),
                status: kthreads.status.to_string(),
                count: kthreads.total_thread_count,
                partial_count: usize::from(kthreads.status != "complete"),
                truncated: kthreads.truncated,
                profile_source: kthreads.profile_source.clone(),
                examples: kthreads
                    .threads
                    .iter()
                    .take(10)
                    .map(|thread| {
                        format!(
                            "tid={} name={} handler={} module={} symbol={}",
                            thread.tid,
                            thread.name,
                            thread.handler_address.map_or_else(
                                || "unavailable".to_string(),
                                |address| format!("0x{address:x}")
                            ),
                            thread.handler_module.as_deref().unwrap_or("unknown"),
                            thread.handler_symbol.as_deref().unwrap_or("unknown")
                        )
                    })
                    .collect(),
                limitations: kthreads.limitations.clone(),
            });
            let netfilter = scan_linux_netfilter_with_context(&image, &processes, &modules, 10_000)?;
            completed_checks.extend(netfilter.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: netfilter.extractor.to_string(),
                status: netfilter.status.to_string(),
                count: netfilter.hook_count,
                partial_count: netfilter.unresolved_handler_count,
                truncated: netfilter.truncated,
                profile_source: netfilter.profile_source.clone(),
                examples: netfilter.hooks.iter().take(10).map(|hook| format!(
                    "netns={} {} {} priority={} handler=0x{:x} module={} symbol={} resolution={}",
                    hook.network_namespace_id, hook.protocol, hook.hook, hook.priority,
                    hook.handler_address, hook.module.as_deref().unwrap_or("unknown"),
                    hook.symbol.as_deref().unwrap_or("unknown"), hook.resolution
                )).collect(),
                limitations: netfilter.limitations.clone(),
            });
            let kallsyms = scan_linux_kallsyms_with_tasks(&image, &processes, 10_000)?;
            completed_checks.extend(kallsyms.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: kallsyms.extractor.to_string(),
                status: kallsyms.status.to_string(),
                count: kallsyms.symbol_count,
                partial_count: usize::from(kallsyms.status != "complete"),
                truncated: kallsyms.truncated,
                profile_source: kallsyms.profile_source.clone(),
                examples: kallsyms
                    .symbols
                    .iter()
                    .take(10)
                    .map(|symbol| {
                        format!(
                            "0x{:x} {} {}",
                            symbol.address,
                            symbol.symbol_type.unwrap_or('?'),
                            symbol.name.as_deref().unwrap_or("<unavailable>")
                        )
                    })
                    .collect(),
                limitations: kallsyms.limitations.clone(),
            });
            let vmcoreinfo = scan_linux_vmcoreinfo(&image, 10_000);
            completed_checks.extend(vmcoreinfo.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: vmcoreinfo.extractor.to_string(),
                status: vmcoreinfo.status.to_string(),
                count: vmcoreinfo.entry_count,
                partial_count: usize::from(vmcoreinfo.status != "complete"),
                truncated: vmcoreinfo.truncated,
                profile_source: None,
                examples: vmcoreinfo
                    .entries
                    .iter()
                    .take(10)
                    .map(|entry| format!("{}={}", entry.key, entry.value))
                    .collect(),
                limitations: vmcoreinfo.limitations.iter().map(|item| (*item).to_string()).collect(),
            });
            let iomem = scan_linux_iomem_with_tasks(&image, &processes, 10_000)?;
            completed_checks.extend(iomem.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: iomem.extractor.to_string(),
                status: iomem.status.to_string(),
                count: iomem.resource_count,
                partial_count: usize::from(iomem.status != "complete"),
                truncated: iomem.truncated,
                profile_source: iomem.profile_source.clone(),
                examples: iomem
                    .resources
                    .iter()
                    .take(10)
                    .map(|resource| format!("{}{} 0x{:x}-0x{:x} resource_va=0x{:x}", "  ".repeat(resource.depth), resource.name.as_deref().unwrap_or("<unreadable>"), resource.start, resource.end, resource.kernel_virtual_address))
                    .collect(),
                limitations: iomem.limitations.clone(),
            });
            let network_interfaces =
                scan_linux_network_interfaces_with_tasks(&image, &processes, 10_000)?;
            completed_checks.extend(network_interfaces.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: network_interfaces.extractor.to_string(),
                status: network_interfaces.status.to_string(),
                count: network_interfaces.interface_count,
                partial_count: usize::from(network_interfaces.status != "complete"),
                truncated: network_interfaces.truncated,
                profile_source: network_interfaces.profile_source.clone(),
                examples: network_interfaces
                    .interfaces
                    .iter()
                    .take(10)
                    .map(|interface| format!("{} index={} mac={} state={} addresses={}", interface.name, interface.ifindex, interface.mac_address.as_deref().unwrap_or("unavailable"), interface.operational_state.as_deref().unwrap_or("unknown"), interface.addresses.iter().map(|address| format!("{}/{}", address.address, address.prefix_length)).collect::<Vec<_>>().join(",")))
                    .collect(),
                limitations: network_interfaces.limitations.clone(),
            });
            let mut process_examples = processes.tasks.iter().collect::<Vec<_>>();
            process_examples.sort_by_key(|task| task.active_list_member != Some(true));
            let mut process_limitations = processes
                .limitations
                .iter()
                .map(|limitation| (*limitation).to_string())
                .collect::<Vec<_>>();
            process_limitations.push(format!(
                "Recovered process groups={} from {} returned task records",
                processes.process_groups.len(),
                processes
                    .process_groups
                    .iter()
                    .map(|group| group.task_count)
                    .sum::<usize>()
            ));
            process_limitations.push(format!(
                "Active task list status={} count={}",
                processes.active_list_status,
                processes
                    .active_list_count
                    .map_or_else(|| "unknown".to_string(), |count| count.to_string())
            ));
            if let Some(diagnostic) = &processes.active_list_diagnostic {
                process_limitations.push(diagnostic.clone());
            }
            artifact_summaries.push(ArtifactSummary {
                extractor: processes.extractor.to_string(),
                status: processes.status.to_string(),
                count: processes.tasks.len(),
                partial_count: processes
                    .tasks
                    .iter()
                    .filter(|task| task.validation != "structure_validated")
                    .count(),
                truncated: processes.truncated,
                profile_source: processes.profile_source.clone(),
                examples: process_examples
                    .iter()
                    .take(10)
                    .map(|task| {
                        let credentials = task.credentials.as_ref();
                        format!(
                            "pid={} tgid={} ppid={} uid={} gid={} euid={} egid={} cap_effective={} comm={} file_offset=0x{:x} kernel_virtual_address={} active_list_member={} validation={}",
                            task.pid, task.tgid,
                            task.parent_pid.map_or_else(|| "unknown".to_string(), |pid| pid.to_string()),
                            credentials.and_then(|cred| cred.uid).map_or_else(|| "unknown".to_string(), |id| id.to_string()),
                            credentials.and_then(|cred| cred.gid).map_or_else(|| "unknown".to_string(), |id| id.to_string()),
                            credentials.and_then(|cred| cred.euid).map_or_else(|| "unknown".to_string(), |id| id.to_string()),
                            credentials.and_then(|cred| cred.egid).map_or_else(|| "unknown".to_string(), |id| id.to_string()),
                            credentials.and_then(|cred| cred.cap_effective.as_ref()).map_or_else(|| "unknown".to_string(), |caps| if caps.names.is_empty() { "none".to_string() } else { caps.names.join("|") }),
                            task.comm, task.file_offset,
                            task.kernel_virtual_address.map_or_else(|| "unknown".to_string(), |address| format!("0x{address:x}")),
                            task.active_list_member.map_or_else(|| "unknown".to_string(), |active| active.to_string()),
                            task.validation
                        )
                    })
                    .collect(),
                limitations: process_limitations,
            });

            let mut group_examples = processes.process_groups.iter().collect::<Vec<_>>();
            group_examples.sort_by_key(|group| std::cmp::Reverse(group.active_task_count));
            artifact_summaries.push(ArtifactSummary {
                extractor: "linux_process_groups".to_string(),
                status: processes.status.to_string(),
                count: processes.process_groups.len(),
                partial_count: processes
                    .process_groups
                    .iter()
                    .filter(|group| group.leader_pid.is_none() || group.unknown_task_count > 0)
                    .count(),
                truncated: processes.truncated,
                profile_source: processes.profile_source.clone(),
                examples: group_examples
                    .iter()
                    .take(10)
                    .map(|group| {
                        format!(
                            "tgid={} leader_pid={} comm={} threads={:?} tasks={} active={} inactive={} unknown={}",
                            group.tgid,
                            group.leader_pid.map_or_else(|| "unknown".to_string(), |pid| pid.to_string()),
                            group.leader_comm.as_deref().unwrap_or("unknown"),
                            group.thread_pids,
                            group.task_count,
                            group.active_task_count,
                            group.inactive_task_count,
                            group.unknown_task_count
                        )
                    })
                    .collect(),
                limitations: vec![
                    "Groups contain only tasks returned by the bounded task scan; missing leaders and truncated scans can leave groups partial.".into(),
                    format!(
                        "Active task list status={} count={}",
                        processes.active_list_status,
                        processes.active_list_count.map_or_else(|| "unknown".to_string(), |count| count.to_string())
                    ),
                ],
            });

            let process_memory = scan_linux_process_memory(&image, &processes, None, 10_000)?;
            completed_checks.extend(process_memory.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: process_memory.extractor.to_string(),
                status: process_memory.status.to_string(),
                count: process_memory.processes.len(),
                partial_count: process_memory
                    .processes
                    .iter()
                    .filter(|process| process.status == "incomplete")
                    .count(),
                truncated: process_memory.truncated,
                profile_source: process_memory.profile_source.clone(),
                examples: process_memory
                    .processes
                    .iter()
                    .filter(|process| process.status == "found")
                    .take(10)
                    .map(|process| format!(
                        "pid={} comm={} active_list_member={} argv={} environment_variables={} user_ranges=arguments:{:?},environment:{:?}",
                        process.pid,
                        process.comm,
                        process.active_list_member.map_or_else(|| "unknown".to_string(), |active| active.to_string()),
                        process.command_line.as_deref().unwrap_or(""),
                        process.environment.len(),
                        process.argument_range,
                        process.environment_range
                    ))
                    .collect(),
                limitations: process_memory
                    .limitations
                    .iter()
                    .map(|limitation| (*limitation).to_string())
                    .chain(std::iter::once(format!(
                        "Active task list status={} count={}",
                        process_memory.active_list_status,
                        process_memory
                            .active_list_count
                            .map_or_else(|| "unknown".to_string(), |count| count.to_string())
                    )))
                    .chain(process_memory.processes.iter().filter_map(|process| {
                        process.diagnostic.as_ref().map(|diagnostic| {
                            format!("pid={} status={}: {diagnostic}", process.pid, process.status)
                        })
                    }))
                    .collect(),
            });
            let process_spoofing = scan_linux_process_spoofing_with_context(
                &image,
                &processes,
                &process_memory,
                None,
                10_000,
            )?;
            completed_checks.extend(process_spoofing.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: process_spoofing.extractor.to_string(),
                status: process_spoofing.status.to_string(),
                count: process_spoofing.process_count,
                partial_count: process_spoofing.incomplete_count,
                truncated: process_spoofing.truncated,
                profile_source: process_spoofing.profile_source.clone(),
                examples: process_spoofing
                    .findings
                    .iter()
                    .filter(|finding| finding.spoofing_suspected)
                    .take(10)
                    .map(|finding| format!("pid={} comm={} exe={} argv0={} cmdline_mismatch={} comm_mismatch={}", finding.pid, finding.comm, finding.executable_path.as_deref().unwrap_or("unknown"), finding.cmdline_basename.as_deref().unwrap_or("unknown"), finding.cmdline_spoofed.map_or_else(|| "unknown".into(), |value| value.to_string()), finding.comm_spoofed.map_or_else(|| "unknown".into(), |value| value.to_string())))
                    .collect(),
                limitations: process_spoofing
                    .limitations
                    .iter()
                    .cloned()
                    .chain(process_spoofing.findings.iter().filter_map(|finding| finding.diagnostic.as_ref().map(|diagnostic| format!("pid={}: {diagnostic}", finding.pid))))
                    .collect(),
            });
            let bash_history = scan_linux_bash_history_with_tasks(&image, &processes, None, 1000)?;
            completed_checks.extend(bash_history.completed_checks.iter().cloned());
            let mut history_examples = bash_history
                .processes
                .iter()
                .flat_map(|process| process.entries.iter())
                .collect::<Vec<_>>();
            if history_examples.len() > 10 {
                let tail = history_examples.split_off(history_examples.len() - 5);
                history_examples.truncate(5);
                history_examples.extend(tail);
            }
            artifact_summaries.push(ArtifactSummary {
                extractor: bash_history.extractor.to_string(),
                status: bash_history.status.to_string(),
                count: bash_history.total_entry_count,
                partial_count: bash_history
                    .processes
                    .iter()
                    .filter(|process| process.status == "incomplete")
                    .count(),
                truncated: bash_history.truncated,
                profile_source: bash_history.profile_source.clone(),
                examples: history_examples
                    .iter()
                    .map(|entry| format!(
                        "pid={} time={} command={} entry_va=0x{:x}",
                        entry.pid, entry.timestamp_unix_seconds, entry.command, entry.entry_virtual_address
                    ))
                    .collect(),
                limitations: bash_history
                    .limitations
                    .iter()
                    .map(|limitation| (*limitation).to_string())
                    .chain(bash_history.processes.iter().filter_map(|process| {
                        process.diagnostic.as_ref().map(|diagnostic| {
                            format!("pid={} status={}: {diagnostic}", process.pid, process.status)
                        })
                    }))
                    .collect(),
            });
            let hash_count = bash_history
                .processes
                .iter()
                .map(|process| process.command_hash_entries.len())
                .sum::<usize>();
            let hash_truncated = bash_history
                .processes
                .iter()
                .any(|process| process.command_hash_scan_truncated);
            bash_hash_summary = Some(ArtifactSummary {
                extractor: "linux_bash_hash".to_string(),
                status: if bash_history.status == "blocked" {
                    "blocked".to_string()
                } else if bash_history.status == "incomplete" || hash_truncated {
                    "incomplete".to_string()
                } else if hash_count > 0 {
                    "found".to_string()
                } else {
                    "not_found_after_completed_checks".to_string()
                },
                count: hash_count,
                partial_count: bash_history
                    .processes
                    .iter()
                    .filter(|process| {
                        process.status == "incomplete" || process.command_hash_scan_truncated
                    })
                    .count(),
                truncated: hash_truncated,
                profile_source: bash_history.profile_source.clone(),
                examples: bash_history
                    .processes
                    .iter()
                    .flat_map(|process| process.command_hash_entries.iter())
                    .take(10)
                    .map(|entry| format!(
                        "pid={} command={} path={} hits={} flags={} table_va=0x{:x}",
                        entry.pid,
                        entry.command,
                        entry.path,
                        entry.times_found,
                        entry.flags,
                        entry.table_virtual_address
                    ))
                    .collect(),
                limitations: vec![
                    "Bash hash tables record command lookup paths, not proof that commands ran or succeeded.".to_string(),
                    "Only validated records resident in the bounded process heap are checked; unreadable pages remain incomplete.".to_string(),
                ],
            });

            // Large hosts can legitimately contain tens of thousands of VMAs.
            // The extractor enforces a 100,000-row bound; keep general analysis
            // aligned with that bound instead of silently truncating at 10,000.
            let memory_regions = scan_linux_loader_views(&image, &processes, 100_000)?;
            completed_checks.extend(memory_regions.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: memory_regions.extractor.to_string(),
                status: memory_regions.status.to_string(),
                count: memory_regions.total_regions,
                partial_count: memory_regions
                    .processes
                    .iter()
                    .filter(|process| process.status == "incomplete")
                    .count(),
                truncated: memory_regions.truncated,
                profile_source: memory_regions.profile_source.clone(),
                examples: memory_regions
                    .processes
                    .iter()
                    .flat_map(|process| {
                        process.regions.iter().map(move |region| (process, region))
                    })
                    .take(10)
                    .map(|(process, region)| format!(
                        "pid={} comm={} active_list_member={} range=0x{:x}-0x{:x} permissions={} shared={} file_offset=0x{:x} path={}",
                        process.pid,
                        process.comm,
                        process.active_list_member.map_or_else(|| "unknown".to_string(), |active| active.to_string()),
                        region.start,
                        region.end,
                        region.permissions,
                        region.shared,
                        region.file_offset,
                        region.file_path.as_deref().unwrap_or("unknown")
                    ))
                    .collect(),
                limitations: memory_regions
                    .limitations
                    .iter()
                    .map(|limitation| (*limitation).to_string())
                    .chain(std::iter::once(format!(
                        "Active task list status={} count={}",
                        memory_regions.active_list_status,
                        memory_regions.active_list_count.map_or_else(|| "unknown".to_string(), |count| count.to_string())
                    )))
                    .chain(memory_regions.processes.iter().filter_map(|process| {
                        process.diagnostic.as_ref().map(|diagnostic| {
                            format!("pid={} status={}: {diagnostic}", process.pid, process.status)
                        })
                    }))
                    .collect(),
            });

            let elfs = elfs_from_regions(&memory_regions, 10_000);
            completed_checks.extend(elfs.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: elfs.extractor.to_string(),
                status: elfs.status.to_string(),
                count: elfs.mapping_count,
                partial_count: usize::from(elfs.status != "complete"),
                truncated: elfs.truncated,
                profile_source: elfs.profile_source.clone(),
                examples: elfs
                    .mappings
                    .iter()
                    .take(10)
                    .map(|mapping| {
                        format!(
                            "pid={} {} 0x{:x}-0x{:x} {}",
                            mapping.pid,
                            mapping.process,
                            mapping.start,
                            mapping.end,
                            mapping.path.as_deref().unwrap_or("<path unavailable>")
                        )
                    })
                    .collect(),
                limitations: elfs.limitations.clone(),
            });

            let ldrmodules = ldrmodules_from_regions(&memory_regions, None, 100_000);
            completed_checks.extend(ldrmodules.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: ldrmodules.extractor.to_string(),
                status: ldrmodules.status.to_string(),
                count: ldrmodules.row_count,
                partial_count: ldrmodules.vma_only_count + ldrmodules.loader_only_count,
                truncated: ldrmodules.truncated,
                profile_source: ldrmodules.profile_source.clone(),
                examples: ldrmodules
                    .processes
                    .iter()
                    .flat_map(|process| process.rows.iter())
                    .filter(|row| row.view_state != "present_in_both_views")
                    .take(10)
                    .map(|row| format!(
                        "pid={} load=0x{:x} state={} path={}",
                        row.pid, row.load_address, row.view_state, row.path
                    ))
                    .collect(),
                limitations: ldrmodules.limitations.clone(),
            });

            let malfind = scan_linux_malfind(&image, &processes, None, 10_000)?;
            completed_checks.extend(malfind.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: malfind.extractor.to_string(),
                status: match malfind.status {
                    "not_found" => "not_found_after_completed_checks".to_string(),
                    status => status.to_string(),
                },
                count: malfind.finding_count,
                partial_count: usize::from(malfind.status == "incomplete"),
                truncated: malfind.truncated,
                profile_source: malfind.profile_source.clone(),
                examples: malfind
                    .findings
                    .iter()
                    .take(10)
                    .map(|finding| {
                        format!(
                            "pid={} comm={} range=0x{:x}-0x{:x} evidence={} suspicious=0x{:x}",
                            finding.pid,
                            finding.process,
                            finding.start,
                            finding.end,
                            finding.evidence,
                            finding.suspicious_address
                        )
                    })
                    .collect(),
                limitations: malfind.limitations.clone(),
            });

            let shared_creds = scan_linux_check_credentials(&image, &processes, 10_000)?;
            completed_checks.extend(shared_creds.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: shared_creds.extractor.to_string(),
                status: match shared_creds.status {
                    "not_found" => "not_found_after_completed_checks".to_string(),
                    status => status.to_string(),
                },
                count: shared_creds.shared_credential_count,
                partial_count: usize::from(shared_creds.unreadable_task_count > 0),
                truncated: shared_creds.truncated,
                profile_source: shared_creds.profile_source.clone(),
                examples: shared_creds
                    .shared_credential_groups
                    .iter()
                    .take(10)
                    .map(|group| {
                        let members = group
                            .tasks
                            .iter()
                            .map(|task| format!("{}:{}:{}", task.tgid, task.pid, task.comm))
                            .collect::<Vec<_>>()
                            .join(",");
                        format!("cred=0x{:x} tasks=[{members}]", group.credential_address)
                    })
                    .collect(),
                limitations: shared_creds.limitations.clone(),
            });

            let idt = scan_linux_check_idt_with_tasks(&image, &processes)?;
            completed_checks.extend(idt.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: idt.extractor.to_string(),
                status: idt.status.to_string(),
                count: idt.entry_count,
                partial_count: idt.unresolved_handler_count,
                truncated: false,
                profile_source: idt.profile_source.clone(),
                examples: idt
                    .entries
                    .iter()
                    .filter(|entry| entry.handler_address != 0)
                    .take(10)
                    .map(|entry| {
                        format!(
                            "vector={} handler=0x{:x} resolution={} symbol={}",
                            entry.index,
                            entry.handler_address,
                            entry.resolution,
                            entry.symbol_name.as_deref().unwrap_or("unknown")
                        )
                    })
                    .collect(),
                limitations: idt.limitations.clone(),
            });

            let syscall_tables = scan_linux_check_syscall_with_tasks(&image, &processes)?;
            completed_checks.extend(syscall_tables.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: syscall_tables.extractor.to_string(),
                status: syscall_tables.status.to_string(),
                count: syscall_tables.syscall_count,
                partial_count: syscall_tables
                    .unresolved_handler_count
                    .saturating_sub(syscall_tables.module_attributed_handler_count),
                truncated: false,
                profile_source: syscall_tables.profile_source.clone(),
                examples: syscall_tables
                    .tables
                    .iter()
                    .flat_map(|table| table.handlers.iter())
                    .filter(|handler| handler.handler_address != 0)
                    .take(10)
                    .map(|handler| {
                        format!(
                            "{}[{}] {}=0x{:x} {}{}",
                            handler.table_name,
                            handler.index,
                            handler.syscall_name.as_deref().unwrap_or("unknown-syscall"),
                            handler.handler_address,
                            handler.handler_symbol.as_deref().unwrap_or("unknown"),
                            handler.handler_module.as_ref().map(|module| format!(" module={module} active={:?}", handler.module_active_list_member)).unwrap_or_default()
                        )
                    })
                    .collect(),
                limitations: syscall_tables.limitations.clone(),
            });

            let afinfo = scan_linux_check_afinfo_with_tasks(&image, &processes)?;
            completed_checks.extend(afinfo.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: afinfo.extractor.to_string(),
                status: afinfo.status.to_string(),
                count: afinfo.finding_count,
                partial_count: afinfo.unresolved_handler_count,
                truncated: false,
                profile_source: afinfo.profile_source.clone(),
                examples: afinfo
                    .findings
                    .iter()
                    .take(10)
                    .map(|finding| {
                        format!(
                            "{} .{} handler=0x{:x}",
                            finding.operations_symbol, finding.member, finding.handler_address
                        )
                    })
                    .collect(),
                limitations: afinfo.limitations.clone(),
            });

            let keyboard_notifiers =
                scan_linux_keyboard_notifiers_with_tasks(&image, &processes, 10_000)?;
            completed_checks.extend(keyboard_notifiers.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: keyboard_notifiers.extractor.to_string(),
                status: keyboard_notifiers.status.to_string(),
                count: keyboard_notifiers.notifier_count,
                partial_count: keyboard_notifiers.unresolved_callback_count,
                truncated: keyboard_notifiers.truncated,
                profile_source: keyboard_notifiers.profile_source.clone(),
                examples: keyboard_notifiers
                    .notifiers
                    .iter()
                    .take(10)
                    .map(|notifier| {
                        format!(
                            "callback=0x{:x} resolution={} symbol={}",
                            notifier.callback_address,
                            notifier.resolution,
                            notifier.callback_symbol.as_deref().unwrap_or("unknown")
                        )
                    })
                    .collect(),
                limitations: keyboard_notifiers.limitations.clone(),
            });

            let file_descriptors = scan_linux_file_descriptors(&image, &processes, None, 10_000)?;
            completed_checks.extend(file_descriptors.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: file_descriptors.extractor.to_string(),
                status: file_descriptors.status.to_string(),
                count: file_descriptors.total_descriptors,
                partial_count: file_descriptors
                    .processes
                    .iter()
                    .filter(|process| process.status == "incomplete")
                    .count(),
                truncated: file_descriptors.truncated,
                profile_source: file_descriptors.profile_source.clone(),
                examples: file_descriptors
                    .processes
                    .iter()
                    .flat_map(|process| {
                        process.descriptors.iter().map(move |descriptor| (process, descriptor))
                    })
                    .take(10)
                    .map(|(process, descriptor)| format!(
                        "pid={} comm={} fd={} path={} file_object=0x{:x} inode={}",
                        process.pid,
                        process.comm,
                        descriptor.fd,
                        descriptor.path.as_deref().unwrap_or("unknown"),
                        descriptor.file_object,
                        descriptor.inode_number.map_or_else(|| "unknown".to_string(), |inode| inode.to_string())
                    ))
                    .collect(),
                limitations: file_descriptors
                    .limitations
                    .iter()
                    .map(|limitation| (*limitation).to_string())
                    .chain(file_descriptors.processes.iter().filter_map(|process| {
                        process.diagnostic.as_ref().map(|diagnostic| {
                            format!("pid={} status={}: {diagnostic}", process.pid, process.status)
                        })
                    }))
                    .collect(),
            });

            let cached_files = scan_linux_find_files(&image, &processes, 10_000, None)?;
            completed_checks.extend(cached_files.completed_checks.iter().cloned());
            let mut cached_file_examples = Vec::new();
            let mut example_paths = HashSet::new();
            for file in cached_files
                .files
                .iter()
                .filter(|file| file.path.as_deref().is_some_and(|path| path != "/"))
            {
                let path = file.path.as_deref().unwrap_or("<path unavailable>");
                if !example_paths.insert(path) {
                    continue;
                }
                cached_file_examples.push(format!(
                    "path={} inode={} inode_kernel_address=0x{:x} size={} dentry={} mount=0x{:x}",
                    path,
                    file.inode_number.map_or_else(|| "unknown".to_string(), |inode| inode.to_string()),
                    file.inode_kernel_address,
                    file.size_bytes.map_or_else(|| "unknown".to_string(), |size| size.to_string()),
                    file.dentry_kernel_address.map_or_else(|| "unavailable".to_string(), |address| format!("0x{address:x}")),
                    file.mount_kernel_address
                ));
                if cached_file_examples.len() == 10 {
                    break;
                }
            }
            artifact_summaries.push(ArtifactSummary {
                extractor: cached_files.extractor.to_string(),
                status: cached_files.status.to_string(),
                count: cached_files.total_file_count,
                partial_count: 0,
                truncated: cached_files.truncated,
                profile_source: cached_files.profile_source.clone(),
                examples: cached_file_examples,
                limitations: cached_files
                    .limitations
                    .iter()
                    .map(|limitation| (*limitation).to_string())
                    .chain(std::iter::once(format!(
                        "Mount hash extent={} bucket_count={}",
                        cached_files.mount_bucket_extent, cached_files.mount_bucket_count
                    )))
                    .chain(std::iter::once(format!(
                        "Visited {} dentries and {} superblock inode entries ({} without a resident path); unreadable objects or links={}",
                        cached_files.visited_dentry_count,
                        cached_files.visited_inode_count,
                        cached_files.pathless_inode_count,
                        cached_files.unreadable_count
                    )))
                    .chain(cached_files.diagnostics.iter().cloned())
                    .collect(),
            });

            let check_fops = scan_linux_check_fops_with_context(
                &image,
                &processes,
                &modules,
                &file_descriptors,
                Some(&cached_files),
                None,
                10_000,
            )?;
            completed_checks.extend(check_fops.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: check_fops.extractor.to_string(),
                status: check_fops.status.to_string(),
                count: check_fops.function_pointers_checked,
                partial_count: check_fops.finding_count,
                truncated: check_fops.truncated,
                profile_source: check_fops.profile_source.clone(),
                examples: check_fops.findings.iter().take(10).map(|finding| format!(
                    "{} file_operations.{}=0x{:x} module={} resolution={}",
                    finding.object, finding.member, finding.handler_address,
                    finding.module.as_deref().unwrap_or("unknown"), finding.resolution
                )).collect(),
                limitations: check_fops.limitations.clone(),
            });

            completed_checks.extend(modules.completed_checks.iter().cloned());
            let mut module_limitations = modules
                .limitations
                .iter()
                .map(|limitation| (*limitation).to_string())
                .collect::<Vec<_>>();
            module_limitations.push(format!(
                "Active module list status={} count={}",
                modules.active_list_status,
                modules
                    .active_list_count
                    .map_or_else(|| "unknown".to_string(), |count| count.to_string())
            ));
            if let Some(diagnostic) = &modules.active_list_diagnostic {
                module_limitations.push(diagnostic.clone());
            }
            artifact_summaries.push(ArtifactSummary {
                extractor: modules.extractor.to_string(),
                status: modules.status.to_string(),
                count: modules.modules.len(),
                partial_count: modules
                    .modules
                    .iter()
                    .filter(|module| module.validation != "structure_validated")
                    .count(),
                truncated: modules.truncated,
                profile_source: modules.profile_source.clone(),
                examples: modules
                    .modules
                    .iter()
                    .take(10)
                    .map(|module| {
                        format!(
                            "name={} file_offset=0x{:x} active_list_member={} validation={}",
                            module.name,
                            module.file_offset,
                            module.active_list_member.map_or_else(
                                || "unknown".to_string(),
                                |active| active.to_string()
                            ),
                            module.validation
                        )
                    })
                    .collect(),
                limitations: module_limitations,
            });
            let hidden_modules = scan_linux_hidden_modules_from_modules(&modules, 10_000);
            completed_checks.extend(hidden_modules.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: hidden_modules.extractor.to_string(),
                status: match hidden_modules.status {
                    "not_found" => "not_found_after_completed_checks".to_string(),
                    status => status.to_string(),
                },
                count: hidden_modules.candidate_count,
                partial_count: hidden_modules.unknown_membership_count,
                truncated: hidden_modules.truncated,
                profile_source: hidden_modules.profile_source.clone(),
                examples: hidden_modules
                    .candidates
                    .iter()
                    .take(10)
                    .map(|module| {
                        format!(
                            "name={} file_offset=0x{:x} core={:?}+{:?} validation={}",
                            module.name,
                            module.file_offset,
                            module.core_base,
                            module.core_size,
                            module.validation
                        )
                    })
                    .collect(),
                limitations: hidden_modules.limitations.clone(),
            });

            let checked_modules =
                scan_linux_check_modules_with_context(&image, &processes, &modules, 10_000)?;
            completed_checks.extend(checked_modules.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: checked_modules.extractor.to_string(),
                status: checked_modules.status.to_string(),
                count: checked_modules.sysfs_module_count,
                partial_count: checked_modules.candidate_count,
                truncated: checked_modules.truncated,
                profile_source: checked_modules.profile_source.clone(),
                examples: checked_modules
                    .unlisted_sysfs_modules
                    .iter()
                    .take(10)
                    .cloned()
                    .collect(),
                limitations: checked_modules
                    .limitations
                    .iter()
                    .cloned()
                    .chain(checked_modules.diagnostic.iter().cloned())
                    .collect(),
            });

            let network = scan_linux_network_with_context(
                &image,
                10_000,
                Some(&processes),
                Some(&file_descriptors),
            )?;
            completed_checks.extend(network.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: "linux_tcp".to_string(),
                status: if network.status == "blocked" {
                    "blocked"
                } else if network.tcp_truncated || network.tcp_sockets.is_empty() {
                    "incomplete"
                } else {
                    "found"
                }
                .to_string(),
                count: network.tcp_sockets.len(),
                partial_count: network
                    .tcp_sockets
                    .iter()
                    .filter(|socket| socket.validation != "structure_validated")
                    .count(),
                truncated: network.tcp_truncated,
                profile_source: network.profile_source.clone(),
                examples: network
                    .tcp_sockets
                    .iter()
                    .take(10)
                    .map(|socket| {
                        format!(
                            "state={} local={}:{} remote={}:{} owners={} owner_status={} active_list_member={} file_offset=0x{:x}",
                            socket.state,
                            socket.local_address,
                            socket.local_port,
                            socket.remote_address,
                            socket.remote_port,
                            socket.owners.iter().map(|owner| format!("{}:{}", owner.pid, owner.fd)).collect::<Vec<_>>().join(","),
                            socket.owner_status,
                            socket.active_list_member.map_or_else(
                                || "unknown".to_string(),
                                |member| member.to_string()
                            ),
                            socket.file_offset
                        )
                    })
                    .collect(),
                limitations: network
                    .limitations
                    .iter()
                    .map(|limitation| (*limitation).to_string())
                    .collect(),
            });
            artifact_summaries.push(ArtifactSummary {
                extractor: "linux_udp".to_string(),
                status: if network.status == "blocked" {
                    "blocked"
                } else if network.udp_truncated || network.udp_sockets.is_empty() {
                    "incomplete"
                } else {
                    "found"
                }
                .to_string(),
                count: network.udp_sockets.len(),
                partial_count: network
                    .udp_sockets
                    .iter()
                    .filter(|socket| socket.validation != "structure_validated")
                    .count(),
                truncated: network.udp_truncated,
                profile_source: network.profile_source.clone(),
                examples: network
                    .udp_sockets
                    .iter()
                    .take(10)
                    .map(|socket| {
                        format!(
                            "state={} local={}:{} remote={}:{} owners={} owner_status={} active_list_member={} file_offset=0x{:x}",
                            socket.state,
                            socket.local_address,
                            socket.local_port,
                            socket.remote_address,
                            socket.remote_port,
                            socket.owners.iter().map(|owner| format!("{}:{}", owner.pid, owner.fd)).collect::<Vec<_>>().join(","),
                            socket.owner_status,
                            socket.active_list_member.map_or_else(
                                || "unknown".to_string(),
                                |member| member.to_string()
                            ),
                            socket.file_offset
                        )
                    })
                    .collect(),
                limitations: network
                    .limitations
                    .iter()
                    .map(|limitation| (*limitation).to_string())
                    .collect(),
            });
            artifact_summaries.push(ArtifactSummary {
                extractor: "linux_ip_socket".to_string(),
                status: if network.status == "blocked" {
                    "blocked"
                } else if network.ip_truncated || network.ip_sockets.is_empty() {
                    "incomplete"
                } else {
                    "found"
                }
                .to_string(),
                count: network.ip_sockets.len(),
                partial_count: network
                    .ip_sockets
                    .iter()
                    .filter(|socket| socket.validation != "structure_validated")
                    .count(),
                truncated: network.ip_truncated,
                profile_source: network.profile_source.clone(),
                examples: network
                    .ip_sockets
                    .iter()
                    .take(10)
                    .map(|socket| {
                        format!(
                            "protocol={} type={} local={}:{} remote={}:{} owners={} owner_status={} file_offset=0x{:x}",
                            socket.protocol_number,
                            socket.socket_type,
                            socket.local_address,
                            socket.local_port,
                            socket.remote_address,
                            socket.remote_port,
                            socket.owners.iter().map(|owner| format!("{}:{}", owner.pid, owner.fd)).collect::<Vec<_>>().join(","),
                            socket.owner_status,
                            socket.file_offset
                        )
                    })
                    .collect(),
                limitations: network
                    .limitations
                    .iter()
                    .map(|limitation| (*limitation).to_string())
                    .collect(),
            });
            let unix_sockets = scan_linux_unix_sockets_with_descriptors(
                &image,
                &processes,
                &file_descriptors,
                10_000,
            )?;
            completed_checks.extend(unix_sockets.completed_checks.iter().cloned());
            if let Some(diagnostic) = &unix_sockets.active_list_diagnostic {
                completed_checks.push(diagnostic.clone());
            }
            artifact_summaries.push(ArtifactSummary {
                extractor: unix_sockets.extractor.to_string(),
                status: unix_sockets.status.to_string(),
                count: unix_sockets.sockets.len(),
                partial_count: unix_sockets.partial_count,
                truncated: unix_sockets.truncated,
                profile_source: unix_sockets.profile_source.clone(),
                examples: unix_sockets
                    .sockets
                    .iter()
                    .take(10)
                    .map(|socket| {
                        format!(
                            "type={} state={} active_list_member={} path={} peer={} owners={} file_offset=0x{:x}",
                            socket.socket_type,
                            socket.state,
                            socket.active_list_member.map_or_else(
                                || "unknown".to_string(),
                                |active| active.to_string()
                            ),
                            socket.path.as_deref().unwrap_or("unknown"),
                            socket.peer_path.as_deref().unwrap_or("unknown"),
                            socket.owners.len(),
                            socket.file_offset
                        )
                    })
                    .collect(),
                limitations: unix_sockets
                    .limitations
                    .iter()
                    .map(|limitation| (*limitation).to_string())
                    .collect(),
            });
        }
        Some("windows") => {
            // General analysis and all Windows extractors share the image's
            // complete process inventory, avoiding repeated multi-gigabyte scans.
            let processes = scan_windows_processes(&image, 100_000)?;
            completed_checks.extend(
                processes
                    .completed_checks
                    .iter()
                    .map(|check| (*check).to_string()),
            );
            let mut process_limitations = processes
                .limitations
                .iter()
                .map(|limitation| (*limitation).to_string())
                .collect::<Vec<_>>();
            if let Some(diagnostic) = &processes.active_list_diagnostic {
                process_limitations.push(format!("active process list: {diagnostic}"));
            }
            artifact_summaries.push(ArtifactSummary {
                extractor: processes.extractor.to_string(),
                status: processes.status.to_string(),
                count: processes.processes.len(),
                partial_count: 0,
                truncated: processes.truncated,
                profile_source: processes.symbol_source.clone(),
                examples: processes
                    .processes
                    .iter()
                    .take(10)
                    .map(|process| {
                        format!(
                            "pid={} ppid={} image={} file_offset=0x{:x} kernel_virtual_address={} active_list_member={}",
                            process.pid,
                            process.parent_pid,
                            process.image_name,
                            process.file_offset,
                            process
                                .kernel_virtual_address
                                .map_or_else(|| "unknown".to_string(), |address| format!("0x{address:x}")),
                            process.active_list_member.map_or_else(
                                || "unknown".to_string(),
                                |active| active.to_string()
                            )
                        )
                    })
                    .collect(),
                limitations: process_limitations,
            });
            let command_lines =
                extract_windows_command_lines(&image, &processes, None, 10_000)?;
            completed_checks.extend(
                command_lines
                    .completed_checks
                    .iter()
                    .map(|check| (*check).to_string()),
            );
            artifact_summaries.push(ArtifactSummary {
                extractor: command_lines.extractor.to_string(),
                status: command_lines.status.to_string(),
                count: command_lines.command_lines.len(),
                partial_count: command_lines
                    .command_lines
                    .iter()
                    .filter(|entry| entry.status != "found")
                    .count(),
                truncated: command_lines.truncated,
                profile_source: command_lines.selected_layout.map(str::to_string),
                examples: command_lines
                    .command_lines
                    .iter()
                    .take(10)
                    .map(|entry| {
                        let command = entry.command_line.as_deref().unwrap_or("unavailable");
                        let shortened = command.chars().take(512).collect::<String>();
                        let shortened = if shortened.chars().count() < command.chars().count() {
                            format!("{shortened}…")
                        } else {
                            shortened
                        };
                        format!(
                            "pid={} image={} command_line={shortened} status={} file_offset=0x{:x}",
                            entry.pid, entry.image_name, entry.status, entry.process_object_file_offset
                        )
                    })
                    .collect(),
                limitations: command_lines
                    .limitations
                    .iter()
                    .map(|limitation| (*limitation).to_string())
                    .collect(),
            });
            let environments = extract_windows_envars(&image, &processes, None, 100_000)?;
            completed_checks.extend(
                environments
                    .completed_checks
                    .iter()
                    .cloned(),
            );
            artifact_summaries.push(ArtifactSummary {
                extractor: environments.extractor.to_string(),
                status: environments.status.to_string(),
                count: environments.variables.len(),
                partial_count: environments
                    .processes
                    .iter()
                    .filter(|process| !matches!(process.status, "found" | "not_applicable"))
                    .count(),
                truncated: environments.truncated,
                profile_source: environments.selected_layout.map(str::to_string),
                examples: environments
                    .variables
                    .iter()
                    .take(10)
                    .map(|entry| {
                        let value = entry.value.chars().take(512).collect::<String>();
                        let value = if value.chars().count() < entry.value.chars().count() {
                            format!("{value}…")
                        } else {
                            value
                        };
                        format!(
                            "pid={} image={} name={} value={} file_offset=0x{:x}",
                            entry.pid, entry.image_name, entry.name, value, entry.process_object_file_offset
                        )
                    })
                    .collect(),
                limitations: environments
                    .limitations
                    .iter()
                    .map(|limitation| (*limitation).to_string())
                    .collect(),
            });
            let modules = extract_windows_modules(&image, &processes, None, 10_000)?;
            completed_checks.extend(
                modules
                    .completed_checks
                    .iter()
                    .map(|check| (*check).to_string()),
            );
            artifact_summaries.push(ArtifactSummary {
                extractor: modules.extractor.to_string(),
                status: modules.status.to_string(),
                count: modules.modules.len(),
                partial_count: modules
                    .processes
                    .iter()
                    .filter(|process| process.status == "incomplete")
                    .count(),
                truncated: modules.truncated,
                profile_source: modules.selected_layout.map(str::to_string),
                examples: modules
                    .modules
                    .iter()
                    .take(10)
                    .map(|module| {
                        format!(
                            "pid={} process={} module={} base=0x{:x} size=0x{:x} list_entry=0x{:x} eprocess_file_offset=0x{:x}",
                            module.pid,
                            module.process_image_name,
                            module.base_name,
                            module.dll_base,
                            module.size_of_image,
                            module.list_entry_virtual_address,
                            module.process_object_file_offset
                        )
                    })
                    .collect(),
                limitations: modules
                    .limitations
                    .iter()
                    .map(|limitation| (*limitation).to_string())
                    .collect(),
            });
            let unloaded_modules =
                extract_windows_unloaded_modules(&image, &processes, 1024)?;
            completed_checks.extend(unloaded_modules.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: unloaded_modules.extractor.to_string(),
                status: unloaded_modules.status.to_string(),
                count: unloaded_modules.modules.len(),
                partial_count: unloaded_modules.diagnostics.len(),
                truncated: unloaded_modules.truncated,
                profile_source: unloaded_modules.symbol_source.clone(),
                examples: unloaded_modules
                    .modules
                    .iter()
                    .take(10)
                    .map(|module| {
                        format!(
                            "name={} start=0x{:x} end=0x{:x} current_time={}",
                            module.name,
                            module.start_address,
                            module.end_address,
                            module.current_time
                        )
                    })
                    .collect(),
                limitations: unloaded_modules.limitations.clone(),
            });
            let kpcrs = extract_windows_kpcrs(&image, &processes, 256)?;
            completed_checks.extend(kpcrs.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: kpcrs.extractor.to_string(),
                status: kpcrs.status.to_string(),
                count: kpcrs.processors.len(),
                partial_count: kpcrs.diagnostics.len(),
                truncated: kpcrs.truncated,
                profile_source: kpcrs.symbol_source.clone(),
                examples: kpcrs
                    .processors
                    .iter()
                    .take(10)
                    .map(|processor| {
                        format!(
                            "cpu={} kpcr=0x{:x} prcb=0x{:x} current_prcb={}",
                            processor.processor_index,
                            processor.kpcr_address,
                            processor.prcb_address,
                            processor.current_prcb_address.map_or_else(
                                || "unavailable".to_string(),
                                |address| format!("0x{address:x}")
                            )
                        )
                    })
                    .collect(),
                limitations: kpcrs.limitations.clone(),
            });
            let memory_regions =
                extract_windows_memory_regions(&image, &processes, None, 100_000)?;
            completed_checks.extend(
                memory_regions
                    .completed_checks
                    .iter()
                    .map(|check| (*check).to_string()),
            );
            artifact_summaries.push(ArtifactSummary {
                extractor: memory_regions.extractor.to_string(),
                status: memory_regions.status.to_string(),
                count: memory_regions.regions.len(),
                partial_count: memory_regions
                    .processes
                    .iter()
                    .filter(|process| process.status == "incomplete")
                    .count(),
                truncated: memory_regions.truncated,
                profile_source: memory_regions.selected_layout.map(str::to_string),
                examples: memory_regions
                    .regions
                    .iter()
                    .take(10)
                    .map(|region| {
                        format!(
                            "pid={} process={} range=0x{:x}-0x{:x} size=0x{:x} protection={} type={} node=0x{:x}",
                            region.pid,
                            region.process_image_name,
                            region.start_address,
                            region.end_address,
                            region.size_bytes,
                            region.protection,
                            region.vad_type,
                            region.vad_node_virtual_address
                        )
                    })
                    .collect(),
                limitations: memory_regions
                    .limitations
                    .iter()
                    .map(|limitation| (*limitation).to_string())
                    .collect(),
            });
            let malfind =
                extract_windows_malfind_from_regions(&image, &processes, &memory_regions, 100_000)?;
            completed_checks.extend(malfind.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: malfind.extractor.to_string(),
                status: malfind.status.to_string(),
                count: malfind.candidates.len(),
                partial_count: malfind.unreadable_or_bounded_vads,
                truncated: malfind.truncated,
                profile_source: malfind.selected_layout.map(str::to_string),
                examples: malfind
                    .candidates
                    .iter()
                    .take(10)
                    .map(|candidate| {
                        format!(
                            "pid={} process={} range=0x{:x}-0x{:x} tag={} protection={} sample_va=0x{:x} file_offset={} bytes={}",
                            candidate.pid,
                            candidate.process_image_name,
                            candidate.start_address,
                            candidate.end_address,
                            candidate.vad_tag,
                            candidate.protection,
                            candidate.data_start_address,
                            candidate.data_file_offset.map_or_else(|| "unavailable".into(), |offset| format!("0x{offset:x}")),
                            candidate.data_hex
                        )
                    })
                    .collect(),
                limitations: malfind
                    .limitations
                    .iter()
                    .map(|limitation| (*limitation).to_string())
                    .collect(),
            });
            let network = extract_windows_network(&image, &processes, None, 10_000)?;
            completed_checks.extend(
                network
                    .completed_checks
                    .iter()
                    .map(|check| (*check).to_string()),
            );
            artifact_summaries.push(ArtifactSummary {
                extractor: network.extractor.to_string(),
                status: network.status.to_string(),
                count: network.endpoints.len(),
                partial_count: network
                    .endpoints
                    .iter()
                    .filter(|endpoint| endpoint.pid.is_none())
                    .count(),
                truncated: network.truncated,
                profile_source: network.selected_layout.map(str::to_string),
                examples: network
                    .endpoints
                    .iter()
                    .take(10)
                    .map(|endpoint| {
                        format!(
                            "protocol={} local={}:{} foreign={}:{} state={} pid={} owner={} pool_tag={} active_table_member={} object_file_offset=0x{:x}",
                            endpoint.protocol,
                            endpoint.local_address,
                            endpoint.local_port,
                            endpoint.foreign_address,
                            endpoint.foreign_port,
                            endpoint.state.unwrap_or(""),
                            endpoint.pid.map_or_else(|| "unknown".to_string(), |pid| pid.to_string()),
                            endpoint.process_name.as_deref().unwrap_or("unknown"),
                            endpoint.pool_tag,
                            endpoint.active_table_member.map_or("unknown", |active| if active { "true" } else { "false" }),
                            endpoint.object_file_offset
                        )
                    })
                    .collect(),
                limitations: network
                    .limitations
                    .iter()
                    .map(|limitation| (*limitation).to_string())
                    .collect(),
            });
            let kernel_modules = extract_windows_kernel_modules(&image, &processes, 10_000)?;
            completed_checks.extend(kernel_modules.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: kernel_modules.extractor.to_string(),
                status: kernel_modules.status.to_string(),
                count: kernel_modules.modules.len(),
                partial_count: kernel_modules
                    .modules
                    .iter()
                    .filter(|module| module.base_name.is_none() || module.full_name.is_none())
                    .count(),
                truncated: kernel_modules.truncated,
                profile_source: kernel_modules.selected_layout.map(str::to_string),
                examples: kernel_modules
                    .modules
                    .iter()
                    .take(10)
                    .map(|module| {
                        format!(
                            "module={} full_name={} base=0x{:x} entry=0x{:x} size=0x{:x} list_entry=0x{:x} file_offset={}",
                            module.base_name.as_deref().unwrap_or("unknown"),
                            module.full_name.as_deref().unwrap_or("unknown"),
                            module.dll_base,
                            module.entry_point,
                            module.size_of_image,
                            module.list_entry_virtual_address,
                            module.file_offset.map_or_else(|| "unknown".to_string(), |offset| format!("0x{offset:x}"))
                        )
                    })
                    .collect(),
                limitations: kernel_modules
                    .limitations
                    .iter()
                    .map(|limitation| (*limitation).to_string())
                    .collect(),
            });
            let driver_objects = extract_windows_driver_objects(&image, &processes, 10_000)?;
            completed_checks.extend(driver_objects.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: driver_objects.extractor.to_string(),
                status: driver_objects.status.to_string(),
                count: driver_objects.drivers.len(),
                partial_count: driver_objects
                    .drivers
                    .iter()
                    .filter(|driver| driver.metadata_status != "complete")
                    .count(),
                truncated: driver_objects.truncated,
                profile_source: driver_objects.selected_layout.map(str::to_string),
                examples: driver_objects
                    .drivers
                    .iter()
                    .take(10)
                    .map(|driver| format!("driver_object=0x{:x} start=0x{:x} size=0x{:x} name={} service_key={} pool_header=0x{:x}", driver.file_offset, driver.driver_start, driver.driver_size, driver.driver_name.as_deref().unwrap_or("unknown"), driver.service_key_name.as_deref().unwrap_or("unknown"), driver.pool_header_file_offset))
                    .collect(),
                limitations: driver_objects
                    .limitations
                    .iter()
                    .map(|limitation| (*limitation).to_string())
                    .collect(),
            });
            let bigpools = extract_windows_bigpools(&image, &processes, &[], false, 100_000)?;
            completed_checks.extend(bigpools.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: bigpools.extractor.to_string(),
                status: bigpools.status.to_string(),
                count: bigpools.entries.len(),
                partial_count: bigpools
                    .entries
                    .iter()
                    .filter(|entry| entry.pool_type.is_none())
                    .count(),
                truncated: bigpools.truncated,
                profile_source: bigpools.symbol_source.clone(),
                examples: bigpools
                    .entries
                    .iter()
                    .take(10)
                    .map(|entry| {
                        format!(
                            "allocation=0x{:x} tag={} size=0x{:x} status={} pool_type={}",
                            entry.allocation_address,
                            entry.tag,
                            entry.number_of_bytes,
                            entry.status,
                            entry.pool_type.map_or_else(
                                || "unknown".to_string(),
                                |pool_type| pool_type.to_string()
                            )
                        )
                    })
                    .collect(),
                limitations: bigpools.limitations.clone(),
            });
            let mbrs = scan_windows_mbrs(&image, 10_000)?;
            completed_checks.extend(mbrs.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: mbrs.extractor.to_string(),
                status: mbrs.status.to_string(),
                count: mbrs.candidates.len(),
                partial_count: 0,
                truncated: mbrs.truncated,
                profile_source: None,
                examples: mbrs
                    .candidates
                    .iter()
                    .take(10)
                    .map(|candidate| {
                        format!(
                            "mbr_file_offset={} physical={} disk_signature=0x{:08x} partitions={}",
                            candidate.mbr_file_offset.map_or_else(
                                || "unknown".to_string(),
                                |offset| format!("0x{offset:x}")
                            ),
                            candidate.mbr_physical_address.map_or_else(
                                || "unknown".to_string(),
                                |address| format!("0x{address:x}")
                            ),
                            candidate.disk_signature,
                            candidate.partitions.len()
                        )
                    })
                    .collect(),
                limitations: mbrs.limitations.clone(),
            });
            let driver_irp = extract_windows_driver_irp_from_scans(
                &image,
                &processes,
                &driver_objects,
                &kernel_modules,
                10_000,
            )?;
            completed_checks.extend(driver_irp.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: driver_irp.extractor.to_string(),
                status: driver_irp.status.to_string(),
                count: driver_irp.handlers.len(),
                partial_count: driver_irp
                    .handlers
                    .iter()
                    .filter(|handler| handler.handler_module.is_none())
                    .count(),
                truncated: driver_irp.truncated,
                profile_source: driver_irp.selected_layout.map(str::to_string),
                examples: driver_irp
                    .handlers
                    .iter()
                    .take(10)
                    .map(|handler| {
                        format!(
                            "driver={} irp={} address=0x{:x} module={} symbol={}",
                            handler.driver_name.as_deref().unwrap_or("unknown"),
                            handler.major_function,
                            handler.handler_address,
                            handler.handler_module.as_deref().unwrap_or("unknown"),
                            handler.handler_symbol.as_deref().unwrap_or("unknown")
                        )
                    })
                    .collect(),
                limitations: driver_irp.limitations.clone(),
            });
            let handles = extract_windows_handles(&image, &processes, None, 100_000)?;
            completed_checks.extend(handles.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: handles.extractor.to_string(),
                status: handles.status.to_string(),
                count: handles.handles.len(),
                partial_count: handles
                    .processes
                    .iter()
                    .filter(|process| process.status != "complete")
                    .count(),
                truncated: handles.truncated,
                profile_source: handles.selected_layout.map(str::to_string),
                examples: handles
                    .handles
                    .iter()
                    .take(10)
                    .map(|handle| {
                        format!(
                            "pid={} process={} handle=0x{:x} access=0x{:x} type={} object=0x{:x} name={} file_name={} registry_key_path={} file_offset={}",
                            handle.process_id,
                            handle.process_name,
                            handle.handle_value,
                            handle.granted_access,
                            if handle.object_type.is_empty() { "unknown" } else { &handle.object_type },
                            handle.object_body_virtual_address,
                            handle.object_name.as_deref().unwrap_or("unknown"),
                            handle.file_name.as_deref().unwrap_or("unknown"),
                            handle.registry_key_path.as_deref().unwrap_or("unknown"),
                            handle.file_offset.map_or_else(|| "unknown".to_string(), |offset| format!("0x{offset:x}"))
                        )
                    })
                    .collect(),
                limitations: handles
                    .limitations
                    .iter()
                    .map(|limitation| (*limitation).to_string())
                    .collect(),
            });
            let files = extract_windows_files(&image, &processes, 20_000)?;
            completed_checks.extend(files.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: files.extractor.to_string(),
                status: files.status.to_string(),
                count: files.files.len(),
                partial_count: files
                    .files
                    .iter()
                    .filter(|file| file.metadata_status != "complete")
                    .count(),
                truncated: files.truncated,
                profile_source: files.selected_layout.map(str::to_string),
                examples: files
                    .files
                    .iter()
                    .take(10)
                    .map(|file| format!("file_object=0x{:x} access={} name={} pool_header=0x{:x}", file.file_offset, file.access, file.file_name.as_deref().unwrap_or("unknown"), file.pool_header_file_offset))
                    .collect(),
                limitations: files
                    .limitations
                    .iter()
                    .map(|limitation| (*limitation).to_string())
                    .collect(),
            });
            let threads = extract_windows_threads(&image, &processes, 10_000)?;
            completed_checks.extend(threads.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: threads.extractor.to_string(),
                status: threads.status.to_string(),
                count: threads.threads.len(),
                partial_count: threads
                    .threads
                    .iter()
                    .filter(|thread| thread.create_time.is_empty() || thread.start_address == 0)
                    .count(),
                truncated: threads.truncated,
                profile_source: threads.selected_layout.map(str::to_string),
                examples: threads
                    .threads
                    .iter()
                    .take(10)
                    .map(|thread| format!("pid={} tid={} start=0x{:x} create_time={} exit_time={} file_offset=0x{:x}", thread.process_id, thread.thread_id, thread.start_address, if thread.create_time.is_empty() { "unknown" } else { &thread.create_time }, if thread.exit_time.is_empty() { "active_or_unknown" } else { &thread.exit_time }, thread.file_offset))
                    .collect(),
                limitations: threads
                    .limitations
                    .iter()
                    .map(|limitation| (*limitation).to_string())
                    .collect(),
            });
            let mutants = extract_windows_mutants(&image, &processes, 10_000)?;
            completed_checks.extend(mutants.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: mutants.extractor.to_string(),
                status: mutants.status.to_string(),
                count: mutants.mutants.len(),
                partial_count: mutants
                    .mutants
                    .iter()
                    .filter(|mutant| mutant.cid.is_none() || mutant.name.is_none())
                    .count(),
                truncated: mutants.truncated,
                profile_source: mutants.selected_layout.map(str::to_string),
                examples: mutants
                    .mutants
                    .iter()
                    .take(10)
                    .map(|mutant| format!("name={} signal={} owner_thread=0x{:x} cid={} file_offset=0x{:x}", mutant.name.as_deref().unwrap_or("unnamed"), mutant.signal_state, mutant.owner_thread, mutant.cid.as_deref().unwrap_or("unknown"), mutant.file_offset))
                    .collect(),
                limitations: mutants
                    .limitations
                    .iter()
                    .map(|limitation| (*limitation).to_string())
                    .collect(),
            });
            let privileges = extract_windows_privileges(&image, &processes, None, 100_000)?;
            completed_checks.extend(privileges.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: privileges.extractor.to_string(),
                status: privileges.status.to_string(),
                count: privileges.process_count,
                partial_count: privileges
                    .process_count
                    .saturating_sub(privileges.complete_process_count),
                truncated: privileges.truncated,
                profile_source: privileges.symbol_source.clone(),
                examples: privileges
                    .processes
                    .iter()
                    .filter(|process| process.status == "read")
                    .take(10)
                    .map(|process| {
                        let enabled = process
                            .privileges
                            .iter()
                            .filter(|privilege| privilege.enabled)
                            .map(|privilege| privilege.name)
                            .collect::<Vec<_>>()
                            .join(",");
                        format!(
                            "pid={} image={} token={} enabled_privileges={} source_offset={}",
                            process.pid,
                            process.image_name,
                            process.token_kernel_address.map_or_else(
                                || "unknown".to_string(),
                                |address| format!("0x{address:x}")
                            ),
                            if enabled.is_empty() { "none" } else { &enabled },
                            process.privilege_source_file_offset.map_or_else(
                                || "unknown".to_string(),
                                |offset| format!("0x{offset:x}")
                            )
                        )
                    })
                    .collect(),
                limitations: privileges
                    .limitations
                    .iter()
                    .map(|limitation| (*limitation).to_string())
                    .collect(),
            });
            let registry_hives = extract_windows_registry_hives(&image, &processes, 10_000)?;
            let sids = extract_windows_sids_with_hives(
                &image,
                &processes,
                Some(&registry_hives),
                None,
                100_000,
            )?;
            completed_checks.extend(sids.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: sids.extractor.to_string(),
                status: sids.status.to_string(),
                count: sids.process_count,
                partial_count: sids
                    .processes
                    .iter()
                    .filter(|process| process.status != "read")
                    .count(),
                truncated: sids.truncated,
                profile_source: sids.symbol_source.clone(),
                examples: sids
                    .processes
                    .iter()
                    .filter(|process| process.status == "read")
                    .take(10)
                    .map(|process| {
                        let sid_list = process
                            .sids
                            .iter()
                            .map(|sid| match sid.name.as_deref() {
                                Some(name) => format!("{}={name}", sid.sid),
                                None => sid.sid.clone(),
                            })
                            .collect::<Vec<_>>()
                            .join(",");
                        format!(
                            "pid={} image={} sids={} profile_names={} service_names={} values={}",
                            process.pid,
                            process.image_name,
                            process.sids.len(),
                            sids.profile_name_resolution_status,
                            sids.service_name_resolution_status,
                            if sid_list.is_empty() { "none" } else { &sid_list }
                        )
                    })
                    .collect(),
                limitations: sids
                    .limitations
                    .iter()
                    .map(|limitation| (*limitation).to_string())
                    .collect(),
            });
            completed_checks.extend(registry_hives.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: registry_hives.extractor.to_string(),
                status: registry_hives.status.to_string(),
                count: registry_hives.hives.len(),
                partial_count: registry_hives
                    .hives
                    .iter()
                    .filter(|hive| {
                        hive.name.is_none()
                            || hive.virtual_address.is_none()
                            || hive.active_list_member.is_none()
                    })
                    .count(),
                truncated: registry_hives.truncated,
                profile_source: registry_hives.selected_layout.map(str::to_string),
                examples: registry_hives
                    .hives
                    .iter()
                    .take(10)
                    .map(|hive| format!("name={} virtual_address={} file_offset=0x{:x}", hive.name.as_deref().unwrap_or("unnamed"), hive.virtual_address.map(|address| format!("0x{address:x}")).unwrap_or_else(|| "unknown".to_string()), hive.file_offset))
                    .collect(),
                limitations: registry_hives
                    .limitations
                    .iter()
                    .map(|limitation| (*limitation).to_string())
                    .collect(),
            });
            let registry = extract_windows_registry_from_hives(
                &image,
                &processes,
                &registry_hives,
                None,
                None,
                100_000,
                32,
            )?;
            completed_checks.extend(registry.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: registry.extractor.to_string(),
                status: registry.status.to_string(),
                count: registry.keys.len(),
                partial_count: registry
                    .keys
                    .iter()
                    .filter(|key| {
                        key.subkeys_status != "complete"
                            || key.values_status != "complete"
                            || key.values.iter().any(|value| value.data_status != "read")
                    })
                    .count(),
                truncated: registry.truncated,
                profile_source: registry.selected_layout.map(str::to_string),
                examples: registry
                    .keys
                    .iter()
                    .take(10)
                    .map(|key| format!("hive={} key={} subkeys={} values={} file_offset=0x{:x}", key.hive_name.as_deref().unwrap_or("unnamed"), key.path, key.subkeys.len(), key.values.len(), key.hive_file_offset))
                    .collect(),
                limitations: registry
                    .limitations
                    .iter()
                    .map(|limitation| (*limitation).to_string())
                    .collect(),
            });
            let auditpol = extract_windows_auditpol_from_hives(&image, &processes, &registry_hives)?;
            completed_checks.extend(auditpol.completed_checks.iter().map(|check| (*check).to_string()));
            artifact_summaries.push(ArtifactSummary {
                extractor: auditpol.extractor.to_string(),
                status: auditpol.status.to_string(),
                count: auditpol.policies.len(),
                partial_count: auditpol.policies.iter().filter(|policy| policy.status != "decoded").count(),
                truncated: false,
                profile_source: auditpol.selected_layout.map(str::to_string),
                examples: auditpol.policies.iter().take(10).map(|policy| {
                    let enabled = policy.enabled.map(|value| if value { "enabled" } else { "disabled" }).unwrap_or("n/a");
                    let active = policy.settings.iter().filter(|setting| setting.code != 0).count();
                    format!("hive={} enabled={} active_categories={}/{} key={} file_offset=0x{:x}", policy.hive_name.as_deref().unwrap_or("unnamed"), enabled, active, policy.settings.len(), policy.registry_key_path, policy.hive_file_offset)
                }).collect(),
                limitations: auditpol.limitations.iter().map(|limitation| (*limitation).to_string()).chain(std::iter::once(format!("Broader registry scan status: {}.", auditpol.registry_scan_status))).collect(),
            });
            let shutdown_time =
                extract_windows_shutdown_time_from_hives(&image, &processes, &registry_hives)?;
            completed_checks.extend(shutdown_time.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: shutdown_time.extractor.to_string(),
                status: shutdown_time.status.to_string(),
                count: usize::from(shutdown_time.shutdown.is_some()),
                partial_count: usize::from(
                    shutdown_time
                        .shutdown
                        .as_ref()
                        .is_some_and(|row| row.status != "decoded")
                        || shutdown_time.status == "incomplete",
                ),
                truncated: false,
                profile_source: shutdown_time.selected_layout.map(str::to_string),
                examples: shutdown_time
                    .shutdown
                    .iter()
                    .map(|row| format!("hive={} key={} control_set={} shutdown_time={} key_last_write={} file_offset=0x{:x}", row.hive_name.as_deref().unwrap_or("unnamed"), row.registry_key_path, row.active_control_set, row.shutdown_time.as_deref().unwrap_or("unavailable"), row.registry_key_last_write, row.hive_file_offset))
                    .collect(),
                limitations: shutdown_time
                    .limitations
                    .iter()
                    .map(|limitation| (*limitation).to_string())
                    .chain(std::iter::once(format!(
                        "Broader registry scan status: {}.",
                        shutdown_time.registry_scan_status
                    )))
                    .collect(),
            });
            let atoms = extract_windows_atoms(&image, &processes, 10_000)?;
            completed_checks.extend(atoms.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: atoms.extractor.to_string(),
                status: atoms.status.to_string(),
                count: atoms.atoms.len(),
                partial_count: atoms
                    .atoms
                    .iter()
                    .filter(|atom| atom.status != "decoded")
                    .count()
                    + usize::from(atoms.unreadable_entries > 0),
                truncated: atoms.truncated,
                profile_source: atoms.selected_layout.map(str::to_string),
                examples: atoms
                    .atoms
                    .iter()
                    .take(10)
                    .map(|atom| format!("table_file_offset=0x{:x} atom=0x{:04x} name={} refs={} pinned={}", atom.table_file_offset, atom.atom_id, atom.name, atom.reference_count, atom.pinned))
                    .collect(),
                limitations: atoms
                    .limitations
                    .iter()
                    .map(|limitation| (*limitation).to_string())
                    .collect(),
            });
            let gahti = extract_windows_gahti(&image, &processes)?;
            completed_checks.extend(gahti.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: gahti.extractor.to_string(),
                status: gahti.status.to_string(),
                count: gahti.entries.len(),
                partial_count: 0,
                truncated: false,
                profile_source: gahti.selected_layout.map(str::to_string),
                examples: gahti
                    .entries
                    .iter()
                    .take(10)
                    .map(|entry| format!("type={} tag={} destroy=0x{:016x} flags=0x{:02x}", entry.handle_type, entry.allocation_tag_text, entry.destroy_routine, entry.object_create_flags))
                    .collect(),
                limitations: gahti
                    .limitations
                    .iter()
                    .map(|limitation| (*limitation).to_string())
                    .chain(gahti.diagnostics.iter().cloned())
                    .collect(),
            });
            let user_handles = extract_windows_user_handles(
                &image,
                &processes,
                None,
                false,
                10_000,
            )?;
            completed_checks.extend(user_handles.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: user_handles.extractor.to_string(),
                status: user_handles.status.to_string(),
                count: user_handles.entries.len(),
                partial_count: user_handles.invalid_entries
                    + user_handles.unreadable_table_chunks,
                truncated: user_handles.truncated,
                profile_source: user_handles.selected_layout.map(str::to_string),
                examples: user_handles
                    .entries
                    .iter()
                    .take(10)
                    .map(|entry| format!("handle=0x{:08x} type={} object=0x{:x} owner=0x{:x}", entry.handle_value, entry.handle_type, entry.object_address, entry.owner_address))
                    .collect(),
                limitations: user_handles
                    .limitations
                    .iter()
                    .map(|limitation| (*limitation).to_string())
                    .chain(user_handles.diagnostics.iter().cloned())
                    .collect(),
            });
            let clipboard = scan_windows_clipboard(&image, 10_000)?;
            completed_checks.extend(clipboard.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: clipboard.extractor.to_string(),
                status: clipboard.status.to_string(),
                count: clipboard.entries.len(),
                partial_count: clipboard
                    .entries
                    .iter()
                    .filter(|entry| entry.status != "complete")
                    .count(),
                truncated: clipboard.truncated,
                profile_source: clipboard.selected_layout.map(str::to_string),
                examples: clipboard
                    .entries
                    .iter()
                    .take(10)
                    .map(|entry| format!("station={} format={} length={} sha256={}", entry.window_station.as_deref().unwrap_or("unknown"), entry.format_name.as_deref().unwrap_or("unknown"), entry.data_length.map_or_else(|| "unknown".into(), |length| length.to_string()), entry.content_sha256.as_deref().unwrap_or("unavailable")))
                    .collect(),
                limitations: clipboard
                    .limitations
                    .iter()
                    .map(|limitation| (*limitation).to_string())
                    .chain(clipboard.diagnostics.iter().cloned())
                    .collect(),
            });
            let gdi_timers = scan_windows_gdi_timers(&image, 10_000)?;
            completed_checks.extend(gdi_timers.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: gdi_timers.extractor.to_string(),
                status: gdi_timers.status.to_string(),
                count: gdi_timers.entries.len(),
                partial_count: gdi_timers
                    .entries
                    .iter()
                    .filter(|timer| timer.status != "complete")
                    .count(),
                truncated: gdi_timers.truncated,
                profile_source: gdi_timers.selected_layout.map(str::to_string),
                examples: gdi_timers
                    .entries
                    .iter()
                    .take(10)
                    .map(|timer| format!("handle=0x{:x} process={} pid={} id={} rate_ms={} callback=0x{:x}", timer.handle_value, timer.process_name.as_deref().unwrap_or("unknown"), timer.process_id.map_or_else(|| "unknown".into(), |pid| pid.to_string()), timer.timer_id.map_or_else(|| "unknown".into(), |id| format!("0x{id:x}")), timer.rate_ms.map_or_else(|| "unknown".into(), |rate| rate.to_string()), timer.callback_address.unwrap_or(0)))
                    .collect(),
                limitations: gdi_timers
                    .limitations
                    .iter()
                    .map(|limitation| (*limitation).to_string())
                    .chain(gdi_timers.diagnostics.iter().cloned())
                    .collect(),
            });
            let event_hooks = scan_windows_event_hooks(&image, 10_000)?;
            completed_checks.extend(event_hooks.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: event_hooks.extractor.to_string(),
                status: event_hooks.status.to_string(),
                count: event_hooks.entries.len(),
                partial_count: event_hooks.entries.iter().filter(|hook| hook.status != "complete").count(),
                truncated: event_hooks.truncated,
                profile_source: event_hooks.selected_layout.map(str::to_string),
                examples: event_hooks.entries.iter().take(10).map(|hook| format!("handle=0x{:x} owner={} pid={} events=0x{:x}-0x{:x} offPfn=0x{:x}", hook.handle_value, hook.owner_process_name.as_deref().unwrap_or("unknown"), hook.owner_process_id.map_or_else(|| "unknown".into(), |pid| pid.to_string()), hook.event_min.unwrap_or(0), hook.event_max.unwrap_or(0), hook.callback_offset.unwrap_or(0))).collect(),
                limitations: event_hooks.limitations.iter().map(|limitation| (*limitation).to_string()).chain(event_hooks.diagnostics.iter().cloned()).collect(),
            });
            let message_hooks = scan_windows_message_hooks(&image, 10_000)?;
            completed_checks.extend(message_hooks.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: message_hooks.extractor.to_string(),
                status: message_hooks.status.to_string(),
                count: message_hooks.entries.len(),
                partial_count: message_hooks.entries.iter().filter(|hook| hook.status != "complete").count(),
                truncated: message_hooks.truncated,
                profile_source: message_hooks.selected_layout.map(str::to_string),
                examples: message_hooks.entries.iter().take(10).map(|hook| format!("station={} desktop=0x{:x} scope={} type={} pid={} offPfn=0x{:x}", hook.window_station, hook.desktop_address, hook.scope, hook.hook_type, hook.owner_process_id.map_or_else(|| "unknown".into(), |pid| pid.to_string()), hook.callback_offset.unwrap_or(0))).collect(),
                limitations: message_hooks.limitations.iter().map(|limitation| (*limitation).to_string()).chain(message_hooks.diagnostics.iter().cloned()).collect(),
            });
            let windows = extract_windows_windows(&image, &processes, 100_000)?;
            let editbox = extract_windows_editbox(&image, &processes, &windows, &atoms, 10_000)?;
            completed_checks.extend(editbox.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: editbox.extractor.to_string(),
                status: editbox.status.to_string(),
                count: editbox.entries.len(),
                partial_count: editbox.entries.iter().filter(|control| control.status != "complete").count(),
                truncated: editbox.truncated,
                profile_source: editbox.selected_layout.map(str::to_string),
                examples: editbox.entries.iter().take(10).map(|control| format!("{} pid={} class={} length={} title={} text={}", control.control_type, control.process_id, control.class_name.as_deref().unwrap_or("unknown"), control.text_length.map_or_else(|| "unknown".into(), |length| length.to_string()), control.window_title.as_deref().unwrap_or(""), control.text.as_deref().unwrap_or(control.list_items.as_ref().map(|items| items.join(" | ")).as_deref().unwrap_or("" )).chars().take(160).collect::<String>())).collect(),
                limitations: editbox.limitations.iter().map(|limitation| (*limitation).to_string()).chain(editbox.diagnostics.iter().cloned()).collect(),
            });
            let userassist = extract_windows_userassist_from_hives(
                &image,
                &processes,
                &registry_hives,
                None,
                10_000,
            )?;
            completed_checks.extend(userassist.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: userassist.extractor.to_string(),
                status: userassist.status.to_string(),
                count: userassist.entries.len(),
                partial_count: userassist
                    .entries
                    .iter()
                    .filter(|entry| entry.status != "decoded")
                    .count(),
                truncated: userassist.truncated,
                profile_source: userassist.selected_layout.map(str::to_string),
                examples: userassist
                    .entries
                    .iter()
                    .take(10)
                    .map(|entry| format!("hive={} value={} run_count={} focus_count={} last_updated={} key_cell=0x{:08x}", entry.hive_name.as_deref().unwrap_or("unnamed"), entry.value_name, entry.run_count.map_or_else(|| "unknown".into(), |count| count.to_string()), entry.focus_count.map_or_else(|| "unknown".into(), |count| count.to_string()), entry.last_updated.as_deref().unwrap_or("unknown"), entry.registry_key_cell_index))
                    .collect(),
                limitations: userassist
                    .limitations
                    .iter()
                    .map(|limitation| (*limitation).to_string())
                    .collect(),
            });
            let shimcache = extract_windows_shimcache_from_hives(
                &image,
                &processes,
                &registry_hives,
                10_000,
            )?;
            completed_checks.extend(shimcache.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: shimcache.extractor.to_string(),
                status: shimcache.status.to_string(),
                count: shimcache.entries.len(),
                partial_count: shimcache
                    .entries
                    .iter()
                    .filter(|entry| entry.status != "decoded")
                    .count(),
                truncated: shimcache.truncated,
                profile_source: shimcache.selected_layout.map(str::to_string),
                examples: shimcache
                    .entries
                    .iter()
                    .take(10)
                    .map(|entry| format!("path={} last_modified={} insert_flags={} shim_flags={} index={}", entry.path.as_deref().unwrap_or("unknown"), entry.last_modified.as_deref().unwrap_or("unknown"), entry.insert_flags.map_or_else(|| "unknown".into(), |value| format!("0x{value:x}")), entry.shim_flags.map_or_else(|| "unknown".into(), |value| format!("0x{value:x}")), entry.index))
                    .collect(),
                limitations: shimcache
                    .limitations
                    .iter()
                    .map(|limitation| (*limitation).to_string())
                    .collect(),
            });
            let shellbags = extract_windows_shellbags_from_hives(
                &image,
                &processes,
                &registry_hives,
                10_000,
            )?;
            completed_checks.extend(shellbags.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: shellbags.extractor.to_string(),
                status: shellbags.status.to_string(),
                count: shellbags.entries.len(),
                partial_count: shellbags
                    .entries
                    .iter()
                    .filter(|entry| entry.status != "decoded")
                    .count(),
                truncated: shellbags.truncated,
                profile_source: shellbags.selected_layout.map(str::to_string),
                examples: shellbags
                    .entries
                    .iter()
                    .take(10)
                    .map(|entry| format!("hive={} file={} path={} modified={} attributes={} key_cell=0x{:08x}", entry.hive_name.as_deref().unwrap_or("unnamed"), entry.file_name, entry.path.as_deref().unwrap_or("unknown"), entry.modified.as_deref().unwrap_or("unknown"), entry.attributes.as_deref().unwrap_or("unknown"), entry.registry_key_cell_index))
                    .collect(),
                limitations: shellbags
                    .limitations
                    .iter()
                    .map(|limitation| (*limitation).to_string())
                    .collect(),
            });
            let iehistory = extract_windows_iehistory(&image, &processes, 10_000)?;
            completed_checks.extend(iehistory.completed_checks.iter().map(|check| (*check).to_string()));
            artifact_summaries.push(ArtifactSummary {
                extractor: iehistory.extractor.to_string(),
                status: iehistory.status.to_string(),
                count: iehistory.records.len(),
                partial_count: iehistory
                    .records
                    .iter()
                    .filter(|record| {
                        record.source_file_offset.is_none()
                            || record.file_name_status == "unavailable"
                            || record.file_name_status == "partial"
                            || record.url_status != "terminated"
                    })
                    .count(),
                truncated: iehistory.truncated,
                profile_source: iehistory.selected_layout.map(str::to_string),
                examples: iehistory
                    .records
                    .iter()
                    .take(10)
                    .map(|record| format!("pid={} process={} url={} accessed_filetime={} file={} address=0x{:x}", record.pid, record.process_name, record.url, record.last_accessed_filetime, record.file_name.as_deref().unwrap_or("-"), record.virtual_address))
                    .collect(),
                limitations: iehistory
                    .limitations
                    .iter()
                    .map(|limitation| (*limitation).to_string())
                    .collect(),
            });
            let services = extract_windows_services_with_hives(
                &image,
                &processes,
                &registry_hives,
                10_000,
            )?;
            completed_checks.extend(services.completed_checks.iter().cloned());
            completed_checks.extend(services.registry_service_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: services.extractor.to_string(),
                status: services.status.to_string(),
                count: services.services.len(),
                partial_count: services
                    .services
                    .iter()
                    .filter(|service| {
                        service.display_name.is_empty()
                            || service.file_offset.is_none()
                            || (service.state == 4 && service.binary_path.is_none())
                    })
                    .count()
                    + usize::from(services.registry_service_status != "found"),
                truncated: services.truncated,
                profile_source: services.selected_layout.map(str::to_string),
                examples: services
                    .services
                    .iter()
                    .take(10)
                    .map(|service| format!("name={} state={} start={} type={} pid={} path={} virtual_address=0x{:x}", service.service_name, service.state_name, service.start_type_name, service.service_type_name, service.process_id.map(|pid| pid.to_string()).unwrap_or_else(|| "-".to_string()), service.binary_path.as_deref().unwrap_or("-"), service.virtual_address))
                    .chain(services.registry_services.iter().take(5).map(|service| format!("registry_service={} start={} type={} image_path={} service_dll={}", service.service_name, service.start_type.map_or_else(|| "unknown".into(), |value| value.to_string()), service.service_type.map_or_else(|| "unknown".into(), |value| value.to_string()), service.image_path.as_deref().unwrap_or("unknown"), service.service_dll.as_deref().unwrap_or("unknown"))))
                    .collect(),
                limitations: services
                    .limitations
                    .iter()
                    .map(|limitation| (*limitation).to_string())
                    .collect(),
            });
            let service_diff = diff_windows_services(&services);
            completed_checks.extend(service_diff.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: service_diff.extractor.to_string(),
                status: service_diff.status.to_string(),
                count: service_diff.memory_only.len()
                    + service_diff.registry_only.len()
                    + service_diff.mismatches.len(),
                partial_count: service_diff.mismatches.len(),
                truncated: service_diff.truncated,
                profile_source: services.selected_layout.map(str::to_string),
                examples: service_diff
                    .memory_only
                    .iter()
                    .take(5)
                    .map(|service| format!("memory_only={} state={} path={}", service.service_name, service.state_name, service.binary_path.as_deref().unwrap_or("unknown")))
                    .chain(service_diff.registry_only.iter().take(5).map(|service| format!("registry_only={} image_path={}", service.service_name, service.image_path.as_deref().unwrap_or("unknown"))))
                    .chain(service_diff.mismatches.iter().take(5).map(|service| format!("service={} differing_fields={}", service.service_name, service.differing_fields.join(","))))
                    .take(10)
                    .collect(),
                limitations: service_diff.limitations.clone(),
            });
            let histories = extract_windows_command_history(&image, &processes, 10_000)?;
            completed_checks.extend(histories.completed_checks.iter().map(|check| (*check).to_string()));
            artifact_summaries.push(ArtifactSummary {
                extractor: histories.extractor.to_string(),
                status: histories.status.to_string(),
                count: histories.histories.iter().map(|history| history.commands.len()).sum(),
                partial_count: 0,
                truncated: histories.truncated,
                profile_source: histories.selected_layout.map(str::to_string),
                examples: histories.histories.iter().flat_map(|history| history.commands.iter().map(move |command| format!("pid={} app={} command={:?} virtual_address=0x{:x}", history.pid, history.application, command.command, command.virtual_address))).take(10).collect(),
                limitations: histories.limitations.iter().map(|limitation| (*limitation).to_string()).collect(),
            });
            let consoles = extract_windows_consoles_with_handles(
                &image,
                &processes,
                &handles.handles,
                10_000,
            )?;
            completed_checks.extend(consoles.completed_checks.iter().map(|check| (*check).to_string()));
            artifact_summaries.push(ArtifactSummary {
                extractor: consoles.extractor.to_string(),
                status: consoles.status.to_string(),
                count: consoles.consoles.iter().map(|console| console.screens.len()).sum(),
                partial_count: consoles.consoles.iter().filter(|console| {
                    console.title.is_none()
                        || console.attached_process_list_status != "complete"
                        || console.attached_processes.iter().any(|process| process.pid.is_none())
                }).count(),
                truncated: consoles.truncated,
                profile_source: consoles.selected_layout.map(str::to_string),
                examples: consoles.consoles.iter().flat_map(|console| console.screens.iter().map(move |screen| format!("pid={} title={} screen=0x{:x} dimensions={}x{} rows={}", console.pid, console.title.as_deref().unwrap_or(""), screen.virtual_address, screen.width, screen.height, screen.rows.len()))).take(10).collect(),
                limitations: consoles.limitations.iter().map(|limitation| (*limitation).to_string()).collect(),
            });
        }
        Some("macos") => {
            let processes = scan_macos_processes(&image, 10_000, None)?;
            completed_checks.extend(processes.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: processes.extractor.to_string(),
                status: processes.status.to_string(),
                count: processes.processes.len(),
                partial_count: usize::from(processes.status != "complete"),
                truncated: processes.truncated,
                profile_source: processes.symbol_source.clone(),
                examples: processes
                    .processes
                    .iter()
                    .take(10)
                    .map(|process| {
                        format!(
                            "pid={} ppid={} pgid={} uid={} gid={} name={} kernel_va=0x{:x}",
                            process.pid,
                            process.parent_pid,
                            process.process_group_id,
                            process.user_id,
                            process.group_id,
                            process.name,
                            process.kernel_virtual_address
                        )
                    })
                    .collect(),
                limitations: processes.limitations.clone(),
            });
            let dmesg = scan_macos_dmesg(&image, 10_000, None)?;
            completed_checks.extend(dmesg.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: dmesg.extractor.to_string(),
                status: dmesg.status.to_string(),
                count: dmesg.line_count,
                partial_count: usize::from(dmesg.status != "complete"),
                truncated: dmesg.truncated,
                profile_source: dmesg.symbol_source.clone(),
                examples: dmesg.lines.iter().take(10).cloned().collect(),
                limitations: dmesg.limitations.clone(),
            });
            let arguments = scan_macos_process_arguments(&image, None, 10_000, None)?;
            completed_checks.extend(arguments.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: arguments.extractor.to_string(),
                status: arguments.status.to_string(),
                count: arguments.nonempty_argument_count,
                partial_count: arguments.unavailable_count,
                truncated: arguments.truncated,
                profile_source: arguments.symbol_source.clone(),
                examples: arguments
                    .processes
                    .iter()
                    .filter_map(|process| {
                        process.arguments.as_ref().filter(|args| !args.is_empty()).map(|args| {
                            format!("pid={} name={} arguments={}", process.pid, process.name, args)
                        })
                    })
                    .take(10)
                    .collect(),
                limitations: arguments.limitations.clone(),
            });
            let environment = scan_macos_process_environment(&image, None, 10_000, None)?;
            completed_checks.extend(environment.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: environment.extractor.to_string(),
                status: environment.status.to_string(),
                count: environment.environment_variable_count,
                partial_count: environment.unavailable_count,
                truncated: environment.truncated,
                profile_source: environment.symbol_source.clone(),
                examples: environment
                    .processes
                    .iter()
                    .flat_map(|process| {
                        process.environment_variables.iter().map(move |variable| {
                            format!(
                                "pid={} name={} {}={} user_va=0x{:x}",
                                process.pid,
                                process.name,
                                variable.name,
                                variable.value,
                                variable.user_virtual_address
                            )
                        })
                    })
                    .take(10)
                    .collect(),
                limitations: environment.limitations.clone(),
            });
            let regions = scan_macos_memory_regions(&image, None, 10_000, None)?;
            completed_checks.extend(regions.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: regions.extractor.to_string(),
                status: regions.status.to_string(),
                count: regions.region_count,
                partial_count: regions.partial_count,
                truncated: regions.truncated,
                profile_source: regions.symbol_source.clone(),
                examples: regions.processes.iter().flat_map(|process| process.regions.iter().map(move |region| format!("pid={} name={} range=0x{:x}-0x{:x} protection={} max_protection={}", process.pid, process.name, region.start, region.end, region.protection_text, region.max_protection_text))).take(10).collect(),
                limitations: regions.limitations.clone(),
            });
            let dyld_maps = scan_macos_dyld_maps(&image, None, 10_000, None)?;
            completed_checks.extend(dyld_maps.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: dyld_maps.extractor.to_string(),
                status: dyld_maps.status.to_string(),
                count: dyld_maps.image_count,
                partial_count: dyld_maps.partial_count,
                truncated: dyld_maps.truncated,
                profile_source: dyld_maps.symbol_source.clone(),
                examples: dyld_maps.processes.iter().flat_map(|process| process.images.iter().filter_map(move |module| module.image_file_path.as_deref().map(|path| format!("pid={} name={} load=0x{:x} path={}", process.pid, process.name, module.image_load_address, path)))).take(10).collect(),
                limitations: dyld_maps.limitations.clone(),
            });
            let api_hooks = scan_macos_api_hooks(&image, None, 10_000, None)?;
            completed_checks.extend(api_hooks.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: api_hooks.extractor.to_string(),
                status: api_hooks.status.to_string(),
                count: api_hooks.import_slots_scanned,
                partial_count: api_hooks.entries.iter().filter(|entry| entry.status != "complete").count(),
                truncated: api_hooks.truncated,
                profile_source: api_hooks.symbol_source.clone(),
                examples: api_hooks.entries.iter().take(10).map(|entry| format!("pid={} process={} image={} symbol={} target={:?} pointer_hooked={:?} api_hooked={:?}", entry.pid, entry.process_name, entry.image_path, entry.symbol, entry.target_address, entry.pointer_hooked, entry.api_hooked)).collect(),
                limitations: api_hooks.limitations.clone(),
            });
            let kernel_api_hooks = scan_macos_kernel_api_hooks(&image, 10_000, None)?;
            completed_checks.extend(kernel_api_hooks.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: kernel_api_hooks.extractor.to_string(),
                status: kernel_api_hooks.status.to_string(),
                count: kernel_api_hooks.functions_scanned,
                partial_count: kernel_api_hooks.hooks_found,
                truncated: kernel_api_hooks.truncated,
                profile_source: kernel_api_hooks.symbol_source.clone(),
                examples: kernel_api_hooks.entries.iter().take(10).map(|entry| format!("{}[{}] function=0x{:x} symbol={} {} to 0x{:x}", entry.table_name, entry.index, entry.function_address, entry.function_symbol.as_deref().unwrap_or("unknown"), entry.redirect_type, entry.target_address)).collect(),
                limitations: kernel_api_hooks.limitations.clone(),
            });
            let network = scan_macos_network(&image, 10_000, None)?;
            completed_checks.extend(network.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: network.extractor.to_string(),
                status: network.status.to_string(),
                count: network.connection_count,
                partial_count: usize::from(network.status != "complete"),
                truncated: network.truncated,
                profile_source: network.symbol_source.clone(),
                examples: network.connections.iter().take(10).map(|connection| {
                    let owner = connection.owners.first().map_or_else(
                        || "owner=unavailable".to_string(),
                        |owner| format!("pid={} process={} fd={}", owner.process_id, owner.process_name, owner.file_descriptor),
                    );
                    format!("offset=0x{:x} {} {}:{} -> {}:{} {} {}", connection.kernel_virtual_address, connection.protocol, connection.local_address, connection.local_port, connection.remote_address, connection.remote_port, connection.state, owner)
                }).collect(),
                limitations: network.limitations.clone(),
            });
            let interfaces = scan_macos_ifconfig(&image, 10_000, None)?;
            completed_checks.extend(interfaces.completed_checks.iter().cloned());
            artifact_summaries.push(ArtifactSummary {
                extractor: interfaces.extractor.to_string(),
                status: interfaces.status.to_string(),
                count: interfaces.interface_count,
                partial_count: usize::from(interfaces.status != "complete"),
                truncated: interfaces.truncated,
                profile_source: interfaces.symbol_source.clone(),
                examples: interfaces.interfaces.iter().take(10).map(|interface| format!("{}{} mac={} addresses={}", interface.name, interface.unit, interface.mac_address.as_deref().unwrap_or("unavailable"), interface.addresses.iter().filter_map(|address| address.address.as_deref()).collect::<Vec<_>>().join(","))).collect(),
                limitations: interfaces.limitations.clone(),
            });
            limitations.push(
                "Native macOS coverage currently validates the exact Mavericks 10.9.3 x64 ISF, walks allproc, the XNU kernel message ring, vm_map, dyld image metadata, network interface queues, and global TCP/UDP/raw PCB lists, and recovers process arguments and initial-stack environment strings. Socket owners come from active process file descriptors; global PCB rows without an open descriptor have no owner, and unreadable or unbound UNIX socket paths remain incomplete. Runtime environment changes, mapped-file paths, and other kernel artifacts remain unsupported.".to_string(),
            );
        }
        None => limitations.push(
            "OS family could not be classified confidently, so OS-specific process and module scans were not selected.".to_string(),
        ),
        _ => limitations.push(
            "No OS-specific extractor is registered for the detected operating-system family.".to_string(),
        ),
    }

    let files = scan_file_artifacts(&image, 10_000)?;
    completed_checks.extend(files.completed_checks.iter().cloned());
    artifact_summaries.push(ArtifactSummary {
        extractor: files.extractor.to_string(),
        status: files.status.to_string(),
        count: files.artifacts.len(),
        partial_count: 0,
        truncated: files.truncated,
        profile_source: None,
        examples: files
            .artifacts
            .iter()
            .take(10)
            .map(|artifact| {
                format!(
                    "format={} file_offset=0x{:x} size={} filename={}",
                    artifact.format,
                    artifact.file_offset,
                    artifact
                        .declared_size_bytes
                        .map_or_else(|| "unknown".into(), |size| size.to_string()),
                    artifact.filename.as_deref().unwrap_or("unknown")
                )
            })
            .collect(),
        limitations: files
            .limitations
            .iter()
            .map(|limitation| (*limitation).to_string())
            .collect(),
    });
    if let Some(summary) = bash_hash_summary {
        artifact_summaries.push(summary);
    }

    let mut observations = Vec::new();
    if image_info.format == ImageFormat::RawOrUnknown {
        observations.push(
            "The file is being treated as a raw memory image; this does not identify its operating system or physical-memory layout.".to_string(),
        );
    }
    if image_info.format == ImageFormat::MachO {
        observations.push(
            "The input is a Mach-O memory dump; byte scans use file offsets, while Mach-O segment virtual addresses are not treated as physical addresses.".to_string(),
        );
    }
    if image_info.format == ImageFormat::WindowsHibernation {
        observations.push(
            "The input is a Windows hibernation file; its compressed pages are recognized, but MAE has not mapped them into physical memory for the other extractors.".to_string(),
        );
    }
    if image_info.format == ImageFormat::Hpak {
        observations.push(
            "The input is an HPAK container; extract its PHYSDUMP section before running memory extractors.".to_string(),
        );
    }
    if let Some(os) = &os_assessment {
        observations.push(format!(
            "Memory contains {} signature(s) consistent with {}; verify against additional structures before treating this as an exact OS/build identification.",
            os.evidence.len(),
            os.family
        ));
    } else {
        observations.push(
            "No unambiguous OS family was established by the initial signature scan.".to_string(),
        );
        if !unclassified_markers.is_empty() {
            observations.push("Weak OS-like strings were found, but they are not sufficient to identify the captured operating system.".to_string());
        }
    }

    if let Some(os) = &os_assessment {
        observations.push(format!(
            "Ran {} OS-specific artifact extractor(s) for the {} assessment; inspect each extractor status and limitations before drawing conclusions.",
            artifact_summaries.len(), os.family
        ));
    }

    limitations.push(
        "OS markers are heuristic evidence, not a validated profile or symbol match.".to_string(),
    );
    Ok(AnalysisReport {
        schema_version: 1,
        image: image_info,
        status: "incomplete".to_string(),
        os_assessment,
        unclassified_markers,
        observations,
        artifact_summaries,
        completed_checks,
        limitations,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::io::Write;

    #[test]
    fn marks_baseline_incomplete_and_links_os_guess_to_offsets() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("linux.raw");
        let mut file = std::fs::File::create(&path).unwrap();
        file.write_all(b"header\0Linux version 6.5.0-test\0tail")
            .unwrap();

        let report = analyze_image(path).unwrap();
        assert_eq!(report.status, "incomplete");
        let os = report.os_assessment.unwrap();
        assert_eq!(os.family, "linux");
        assert!(os.evidence.iter().any(|e| e.offset == 7));
        assert!(
            report
                .limitations
                .iter()
                .any(|s| s.contains("not established"))
        );
        assert_eq!(report.artifact_summaries.len(), 16);
        let statuses = report
            .artifact_summaries
            .iter()
            .map(|summary| (summary.extractor.as_str(), summary.status.as_str()))
            .collect::<HashMap<_, _>>();
        for extractor in [
            "linux_dmesg",
            "linux_slabinfo",
            "linux_dentry_cache",
            "linux_processes",
            "linux_process_groups",
            "linux_process_memory",
            "linux_bash_history",
            "linux_memory_regions",
            "linux_file_descriptors",
            "linux_find_file",
            "linux_modules",
            "linux_udp",
            "linux_unix_sockets",
            "linux_bash_hash",
        ] {
            assert_eq!(statuses.get(extractor), Some(&"blocked"), "{extractor}");
        }
        assert!(statuses.contains_key("linux_tcp"));
        assert_eq!(
            statuses.get("file_artifacts"),
            Some(&"not_found_after_completed_checks")
        );
    }

    #[test]
    fn saves_versioned_analysis_reports_without_overwriting() {
        let directory = tempfile::tempdir().unwrap();
        let image_path = directory.path().join("raw.bin");
        std::fs::write(&image_path, b"small raw image").unwrap();
        let report = analyze_image(&image_path).unwrap();
        let session_path = directory.path().join("session.json");

        save_analysis_report(&report, &session_path).unwrap();
        let saved: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&session_path).unwrap()).unwrap();
        assert_eq!(saved["schema_version"], 1);
        assert_eq!(saved["image"]["size_bytes"], 15);
        assert_eq!(saved["status"], "incomplete");

        let original = std::fs::read(&session_path).unwrap();
        assert!(save_analysis_report(&report, &session_path).is_err());
        assert_eq!(std::fs::read(&session_path).unwrap(), original);
    }

    #[test]
    fn does_not_identify_windows_from_generic_windows_strings_alone() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("raw.bin");
        std::fs::write(&path, b"Microsoft Windows NT image").unwrap();

        let report = analyze_image(path).unwrap();
        assert!(report.os_assessment.is_none());
        assert!(!report.unclassified_markers.is_empty());
    }

    #[test]
    fn identifies_macos_and_reports_the_symbol_blocked_process_extractor() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("macos.raw");
        std::fs::write(
            &path,
            b"header\0Darwin Kernel Version 13.2.0: xnu-2422.100.13\0tail",
        )
        .unwrap();

        let report = analyze_image(path).unwrap();
        let os = report
            .os_assessment
            .expect("Darwin kernel banner is strong macOS evidence");
        assert_eq!(os.family, "macos");
        assert_eq!(os.confidence, "medium");
        assert!(
            os.evidence
                .iter()
                .any(|item| { item.matched == "Darwin Kernel Version " && item.offset == 7 })
        );
        assert!(report.artifact_summaries.iter().all(|item| {
            !item.extractor.starts_with("macos_")
                || matches!(
                    item.extractor.as_str(),
                    "macos_processes"
                        | "macos_process_arguments"
                        | "macos_process_environment"
                        | "macos_memory_regions"
                        | "macos_dyld_maps"
                        | "macos_api_hooks"
                        | "macos_kernel_api_hooks"
                        | "macos_network"
                        | "macos_ifconfig"
                )
        }));
        assert!(report.limitations.iter().any(|item| {
            item.contains("Native macOS coverage currently validates the exact Mavericks")
        }));
    }

    #[test]
    fn identifies_a_windows_crash_dump_from_its_validated_header() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("windows11.dmp");
        let mut bytes = vec![0u8; 0x3000];
        bytes[..8].copy_from_slice(b"PAGEDU64");
        bytes[4..8].copy_from_slice(b"DU64");
        bytes[8..12].copy_from_slice(&15u32.to_le_bytes());
        bytes[12..16].copy_from_slice(&26100u32.to_le_bytes());
        bytes[0x10..0x18].copy_from_slice(&0x1ae002u64.to_le_bytes());
        bytes[0x30..0x34].copy_from_slice(&0x8664u32.to_le_bytes());
        bytes[0x80..0x88].copy_from_slice(&0xffff_e009_25d8_8080u64.to_le_bytes());
        bytes[0x88..0x8c].copy_from_slice(&1u32.to_le_bytes());
        bytes[0x90..0x98].copy_from_slice(&1u64.to_le_bytes());
        bytes[0x98..0xa0].copy_from_slice(&0u64.to_le_bytes());
        bytes[0xa0..0xa8].copy_from_slice(&1u64.to_le_bytes());
        bytes[0xf98..0xf9c].copy_from_slice(&1u32.to_le_bytes());
        std::fs::write(&path, bytes).unwrap();

        let report = analyze_image(path).unwrap();
        let os = report
            .os_assessment
            .expect("Windows header is definitive family evidence");
        assert_eq!(os.family, "windows");
        assert_eq!(os.confidence, "high");
        assert!(os.evidence.iter().any(|item| {
            item.source == "Windows crash dump header" && item.matched.contains("26100")
        }));
        assert_eq!(
            report
                .image
                .windows_crash_dump
                .as_ref()
                .unwrap()
                .architecture,
            "x64"
        );
        let processes = report
            .artifact_summaries
            .iter()
            .find(|item| item.extractor == "windows_processes")
            .unwrap();
        assert_eq!(processes.status, "blocked");
    }
}
